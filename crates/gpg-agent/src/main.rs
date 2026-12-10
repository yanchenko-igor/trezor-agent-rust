use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use clap::{Parser, Subcommand};

use trezor_core::device::Device;
use trezor_core::gpg::encode::{self, PublicKey};
use trezor_core::gpg::openpgp::parse_export;
use trezor_core::identity::Identity;
use trezor_core::slip13::DerivationPath;
use trezor_gpg_agent::handler::{GpgDevice, Handler, KeyMap};

/// GPG agent for Trezor hardware wallet.
#[derive(Parser, Debug)]
#[command(name = "trezor-gpg-agent", version, about)]
struct Args {
    /// Increase verbosity (-v, -vv, -vvv).
    #[arg(short = 'v', action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    /// Run in foreground (do not daemonize).
    #[arg(long)]
    foreground: bool,

    /// Daemonize after the socket is ready. gpg passes this when it starts
    /// the agent itself via `agent-program`.
    #[arg(long)]
    daemon: bool,

    /// Accepted for compatibility with gpg, which passes it when starting an
    /// agent. The socket path always comes from `gpgconf --list-dirs
    /// agent-socket`, so the flag has no effect.
    #[arg(long = "use-standard-socket")]
    use_standard_socket: bool,

    /// GnuPG home directory (defaults to $GNUPGHOME).
    #[arg(long)]
    homedir: Option<String>,

    /// Unix socket path to listen on (defaults to `gpgconf --list-dirs agent-socket`).
    #[arg(long)]
    sock_path: Option<String>,

    #[command(subcommand)]
    command: Option<Command_>,
}

#[derive(Subcommand, Debug)]
enum Command_ {
    /// Create a new hardware-backed GPG identity.
    Init {
        /// User ID, e.g. "Alice Example <alice@example.com>".
        user_id: String,

        /// Creation timestamp (Unix epoch). Defaults to 0 (1970-01-01).
        /// Pass the original timestamp to recreate an existing key.
        #[arg(short = 't', long, default_value_t = 0)]
        time: u32,

        /// ECDSA curve for the signing key.
        #[arg(short = 'e', long, default_value = "nist256p1")]
        ecdsa_curve: String,

        /// GPG home directory to create (defaults to ~/.gnupg/trezor).
        #[arg(long)]
        homedir: Option<String>,
    },
}

/// A `GpgDevice` backed by the Trezor device.
struct DeviceGpg {
    device: Arc<Device>,
}

impl GpgDevice for DeviceGpg {
    fn public_key(&self, path: &[u32], curve: &str) -> io::Result<Vec<u8>> {
        self.device
            .get_public_key(path, curve)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn sign_digest(
        &self,
        identity: &Identity,
        digest: &[u8],
        curve: &str,
    ) -> io::Result<([u8; 32], [u8; 32])> {
        let sig = self
            .device
            .sign_identity(identity, digest, curve)
            .map_err(|e| io::Error::other(e.to_string()))?;
        if sig.len() != 64 {
            return Err(io::Error::other(format!(
                "unexpected signature length: {}",
                sig.len()
            )));
        }
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&sig[..32]);
        s.copy_from_slice(&sig[32..]);
        Ok((r, s))
    }

    fn ecdh(&self, identity: &Identity, peer: &[u8], curve: &str) -> io::Result<Vec<u8>> {
        self.device
            .get_ecdh_session_key(identity, peer, curve)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_and_ecdh(
        &self,
        candidates: &[Identity],
        keygrip: &[u8; 20],
        key_id: &[u8; 8],
        created: u32,
        ecdh: bool,
        peer: &[u8],
        curve: &str,
    ) -> io::Result<(Identity, Vec<u8>)> {
        self.device
            .resolve_and_ecdh(candidates, keygrip, key_id, created, ecdh, peer, curve)
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

fn export_keys(homedir: &str) -> io::Result<Vec<u8>> {
    let out = Command::new("gpg")
        .arg("--homedir")
        .arg(homedir)
        .arg("--export")
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "gpg --export failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(out.stdout)
}

fn gpg_version(homedir: &str) -> String {
    Command::new("gpg")
        .arg("--homedir")
        .arg(homedir)
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().last().map(|s| s.to_string()))
        })
        .unwrap_or_else(|| "2.4.0".to_string())
}

/// Find the agent socket path via `gpgconf --list-dirs agent-socket`.
fn agent_socket_path(homedir: &str) -> io::Result<String> {
    let out = Command::new("gpgconf")
        .env("GNUPGHOME", homedir)
        .arg("--list-dirs")
        .arg("agent-socket")
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other("gpgconf --list-dirs agent-socket failed"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn handle_connection<D: GpgDevice>(stream: UnixStream, mut handler: Handler<D>) -> io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;

    // Assuan: the server greets with OK.
    writer.write_all(b"OK\n")?;
    writer.flush()?;

    let mut line = Vec::new();
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(());
        }
        let trimmed = line.strip_suffix(b"\n").unwrap_or(&line);
        let cmd = trimmed.split(|&b| b == b' ').next().unwrap_or(b"");

        if cmd == b"BYE" {
            writer.write_all(b"OK\n")?;
            writer.flush()?;
            return Ok(());
        }

        if cmd == b"PKDECRYPT" {
            // Send the inquire lines, then read the ciphertext reply.
            for resp in handler.handle_line(trimmed) {
                writer.write_all(&resp)?;
                writer.write_all(b"\n")?;
            }
            writer.flush()?;
            // Read lines until END or CAN. The ciphertext is the D line.
            let mut ct: Option<Vec<u8>> = None;
            loop {
                let mut line = Vec::new();
                let n = reader.read_until(b'\n', &mut line)?;
                if n == 0 {
                    return Ok(());
                }
                let line = line.strip_suffix(b"\n").unwrap_or(&line);
                if line == b"END" {
                    break;
                }
                if line == b"CAN" {
                    // Client cancelled; reply with an error and continue.
                    writer.write_all(b"ERR 1 cancelled\n")?;
                    writer.flush()?;
                    ct = None;
                    break;
                }
                if let Some(rest) = line.strip_prefix(b"D ") {
                    ct = Some(rest.to_vec());
                }
            }
            if let Some(ct) = ct {
                for resp in handler.finish_pkdecrypt(&ct) {
                    writer.write_all(&resp)?;
                    writer.write_all(b"\n")?;
                }
                writer.flush()?;
            }
            continue;
        }

        for resp in handler.handle_line(trimmed) {
            writer.write_all(&resp)?;
            writer.write_all(b"\n")?;
        }
        writer.flush()?;
    }
}

fn main() {
    let args = Args::parse();
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(
        match args.verbose {
            0 => "warn",
            1 => "info",
            2 => "debug",
            _ => "trace",
        },
    ))
    .init();

    if let Err(e) = run(args) {
        log::error!("{e}");
        eprintln!("trezor-gpg-agent: {e}");
        std::process::exit(1);
    }
}

fn run(args: Args) -> io::Result<()> {
    match args.command {
        Some(Command_::Init {
            user_id,
            time,
            ecdsa_curve,
            homedir,
        }) => run_init(&user_id, time, &ecdsa_curve, homedir),
        None => run_agent(args),
    }
}

/// Create a new hardware-backed GPG identity.
fn run_init(
    user_id: &str,
    time: u32,
    ecdsa_curve: &str,
    homedir: Option<String>,
) -> io::Result<()> {
    if ecdsa_curve != "nist256p1" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported curve for GPG init: {ecdsa_curve}"),
        ));
    }

    let homedir = homedir
        .or_else(|| std::env::var("GNUPGHOME").ok())
        .unwrap_or_else(|| {
            let home = std::env::var("HOME").unwrap_or_default();
            format!("{home}/.gnupg/trezor")
        });
    let homedir = trezor_core::path::expand_home(&homedir);

    if Path::new(&homedir).exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("GPG home {homedir} exists; remove it manually if required"),
        ));
    }

    log::info!("creating GPG identity for {user_id:?} (time={time}) in {homedir}");

    let device = Device::connect().map_err(|e| io::Error::other(format!("device: {e}")))?;

    // Derive the signing key (ecdh=false) and encryption key (ecdh=true).
    let identity = Identity::gpg(user_id);
    let bytes = identity
        .to_bytes()
        .map_err(|e| io::Error::other(e.to_string()))?;

    let sign_path =
        DerivationPath::for_identity(&bytes, false).map_err(|e| io::Error::other(e.to_string()))?;
    let ecdh_path =
        DerivationPath::for_identity(&bytes, true).map_err(|e| io::Error::other(e.to_string()))?;

    // Do all four device operations (two key derivations + two signatures) in
    // a single session, so the user is prompted for the passphrase once.
    let (full_bytes, fingerprint) = device
        .with_session(|trezor| {
            let sign_raw =
                trezor_core::device::get_public_key_on(trezor, sign_path.as_slice(), "nist256p1")?;
            let ecdh_raw =
                trezor_core::device::get_public_key_on(trezor, ecdh_path.as_slice(), "nist256p1")?;

            let sign_point = decompress_nist256(&sign_raw).ok_or_else(|| {
                trezor_core::device::DeviceError::Other("failed to decompress signing key".into())
            })?;
            let ecdh_point = decompress_nist256(&ecdh_raw).ok_or_else(|| {
                trezor_core::device::DeviceError::Other(
                    "failed to decompress encryption key".into(),
                )
            })?;

            let primary = PublicKey::nist256_signing(time, sign_point);
            let subkey = PublicKey::nist256_ecdh(time, ecdh_point);

            let mut signer = |digest: &[u8]| -> Result<([u8; 32], [u8; 32]), String> {
                let sig =
                    trezor_core::device::sign_identity_on(trezor, &identity, digest, "nist256p1")
                        .map_err(|e| e.to_string())?;
                if sig.len() != 64 {
                    return Err(format!("unexpected signature length: {}", sig.len()));
                }
                let mut r = [0u8; 32];
                let mut s = [0u8; 32];
                r.copy_from_slice(&sig[..32]);
                s.copy_from_slice(&sig[32..]);
                Ok((r, s))
            };

            let primary_bytes = encode::create_primary(user_id, &primary, &mut signer)
                .map_err(trezor_core::device::DeviceError::Other)?;
            let full_bytes = encode::create_subkey(&primary_bytes, &subkey, &mut signer)
                .map_err(trezor_core::device::DeviceError::Other)?;
            let fingerprint = hex::encode_upper(primary.fingerprint());
            Ok((full_bytes, fingerprint))
        })
        .map_err(|e| io::Error::other(format!("device: {e}")))?;

    let armored = encode::armor(&full_bytes, "PUBLIC KEY BLOCK");

    // Create the GPG home and import the key.
    std::fs::create_dir_all(&homedir)?;
    std::fs::set_permissions(
        &homedir,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )?;

    write_agent_script(&homedir)?;
    write_gpg_conf(&homedir, &fingerprint)?;
    write_env_script(&homedir)?;

    import_key(&homedir, &armored)?;
    import_ownertrust(&homedir, &fingerprint)?;

    println!("Created GPG identity {fingerprint} for {user_id:?}");
    println!("GPG home: {homedir}");
    Ok(())
}

/// Decompress a 33-byte SEC1 compressed nist256p1 point to 65 bytes.
fn decompress_nist256(pubkey: &[u8]) -> Option<Vec<u8>> {
    use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
    use p256::{EncodedPoint, PublicKey};

    if pubkey.len() != 33 {
        return None;
    }
    let encoded = EncodedPoint::from_bytes(pubkey).ok()?;
    let pk = PublicKey::from_encoded_point(&encoded);
    if pk.is_some().into() {
        Some(pk.unwrap().to_encoded_point(false).as_bytes().to_vec())
    } else {
        None
    }
}

fn write_agent_script(homedir: &str) -> io::Result<()> {
    let path = Path::new(homedir).join("run-agent.sh");
    let agent = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "/usr/bin/trezor-gpg-agent".to_string());
    let path_env = std::env::var("PATH").unwrap_or_default();
    let contents = format!(
        "#!/bin/sh\nexport PATH=\"{path_env}\"\nexport GNUPGHOME=\"{homedir}\"\n\"{agent}\" -vv $*\n"
    );
    std::fs::write(&path, contents)?;
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    Ok(())
}

fn write_gpg_conf(homedir: &str, fingerprint: &str) -> io::Result<()> {
    let path = Path::new(homedir).join("gpg.conf");
    let agent_script = Path::new(homedir).join("run-agent.sh");
    let contents = format!(
        "# Hardware-based GPG configuration\nagent-program \"{}\"\npersonal-digest-preferences SHA512\ndefault-key {fingerprint}\n",
        agent_script.display()
    );
    std::fs::write(&path, contents)
}

fn write_env_script(homedir: &str) -> io::Result<()> {
    let path = Path::new(homedir).join("env");
    let contents = format!(
        "#!/bin/bash\nset -eu\nexport GNUPGHOME={homedir}\nCOMMAND=$*\nif [ -z \"${{COMMAND}}\" ]\nthen\n    ${{SHELL}}\nelse\n    ${{COMMAND}}\nfi\n"
    );
    std::fs::write(&path, contents)?;
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    Ok(())
}

fn import_key(homedir: &str, armored: &str) -> io::Result<()> {
    use std::io::Write as _;
    let mut child = Command::new("gpg")
        .arg("--homedir")
        .arg(homedir)
        .arg("--batch")
        .arg("--import")
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    child
        .stdin
        .as_mut()
        .ok_or_else(|| io::Error::other("no stdin"))?
        .write_all(armored.as_bytes())?;
    let out = child.wait_with_output()?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    // The import succeeds even if gpg cannot reach the agent (the agent is not
    // running yet for a freshly created home). Treat "imported: 1" as success.
    if out.status.success() || stderr.contains("imported: 1") {
        Ok(())
    } else {
        Err(io::Error::other(format!("gpg --import failed: {stderr}")))
    }
}

fn import_ownertrust(homedir: &str, fingerprint: &str) -> io::Result<()> {
    use std::io::Write as _;
    let mut child = Command::new("gpg")
        .arg("--homedir")
        .arg(homedir)
        .arg("--batch")
        .arg("--import-ownertrust")
        .stdin(std::process::Stdio::piped())
        .spawn()?;
    child
        .stdin
        .as_mut()
        .ok_or_else(|| io::Error::other("no stdin"))?
        .write_all(format!("{fingerprint}:6\n").as_bytes())?;
    let status = child.wait()?;
    if !status.success() {
        return Err(io::Error::other("gpg --import-ownertrust failed"));
    }
    Ok(())
}

/// Fork and let the parent exit, so the caller (gpg) sees a successful start
/// while the child keeps serving. The listening socket is already bound, so
/// the child inherits it and the parent can exit immediately.
fn daemonize() -> io::Result<()> {
    // SAFETY: fork() is called before any threads are spawned in this process.
    // The child continues into the accept loop; the parent exits.
    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error()),
        0 => {
            // Child: detach from the controlling terminal and redirect the
            // standard streams to /dev/null. Without this the child keeps the
            // inherited stdout/stderr pipe open, so the caller (gpg) blocks
            // waiting for EOF even though the parent has exited.
            unsafe {
                libc::setsid();
                let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
                if devnull >= 0 {
                    libc::dup2(devnull, libc::STDIN_FILENO);
                    libc::dup2(devnull, libc::STDOUT_FILENO);
                    libc::dup2(devnull, libc::STDERR_FILENO);
                    if devnull > libc::STDERR_FILENO {
                        libc::close(devnull);
                    }
                }
            }
            Ok(())
        }
        _ => {
            // Parent: the socket is bound, so gpg can connect now.
            std::process::exit(0);
        }
    }
}

fn run_agent(args: Args) -> io::Result<()> {
    let homedir = args
        .homedir
        .or_else(|| std::env::var("GNUPGHOME").ok())
        .unwrap_or_else(|| {
            // Match the Python agent: default to ~/.gnupg/trezor when
            // GNUPGHOME is unset (e.g. when invoked via run-agent.sh).
            let home = std::env::var("HOME").unwrap_or_default();
            format!("{home}/.gnupg/trezor")
        });

    let export = export_keys(&homedir)?;
    let blocks =
        parse_export(&export).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    log::info!("parsed {} key blocks from {homedir}", blocks.len());

    let version = gpg_version(&homedir);
    // Do not probe the device at startup: opening it here would consume a
    // passphrase prompt before any operation. The device is opened lazily on
    // the first sign/decrypt, matching the Python agent.
    let device = Arc::new(Device::connect().map_err(|e| io::Error::other(format!("device: {e}")))?);
    let keymap = KeyMap::new(blocks);

    let sock_path = match args.sock_path {
        Some(p) => trezor_core::path::expand_home(&p),
        None => agent_socket_path(&homedir)?,
    };
    let sock_path = Path::new(&sock_path);
    let listener = trezor_core::socket::bind_secure(sock_path)?;
    log::info!("listening on {}", sock_path.display());

    // gpg starts the agent with `--daemon` and expects the parent to exit once
    // the socket is ready, leaving the child serving. The socket is bound
    // above, so forking here is safe: the child inherits the listener.
    if args.daemon && !args.foreground {
        daemonize()?;
    }

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let handler = Handler::new(
                    DeviceGpg {
                        device: device.clone(),
                    },
                    keymap.clone(),
                    version.clone(),
                );
                if let Err(e) = handle_connection(stream, handler) {
                    log::warn!("connection error: {e}");
                }
            }
            Err(e) => log::warn!("accept error: {e}"),
        }
    }
    Ok(())
}
