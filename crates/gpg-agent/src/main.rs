use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use clap::Parser;

use trezor_core::device::Device;
use trezor_core::gpg::openpgp::parse_export;
use trezor_core::identity::Identity;
use trezor_gpg_agent::handler::{GpgDevice, Handler, KeyMap};

/// GPG agent for Trezor hardware wallet.
#[derive(Parser, Debug)]
#[command(name = "trezor-gpg-agent", version, about)]
struct Args {
    /// Increase verbosity (-v, -vv, -vvv).
    #[arg(short = 'v', action = clap::ArgAction::Count)]
    verbose: u8,

    /// Run in foreground (do not daemonize).
    #[arg(long)]
    foreground: bool,

    /// GnuPG home directory (defaults to $GNUPGHOME).
    #[arg(long)]
    homedir: Option<String>,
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
            // Read the D line and END.
            let mut ct = Vec::new();
            reader.read_until(b'\n', &mut ct)?;
            let mut end = Vec::new();
            reader.read_until(b'\n', &mut end)?;
            let ct = ct.strip_suffix(b"\n").unwrap_or(&ct);
            for resp in handler.finish_pkdecrypt(ct) {
                writer.write_all(&resp)?;
                writer.write_all(b"\n")?;
            }
            writer.flush()?;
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
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or(match args.verbose {
            0 => "warn",
            1 => "info",
            2 => "debug",
            _ => "trace",
        }),
    )
    .init();

    if let Err(e) = run(args) {
        log::error!("{e}");
        eprintln!("trezor-gpg-agent: {e}");
        std::process::exit(1);
    }
}

fn run(args: Args) -> io::Result<()> {
    let homedir = args
        .homedir
        .or_else(|| std::env::var("GNUPGHOME").ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "GNUPGHOME not set"))?;

    let export = export_keys(&homedir)?;
    let blocks = parse_export(&export)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    log::info!("parsed {} key blocks from {homedir}", blocks.len());

    let version = gpg_version(&homedir);
    let device = Arc::new(
        Device::connect().map_err(|e| io::Error::other(format!("device: {e}")))?,
    );
    let keymap = KeyMap::new(blocks);

    let sock_path = agent_socket_path(&homedir)?;
    let sock_path = Path::new(&sock_path);
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if sock_path.exists() {
        std::fs::remove_file(sock_path)?;
    }
    let listener = UnixListener::bind(sock_path)?;
    log::info!("listening on {}", sock_path.display());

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