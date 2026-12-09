use std::io::{self, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;

use clap::Parser;

use trezor_core::device::Device;
use trezor_core::identity::Identity;
use trezor_core::ssh::agent::{read_frame, write_frame};
use trezor_core::ssh::parse_pub_line;
use trezor_ssh_agent::handler::{Handler, LoadedKey, Signer};

/// SSH agent for Trezor hardware wallet.
#[derive(Parser, Debug)]
#[command(name = "trezor-agent", version, about)]
struct Args {
    /// Increase verbosity (-v, -vv, -vvv).
    #[arg(short = 'v', action = clap::ArgAction::Count)]
    verbose: u8,

    /// Run in foreground (do not daemonize).
    #[arg(long)]
    foreground: bool,

    /// Unix socket path to listen on.
    #[arg(long)]
    sock_path: Option<String>,

    /// ECDSA curve for new identities (default: ed25519).
    #[arg(short = 'e', long, default_value = "ed25519")]
    ecdsa_curve_name: String,

    /// Public key files (serve mode) or identity strings (export mode).
    #[arg(value_name = "PUBKEY_FILE_OR_IDENTITY")]
    pubkey_files: Vec<String>,
}

/// A `Signer` backed by the Trezor device.
struct DeviceSigner {
    device: Arc<Device>,
}

impl Signer for DeviceSigner {
    fn sign(&self, identity: &Identity, blob: &[u8], curve: &str) -> io::Result<Vec<u8>> {
        self.device
            .sign_identity(identity, blob, curve)
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

fn load_keys(paths: &[String]) -> io::Result<Vec<LoadedKey>> {
    let mut keys = Vec::new();
    for path in paths {
        let expanded = trezor_core::path::expand_home(path);
        let contents = std::fs::read_to_string(&expanded)
            .map_err(|e| io::Error::new(e.kind(), format!("{path}: {e}")))?;
        for line in contents.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let key = parse_pub_line(line)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{path}: {e}")))?;
            keys.push(LoadedKey {
                blob: key.blob,
                comment: line
                    .split_whitespace()
                    .nth(2)
                    .unwrap_or("")
                    .as_bytes()
                    .to_vec(),
                key_type: key.key_type.into_bytes(),
                identity: key.identity,
                curve: key.curve,
            });
        }
    }
    Ok(keys)
}

fn handle_connection<S: Signer>(stream: UnixStream, handler: &Handler<S>) -> io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;
    while let Some(request) = read_frame(&mut reader)? {
        let response = handler.handle(&request);
        write_frame(&mut writer, &response)?;
        writer.flush()?;
    }
    Ok(())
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
        eprintln!("trezor-agent: {e}");
        std::process::exit(1);
    }
}

fn run(args: Args) -> io::Result<()> {
    if args.foreground {
        run_server(args)
    } else {
        run_export(args)
    }
}

/// Export mode: derive and print the public key for each identity argument.
///
/// Each positional argument is either a pubkey file (starts with `/` or
/// `file:`) or an identity string (e.g. `git@github.com`). Identity strings
/// are derived on the device and printed as `.pub` lines.
fn run_export(args: Args) -> io::Result<()> {
    if args.pubkey_files.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "export mode needs an identity (e.g. git@github.com) or a pubkey file",
        ));
    }

    let device = Device::connect().map_err(|e| io::Error::other(format!("device: {e}")))?;
    let mut out = io::stdout();

    for arg in &args.pubkey_files {
        if arg.starts_with('/') || arg.starts_with("file:") {
            // Re-print the contents of an existing pubkey file.
            let path = arg.strip_prefix("file:").unwrap_or(arg);
            let contents = std::fs::read_to_string(trezor_core::path::expand_home(path))?;
            out.write_all(contents.as_bytes())?;
            continue;
        }

        // Identity string: derive the public key on the device.
        let mut identity = Identity::parse(arg).map_err(|e| io::Error::other(e.to_string()))?;
        identity.proto = Some("ssh".to_string());
        let bytes = identity
            .to_bytes()
            .map_err(|e| io::Error::other(e.to_string()))?;
        let path = trezor_core::slip13::DerivationPath::for_identity(&bytes, false)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let raw = device
            .get_public_key(path.as_slice(), &args.ecdsa_curve_name)
            .map_err(|e| io::Error::other(format!("device: {e}")))?;
        let line = trezor_core::ssh::format_pubkey_line(&raw, &identity, &args.ecdsa_curve_name)
            .map_err(io::Error::other)?;
        writeln!(out, "{line}")?;
    }
    Ok(())
}

/// Serve mode: run the SSH agent on the socket.
fn run_server(args: Args) -> io::Result<()> {
    let sock_path = args
        .sock_path
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--sock-path is required"))?;

    // Pubkey files come from positional args, or from the TREZOR_SSH_PUBKEYS
    // environment variable (space-separated paths) when no args are given.
    let pubkey_files = if args.pubkey_files.is_empty() {
        std::env::var("TREZOR_SSH_PUBKEYS")
            .map(|v| v.split_whitespace().map(|s| s.to_string()).collect())
            .unwrap_or_default()
    } else {
        args.pubkey_files
    };
    if pubkey_files.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no pubkey files: pass them as arguments or set TREZOR_SSH_PUBKEYS",
        ));
    }

    let keys = load_keys(&pubkey_files)?;
    if keys.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no identities loaded from pubkey files",
        ));
    }
    log::info!("loaded {} identities", keys.len());

    let device = Arc::new(Device::connect().map_err(|e| io::Error::other(format!("device: {e}")))?);
    device
        .probe()
        .map_err(|e| io::Error::other(format!("device: {e}")))?;
    let handler = Handler::new(keys, DeviceSigner { device });

    // Bind the socket with restrictive permissions (dir 0700, socket 0600).
    let listener = trezor_core::socket::bind_secure(Path::new(&sock_path))?;
    log::info!("listening on {sock_path}");

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if let Err(e) = handle_connection(stream, &handler) {
                    log::warn!("connection error: {e}");
                }
            }
            Err(e) => log::warn!("accept error: {e}"),
        }
    }
    Ok(())
}
