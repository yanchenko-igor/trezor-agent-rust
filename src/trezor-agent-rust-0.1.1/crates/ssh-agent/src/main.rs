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

    /// Public key files (e.g. ~/.ssh/id_ed25519.pub).
    #[arg(value_name = "PUBKEY_FILE")]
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
