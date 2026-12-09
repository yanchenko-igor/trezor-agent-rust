//! Unix socket helpers shared by the agents.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Bind a Unix socket at `path`, creating the parent directory and applying
/// restrictive permissions (dir `0700`, socket `0600`).
///
/// A stale socket file at `path` is removed first.
pub fn bind_secure(path: &Path) -> io::Result<std::os::unix::net::UnixListener> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}
