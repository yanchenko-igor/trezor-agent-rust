//! Path helpers.

/// Expand a leading `~`, `$HOME`, or `%h` (systemd home specifier) to the
/// user's home directory.
///
/// systemd does not expand these inside `EnvironmentFile` contents, so the
/// agent does it when reading `TREZOR_SSH_PUBKEYS`.
pub fn expand_home(path: &str) -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    for prefix in ["~/", "$HOME/", "%h/"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            return format!("{home}/{rest}");
        }
    }
    if path == "~" || path == "$HOME" || path == "%h" {
        return home;
    }
    path.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_tilde() {
        std::env::set_var("HOME", "/home/test");
        assert_eq!(expand_home("~/.ssh/key.pub"), "/home/test/.ssh/key.pub");
        assert_eq!(expand_home("$HOME/.ssh/key.pub"), "/home/test/.ssh/key.pub");
        assert_eq!(expand_home("%h/.ssh/key.pub"), "/home/test/.ssh/key.pub");
        assert_eq!(expand_home("~"), "/home/test");
    }

    #[test]
    fn leaves_absolute_paths() {
        assert_eq!(expand_home("/etc/keys.pub"), "/etc/keys.pub");
        assert_eq!(expand_home("relative.pub"), "relative.pub");
    }
}
