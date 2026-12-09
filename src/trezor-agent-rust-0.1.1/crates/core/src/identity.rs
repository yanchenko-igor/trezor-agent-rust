//! Identity string parsing and serialization.
//!
//! Mirrors `libagent/device/interface.py`:
//! - `string_to_identity` parses `proto://[user@]host[:port][/path]`
//! - `identity_to_string` re-serializes it
//! - `to_bytes` produces the ASCII bytes hashed by SLIP-0013
//!
//! The identity string is the text inside `<...|curve>` from a `.pub` comment
//! (SSH) or `gpg://<user_id>` (GPG).

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IdentityError {
    #[error("identity string is not valid ASCII: {0}")]
    NotAscii(String),
    #[error("identity string has no host component: {0}")]
    MissingHost(String),
}

/// A parsed identity: the components of `proto://[user@]host[:port][/path]`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Identity {
    pub proto: Option<String>,
    pub user: Option<String>,
    pub host: String,
    pub port: Option<String>,
    pub path: Option<String>,
}

impl Identity {
    /// Parse an identity string, mirroring `string_to_identity`.
    ///
    /// Regex equivalent (from `libagent/device/interface.py`):
    /// `^(?:(?P<proto>.*)://)?(?:(?P<user>.*)@)?(?P<host>.*?)(?::(?P<port>\w*))?(?P<path>/.*)?$`
    ///
    /// The regex is applied verbatim so that the greedy/lazy backtracking
    /// behavior matches the Python implementation exactly (e.g. the last `@`
    /// wins for `user`, the last `://` wins for `proto`).
    pub fn parse(s: &str) -> Result<Self, IdentityError> {
        let re = regex::Regex::new(
            r"^(?:(?P<proto>.*)://)?(?:(?P<user>.*)@)?(?P<host>.*?)(?::(?P<port>\w*))?(?P<path>/.*)?$",
        )
        .expect("identity regex is valid");

        let caps = re
            .captures(s)
            .ok_or_else(|| IdentityError::MissingHost(s.to_string()))?;

        // Python drops empty-string groups (`{k: v for k, v in result.items() if v}`).
        let group = |name: &str| -> Option<String> {
            caps.name(name)
                .map(|m| m.as_str().to_string())
                .filter(|v| !v.is_empty())
        };

        let host = group("host").ok_or_else(|| IdentityError::MissingHost(s.to_string()))?;

        Ok(Identity {
            proto: group("proto"),
            user: group("user"),
            host,
            port: group("port"),
            path: group("path"),
        })
    }

    /// Build a GPG identity from a user ID: `gpg://<user_id>`.
    ///
    /// Mirrors `libagent/gpg/client.py::create_identity`, which parses
    /// `gpg://` and then overwrites `host` with the user ID.
    pub fn gpg(user_id: &str) -> Self {
        let mut id = Identity::parse("gpg://").unwrap_or_default();
        id.proto = Some("gpg".to_string());
        id.host = user_id.to_string();
        id
    }

    /// Re-serialize to the canonical string form, mirroring `identity_to_string`.
    pub fn to_identity_string(&self) -> String {
        let mut result = String::new();
        if let Some(proto) = &self.proto {
            result.push_str(proto);
            result.push_str("://");
        }
        if let Some(user) = &self.user {
            result.push_str(user);
            result.push('@');
        }
        result.push_str(&self.host);
        if let Some(port) = &self.port {
            result.push(':');
            result.push_str(port);
        }
        if let Some(path) = &self.path {
            result.push_str(path);
        }
        result
    }

    /// The ASCII bytes hashed by SLIP-0013, mirroring `to_bytes`.
    ///
    /// The Python implementation applies `unidecode` transliteration; all
    /// identities in this setup are pure ASCII, so this must reject non-ASCII
    /// rather than silently produce different bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        let s = self.to_identity_string();
        if !s.is_ascii() {
            return Err(IdentityError::NotAscii(s));
        }
        Ok(s.into_bytes())
    }
}

impl std::fmt::Display for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_identity_string())
    }
}
