//! SSH public key handling: parsing `.pub` lines, extracting identities,
//! and building the OpenSSH wire-format key blob.
//!
//! Mirrors `libagent/formats.py` and `libagent/ssh/__init__.py::parse_config`.

use crate::identity::Identity;
use base64::Engine;

pub mod agent;

/// A parsed SSH public key line from a `.pub` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshPublicKey {
    /// Key type, e.g. `ssh-ed25519`.
    pub key_type: String,
    /// Raw key blob (the base64-decoded wire format).
    pub blob: Vec<u8>,
    /// The identity extracted from the comment, e.g. `ssh://alice@example.com`.
    pub identity: Identity,
    /// The curve name from the comment, e.g. `ed25519`.
    pub curve: String,
}

/// Extract the `<identity|curve>` pair from a `.pub` comment.
///
/// Mirrors `parse_config`'s regex `\<(.*?)\|(.*?)\>`. The first
/// `<...|...>` occurrence in the string is returned (lazy `.*?`).
pub fn parse_identity_comment(comment: &str) -> Option<(String, String)> {
    let re = regex::Regex::new(r"\<(.*?)\|(.*?)\>").expect("comment regex is valid");
    let caps = re.captures(comment)?;
    Some((caps[1].to_string(), caps[2].to_string()))
}

/// Parse a single `.pub` line into an `SshPublicKey`.
///
/// Format: `<key_type> <base64_blob> <comment>`, where the comment carries
/// `<identity|curve>` (e.g. `<ssh://alice@example.com|ed25519>`).
pub fn parse_pub_line(line: &str) -> Result<SshPublicKey, String> {
    let mut parts = line.split_whitespace();
    let key_type = parts.next().ok_or("empty line")?;
    let b64 = parts.next().ok_or("missing key blob")?;
    let rest: Vec<&str> = parts.collect();
    if rest.is_empty() {
        return Err("missing comment".to_string());
    }
    let comment = rest.join(" ");

    let (identity_str, curve) =
        parse_identity_comment(&comment).ok_or("comment has no <identity|curve>")?;

    let blob = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| format!("invalid base64 key blob: {e}"))?;

    let identity = Identity::parse(&identity_str).map_err(|e| e.to_string())?;

    Ok(SshPublicKey {
        key_type: key_type.to_string(),
        blob,
        identity,
        curve,
    })
}

/// Build the OpenSSH wire-format blob for an ed25519 public key.
///
/// `frame("ssh-ed25519") || frame(32-byte pubkey)`.
pub fn ed25519_blob(pubkey: &[u8; 32]) -> Vec<u8> {
    let key_type = b"ssh-ed25519";
    let mut blob = Vec::with_capacity(4 + key_type.len() + 4 + 32);
    blob.extend_from_slice(&(key_type.len() as u32).to_be_bytes());
    blob.extend_from_slice(key_type);
    blob.extend_from_slice(&32u32.to_be_bytes());
    blob.extend_from_slice(pubkey);
    blob
}

/// Format a derived public key as a `.pub` line with the trezor-agent comment.
///
/// `raw` is the device's public key: 33 bytes for ed25519 (`\x00`/`\x01` prefix
/// + 32-byte key). The output is `<key_type> <base64> <identity|curve>`.
pub fn format_pubkey_line(raw: &[u8], identity: &Identity, curve: &str) -> Result<String, String> {
    use base64::Engine;

    let blob = match curve {
        "ed25519" => {
            if raw.len() != 33 {
                return Err(format!("expected 33-byte ed25519 key, got {}", raw.len()));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&raw[1..]);
            ed25519_blob(&key)
        }
        other => return Err(format!("unsupported curve for export: {other}")),
    };

    let b64 = base64::engine::general_purpose::STANDARD.encode(&blob);
    Ok(format!("ssh-ed25519 {b64} <{identity}|{curve}>"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_pubkey_line_ed25519() {
        // 33-byte device key: \x00 prefix + 32-byte key.
        let mut raw = vec![0x00u8];
        raw.extend_from_slice(&[0x11u8; 32]);
        let id = Identity::parse("ssh://alice@example.com").unwrap();
        let line = format_pubkey_line(&raw, &id, "ed25519").unwrap();
        assert!(line.starts_with("ssh-ed25519 "));
        assert!(line.ends_with("<ssh://alice@example.com|ed25519>"));
        // The blob must round-trip through parse_pub_line.
        let parsed = parse_pub_line(&line).unwrap();
        assert_eq!(parsed.identity.to_string(), "ssh://alice@example.com");
        assert_eq!(parsed.curve, "ed25519");
    }

    #[test]
    fn format_pubkey_line_rejects_bad_length() {
        let id = Identity::parse("ssh://alice@example.com").unwrap();
        assert!(format_pubkey_line(&[0u8; 32], &id, "ed25519").is_err());
    }
}
