//! OpenPGP keygrip computation for nist256p1 and ed25519 keys.
//!
//! Mirrors `libagent/gpg/protocol.py::keygrip_nist256` and
//! `keygrip_ed25519`, and the `_compute_keygrip` S-expression hashing.
//!
//! Keygrip = SHA-1 over the concatenation of `(len:name len:value)` terms.

use sha1::{Digest, Sha1};

pub mod assuan;
pub mod encode;
pub mod openpgp;

/// Build a single `(len:name len:value)` term.
fn term(name: &str, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(b'(');
    out.extend_from_slice(name.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(value.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(value);
    out.push(b')');
    out
}

/// Concatenate terms, SHA-1 hash them, and return the 20-byte keygrip.
fn compute_keygrip(params: &[(&str, Vec<u8>)]) -> [u8; 20] {
    let mut hasher = Sha1::new();
    for (name, value) in params {
        hasher.update(term(name, value));
    }
    let digest = hasher.finalize();
    let mut grip = [0u8; 20];
    grip.copy_from_slice(&digest);
    grip
}

/// Compute the GPG keygrip of a nist256p1 public key.
///
/// `pubkey` is the 65-byte uncompressed SEC1 point (`0x04 || x || y`).
pub fn keygrip_nist256(pubkey: &[u8]) -> [u8; 20] {
    assert_eq!(pubkey.len(), 65, "nist256p1 key must be 65 bytes");
    assert_eq!(pubkey[0], 0x04, "nist256p1 key must be uncompressed");

    // NIST P-256 domain parameters from SEC 2, section 2.4.2.
    let p = hex_to_32("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF");
    let a = hex_to_32("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC");
    let b = hex_to_32("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B");
    let gx = hex_to_32("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296");
    let gy = hex_to_32("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5");
    let n = hex_to_32("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");

    let mut g = Vec::with_capacity(65);
    g.push(0x04);
    g.extend_from_slice(&gx);
    g.extend_from_slice(&gy);

    compute_keygrip(&[
        ("p", p.to_vec()),
        ("a", a.to_vec()),
        ("b", b.to_vec()),
        ("g", g),
        ("n", n.to_vec()),
        ("q", pubkey.to_vec()),
    ])
}

/// Compute the GPG keygrip of an ed25519 public key (32 bytes).
pub fn keygrip_ed25519(pubkey: &[u8; 32]) -> [u8; 20] {
    // http://git.gnupg.org/.../gnupg/agent/keyformat.txt
    let p = hex_to_32("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED");
    let a = vec![0x01u8];
    let b = hex_to_32("2DFC9311D490018C7338BF8688861767FF8FF5B2BEBE27548A14B235ECA6874A");
    let g = hex_to_65(
        "04216936D3CD6E53FEC0A4E231FDD6DC5C692CC7609525A7B2C9562D608F25D51A\
         6666666666666666666666666666666666666666666666666666666666666658",
    );
    let n = hex_to_32("1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED");

    compute_keygrip(&[
        ("p", p.to_vec()),
        ("a", a),
        ("b", b.to_vec()),
        ("g", g.to_vec()),
        ("n", n.to_vec()),
        ("q", pubkey.to_vec()),
    ])
}

fn hex_to_bytes(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn hex_to_32(s: &str) -> [u8; 32] {
    let v = hex_to_bytes(s);
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

fn hex_to_65(s: &str) -> [u8; 65] {
    let v = hex_to_bytes(s);
    let mut out = [0u8; 65];
    out.copy_from_slice(&v);
    out
}
