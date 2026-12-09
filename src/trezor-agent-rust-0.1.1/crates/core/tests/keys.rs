//! Red tests for SSH `.pub` parsing and OpenPGP keygrip computation.
//!
//! Vectors are synthetic (generated with the reference Python implementation),
//! so they prove the algorithm without embedding any real user's keys.

use trezor_core::gpg::{keygrip_ed25519, keygrip_nist256};
use trezor_core::ssh::{ed25519_blob, parse_identity_comment, parse_pub_line};

/// Synthetic `.pub` file: three ed25519 keys with trezor-agent style comments.
const SAMPLE_PUB: &str = "\
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f <ssh://alice@example.com|ed25519>
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f <ssh://bob@example.org|ed25519>
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f <ssh://deploy|ed25519>
";

#[test]
fn parse_identity_comment_extracts_pair() {
    let (id, curve) = parse_identity_comment("<ssh://alice@example.com|ed25519>").expect("comment");
    assert_eq!(id, "ssh://alice@example.com");
    assert_eq!(curve, "ed25519");
}

#[test]
fn parse_identity_comment_rejects_plain_comment() {
    assert!(parse_identity_comment("user@host").is_none());
}

#[test]
fn parse_all_pub_lines() {
    let keys: Vec<_> = SAMPLE_PUB
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| parse_pub_line(l).expect("parse line"))
        .collect();
    assert_eq!(keys.len(), 3);
    assert_eq!(keys[0].key_type, "ssh-ed25519");
    assert_eq!(keys[0].curve, "ed25519");
    assert_eq!(keys[0].identity.to_string(), "ssh://alice@example.com");
    assert_eq!(keys[2].identity.to_string(), "ssh://deploy");
}

#[test]
fn ed25519_blob_matches_pub_file() {
    // The blob for the synthetic key (raw bytes 0x00..0x1f).
    let line = SAMPLE_PUB.lines().next().unwrap();
    let key = parse_pub_line(line).unwrap();
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&key.blob[key.blob.len() - 32..]);
    assert_eq!(ed25519_blob(&raw), key.blob);
}

#[test]
fn nist256_keygrip_matches_reference() {
    // Synthetic nist256p1 point (a valid SEC1 uncompressed point).
    let pubkey = hex::decode(
        "04ac93065b2374015c842d011773afda58b359e2f2d266ecce5f64b2b5a68ce99d\
         9ddf44528f0cf191a7a75a574d17955b947fedea1c3acfbafbae80a8023842f9",
    )
    .unwrap();
    let grip = keygrip_nist256(&pubkey);
    assert_eq!(
        hex::encode(grip),
        "cc7ebb65bb3dae758e0b7dba6305c62cf88e87a7"
    );
}

#[test]
fn ed25519_keygrip_is_computed() {
    // Sanity: the function must produce a 20-byte SHA-1 keygrip.
    let pubkey = [0x11u8; 32];
    let grip = keygrip_ed25519(&pubkey);
    assert_eq!(grip.len(), 20);
}
