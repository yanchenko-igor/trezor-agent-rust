//! Device integration tests. These require a physical Trezor and are ignored
//! by default. Run with:
//!
//! ```sh
//! cargo test -p trezor-core --test device -- --ignored --nocapture
//! ```
//!
//! The device must be unlocked; if passphrase protection is on, the user
//! enters the passphrase on the device when prompted.

use trezor_core::device::Device;
use trezor_core::identity::Identity;
use trezor_core::slip13::DerivationPath;

/// Derive the ed25519 public key for an SSH identity and return the 32-byte key.
fn ssh_pubkey(dev: &Device, identity_str: &str) -> [u8; 32] {
    let id = Identity::parse(identity_str).unwrap();
    let path = DerivationPath::for_identity(&id.to_bytes().unwrap(), false).unwrap();
    let raw = dev.get_public_key(path.as_slice(), "ed25519").unwrap();
    // Device returns 33 bytes: leading \x00/\x01 + 32-byte key.
    assert_eq!(raw.len(), 33, "expected 33-byte ed25519 key");
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw[1..]);
    key
}

#[test]
#[ignore = "requires a physical Trezor device"]
fn device_derives_ssh_pubkeys() {
    let dev = Device::connect().expect("connect to device");

    // Synthetic identities: the derived keys are deterministic, so this test
    // asserts stability across runs rather than matching any user's keys.
    let a = ssh_pubkey(&dev, "ssh://alice@example.com");
    let b = ssh_pubkey(&dev, "ssh://alice@example.com");
    assert_eq!(a, b, "derivation must be deterministic");

    let c = ssh_pubkey(&dev, "ssh://bob@example.org");
    assert_ne!(a, c, "different identities must derive different keys");
}

#[test]
#[ignore = "requires a physical Trezor device"]
fn device_signs_ed25519() {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    let dev = Device::connect().expect("connect to device");
    let id = Identity::parse("ssh://alice@example.com").unwrap();
    let path = DerivationPath::for_identity(&id.to_bytes().unwrap(), false).unwrap();

    let raw = dev.get_public_key(path.as_slice(), "ed25519").unwrap();
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw[1..]);
    let vk = VerifyingKey::from_bytes(&key).unwrap();

    let msg = b"trezor-agent-rust device test";
    let sig_bytes = dev.sign_identity(&id, msg, "ed25519").unwrap();
    assert_eq!(sig_bytes.len(), 64);

    let sig = Signature::from_slice(&sig_bytes).unwrap();
    vk.verify(msg, &sig).expect("signature must verify");
}
