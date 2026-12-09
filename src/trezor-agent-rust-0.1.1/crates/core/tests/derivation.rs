//! Red tests for SLIP-0013 derivation and identity parsing.
//!
//! These encode the verified derivation algorithm from SPEC.md §13. The
//! expected values were produced by the reference Python implementation
//! (`libagent`) for synthetic identities — they prove the algorithm, not any
//! particular user's keys. They are expected to FAIL until the implementation
//! is written (the "gate" from §10).

use trezor_core::identity::Identity;
use trezor_core::slip13::DerivationPath;

/// (identity string, expected ASCII bytes, expected hardened path)
const SSH_VECTORS: &[(&str, &str, [u32; 5])] = &[
    (
        "ssh://alice@example.com",
        "ssh://alice@example.com",
        [0x8000000d, 0xd04c0748, 0x9a7e62cb, 0xc95c4801, 0xb289a0ac],
    ),
    (
        "ssh://bob@example.org",
        "ssh://bob@example.org",
        [0x8000000d, 0xbaf37187, 0xa16da6ba, 0xe5dcc4a7, 0xaba5c5d8],
    ),
    (
        "ssh://deploy",
        "ssh://deploy",
        [0x8000000d, 0xcac58c35, 0x98114e93, 0x977613f7, 0xf5457936],
    ),
];

/// (user_id, expected ASCII bytes, expected hardened path) for GPG signing keys.
const GPG_VECTORS: &[(&str, &str, [u32; 5])] = &[
    (
        "Alice Example <alice@example.com>",
        "gpg://Alice Example <alice@example.com>",
        [0x8000000d, 0x8f0fc838, 0xb56a59e1, 0xb9ed8291, 0x8f35d9c8],
    ),
    (
        "Bob <bob@example.org>",
        "gpg://Bob <bob@example.org>",
        [0x8000000d, 0xcddbbdd3, 0x9f5ecf5b, 0xc6cb7e3e, 0xadc824a1],
    ),
];

#[test]
fn ssh_identity_parses_and_roundtrips() {
    for (input, expected_bytes, _) in SSH_VECTORS {
        let id = Identity::parse(input).expect("parse");
        assert_eq!(id.proto.as_deref(), Some("ssh"), "proto for {input}");
        assert_eq!(id.to_string(), *input, "roundtrip for {input}");
        assert_eq!(
            id.to_bytes().expect("to_bytes"),
            expected_bytes.as_bytes(),
            "bytes for {input}"
        );
    }
}

#[test]
fn ssh_identity_components() {
    let id = Identity::parse("ssh://alice@example.com").unwrap();
    assert_eq!(id.user.as_deref(), Some("alice"));
    assert_eq!(id.host, "example.com");

    let id = Identity::parse("ssh://deploy").unwrap();
    assert_eq!(id.user, None);
    assert_eq!(id.host, "deploy");
}

#[test]
fn ssh_slip13_paths_match_reference() {
    for (input, _, expected) in SSH_VECTORS {
        let id = Identity::parse(input).unwrap();
        let bytes = id.to_bytes().unwrap();
        let path = DerivationPath::for_identity(&bytes, false).expect("path");
        assert_eq!(path.as_slice(), &expected[..], "path for {input}");
    }
}

#[test]
fn gpg_identity_construction() {
    for (user_id, expected_bytes, _) in GPG_VECTORS {
        let id = Identity::gpg(user_id);
        assert_eq!(id.to_bytes().unwrap(), expected_bytes.as_bytes());
    }
}

#[test]
fn gpg_slip13_paths_match_reference() {
    for (user_id, _, expected) in GPG_VECTORS {
        let id = Identity::gpg(user_id);
        let bytes = id.to_bytes().unwrap();
        let path = DerivationPath::for_identity(&bytes, false).expect("path");
        assert_eq!(path.as_slice(), &expected[..], "path for {user_id}");
    }
}

#[test]
fn ecdh_path_uses_prefix_17() {
    // GPG decryption keys use 17 instead of 13 as the first element.
    let id = Identity::gpg("Alice Example <alice@example.com>");
    let bytes = id.to_bytes().unwrap();
    let sign = DerivationPath::for_identity(&bytes, false).unwrap();
    let ecdh = DerivationPath::for_identity(&bytes, true).unwrap();
    assert_eq!(sign.as_slice()[0], 0x8000000d);
    assert_eq!(ecdh.as_slice()[0], 0x80000011);
    // The remaining four words are identical.
    assert_eq!(&sign.as_slice()[1..], &ecdh.as_slice()[1..]);
}

#[test]
fn non_ascii_identity_is_rejected() {
    let id = Identity::parse("ssh://café.example").unwrap();
    assert!(id.to_bytes().is_err(), "non-ASCII must be rejected");
}
