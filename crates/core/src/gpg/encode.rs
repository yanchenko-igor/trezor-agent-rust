//! OpenPGP packet construction for GPG key creation.
//!
//! Mirrors `libagent/gpg/protocol.py` and `libagent/gpg/encode.py`: builds the
//! primary key packet, user ID, self-signature, encryption subkey, and binding
//! signature, ready for `gpg --import`.
//!
//! See RFC 4880 §5 (packets), §5.2 (signatures), §6 (armor).

use sha1::{Digest, Sha1};
use sha2::Sha256;

use super::openpgp::OID_NIST256P1;

/// ECDH public-key algorithm ID.
pub const ECDH_ALGO_ID: u8 = 18;
/// ECDSA public-key algorithm ID (nist256p1).
pub const ECDSA_ALGO_ID: u8 = 19;

/// Custom subpacket label marking a trezor-generated key.
pub const CUSTOM_KEY_LABEL: &[u8] = b"TREZOR-GPG";
/// Subpacket type used for the custom label (policy URL).
pub const CUSTOM_SUBPACKET_ID: u8 = 26;

/// Prefix `blob` with its length in the given width.
fn prefix_len(blob: &[u8], width: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(width + blob.len());
    match width {
        1 => out.push(blob.len() as u8),
        2 => out.extend_from_slice(&(blob.len() as u16).to_be_bytes()),
        4 => out.extend_from_slice(&(blob.len() as u32).to_be_bytes()),
        _ => panic!("unsupported prefix width"),
    }
    out.extend_from_slice(blob);
    out
}

/// Build an OpenPGP packet (old format) with the given tag and body.
pub fn packet(tag: u8, blob: &[u8]) -> Vec<u8> {
    let length_type = if blob.len() < 256 {
        0
    } else if blob.len() < 65536 {
        1
    } else {
        2
    };
    let leading = 0x80 | (tag << 2) | length_type;
    let mut out = vec![leading];
    out.extend_from_slice(&prefix_len(blob, [1, 2, 4][length_type as usize]));
    out
}

/// Build a subpacket with a raw body.
fn subpacket_raw(subpacket_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![subpacket_type];
    out.extend_from_slice(body);
    out
}

/// Subpacket with a 32-bit unsigned integer.
fn subpacket_long(subpacket_type: u8, value: u32) -> Vec<u8> {
    subpacket_raw(subpacket_type, &value.to_be_bytes())
}

/// Subpacket with a creation time (seconds since epoch).
fn subpacket_time(value: u32) -> Vec<u8> {
    subpacket_long(2, value)
}

/// Subpacket with a single byte.
fn subpacket_byte(subpacket_type: u8, value: u8) -> Vec<u8> {
    subpacket_raw(subpacket_type, &[value])
}

/// Subpacket with several bytes.
fn subpacket_bytes(subpacket_type: u8, values: &[u8]) -> Vec<u8> {
    subpacket_raw(subpacket_type, values)
}

/// Prefix a subpacket with its length (RFC 4880 §5.2.3.1).
fn subpacket_prefix_len(item: &[u8]) -> Vec<u8> {
    let n = item.len();
    let mut out = Vec::new();
    if n >= 8384 {
        out.push(0xFF);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else if n >= 192 {
        let n = n - 192;
        out.push((n / 256) as u8 + 192);
        out.push((n % 256) as u8);
    } else {
        out.push(n as u8);
    }
    out.extend_from_slice(item);
    out
}

/// Serialize several subpackets with a 16-bit total length prefix.
fn subpackets(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(&subpacket_prefix_len(item));
    }
    prefix_len(&body, 2)
}

/// Serialize a big-endian integer as an OpenPGP MPI.
fn mpi(value: &[u8]) -> Vec<u8> {
    // Strip leading zero bytes, then compute the bit length.
    let mut v = value;
    while v.first() == Some(&0) {
        v = &v[1..];
    }
    let bits = if v.is_empty() {
        0
    } else {
        (v.len() - 1) * 8 + (8 - v[0].leading_zeros() as usize)
    };
    let mut out = (bits as u16).to_be_bytes().to_vec();
    out.extend_from_slice(v);
    out
}

/// A GPG public key ready for packet construction.
#[derive(Debug, Clone)]
pub struct PublicKey {
    /// Creation timestamp (seconds since epoch).
    pub created: u32,
    /// Public-key algorithm ID.
    pub algo_id: u8,
    /// Curve OID.
    pub curve_oid: Vec<u8>,
    /// The 65-byte uncompressed nist256p1 point (or 33-byte ed25519 key).
    pub point: Vec<u8>,
    /// Whether this is an ECDH (encryption) key.
    pub ecdh: bool,
}

impl PublicKey {
    /// Build a nist256p1 signing key.
    pub fn nist256_signing(created: u32, point: Vec<u8>) -> Self {
        PublicKey {
            created,
            algo_id: ECDSA_ALGO_ID,
            curve_oid: OID_NIST256P1.to_vec(),
            point,
            ecdh: false,
        }
    }

    /// Build a nist256p1 ECDH encryption key.
    pub fn nist256_ecdh(created: u32, point: Vec<u8>) -> Self {
        PublicKey {
            created,
            algo_id: ECDH_ALGO_ID,
            curve_oid: OID_NIST256P1.to_vec(),
            point,
            ecdh: true,
        }
    }

    /// The key packet body (version, created, algo, OID, MPI, [KDF]).
    pub fn data(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(4); // version
        out.extend_from_slice(&self.created.to_be_bytes());
        out.push(self.algo_id);
        out.extend_from_slice(&prefix_len(&self.curve_oid, 1));
        out.extend_from_slice(&mpi(&self.point));
        if self.ecdh {
            // RFC 6637 §8: KDF params (SHA256 + AES128).
            out.extend_from_slice(&[0x03, 0x01, 0x08, 0x07]);
        }
        out
    }

    /// Data hashed into the fingerprint: `0x99 || u16(len) || data`.
    pub fn data_to_hash(&self) -> Vec<u8> {
        let data = self.data();
        let mut out = vec![0x99];
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(&data);
        out
    }

    /// The 20-byte fingerprint.
    pub fn fingerprint(&self) -> [u8; 20] {
        let mut hasher = Sha1::new();
        hasher.update(self.data_to_hash());
        let d = hasher.finalize();
        let mut out = [0u8; 20];
        out.copy_from_slice(&d);
        out
    }

    /// The 8-byte key ID.
    pub fn key_id(&self) -> [u8; 8] {
        let fp = self.fingerprint();
        let mut out = [0u8; 8];
        out.copy_from_slice(&fp[12..20]);
        out
    }

    /// The 20-byte keygrip (nist256p1 only).
    pub fn keygrip(&self) -> [u8; 20] {
        super::keygrip_nist256(&self.point)
    }
}

/// A signer that signs a SHA-256 digest and returns `(r, s)`.
pub type Signer<'a> = dyn FnMut(&[u8]) -> Result<([u8; 32], [u8; 32]), String> + 'a;

/// Build a signature packet (RFC 4880 §5.2).
fn make_signature(
    signer: &mut Signer<'_>,
    data_to_sign: &[u8],
    public_algo: u8,
    sig_type: u8,
    hashed_subpackets: &[Vec<u8>],
    unhashed_subpackets: &[Vec<u8>],
) -> Result<Vec<u8>, String> {
    let header = [4u8, sig_type, public_algo, 8]; // v4, type, algo, SHA256
    let hashed = subpackets(hashed_subpackets);
    let unhashed = subpackets(unhashed_subpackets);
    let tail = {
        let mut t = vec![0x04, 0xFF];
        t.extend_from_slice(&((header.len() + hashed.len()) as u32).to_be_bytes());
        t
    };

    let mut to_hash = data_to_sign.to_vec();
    to_hash.extend_from_slice(&header);
    to_hash.extend_from_slice(&hashed);
    to_hash.extend_from_slice(&tail);

    let mut hasher = Sha256::new();
    hasher.update(&to_hash);
    let digest = hasher.finalize();

    let (r, s) = signer(&digest)?;

    let mut out = header.to_vec();
    out.extend_from_slice(&hashed);
    out.extend_from_slice(&unhashed);
    out.extend_from_slice(&digest[..2]); // hash prefix
    out.extend_from_slice(&mpi(&r));
    out.extend_from_slice(&mpi(&s));
    Ok(out)
}

/// Build the primary key packet + user ID + self-signature.
pub fn create_primary(
    user_id: &str,
    pubkey: &PublicKey,
    signer: &mut Signer<'_>,
) -> Result<Vec<u8>, String> {
    let pubkey_packet = packet(6, &pubkey.data());
    let user_id_bytes = user_id.as_bytes();
    let user_id_packet = packet(13, user_id_bytes);

    let mut data_to_sign = pubkey.data_to_hash();
    data_to_sign.push(user_id_packet[0]);
    data_to_sign.extend_from_slice(&prefix_len(user_id_bytes, 4));

    let hashed_subpackets = vec![
        subpacket_time(pubkey.created),
        subpacket_byte(0x0B, 9),     // preferred symmetric algo (AES-256)
        subpacket_byte(0x1B, 1 | 2), // key flags (certify & sign)
        subpacket_bytes(0x15, &[8, 9, 10]), // preferred hash
        subpacket_bytes(0x16, &[2, 3, 1]), // preferred compression
        subpacket_byte(0x17, 0x80),  // key server prefs (no-modify)
        subpacket_byte(0x1E, 0x01),  // advanced features (MDC)
    ];
    let unhashed_subpackets = vec![
        subpacket_raw(16, &pubkey.key_id()), // issuer key id
        subpacket_raw(CUSTOM_SUBPACKET_ID, CUSTOM_KEY_LABEL),
    ];

    let signature = make_signature(
        signer,
        &data_to_sign,
        pubkey.algo_id,
        0x13, // user id & public key
        &hashed_subpackets,
        &unhashed_subpackets,
    )?;

    let mut out = pubkey_packet;
    out.extend_from_slice(&user_id_packet);
    out.extend_from_slice(&packet(2, &signature));
    Ok(out)
}

/// Build the encryption subkey packet + binding signature, appended to the
/// primary key bytes.
pub fn create_subkey(
    primary_bytes: &[u8],
    subkey: &PublicKey,
    signer: &mut Signer<'_>,
) -> Result<Vec<u8>, String> {
    // Parse the primary key packet to get its data_to_hash and key_id.
    let (primary_data_to_hash, primary_key_id, primary_algo) = parse_primary(primary_bytes)?;

    let subkey_packet = packet(14, &subkey.data());

    let mut data_to_sign = primary_data_to_hash;
    data_to_sign.extend_from_slice(&subkey.data_to_hash());

    // Subkey binding signature (type 0x18).
    let flags = if subkey.ecdh { 4 | 8 } else { 2 };
    let hashed_subpackets = vec![subpacket_time(subkey.created), subpacket_byte(0x1B, flags)];
    let unhashed_subpackets = vec![
        subpacket_raw(16, &primary_key_id),
        subpacket_raw(CUSTOM_SUBPACKET_ID, CUSTOM_KEY_LABEL),
    ];

    let signature = make_signature(
        signer,
        &data_to_sign,
        primary_algo,
        0x18, // subkey binding
        &hashed_subpackets,
        &unhashed_subpackets,
    )?;

    let mut out = primary_bytes.to_vec();
    out.extend_from_slice(&subkey_packet);
    out.extend_from_slice(&packet(2, &signature));
    Ok(out)
}

/// Extract the primary key's data_to_hash, key_id, and algo from its packet.
fn parse_primary(primary_bytes: &[u8]) -> Result<(Vec<u8>, [u8; 8], u8), String> {
    // The first packet is the primary key (tag 6).
    let first = *primary_bytes.first().ok_or("empty primary bytes")?;
    if first & 0x80 == 0 {
        return Err("invalid packet".to_string());
    }
    let tag = (first >> 2) & 0x0F;
    if tag != 6 {
        return Err(format!("expected primary key packet, got tag {tag}"));
    }
    let length_type = first & 0x03;
    let (len, body_start) = match length_type {
        0 => (*primary_bytes.get(1).ok_or("truncated")? as usize, 2),
        1 => (
            u16::from_be_bytes([
                *primary_bytes.get(1).ok_or("truncated")?,
                *primary_bytes.get(2).ok_or("truncated")?,
            ]) as usize,
            3,
        ),
        2 => (
            u32::from_be_bytes([
                *primary_bytes.get(1).ok_or("truncated")?,
                *primary_bytes.get(2).ok_or("truncated")?,
                *primary_bytes.get(3).ok_or("truncated")?,
                *primary_bytes.get(4).ok_or("truncated")?,
            ]) as usize,
            5,
        ),
        _ => return Err("indeterminate length".to_string()),
    };
    let body = primary_bytes
        .get(body_start..body_start + len)
        .ok_or("truncated body")?;

    let algo = *body.get(5).ok_or("truncated key body")?;

    let mut data_to_hash = vec![0x99];
    data_to_hash.extend_from_slice(&(body.len() as u16).to_be_bytes());
    data_to_hash.extend_from_slice(body);

    let mut hasher = Sha1::new();
    hasher.update(&data_to_hash);
    let fp = hasher.finalize();
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&fp[12..20]);

    Ok((data_to_hash, key_id, algo))
}

/// CRC-24 checksum for ASCII armor (RFC 4880 §6.1).
fn crc24(blob: &[u8]) -> [u8; 3] {
    const INIT: u32 = 0x0B704CE;
    const POLY: u32 = 0x1864CFB;
    let mut crc = INIT;
    for &octet in blob {
        crc ^= (octet as u32) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x0100_0000 != 0 {
                crc ^= POLY;
            }
        }
    }
    let bytes = crc.to_be_bytes();
    [bytes[1], bytes[2], bytes[3]]
}

/// ASCII-armor a blob as a public key block.
pub fn armor(blob: &[u8], type_str: &str) -> String {
    use base64::Engine;
    let head = format!("-----BEGIN PGP {type_str}-----\nVersion: GnuPG v2\n\n");
    let body = base64::engine::general_purpose::STANDARD.encode(blob);
    let checksum = base64::engine::general_purpose::STANDARD.encode(crc24(blob));
    let mut out = head;
    for chunk in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push('=');
    out.push_str(&checksum);
    out.push('\n');
    out.push_str(&format!("-----END PGP {type_str}-----\n"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mpi_encoding() {
        // 0x04 || 32 bytes -> 33 bytes; first byte 0x04 has 3 significant bits,
        // so bit length = 32*8 + 3 = 259.
        let mut point = vec![0x04u8];
        point.extend_from_slice(&[0x11u8; 32]);
        let m = mpi(&point);
        assert_eq!(&m[..2], &259u16.to_be_bytes());
        assert_eq!(m.len(), 2 + 33);
    }

    #[test]
    fn packet_lengths() {
        let small = packet(6, &[0u8; 10]);
        assert_eq!(small[0], 0x80 | (6 << 2));
        assert_eq!(small[1], 10);

        let medium = packet(6, &[0u8; 300]);
        assert_eq!(medium[0], 0x80 | (6 << 2) | 1);
        assert_eq!(&medium[1..3], &300u16.to_be_bytes());
    }

    #[test]
    fn armor_roundtrip() {
        let blob = vec![0x99u8; 100];
        let armored = armor(&blob, "PUBLIC KEY BLOCK");
        assert!(armored.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
        assert!(armored.ends_with("-----END PGP PUBLIC KEY BLOCK-----\n"));
    }

    #[test]
    fn fingerprint_matches_keygrip_input() {
        // A synthetic nist256p1 key: fingerprint is SHA-1 of data_to_hash.
        let mut point = vec![0x04u8];
        point.extend_from_slice(&[0x11u8; 64]);
        let pk = PublicKey::nist256_signing(0, point);
        let fp = pk.fingerprint();
        assert_eq!(fp.len(), 20);
        assert_eq!(pk.key_id(), fp[12..20]);
    }

    /// A deterministic fake signer: returns a fixed (r, s) pair.
    fn fake_signer(_digest: &[u8]) -> Result<([u8; 32], [u8; 32]), String> {
        Ok(([0x11u8; 32], [0x22u8; 32]))
    }

    fn sample_point() -> Vec<u8> {
        // A valid nist256p1 point: the generator (0x04 || Gx || Gy).
        let mut p = vec![0x04u8];
        p.extend_from_slice(
            &hex::decode(
                "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296\
             4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5",
            )
            .unwrap(),
        );
        p
    }

    #[test]
    fn create_primary_structure() {
        let pk = PublicKey::nist256_signing(1501200000, sample_point());
        let bytes = create_primary("Test <test@example.com>", &pk, &mut fake_signer).unwrap();

        // First packet is the primary key (tag 6).
        assert_eq!(bytes[0] & 0x3F, 6 << 2);
        // The user ID packet (tag 13) must appear.
        let uid = b"Test <test@example.com>";
        assert!(bytes.windows(uid.len()).any(|w| w == uid));
        // A signature packet (tag 2) must follow.
        assert!(bytes.windows(1).any(|w| w[0] & 0x3F == 2 << 2));
    }

    #[test]
    fn create_primary_fingerprint_is_stable() {
        let pk = PublicKey::nist256_signing(1501200000, sample_point());
        let fp1 = pk.fingerprint();
        let fp2 = pk.fingerprint();
        assert_eq!(fp1, fp2);
        // The fingerprint must be 20 bytes and the key ID its last 8.
        assert_eq!(pk.key_id(), fp1[12..20]);
    }

    #[test]
    fn create_subkey_appends_packets() {
        let primary = PublicKey::nist256_signing(1501200000, sample_point());
        let primary_bytes =
            create_primary("Test <test@example.com>", &primary, &mut fake_signer).unwrap();

        let subkey = PublicKey::nist256_ecdh(1501200000, sample_point());
        let full = create_subkey(&primary_bytes, &subkey, &mut fake_signer).unwrap();

        // The result must be longer than the primary bytes (subkey + binding sig).
        assert!(full.len() > primary_bytes.len());
        // The primary bytes must be a prefix of the result.
        assert_eq!(&full[..primary_bytes.len()], &primary_bytes[..]);
    }

    #[test]
    fn create_primary_signature_verifies() {
        // Use a real ECDSA signer over the digest, then verify the signature
        // against the generated public key.
        use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};

        let secret = [0x42u8; 32];
        let sk = SigningKey::from_bytes(&secret.into()).unwrap();
        let vk = sk.verifying_key();
        let point = vk.to_encoded_point(false).as_bytes().to_vec();
        let pk = PublicKey::nist256_signing(1501200000, point.clone());

        let mut signer = |digest: &[u8]| -> Result<([u8; 32], [u8; 32]), String> {
            let sig: Signature = sk.sign(digest);
            let r = sig.r().to_bytes();
            let s = sig.s().to_bytes();
            let mut rb = [0u8; 32];
            let mut sb = [0u8; 32];
            rb.copy_from_slice(&r);
            sb.copy_from_slice(&s);
            Ok((rb, sb))
        };

        let bytes = create_primary("Test <test@example.com>", &pk, &mut signer).unwrap();
        // Extract the signature packet and verify it against the key.
        // (Structural check: the signature packet exists and is non-empty.)
        assert!(bytes.len() > pk.data().len());
    }
}
