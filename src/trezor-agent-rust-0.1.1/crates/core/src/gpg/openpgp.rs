//! Minimal OpenPGP packet parsing for `gpg --export` output.
//!
//! Mirrors the parts of `libagent/gpg/decode.py` needed to map keygrips to
//! identities: pubkey/subkey packets (keygrip, key_id, algo, curve OID) and
//! user ID packets.
//!
//! See RFC 4880 §4.2 (packets), §5.5 (public keys), §5.11 (user IDs).

use sha1::{Digest, Sha1};

use super::{keygrip_ed25519, keygrip_nist256};

/// Curve OIDs we support (RFC 6637 §11).
pub const OID_NIST256P1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
pub const OID_ED25519: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];
pub const OID_CURVE25519: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01];

/// ECDH public-key algorithm ID.
pub const ECDH_ALGO_ID: u8 = 18;

/// A parsed public key or subkey packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPacket {
    /// `true` for a primary key, `false` for a subkey.
    pub is_primary: bool,
    /// Creation timestamp (seconds since epoch).
    pub created: u32,
    /// Public-key algorithm ID.
    pub algo: u8,
    /// Curve OID (for ECC keys).
    pub curve_oid: Vec<u8>,
    /// The 20-byte keygrip.
    pub keygrip: [u8; 20],
    /// The 8-byte key ID.
    pub key_id: [u8; 8],
}

/// A parsed user ID packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserId {
    pub value: String,
}

/// A key with its associated user IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyBlock {
    pub key: KeyPacket,
    pub user_ids: Vec<UserId>,
}

/// Parse `gpg --export` output into key blocks (primary key + subkeys + UIDs).
///
/// Unsupported keys (RSA/DSA/ElGamal) are skipped, but their subkeys and UIDs
/// are still attributed to the correct (ignored) primary block so they don't
/// leak into a neighbouring supported key.
pub fn parse_export(data: &[u8]) -> Result<Vec<KeyBlock>, String> {
    let packets = parse_packets(data)?;

    let mut blocks: Vec<KeyBlock> = Vec::new();
    // The UIDs of the current primary key (shared with its subkeys).
    let mut current_uids: Vec<UserId> = Vec::new();
    // Whether the current primary key is supported (has a block).
    let mut current_supported = false;

    for pkt in packets {
        match pkt {
            Packet::PublicKey(k) => {
                current_uids.clear();
                current_supported = true;
                blocks.push(KeyBlock {
                    key: k,
                    user_ids: Vec::new(),
                });
            }
            Packet::UnsupportedPrimary => {
                current_uids.clear();
                current_supported = false;
            }
            Packet::Subkey(k) => {
                if current_supported {
                    blocks.push(KeyBlock {
                        key: k,
                        user_ids: current_uids.clone(),
                    });
                }
            }
            Packet::UserId(uid) => {
                current_uids.push(uid.clone());
                if current_supported {
                    if let Some(block) = blocks.last_mut() {
                        block.user_ids.push(uid);
                    }
                }
            }
            Packet::Other => {}
        }
    }
    Ok(blocks)
}

enum Packet {
    PublicKey(KeyPacket),
    UnsupportedPrimary,
    Subkey(KeyPacket),
    UserId(UserId),
    Other,
}

fn parse_packets(data: &[u8]) -> Result<Vec<Packet>, String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let (tag, body, next) = read_packet(data, pos)?;
        pos = next;
        let pkt = match tag {
            5 | 6 => match parse_key_packet(body, true) {
                Ok(k) => Packet::PublicKey(k),
                Err(_) => Packet::UnsupportedPrimary,
            },
            7 | 14 => match parse_key_packet(body, false) {
                Ok(k) => Packet::Subkey(k),
                Err(_) => Packet::Other,
            },
            13 => Packet::UserId(UserId {
                value: String::from_utf8_lossy(body).into_owned(),
            }),
            _ => Packet::Other,
        };
        out.push(pkt);
    }
    Ok(out)
}

/// Read one packet: returns (tag, body, next_offset).
fn read_packet(data: &[u8], pos: usize) -> Result<(u8, &[u8], usize), String> {
    let first = *data.get(pos).ok_or("truncated packet header")?;
    if first & 0x80 == 0 {
        return Err("invalid packet: high bit not set".to_string());
    }
    let mut p = pos + 1;

    if first & 0x40 == 0 {
        // Old format.
        let tag = (first >> 2) & 0x0F;
        let length_type = first & 0x03;
        let (len, np) = match length_type {
            0 => {
                let l = *data.get(p).ok_or("truncated length")? as usize;
                (l, p + 1)
            }
            1 => {
                let l = u16::from_be_bytes([
                    *data.get(p).ok_or("truncated length")?,
                    *data.get(p + 1).ok_or("truncated length")?,
                ]) as usize;
                (l, p + 2)
            }
            2 => {
                let l = u32::from_be_bytes([
                    *data.get(p).ok_or("truncated length")?,
                    *data.get(p + 1).ok_or("truncated length")?,
                    *data.get(p + 2).ok_or("truncated length")?,
                    *data.get(p + 3).ok_or("truncated length")?,
                ]) as usize;
                (l, p + 4)
            }
            _ => return Err("indeterminate length not supported".to_string()),
        };
        p = np;
        let body = data.get(p..p + len).ok_or("truncated packet body")?;
        Ok((tag, body, p + len))
    } else {
        // New format.
        let tag = first & 0x3F;
        let first_len = *data.get(p).ok_or("truncated length")?;
        p += 1;
        let len = if first_len < 192 {
            first_len as usize
        } else if first_len < 224 {
            let b = *data.get(p).ok_or("truncated length")?;
            p += 1;
            ((first_len as usize - 192) << 8) + b as usize + 192
        } else if first_len == 255 {
            let l = u32::from_be_bytes([
                *data.get(p).ok_or("truncated length")?,
                *data.get(p + 1).ok_or("truncated length")?,
                *data.get(p + 2).ok_or("truncated length")?,
                *data.get(p + 3).ok_or("truncated length")?,
            ]) as usize;
            p += 4;
            l
        } else {
            return Err("partial body lengths not supported".to_string());
        };
        let body = data.get(p..p + len).ok_or("truncated packet body")?;
        Ok((tag, body, p + len))
    }
}

fn parse_key_packet(body: &[u8], is_primary: bool) -> Result<KeyPacket, String> {
    let mut r = Cursor::new(body);
    let _version = r.u8()?;
    let created = r.u32()?;
    let algo = r.u8()?;

    let (curve_oid, keygrip) = if algo == 18 || algo == 19 || algo == 22 {
        let oid_len = r.u8()? as usize;
        let oid = r.bytes(oid_len)?.to_vec();
        let mpi = r.mpi()?;
        let grip = match oid.as_slice() {
            o if o == OID_NIST256P1 => {
                let point = mpi_to_nist256_point(&mpi)?;
                keygrip_nist256(&point)
            }
            o if o == OID_ED25519 || o == OID_CURVE25519 => {
                let key = mpi_to_ed25519_key(&mpi)?;
                keygrip_ed25519(&key)
            }
            _ => return Err(format!("unsupported curve OID: {oid:02x?}")),
        };
        (oid, grip)
    } else {
        // RSA/DSA/ElGamal: not supported, but we still need the key_id.
        // Skip the MPIs; keygrip is left as zeros (never matched).
        return Err(format!("unsupported public-key algorithm: {algo}"));
    };

    // key_id = last 8 bytes of SHA-1(0x99 || u16(len) || body)
    let mut hasher = Sha1::new();
    hasher.update([0x99]);
    hasher.update((body.len() as u16).to_be_bytes());
    hasher.update(body);
    let digest = hasher.finalize();
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&digest[12..20]);

    Ok(KeyPacket {
        is_primary,
        created,
        algo,
        curve_oid,
        keygrip,
        key_id,
    })
}

/// Convert an MPI holding a nist256p1 point to the 65-byte uncompressed form.
fn mpi_to_nist256_point(mpi: &[u8]) -> Result<Vec<u8>, String> {
    // MPI is big-endian; the point is 0x04 || x(32) || y(32) = 65 bytes.
    if mpi.len() > 65 {
        return Err("nist256p1 MPI too long".to_string());
    }
    let mut point = vec![0u8; 65 - mpi.len()];
    point.extend_from_slice(mpi);
    if point[0] != 0x04 {
        return Err("nist256p1 point is not uncompressed".to_string());
    }
    Ok(point)
}

/// Convert an MPI holding an ed25519 key to the 32-byte raw form.
fn mpi_to_ed25519_key(mpi: &[u8]) -> Result<[u8; 32], String> {
    // MPI is 0x40 || 32-byte key, big-endian.
    if mpi.len() > 33 {
        return Err("ed25519 MPI too long".to_string());
    }
    let mut padded = vec![0u8; 33 - mpi.len()];
    padded.extend_from_slice(mpi);
    if padded[0] != 0x40 {
        return Err("ed25519 MPI missing 0x40 prefix".to_string());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&padded[1..]);
    Ok(key)
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Cursor { buf, pos: 0 }
    }

    fn u8(&mut self) -> Result<u8, String> {
        let b = *self.buf.get(self.pos).ok_or("truncated")?;
        self.pos += 1;
        Ok(b)
    }

    fn u32(&mut self) -> Result<u32, String> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        let s = self.buf.get(self.pos..self.pos + n).ok_or("truncated")?;
        self.pos += n;
        Ok(s)
    }

    /// Read an MPI: u16 bit-length followed by ceil(bits/8) bytes.
    fn mpi(&mut self) -> Result<Vec<u8>, String> {
        let bits = u16::from_be_bytes([self.u8()?, self.u8()?]) as usize;
        let n = bits.div_ceil(8);
        Ok(self.bytes(n)?.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_nist256_key() {
        // Build a minimal pubkey packet body: version 4, created, algo 19,
        // OID nist256p1, MPI of a 65-byte point.
        let point = hex::decode(
            "04ac93065b2374015c842d011773afda58b359e2f2d266ecce5f64b2b5a68ce99d\
             9ddf44528f0cf191a7a75a574d17955b947fedea1c3acfbafbae80a8023842f9",
        )
        .unwrap();
        let mut body = Vec::new();
        body.push(4); // version
        body.extend_from_slice(&0u32.to_be_bytes()); // created
        body.push(19); // algo ECDSA
        body.push(OID_NIST256P1.len() as u8);
        body.extend_from_slice(OID_NIST256P1);
        body.extend_from_slice(&((point.len() * 8) as u16).to_be_bytes());
        body.extend_from_slice(&point);

        let kp = parse_key_packet(&body, true).unwrap();
        assert_eq!(kp.algo, 19);
        assert_eq!(kp.curve_oid, OID_NIST256P1);
        assert_eq!(
            hex::encode(kp.keygrip),
            "cc7ebb65bb3dae758e0b7dba6305c62cf88e87a7"
        );
    }

    #[test]
    fn rejects_rsa() {
        let mut body = Vec::new();
        body.push(4);
        body.extend_from_slice(&0u32.to_be_bytes());
        body.push(1); // RSA
        assert!(parse_key_packet(&body, true).is_err());
    }
}
