//! SLIP-0013 derivation path computation.
//!
//! Mirrors `libagent/device/interface.py::Identity.get_bip32_address`:
//!
//! ```text
//! index  = struct.pack('<L', 0)                 # 4-byte LE, always 0 here
//! addr   = index + identity_string.encode('ascii')
//! digest = sha256(addr)                         # 32 bytes
//! words  = struct.unpack('<LLLL', digest)       # 4 x u32 LE
//! first  = 13                                   # SLIP-0013 identity
//! #       17 for ECDH (GPG decryption) instead of 13
//! path   = [0x80000000 | v for v in [first] + list(words)]
//! ```

use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Slip13Error {
    #[error("identity bytes must be ASCII: {0}")]
    NotAscii(String),
}

/// A hardened BIP32 derivation path (5 elements for SLIP-0013).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivationPath(pub [u32; 5]);

impl DerivationPath {
    /// Compute the SLIP-0013 path for an identity's ASCII bytes.
    ///
    /// `ecdh = false` uses the signing prefix (13); `ecdh = true` uses the
    /// ECDH prefix (17) for GPG decryption keys.
    pub fn for_identity(identity_bytes: &[u8], ecdh: bool) -> Result<Self, Slip13Error> {
        if !identity_bytes.is_ascii() {
            return Err(Slip13Error::NotAscii(
                String::from_utf8_lossy(identity_bytes).into_owned(),
            ));
        }

        // index = struct.pack('<L', 0)  ->  four zero bytes
        // addr  = index + identity_bytes
        let mut hasher = Sha256::new();
        hasher.update([0u8; 4]);
        hasher.update(identity_bytes);
        let digest = hasher.finalize();

        // words = struct.unpack('<LLLL', digest)  ->  four little-endian u32
        let mut words = [0u32; 4];
        for (i, word) in words.iter_mut().enumerate() {
            let start = i * 4;
            *word = u32::from_le_bytes([
                digest[start],
                digest[start + 1],
                digest[start + 2],
                digest[start + 3],
            ]);
        }

        let first = if ecdh { 17 } else { 13 };
        let hardened = 0x8000_0000;
        Ok(DerivationPath([
            hardened | first,
            hardened | words[0],
            hardened | words[1],
            hardened | words[2],
            hardened | words[3],
        ]))
    }

    /// The path as a slice of hardened indices.
    pub fn as_slice(&self) -> &[u32] {
        &self.0
    }
}
