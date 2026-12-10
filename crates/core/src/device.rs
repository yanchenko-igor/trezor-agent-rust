//! Trezor device layer.
//!
//! Wraps `trezor-client` and exposes the three operations the agents need:
//! `get_public_key`, `sign_identity`, and `get_ecdh_session_key`.
//!
//! ## Device access model
//!
//! The `trezor-client` USB transport (rusb) claims the HID interface
//! **exclusively** for as long as the `Trezor` handle is alive. Unlike the
//! Python `hidapi` transport, it does not allow two processes to hold the
//! device at once. To let the SSH and GPG agents coexist, we therefore open
//! the device **per operation** and drop it immediately afterwards, releasing
//! the interface between calls.
//!
//! The device caches the passphrase-derived session for a short window, so
//! reconnecting per operation does not re-prompt for the passphrase on every
//! call (verified against the device).
//!
//! Within one process, a mutex serializes operations so concurrent agent
//! connections don't race for the device.

use std::sync::Mutex;

use trezor_client::client::handle_interaction;
use trezor_client::protos::{GetPublicKey, IdentityType, PublicKey};
use trezor_client::{Error as TrezorError, Trezor};

use crate::identity::Identity;

/// Errors from the device layer.
#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    #[error("no Trezor device found")]
    NotFound,
    #[error("Trezor error: {0}")]
    Trezor(#[from] TrezorError),
    #[error("protobuf decode error: {0}")]
    Protobuf(#[from] protobuf::Error),
    #[error("device returned no public key")]
    NoPublicKey,
    #[error("device returned an unexpected signature length: {0}")]
    BadSignatureLength(usize),
    #[error("device returned an unexpected public key length: {0}")]
    BadPublicKeyLength(usize),
    #[error("{0}")]
    Other(String),
}

/// A handle to the Trezor device.
///
/// The USB transport is opened per operation and released afterwards, so the
/// device is not held exclusively between calls. The mutex serializes
/// operations within this process.
pub struct Device {
    lock: Mutex<()>,
}

impl Device {
    /// Create a device handle.
    ///
    /// This does not open the USB device; the transport is opened lazily on
    /// each operation. Call [`Device::probe`] to verify a device is present.
    pub fn connect() -> Result<Self, DeviceError> {
        Ok(Device {
            lock: Mutex::new(()),
        })
    }

    /// Verify a device is present and reachable, then release it.
    pub fn probe(&self) -> Result<(), DeviceError> {
        let _guard = self.lock.lock().expect("device mutex poisoned");
        let mut trezor = open()?;
        trezor.init_device(None)?;
        Ok(())
    }

    /// Run a closure with a single open device session.
    ///
    /// All device operations inside the closure share one USB connection and
    /// therefore one passphrase prompt. Use this for multi-step operations
    /// (e.g. GPG key creation) that would otherwise open the device repeatedly.
    pub fn with_session<T>(
        &self,
        f: impl FnOnce(&mut Trezor) -> Result<T, DeviceError>,
    ) -> Result<T, DeviceError> {
        let _guard = self.lock.lock().expect("device mutex poisoned");
        let mut trezor = open()?;
        f(&mut trezor)
    }

    /// Get the public key for an identity at the given SLIP-0013 path.
    ///
    /// Returns the raw public key bytes as the device reports them (33 bytes
    /// for ed25519 with a leading `\x00`/`\x01`, 33 bytes compressed for
    /// nist256p1).
    pub fn get_public_key(&self, path: &[u32], curve: &str) -> Result<Vec<u8>, DeviceError> {
        let _guard = self.lock.lock().expect("device mutex poisoned");
        let mut trezor = open()?;
        get_public_key_on(&mut trezor, path, curve)
    }

    /// Sign a digest with the identity's key on the device.
    ///
    /// Returns the raw signature bytes with the leading `\x00` stripped:
    /// 64 bytes for ed25519, 64 bytes (`r || s`) for nist256p1.
    pub fn sign_identity(
        &self,
        identity: &Identity,
        digest: &[u8],
        curve: &str,
    ) -> Result<Vec<u8>, DeviceError> {
        let _guard = self.lock.lock().expect("device mutex poisoned");
        let mut trezor = open()?;

        let proto = identity_to_proto(identity);
        let resp = trezor.sign_identity(proto, digest.to_vec(), curve.to_string())?;
        let sig = handle_interaction(resp)?;

        // The device returns 65 bytes: a leading \x00 followed by the signature.
        if sig.len() != 65 || sig[0] != 0x00 {
            return Err(DeviceError::BadSignatureLength(sig.len()));
        }
        Ok(sig[1..].to_vec())
    }

    /// Derive an ECDH shared secret with a peer public key (GPG decryption).
    ///
    /// Returns the raw session key bytes.
    pub fn get_ecdh_session_key(
        &self,
        identity: &Identity,
        peer_public_key: &[u8],
        curve: &str,
    ) -> Result<Vec<u8>, DeviceError> {
        let _guard = self.lock.lock().expect("device mutex poisoned");
        let mut trezor = open()?;

        let proto = identity_to_proto(identity);
        let resp =
            trezor.get_ecdh_session_key(proto, peer_public_key.to_vec(), curve.to_string())?;
        let result = handle_interaction(resp)?;
        Ok(result.session_key().to_vec())
    }

    /// Resolve which candidate identity matches `keygrip`/`key_id` and perform
    /// ECDH, all in a single device session (one USB open, one passphrase
    /// prompt). Returns the matched identity and the session key.
    ///
    /// `candidates` are the UIDs to try; `created` is the key's creation time.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_and_ecdh(
        &self,
        candidates: &[Identity],
        keygrip: &[u8; 20],
        key_id: &[u8; 8],
        created: u32,
        ecdh: bool,
        peer_public_key: &[u8],
        curve: &str,
    ) -> Result<(Identity, Vec<u8>), DeviceError> {
        let _guard = self.lock.lock().expect("device mutex poisoned");
        let mut trezor = open()?;

        for identity in candidates {
            let bytes = identity.to_bytes().map_err(|_| DeviceError::NoPublicKey)?;
            let path = crate::slip13::DerivationPath::for_identity(&bytes, ecdh)
                .map_err(|_| DeviceError::NoPublicKey)?;

            // Derive the public key for this candidate.
            let mut req = GetPublicKey::new();
            req.address_n = path.as_slice().to_vec();
            req.set_ecdsa_curve_name(curve.to_string());
            req.set_show_display(false);
            let resp = trezor.call(req, Box::new(|_, m: PublicKey| Ok(m)))?;
            let msg = handle_interaction(resp)?;
            let node = msg.node.into_option().ok_or(DeviceError::NoPublicKey)?;
            let raw = node.public_key.ok_or(DeviceError::NoPublicKey)?;

            // Check whether this candidate matches the keygrip and key ID.
            if let Some(point) = decompress_nist256(&raw) {
                let derived = if ecdh {
                    crate::gpg::encode::PublicKey::nist256_ecdh(created, point)
                } else {
                    crate::gpg::encode::PublicKey::nist256_signing(created, point)
                };
                if derived.keygrip() == *keygrip && derived.key_id() == *key_id {
                    // Match: perform ECDH in the same session.
                    let proto = identity_to_proto(identity);
                    let resp = trezor.get_ecdh_session_key(
                        proto,
                        peer_public_key.to_vec(),
                        curve.to_string(),
                    )?;
                    let result = handle_interaction(resp)?;
                    return Ok((identity.clone(), result.session_key().to_vec()));
                }
            }
        }
        Err(DeviceError::NoPublicKey)
    }
}

/// Open the device and initialize a session.
///
/// The returned `Trezor` holds the USB interface; dropping it releases it.
fn open() -> Result<Trezor, DeviceError> {
    let mut trezor = trezor_client::unique(false).map_err(|e| match e {
        TrezorError::NoDeviceFound => DeviceError::NotFound,
        other => DeviceError::Trezor(other),
    })?;
    trezor.init_device(None)?;
    Ok(trezor)
}

/// Convert an `Identity` into the protobuf `IdentityType` the device expects.
fn identity_to_proto(identity: &Identity) -> IdentityType {
    let mut proto = IdentityType::new();
    if let Some(p) = &identity.proto {
        proto.set_proto(p.clone());
    }
    if let Some(u) = &identity.user {
        proto.set_user(u.clone());
    }
    proto.set_host(identity.host.clone());
    if let Some(port) = &identity.port {
        proto.set_port(port.clone());
    }
    if let Some(path) = &identity.path {
        proto.set_path(path.clone());
    }
    proto.set_index(0);
    proto
}

/// Decompress a 33-byte SEC1 compressed nist256p1 point to 65 bytes.
fn decompress_nist256(pubkey: &[u8]) -> Option<Vec<u8>> {
    use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
    use p256::{EncodedPoint, PublicKey};

    if pubkey.len() != 33 {
        return None;
    }
    let encoded = EncodedPoint::from_bytes(pubkey).ok()?;
    let pk = PublicKey::from_encoded_point(&encoded);
    if pk.is_some().into() {
        Some(pk.unwrap().to_encoded_point(false).as_bytes().to_vec())
    } else {
        None
    }
}

/// Get a public key on an already-open device session.
pub fn get_public_key_on(
    trezor: &mut Trezor,
    path: &[u32],
    curve: &str,
) -> Result<Vec<u8>, DeviceError> {
    let mut req = GetPublicKey::new();
    req.address_n = path.to_vec();
    req.set_ecdsa_curve_name(curve.to_string());
    req.set_show_display(false);

    let resp = trezor.call(req, Box::new(|_, m: PublicKey| Ok(m)))?;
    let msg = handle_interaction(resp)?;
    let node = msg.node.into_option().ok_or(DeviceError::NoPublicKey)?;
    node.public_key.ok_or(DeviceError::NoPublicKey)
}

/// Sign a digest on an already-open device session.
///
/// Returns the raw signature bytes with the leading `\x00` stripped.
pub fn sign_identity_on(
    trezor: &mut Trezor,
    identity: &Identity,
    digest: &[u8],
    curve: &str,
) -> Result<Vec<u8>, DeviceError> {
    let proto = identity_to_proto(identity);
    let resp = trezor.sign_identity(proto, digest.to_vec(), curve.to_string())?;
    let sig = handle_interaction(resp)?;
    if sig.len() != 65 || sig[0] != 0x00 {
        return Err(DeviceError::BadSignatureLength(sig.len()));
    }
    Ok(sig[1..].to_vec())
}
