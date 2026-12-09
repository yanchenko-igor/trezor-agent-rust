//! Trezor device layer.
//!
//! Wraps `trezor-client` and exposes the three operations the agents need:
//! `get_public_key`, `sign_identity`, and `get_ecdh_session_key`.
//!
//! Mirrors `libagent/device/trezor.py`:
//! - one cached session per process (reconnecting per request would force a
//!   passphrase re-entry on every operation),
//! - `PassphraseSetting::AUTO` semantics: on-device passphrase entry when the
//!   device supports it, default wallet otherwise.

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
}

/// A cached connection to a Trezor device.
///
/// The inner `Trezor` is guarded by a mutex because the agent serves requests
/// from multiple connections but the device is a single resource.
pub struct Device {
    inner: Mutex<Trezor>,
}

impl Device {
    /// Connect to the first available Trezor and initialize a session.
    ///
    /// This triggers the on-device passphrase prompt if the device has
    /// passphrase protection enabled (the user enters it on the device).
    pub fn connect() -> Result<Self, DeviceError> {
        let mut trezor = trezor_client::unique(false).map_err(|e| match e {
            TrezorError::NoDeviceFound => DeviceError::NotFound,
            other => DeviceError::Trezor(other),
        })?;
        trezor.init_device(None)?;
        Ok(Device {
            inner: Mutex::new(trezor),
        })
    }

    /// Get the public key for an identity at the given SLIP-0013 path.
    ///
    /// Returns the raw public key bytes as the device reports them (33 bytes
    /// for ed25519 with a leading `\x00`/`\x01`, 33 bytes compressed for
    /// nist256p1).
    pub fn get_public_key(
        &self,
        path: &[u32],
        curve: &str,
    ) -> Result<Vec<u8>, DeviceError> {
        let mut trezor = self.inner.lock().expect("device mutex poisoned");

        let mut req = GetPublicKey::new();
        req.address_n = path.to_vec();
        req.set_ecdsa_curve_name(curve.to_string());
        req.set_show_display(false);

        // Use `call` (not `call_raw`) so that passphrase/button requests are
        // driven through `handle_interaction` (on-device passphrase entry).
        let resp = trezor.call(req, Box::new(|_, m: PublicKey| Ok(m)))?;
        let msg = handle_interaction(resp)?;
        let node = msg.node.into_option().ok_or(DeviceError::NoPublicKey)?;
        node.public_key.ok_or(DeviceError::NoPublicKey)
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
        let mut trezor = self.inner.lock().expect("device mutex poisoned");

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
        let mut trezor = self.inner.lock().expect("device mutex poisoned");

        let proto = identity_to_proto(identity);
        let resp =
            trezor.get_ecdh_session_key(proto, peer_public_key.to_vec(), curve.to_string())?;
        let result = handle_interaction(resp)?;
        Ok(result.session_key().to_vec())
    }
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
