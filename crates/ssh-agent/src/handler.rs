//! SSH agent request handling, independent of the socket transport.
//!
//! The handler maps OpenSSH agent protocol messages to device operations.
//! It is generic over a `Signer` so it can be tested without hardware.

use std::io;

use trezor_core::identity::Identity;
use trezor_core::ssh::agent::{self, msg, Reader};

/// A loaded identity the agent can serve.
#[derive(Debug, Clone)]
pub struct LoadedKey {
    /// The OpenSSH wire-format public key blob.
    pub blob: Vec<u8>,
    /// The comment (the `<identity|curve>` string from the `.pub` file).
    pub comment: Vec<u8>,
    /// The key type, e.g. `ssh-ed25519`.
    pub key_type: Vec<u8>,
    /// The identity used for derivation/signing.
    pub identity: Identity,
    /// The curve name, e.g. `ed25519`.
    pub curve: String,
}

/// Something that can sign a blob with a given identity.
pub trait Signer {
    fn sign(&self, identity: &Identity, blob: &[u8], curve: &str) -> io::Result<Vec<u8>>;
}

/// The agent request handler.
pub struct Handler<S: Signer> {
    keys: Vec<LoadedKey>,
    signer: S,
}

impl<S: Signer> Handler<S> {
    pub fn new(keys: Vec<LoadedKey>, signer: S) -> Self {
        Handler { keys, signer }
    }

    /// Handle one request payload and return the response payload.
    pub fn handle(&self, request: &[u8]) -> Vec<u8> {
        let mut r = Reader::new(request);
        let code = match r.u8() {
            Ok(c) => c,
            Err(_) => return agent::failure(),
        };

        match code {
            msg::SSH2_AGENTC_REQUEST_IDENTITIES => self.list_identities(),
            msg::SSH2_AGENTC_SIGN_REQUEST => self.sign_request(&mut r),
            msg::SSH_AGENTC_EXTENSION => agent::extension_failure(),
            _ => agent::failure(),
        }
    }

    fn list_identities(&self) -> Vec<u8> {
        let ids: Vec<(Vec<u8>, Vec<u8>)> = self
            .keys
            .iter()
            .map(|k| (k.blob.clone(), k.comment.clone()))
            .collect();
        agent::identities_answer(&ids)
    }

    fn sign_request(&self, r: &mut Reader<'_>) -> Vec<u8> {
        let key_blob = match r.string() {
            Ok(b) => b,
            Err(_) => return agent::failure(),
        };
        let data = match r.string() {
            Ok(d) => d,
            Err(_) => return agent::failure(),
        };
        // Flags follow; we ignore them (ed25519 has no relevant flags).
        let _flags = r.u32().unwrap_or(0);

        let key = match self.keys.iter().find(|k| k.blob == key_blob) {
            Some(k) => k,
            None => return agent::failure(),
        };

        match self.signer.sign(&key.identity, data, &key.curve) {
            Ok(sig) => agent::sign_response(&key.key_type, &sig),
            Err(e) => {
                log::error!("signing failed: {e}");
                agent::failure()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeSigner;
    impl Signer for FakeSigner {
        fn sign(&self, _identity: &Identity, _blob: &[u8], _curve: &str) -> io::Result<Vec<u8>> {
            Ok(vec![0xAB; 64])
        }
    }

    fn sample_key() -> LoadedKey {
        let blob = trezor_core::ssh::ed25519_blob(&[0x11; 32]);
        LoadedKey {
            blob,
            comment: b"<ssh://alice@example.com|ed25519>".to_vec(),
            key_type: b"ssh-ed25519".to_vec(),
            identity: Identity::parse("ssh://alice@example.com").unwrap(),
            curve: "ed25519".to_string(),
        }
    }

    #[test]
    fn lists_identities() {
        let h = Handler::new(vec![sample_key()], FakeSigner);
        let resp = h.handle(&[msg::SSH2_AGENTC_REQUEST_IDENTITIES]);
        assert_eq!(resp[0], msg::SSH2_AGENT_IDENTITIES_ANSWER);
        assert_eq!(&resp[1..5], &1u32.to_be_bytes());
    }

    #[test]
    fn signs_known_key() {
        let key = sample_key();
        let mut req = vec![msg::SSH2_AGENTC_SIGN_REQUEST];
        req.extend_from_slice(&agent::frame(&key.blob));
        req.extend_from_slice(&agent::frame(b"data to sign"));
        req.extend_from_slice(&0u32.to_be_bytes());

        let h = Handler::new(vec![key], FakeSigner);
        let resp = h.handle(&req);
        assert_eq!(resp[0], msg::SSH2_AGENT_SIGN_RESPONSE);
    }

    #[test]
    fn unknown_key_fails() {
        let mut req = vec![msg::SSH2_AGENTC_SIGN_REQUEST];
        req.extend_from_slice(&agent::frame(b"unknown blob"));
        req.extend_from_slice(&agent::frame(b"data"));
        req.extend_from_slice(&0u32.to_be_bytes());

        let h = Handler::new(vec![sample_key()], FakeSigner);
        let resp = h.handle(&req);
        assert_eq!(resp, vec![msg::SSH_AGENT_FAILURE]);
    }

    #[test]
    fn unknown_command_fails() {
        let h = Handler::new(vec![], FakeSigner);
        assert_eq!(h.handle(&[0xFF]), vec![msg::SSH_AGENT_FAILURE]);
    }

    #[test]
    fn extension_fails_gracefully() {
        let h = Handler::new(vec![], FakeSigner);
        assert_eq!(
            h.handle(&[msg::SSH_AGENTC_EXTENSION]),
            vec![msg::SSH_AGENT_EXTENSION_FAILURE]
        );
    }
}
