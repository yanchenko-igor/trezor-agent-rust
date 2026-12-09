//! GPG agent request handling (Assuan protocol).
//!
//! Mirrors `libagent/gpg/agent.py`. The handler is generic over a `GpgDevice`
//! so it can be tested without hardware.

use std::io;

use trezor_core::gpg::assuan;
use trezor_core::gpg::openpgp::{KeyBlock, ECDH_ALGO_ID, OID_NIST256P1};
use trezor_core::identity::Identity;
use trezor_core::slip13::DerivationPath;

/// Device operations the GPG agent needs.
pub trait GpgDevice {
    /// Derive the public key for an identity at a path.
    fn public_key(&self, path: &[u32], curve: &str) -> io::Result<Vec<u8>>;
    /// Sign a 32-byte digest, returning `(r, s)`.
    fn sign_digest(
        &self,
        identity: &Identity,
        digest: &[u8],
        curve: &str,
    ) -> io::Result<([u8; 32], [u8; 32])>;
    /// ECDH with a peer public key.
    fn ecdh(&self, identity: &Identity, peer: &[u8], curve: &str) -> io::Result<Vec<u8>>;
}

/// Maps keygrips to identities by deriving from the device.
#[derive(Clone)]
pub struct KeyMap {
    blocks: Vec<KeyBlock>,
    /// Cache of resolved keygrip -> identity, shared across clones so each
    /// keygrip is resolved on the device at most once per agent process.
    resolved: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<[u8; 20], Identity>>>,
    /// Optional path to persist the resolution cache across restarts.
    cache_path: Option<std::path::PathBuf>,
}

impl KeyMap {
    pub fn new(blocks: Vec<KeyBlock>) -> Self {
        KeyMap {
            blocks,
            resolved: std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            cache_path: None,
        }
    }

    /// Load a persisted resolution cache from `path` (if it exists) and save
    /// future resolutions there. The cache maps keygrip hex -> user ID.
    pub fn with_cache(mut self, path: std::path::PathBuf) -> Self {
        if let Ok(contents) = std::fs::read_to_string(&path) {
            if let Ok(mut cache) = self.resolved.lock() {
                for line in contents.lines() {
                    if let Some((grip_hex, uid)) = line.split_once(' ') {
                        if let Ok(bytes) = hex::decode(grip_hex) {
                            if bytes.len() == 20 {
                                let mut grip = [0u8; 20];
                                grip.copy_from_slice(&bytes);
                                cache.insert(grip, Identity::gpg(uid));
                            }
                        }
                    }
                }
            }
        }
        self.cache_path = Some(path);
        self
    }

    /// Persist the current resolution cache to disk (best effort).
    fn save_cache(&self) {
        let Some(path) = &self.cache_path else {
            return;
        };
        let Ok(cache) = self.resolved.lock() else {
            return;
        };
        let mut out = String::new();
        for (grip, identity) in cache.iter() {
            out.push_str(&hex::encode(grip));
            out.push(' ');
            // Store the user ID (host), not the full `gpg://...` string.
            out.push_str(&identity.host);
            out.push('\n');
        }
        let _ = std::fs::write(path, out);
    }

    /// All keygrips in the keyring (for `HAVEKEY --list=`).
    pub fn all_keygrips(&self) -> Vec<[u8; 20]> {
        self.blocks.iter().map(|b| b.key.keygrip).collect()
    }

    /// Find the key block for a keygrip (without deriving on the device).
    pub fn find(&self, keygrip: &[u8; 20]) -> Option<&KeyBlock> {
        self.blocks.iter().find(|b| &b.key.keygrip == keygrip)
    }

    /// Resolve a keygrip to an identity by iterating the key's UIDs and
    /// deriving until the keygrip **and key ID** match.
    pub fn resolve<D: GpgDevice>(&self, device: &D, keygrip: &[u8; 20]) -> Option<Identity> {
        // Return a cached resolution if we have one (avoids a device open).
        if let Ok(cache) = self.resolved.lock() {
            if let Some(identity) = cache.get(keygrip) {
                return Some(identity.clone());
            }
        }

        let block = self.blocks.iter().find(|b| &b.key.keygrip == keygrip)?;

        // Fast path: a key with a single UID is unambiguous — no device call
        // needed to pick the identity. This avoids an extra device open (and
        // passphrase prompt) for the common case.
        if block.user_ids.len() == 1 {
            let identity = Identity::gpg(&block.user_ids[0].value);
            if let Ok(mut cache) = self.resolved.lock() {
                cache.insert(*keygrip, identity.clone());
            }
            self.save_cache();
            return Some(identity);
        }

        // Multiple UIDs: derive on the device to find which one produced the key.
        let curve = curve_name(&block.key.curve_oid)?;
        let ecdh = block.key.algo == ECDH_ALGO_ID;

        for uid in &block.user_ids {
            let identity = Identity::gpg(&uid.value);
            let bytes = identity.to_bytes().ok()?;
            let path = DerivationPath::for_identity(&bytes, ecdh).ok()?;
            let pubkey = device.public_key(path.as_slice(), curve).ok()?;
            if let Some(point) = decompress_nist256(&pubkey) {
                // Verify both the keygrip and the key ID, as the spec requires.
                // The key ID depends on the algorithm byte, so build the key
                // with the correct algo (ECDH vs ECDSA).
                let derived = if ecdh {
                    trezor_core::gpg::encode::PublicKey::nist256_ecdh(block.key.created, point)
                } else {
                    trezor_core::gpg::encode::PublicKey::nist256_signing(block.key.created, point)
                };
                if derived.keygrip() == *keygrip && derived.key_id() == block.key.key_id {
                    if let Ok(mut cache) = self.resolved.lock() {
                        cache.insert(*keygrip, identity.clone());
                    }
                    self.save_cache();
                    return Some(identity);
                }
            }
        }
        None
    }
}

fn curve_name(oid: &[u8]) -> Option<&'static str> {
    if oid == OID_NIST256P1 {
        Some("nist256p1")
    } else {
        None
    }
}

/// Compute the keygrip of a device public key (33-byte compressed for nist256p1).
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
        let uncompressed = pk.unwrap().to_encoded_point(false);
        Some(uncompressed.as_bytes().to_vec())
    } else {
        None
    }
}

/// The GPG agent handler.
pub struct Handler<D: GpgDevice> {
    device: D,
    keymap: KeyMap,
    version: String,
    // Per-connection state.
    keygrip: Option<[u8; 20]>,
    digest: Option<Vec<u8>>,
}

impl<D: GpgDevice> Handler<D> {
    pub fn new(device: D, keymap: KeyMap, version: String) -> Self {
        Handler {
            device,
            keymap,
            version,
            keygrip: None,
            digest: None,
        }
    }

    /// Handle one command line, returning the response lines (without trailing
    /// newline). The caller writes each line followed by `\n`.
    pub fn handle_line(&mut self, line: &[u8]) -> Vec<Vec<u8>> {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let mut parts = line.splitn(2, |&b| b == b' ');
        let cmd = parts.next().unwrap_or(b"");
        let args = parts.next().unwrap_or(b"");

        match cmd {
            b"RESET" => {
                self.keygrip = None;
                self.digest = None;
                vec![assuan::ok()]
            }
            b"OPTION" | b"SETKEYDESC" | b"NOP" => vec![assuan::ok()],
            b"GETINFO" => self.getinfo(args),
            b"AGENT_ID" => vec![assuan::data(b"TREZOR"), assuan::ok()],
            b"SIGKEY" | b"SETKEY" => self.set_key(args),
            b"SETHASH" => self.set_hash(args),
            b"PKSIGN" => self.pksign(),
            b"PKDECRYPT" => self.pkdecrypt(),
            b"HAVEKEY" => self.havekey(args),
            b"KEYINFO" => self.keyinfo(args),
            b"SCD" => self.scd(args),
            b"BYE" => vec![assuan::ok()],
            _ => vec![assuan::err(1, "Unknown command")],
        }
    }

    fn getinfo(&self, args: &[u8]) -> Vec<Vec<u8>> {
        match args {
            b"version" => vec![assuan::data(self.version.as_bytes()), assuan::ok()],
            b"s2k_count" => vec![assuan::data(b"67108864"), assuan::ok()],
            _ => vec![assuan::ok()],
        }
    }

    fn set_key(&mut self, args: &[u8]) -> Vec<Vec<u8>> {
        let hex = std::str::from_utf8(args).unwrap_or("");
        match hex::decode(hex) {
            Ok(bytes) if bytes.len() == 20 => {
                let mut grip = [0u8; 20];
                grip.copy_from_slice(&bytes);
                self.keygrip = Some(grip);
                vec![assuan::ok()]
            }
            _ => vec![assuan::err(1, "Invalid keygrip")],
        }
    }

    fn set_hash(&mut self, args: &[u8]) -> Vec<Vec<u8>> {
        // args = "<algo> <hexdigest>"
        let mut it = args.splitn(2, |&b| b == b' ');
        let _algo = it.next();
        let hex = it.next().unwrap_or(b"");
        match hex::decode(std::str::from_utf8(hex).unwrap_or("")) {
            Ok(d) => {
                self.digest = Some(d);
                vec![assuan::ok()]
            }
            Err(_) => vec![assuan::err(1, "Invalid digest")],
        }
    }

    fn pksign(&mut self) -> Vec<Vec<u8>> {
        let grip = match self.keygrip {
            Some(g) => g,
            None => return vec![assuan::err(1, "No key set")],
        };
        let digest = match &self.digest {
            Some(d) => d.clone(),
            None => return vec![assuan::err(1, "No digest set")],
        };
        let identity = match self.keymap.resolve(&self.device, &grip) {
            Some(i) => i,
            None => return vec![assuan::err(67108881, "No secret key <GPG Agent>")],
        };
        // nist256p1 signs the first 32 bytes.
        let d = &digest[..digest.len().min(32)];
        match self.device.sign_digest(&identity, d, "nist256p1") {
            Ok((r, s)) => {
                // sig_val_ecdsa already produces the escaped payload.
                let mut line = b"D ".to_vec();
                line.extend_from_slice(&assuan::sig_val_ecdsa(&r, &s));
                vec![line, assuan::ok()]
            }
            Err(e) => vec![assuan::err(1, &format!("sign failed: {e}"))],
        }
    }

    fn pkdecrypt(&mut self) -> Vec<Vec<u8>> {
        // The caller must drive the INQUIRE exchange; this returns the
        // inquire lines. The server loop handles the ciphertext reply.
        vec![
            assuan::status("INQUIRE_MAXLEN 4096"),
            assuan::inquire("CIPHERTEXT"),
        ]
    }

    /// Complete a PKDECRYPT after the ciphertext has been received.
    pub fn finish_pkdecrypt(&mut self, ciphertext_line: &[u8]) -> Vec<Vec<u8>> {
        let grip = match self.keygrip {
            Some(g) => g,
            None => return vec![assuan::err(1, "No key set")],
        };
        let peer = match parse_ecdh_point(ciphertext_line) {
            Some(p) => p,
            None => return vec![assuan::err(1, "Invalid ciphertext")],
        };
        let identity = match self.keymap.resolve(&self.device, &grip) {
            Some(i) => i,
            None => return vec![assuan::err(67108881, "No secret key <GPG Agent>")],
        };
        match self.device.ecdh(&identity, &peer, "nist256p1") {
            Ok(point) => {
                let mut line = b"D ".to_vec();
                line.extend_from_slice(&assuan::value_point(&point));
                vec![line, assuan::ok()]
            }
            Err(e) => vec![assuan::err(1, &format!("ecdh failed: {e}"))],
        }
    }

    fn havekey(&self, args: &[u8]) -> Vec<Vec<u8>> {
        if let Some(rest) = args.strip_prefix(b"--list=") {
            let _ = rest;
            let mut all = Vec::new();
            for grip in self.keymap.all_keygrips() {
                all.extend_from_slice(&grip);
            }
            return vec![assuan::data(&all), assuan::ok()];
        }
        for token in args.split(|&b| b == b' ') {
            if let Ok(bytes) = hex::decode(std::str::from_utf8(token).unwrap_or("")) {
                if bytes.len() == 20 {
                    let mut grip = [0u8; 20];
                    grip.copy_from_slice(&bytes);
                    if self.keymap.resolve(&self.device, &grip).is_some() {
                        return vec![assuan::ok()];
                    }
                }
            }
        }
        vec![assuan::err(67108881, "No secret key <GPG Agent>")]
    }

    fn keyinfo(&self, args: &[u8]) -> Vec<Vec<u8>> {
        let grip_hex = std::str::from_utf8(args).unwrap_or("");
        let grip = match hex::decode(grip_hex) {
            Ok(b) if b.len() == 20 => {
                let mut g = [0u8; 20];
                g.copy_from_slice(&b);
                g
            }
            _ => return vec![assuan::err(1, "Invalid keygrip")],
        };
        // Look up the key to determine its capabilities.
        let block = match self.keymap.find(&grip) {
            Some(b) => b,
            None => return vec![assuan::err(67108881, "No secret key <GPG Agent>")],
        };
        // Capability flags: 's' for signing (ECDSA), 'e' for encryption (ECDH).
        let flags = if block.key.algo == ECDH_ALGO_ID {
            "e"
        } else {
            "s"
        };
        vec![
            assuan::status(&format!("KEYINFO {grip_hex} {flags} - - - - - - -")),
            assuan::ok(),
        ]
    }

    fn scd(&self, args: &[u8]) -> Vec<Vec<u8>> {
        if args == b"GETINFO version" {
            vec![assuan::data(self.version.as_bytes()), assuan::ok()]
        } else {
            vec![assuan::err(100696144, "No such device <SCD>")]
        }
    }
}

/// Parse the peer point from an ECDH ciphertext S-expression.
///
/// The line is `D (7:enc-val(4:ecdh(1:e<len>:<point>)))` (escaped).
fn parse_ecdh_point(line: &[u8]) -> Option<Vec<u8>> {
    let line = line.strip_prefix(b"D ").unwrap_or(line);
    let unescaped = assuan::unescape(line);
    // Find the `1:e` field and read its length-prefixed value.
    let idx = find_subslice(&unescaped, b"1:e")?;
    let rest = &unescaped[idx + 3..];
    // rest = "<len>:<point>"
    let colon = rest.iter().position(|&b| b == b':')?;
    let len: usize = std::str::from_utf8(&rest[..colon]).ok()?.parse().ok()?;
    let start = colon + 1;
    rest.get(start..start + len).map(|s| s.to_vec())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use trezor_core::gpg::openpgp::{KeyPacket, UserId};

    struct FakeDevice;
    impl GpgDevice for FakeDevice {
        fn public_key(&self, _path: &[u32], _curve: &str) -> io::Result<Vec<u8>> {
            Err(io::Error::other("no device"))
        }
        fn sign_digest(
            &self,
            _i: &Identity,
            _d: &[u8],
            _c: &str,
        ) -> io::Result<([u8; 32], [u8; 32])> {
            Ok(([0x11; 32], [0x22; 32]))
        }
        fn ecdh(&self, _i: &Identity, _p: &[u8], _c: &str) -> io::Result<Vec<u8>> {
            Ok(vec![0x04; 65])
        }
    }

    fn empty_keymap() -> KeyMap {
        KeyMap::new(vec![KeyBlock {
            key: KeyPacket {
                is_primary: true,
                created: 0,
                algo: 19,
                curve_oid: OID_NIST256P1.to_vec(),
                keygrip: [0xAA; 20],
                key_id: [0; 8],
            },
            user_ids: vec![UserId {
                value: "Test <test@example.com>".to_string(),
            }],
        }])
    }

    #[test]
    fn reset_ok() {
        let mut h = Handler::new(FakeDevice, empty_keymap(), "2.4.9".to_string());
        assert_eq!(h.handle_line(b"RESET"), vec![assuan::ok()]);
    }

    #[test]
    fn resolve_is_cached_across_calls() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        // A device that counts public_key calls and returns a valid point.
        struct CountingDevice {
            calls: Arc<AtomicUsize>,
        }
        impl GpgDevice for CountingDevice {
            fn public_key(&self, _path: &[u32], _curve: &str) -> io::Result<Vec<u8>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                // A valid compressed nist256p1 point (generator, compressed).
                Ok(hex::decode(
                    "036B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296",
                )
                .unwrap())
            }
            fn sign_digest(
                &self,
                _i: &Identity,
                _d: &[u8],
                _c: &str,
            ) -> io::Result<([u8; 32], [u8; 32])> {
                Ok(([0x11; 32], [0x22; 32]))
            }
            fn ecdh(&self, _i: &Identity, _p: &[u8], _c: &str) -> io::Result<Vec<u8>> {
                Ok(vec![0x04; 65])
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let device = CountingDevice {
            calls: calls.clone(),
        };
        // A keymap with one key whose keygrip matches the derived key.
        let point = hex::decode(
            "046B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296\
             4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5",
        )
        .unwrap();
        let pk = trezor_core::gpg::encode::PublicKey::nist256_signing(0, point);
        let keymap = KeyMap::new(vec![KeyBlock {
            key: KeyPacket {
                is_primary: true,
                created: 0,
                algo: 19,
                curve_oid: OID_NIST256P1.to_vec(),
                keygrip: pk.keygrip(),
                key_id: pk.key_id(),
            },
            user_ids: vec![UserId {
                value: "Test <test@example.com>".to_string(),
            }],
        }]);

        // First resolve: single-UID key uses the fast path, no device call.
        let grip = pk.keygrip();
        assert!(keymap.resolve(&device, &grip).is_some());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "single-UID resolve must not open the device"
        );

        // Second resolve is served from the cache: still no device call.
        assert!(keymap.resolve(&device, &grip).is_some());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "second resolve must be cached"
        );
    }

    #[test]
    fn cache_persists_and_reloads() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct CountingDevice {
            calls: Arc<AtomicUsize>,
        }
        impl GpgDevice for CountingDevice {
            fn public_key(&self, _path: &[u32], _curve: &str) -> io::Result<Vec<u8>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(hex::decode(
                    "036B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296",
                )
                .unwrap())
            }
            fn sign_digest(
                &self,
                _i: &Identity,
                _d: &[u8],
                _c: &str,
            ) -> io::Result<([u8; 32], [u8; 32])> {
                Ok(([0x11; 32], [0x22; 32]))
            }
            fn ecdh(&self, _i: &Identity, _p: &[u8], _c: &str) -> io::Result<Vec<u8>> {
                Ok(vec![0x04; 65])
            }
        }

        let point = hex::decode(
            "046B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296\
             4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5",
        )
        .unwrap();
        let pk = trezor_core::gpg::encode::PublicKey::nist256_signing(0, point);
        let grip = pk.keygrip();
        let block = KeyBlock {
            key: KeyPacket {
                is_primary: true,
                created: 0,
                algo: 19,
                curve_oid: OID_NIST256P1.to_vec(),
                keygrip: grip,
                key_id: pk.key_id(),
            },
            user_ids: vec![UserId {
                value: "Test <test@example.com>".to_string(),
            }],
        };

        let cache_path =
            std::env::temp_dir().join(format!("trezor-agent-cache-test-{}", std::process::id()));
        let _ = std::fs::remove_file(&cache_path);

        // First keymap resolves and writes the cache.
        let calls = Arc::new(AtomicUsize::new(0));
        let device = CountingDevice {
            calls: calls.clone(),
        };
        let km1 = KeyMap::new(vec![block.clone()]).with_cache(cache_path.clone());
        assert!(km1.resolve(&device, &grip).is_some());
        assert!(cache_path.exists(), "cache file must be written");

        // A fresh keymap loads the cache: resolve must not touch the device.
        let calls2 = Arc::new(AtomicUsize::new(0));
        let device2 = CountingDevice {
            calls: calls2.clone(),
        };
        let km2 = KeyMap::new(vec![block]).with_cache(cache_path.clone());
        assert!(km2.resolve(&device2, &grip).is_some());
        assert_eq!(
            calls2.load(Ordering::SeqCst),
            0,
            "reloaded cache must avoid the device"
        );

        let _ = std::fs::remove_file(&cache_path);
    }

    #[test]
    fn getinfo_version() {
        let mut h = Handler::new(FakeDevice, empty_keymap(), "2.4.9".to_string());
        let resp = h.handle_line(b"GETINFO version");
        assert_eq!(resp[0], assuan::data(b"2.4.9"));
    }

    #[test]
    fn havekey_list_returns_all_grips() {
        let mut h = Handler::new(FakeDevice, empty_keymap(), "2.4.9".to_string());
        let resp = h.handle_line(b"HAVEKEY --list=1000");
        assert_eq!(resp[0], assuan::data(&[0xAA; 20]));
    }

    #[test]
    fn unknown_command_errors() {
        let mut h = Handler::new(FakeDevice, empty_keymap(), "2.4.9".to_string());
        let resp = h.handle_line(b"BOGUS");
        assert!(resp[0].starts_with(b"ERR"));
    }

    #[test]
    fn scd_version() {
        let mut h = Handler::new(FakeDevice, empty_keymap(), "2.4.9".to_string());
        let resp = h.handle_line(b"SCD GETINFO version");
        assert_eq!(resp[0], assuan::data(b"2.4.9"));
    }

    #[test]
    fn parse_ecdh_point_works() {
        let point = vec![0x04u8; 65];
        let mut inner = format!("{}:", point.len()).into_bytes();
        inner.extend_from_slice(&point);
        let mut line = b"D (7:enc-val(4:ecdh(1:e".to_vec();
        line.extend_from_slice(&inner);
        line.extend_from_slice(b")))");
        assert_eq!(parse_ecdh_point(&line), Some(point));
    }
}
