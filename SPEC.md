# trezor-agent-rust — Specification

Status: **spec corrected and verified against the real device, no implementation yet**. This document defines what a Rust replacement must do to fit the existing local setup restored on this machine. It is the task brief for the implementation session.

The derivation/protocol facts in §5 and §13 were **verified end-to-end against the actual Trezor device and the actual keys on this machine** (see §14 for the evidence). They are no longer open questions.

## 1. Goal

Provide a Rust implementation of the `trezor-agent` toolset that is a drop-in, behavior-compatible replacement for the Python `romanz/trezor-agent` (git/master lineage used previously, ~`0.16.x` / `python-trezor-agent-git`) for this system’s **Trezor-backed SSH and GPG agent** use case.

The replacement must work with the existing (already restored) configuration, keys, and systemd user units **without re-generating or re-importing keys**.

## 2. Non-goals (initial)

- No support for other hardware wallets (KeepKey/Ledger/OnlyKey/Jade) unless explicitly added later.
- No GUI/passphrase UI beyond what is required to match existing agent behavior (prefer Trezor on-device confirmation/PIN as today).
- No key generation workflow that changes derivation/identity semantics.
- No network services; no telemetry; no remote code download/exec at runtime.
- `trezor-gpg-agent init` (key creation) IS implemented: it creates a new GPG home with a primary signing key and an encryption subkey, with an optional `--time` to reproduce an existing key. SSH identity export is also implemented (`trezor-agent <identity>` prints the pubkey).

## 3. Existing system contract (must remain compatible)

These files/paths are the source-of-truth integration contract (restored from backup):

### 3.1 SSH agent (user systemd)
- Service: `~/.config/systemd/user/trezor-ssh-agent.service`
  - `ExecStart=/usr/bin/trezor-agent --foreground --sock-path %t/trezor-agent/S.ssh /home/igor/.ssh/venomous.pub`
  - `Requires=trezor-ssh-agent.socket`, `Restart=always`
  - `Environment="DISPLAY=:0"`, `PATH=/bin:/usr/bin:/usr/local/bin:%h/.local/bin`
- Socket: `~/.config/systemd/user/trezor-ssh-agent.socket`
  - `ListenStream=%t/trezor-agent/S.ssh` (XDG runtime dir, e.g. `/run/user/<uid>/trezor-agent/S.ssh`)
  - `FileDescriptorName=ssh`, `SocketMode=0600`, `DirectoryMode=0700`

### 3.2 GPG agent (user systemd)
- Service: `~/.config/systemd/user/trezor-gpg-agent.service`
  - `ExecStart=/usr/bin/trezor-gpg-agent -vv`
  - `Environment="GNUPGHOME=%h/.gnupg/trezor"`, `PATH=/bin:/usr/bin:/usr/local/bin:%h/.local/bin`
  - `Requires=trezor-gpg-agent.socket`
- Socket: `~/.config/systemd/user/trezor-gpg-agent.socket`
  - `ListenStream=%t/gnupg/S.gpg-agent`
  - `FileDescriptorName=std`, `SocketMode=0600`, `DirectoryMode=0700`

### 3.3 GPG/trezor home
- `~/.gnupg/trezor/gpg.conf`:
  - `agent-program "/home/igor/.gnupg/trezor/run-agent.sh"`
  - `personal-digest-preferences SHA512`
  - `default-key 75B62C946B0A771726E50812E77ACC4B5CF557E8`
- `~/.gnupg/trezor/run-agent.sh` exports `GNUPGHOME=/home/igor/.gnupg/trezor` and execs `/usr/bin/trezor-gpg-agent -vv $*`
- `~/.gnupg/trezor/env` exports `GNUPGHOME` for shell use.
- Trezor GPG home contains public state (`pubring.kbx`, `trustdb.gpg`, `crls.d/`, `gpg.conf`) and **no private key material** (hardware-backed). The default key / subkeys are Trezor-resident.
- The keyring holds **10 Trezor-derived keys** (5 primary + 5 subkeys), all curve **nist256p1**. Non-Trezor keys (Mozilla, GitHub) may also be present and MUST be ignored gracefully (lookup failure, no crash).

### 3.4 SSH public identity file
- `~/.ssh/venomous.pub` contains 5 `ssh-ed25519` public keys with identity comments in the `romanz/trezor-agent` form:
  - `<ssh://igor.yanchenko@cybertec.at|ed25519>`
  - `<ssh://git@ig0r.org|ed25519>`
  - `<ssh://general|ed25519>`
  - `<ssh://git@github.com|ed25519>`
  - `<ssh://igor@ig0r.org|ed25519>`
  The agent must derive/serve the **exact same** public keys and signatures. Derivation is **SLIP-0013** (not BIP32), curve `ed25519`. This has been verified to match all 5 keys byte-for-byte (§13, §14).

## 4. Deliverables (binaries / CLI)

Two executables, installable to `/usr/bin/` (or compatible paths):

1. `trezor-agent` — SSH agent.
2. `trezor-gpg-agent` — GPG agent.

A compatibility layer (symlink/argv compatibility) is acceptable if naming differs internally, but the command lines above must work unchanged.

### 4.1 `trezor-agent` CLI (minimum compatible surface)
Must accept at least:
- `-v/-vv/-vvv` (verbosity)
- `--foreground` (run in foreground; do not daemonize)
- `--sock-path <PATH>` (listen on unix socket path)
- positional `[PUBKEY_FILE ...]` (one or more public key files, e.g. `~/.ssh/venomous.pub`)

Behavior:
- Parse identity pubkey files in `trezor-agent` format (OpenSSH pubkey line + comment carrying `<ssh://...|curve>`).
- Bind `--sock-path` itself and serve the SSH agent protocol (§5.1). **The original does NOT use systemd `LISTEN_FDS` fd passing** — see §7.
- Handle multiple identities from one or more pubkey files.
- The `.pub` file provides the public keys directly; the agent does not need to re-derive them at startup (but SHOULD verify derived keys match on first sign to catch a wrong device/passphrase).
- Exit/err clearly when device is missing, locked, or identity cannot be derived.

### 4.2 `trezor-gpg-agent` CLI (minimum compatible surface)
Must accept at least:
- `-v/-vv/-vvv`
- `--foreground` (tolerate being invoked as in the service)
- respect `GNUPGHOME` (uses the trezor-specific GNUPGHOME set by service/env)
- `--homedir <DIR>` (defaults to `$GNUPGHOME`; the original used this)

Behavior:
- Act as a gpg-agent compatible agent for the trezor GPG home (public keys already present in `pubring.kbx`/`trustdb.gpg`).
- **Discover keys by exporting ALL public keys from `GNUPGHOME`** (`gpg --export`), not from a fixed list or a pubkey file. This is how the original finds the keygrips.
- Support the operations required by `gpg`/`git` signing with the configured default key (`75B62C946B0A771726E50812E77ACC4B5CF557E8`) and its subkeys as present in the restored keyring.
- Serve over the gpg-agent unix socket. Bind the socket path itself unless `_assuan_connection_fd` is set (see §7).

## 5. Functional requirements

### 5.1 SSH agent protocol
- Implement the OpenSSH agent protocol over a Unix domain socket.
- Required operations (minimum):
  - `SSH2_AGENTC_REQUEST_IDENTITIES` (11) → `SSH2_AGENT_IDENTITIES_ANSWER` (12): one `(blob, comment)` pair per configured identity.
  - `SSH2_AGENTC_SIGN_REQUEST` (13) → `SSH2_AGENT_SIGN_RESPONSE` (14): find the identity whose public-key blob matches, sign the blob on the device, return `frame(frame(key_type), frame(sig_bytes))`.
  - `SSH_AGENTC_EXTENSION` (27) → `SSH_AGENT_EXTENSION_FAILURE` (28).
  - Unknown commands → `SSH_AGENT_FAILURE` (5). Never crash on malformed frames.
- Must return the exact public key blobs from the `.pub` file.
- ed25519 only is required (the only type present). nist256p1 (ecdsa-sha2-nistp256) is a nice-to-have.
- Concurrency: handle sequential/multiple requests safely. Signing must go through the single cached device session (§13.5); serialize device access with a mutex.

### 5.2 GPG agent protocol (Assuan)
- Implement the subset of the gpg-agent Assuan protocol required for signing and decryption. The exact command set the original implements (from `libagent/gpg/agent.py`):
  - `RESET` — clear keygrip/digest/algo state.
  - `OPTION <opt>` — store options (ttyname, display, etc.), always `OK`.
  - `SETKEYDESC <text>` — accept, `OK`.
  - `NOP` — `OK`.
  - `GETINFO <what>`:
    - `version` → `D <gpg version>` (e.g. `2.4.9`).
    - `s2k_count` → `D 67108864` (`64 << 20`).
    - others → log warn, no data, then `OK`.
  - `AGENT_ID` → `D TREZOR`.
  - `SIGKEY <keygrip>` / `SETKEY <keygrip>` — remember the keygrip.
  - `SETHASH <algo> <hexdigest>` — remember algo + hex digest.
  - `PKSIGN` — look up identity by keygrip, sign digest on device, reply `D (7:sig-val(5:ecdsa(1:r32:<r>)(1:s32:<s>)))`.
  - `PKDECRYPT` — send `S INQUIRE_MAXLEN 4096`, `INQUIRE CIPHERTEXT`, parse the peer point, ECDH on device, reply `D (5:value<len>:<point>)`.
  - `HAVEKEY <grip>...` — if any grip matches a Trezor key → `OK`; else `ERR 67108881 No secret key <GPG Agent>`. Special case `HAVEKEY --list=<n>`: reply `D <assuan-escaped concatenated keygrips>` (fast-path listing).
  - `KEYINFO <grip>` → `S KEYINFO <grip> X - - - - - - -`.
  - `SCD GETINFO version` → `D <gpg version>`; any other `SCD` → `ERR 100696144 No such device <SCD>`.
  - `GET_PASSPHRASE` — read passphrase twice via UI for symmetric encryption.
  - `BYE` — close connection. `KILLAGENT` — reply `OK` then stop the agent.
- On connect the agent sends `OK` first, then services one command per line.
- Must interoperate with stock `gpg` 2.4.x using the restored `~/.gnupg/trezor` public keyring/trustdb (no secret key stubs on disk; hardware-backed).
- Pinentry/confirmation: delegate to the Trezor device (on-device confirm/PIN); do not require a desktop pinentry for normal signing.

### 5.3 Key derivation / identity mapping (critical compatibility) — VERIFIED

All of the following was verified against the real device; see §13 for the precise algorithm and §14 for evidence.

- **SLIP-0013**, not BIP32. Curve `ed25519` for SSH, `nist256p1` for GPG signing, `nist256p1` ECDH for GPG decryption.
- SSH identity string: the text inside `<...|curve>` from the `.pub` comment, e.g. `ssh://ig0r.org` style `ssh://<user@host>`. Re-serialized as ASCII via `unidecode` before hashing.
- GPG identity string: `gpg://<user_id>` where `<user_id>` is an OpenPGP UID of the key. **The agent MUST iterate all UIDs of a key until the derived public key's keygrip matches the stored keygrip.** Never assume the first UID is the source (one local key was created from its second UID and has since been reordered by gpg).
- GPG key creation timestamp: the `created` field of the OpenPGP key packet is hashed into the fingerprint and keygrip, so it is part of the key identity. Recreating an existing key requires the original timestamp (`trezor-gpg-agent init --time <epoch>`). The serving agents read `created` from the exported packet, so serving is unaffected.
- ed25519 SSH signing: device `SignIdentity` returns 65 bytes `\x00 ‖ 64-byte sig`; strip the leading byte.
- GPG nist256p1 signing: pass the 32-byte digest to `SignIdentity` as `challenge_hidden`; device returns 65 bytes `\x00 ‖ r ‖ s`; strip the leading byte, split into `r`/`s`.
- **`SignIdentity` treats `challenge_hidden` as the already-computed digest — it does NOT hash it again.** Do not double-hash.
- Document any remaining details discovered during implementation; do not guess.

### 5.4 Trezor device communication
- Support Trezor Model T / One over USB HID (and USB transport as available on Linux). The machine has a **Model T (fw 2.13.1)**.
- Use system udev rules (no root); the target machine currently has **no Trezor udev rules installed** — packaging must install them (or document the manual step).
- Handle device busy/unavailable/reconnect, PIN/passphrase prompts on device, and user confirmation.
- Use `trezor-client` (Rust crate) or a minimal, audited protobuf implementation; pin/verify message compatibility with firmware in use.
- **Passphrase handling:** the device has passphrase protection ON and emits passphrase on-device (`Capability.PassphraseEntry`), verified working. Use `PassphraseSetting::AUTO` semantics: default wallet if no passphrase entered; on-device entry when supported; do not require host pinentry.

## 6. Security requirements

- No private key material written to disk.
- No secret logging (no keys, no signatures material beyond debug-safe metadata, no PIN/passphrase).
- Unix socket permissions honored (`0600`, dir `0700`); do not broaden.
- Refuse to operate on unexpected socket ownership/permissions where feasible.
- No shelling out to untrusted input; no `curl|wget|sh`-style runtime fetch/exec.
- Treat all agent-protocol inputs as untrusted (bounds checks, malformed-frame handling).
- Minimal dependencies; prefer well-audited crypto/device crates.

## 7. Systemd / runtime integration — VERIFIED behavior

- Support `--foreground` and long-running operation under systemd `Type=simple`.
- **The original daemon binds the socket path itself; it does NOT use systemd `LISTEN_FDS` fd passing.** The systemd `.socket` units are present but the agents bind their own paths:
  - SSH agent: binds `--sock-path` (required when `--foreground`).
  - GPG agent: if env `_assuan_connection_fd` is set, use that fd (Assuan's own mechanism, not systemd); otherwise bind `gpgconf --list-dirs agent-socket` (or the GNUPGHOME socket). Since the restored unit sets `GNUPGHOME`, binding `$GNUPGHOME/S.gpg-agent` is the practical path.
- Harden: create socket `0600`, parent dir `0700`.
- Correct `SIGTERM`/`SIGINT` handling for clean shutdown.
- `-vv` logging to stderr (systemd captures to journald); GPG agent may also log to `$GNUPGHOME/gpg-agent.log` as the original does.

### 7.1 Device access model (IMPORTANT)

The Trezor is a single USB device, but it **can** be shared between processes
if each process releases the HID interface between operations.

- The Python `hidapi` transport allows multiple processes to hold the device
  simultaneously, so the original agents coexisted (e.g. gopass + git sync
  using GPG while the SSH agent was also running).
- The Rust `trezor-client` transport (rusb) claims the HID interface
  **exclusively** for as long as the `Trezor` handle is alive. Holding one
  cached handle per process therefore blocks the other agent with
  `Resource busy`.
- **Solution:** open the device per operation and drop it immediately
  afterwards, releasing the interface between calls. The device caches the
  passphrase-derived session for a short window, so reconnecting per operation
  does not re-prompt for the passphrase on every call (verified against the
  device).
- Within one process, a mutex serializes operations so concurrent agent
  connections don't race for the device.

With this model the SSH and GPG agents run concurrently and both sign
successfully (verified).

### 7.2 Socket activation

The agents bind their own socket paths; they do **not** use systemd
`LISTEN_FDS` fd passing. Therefore the systemd `.socket` units are **not used**
for either agent — the `.service` units bind the sockets directly. (A `.socket`
unit plus a self-binding service would race: systemd holds the socket, the
service tries to bind the same path and either fails or steals it, leaving two
listeners.)

## 8. Configuration / environment

- Honor `GNUPGHOME` (critical for gpg agent isolation to `~/.gnupg/trezor`).
- Honor `PATH` as provided by systemd (but do not depend on shell rc). Note: the original shells out to `gpg`/`gpgconf` to export keys and read versions; the Rust port may either shell out similarly or parse `pubring.kbx` directly. Shelling out to the local `gpg` (a trusted, fixed binary) is acceptable and simplest.
- No config file required beyond the pubkey file(s) and existing gnupg home.

## 9. Acceptance criteria (definition of done)

1. **Build/install:** produces `trezor-agent` and `trezor-gpg-agent` binaries runnable on Arch Linux (x86_64) and installable to `/usr/bin/`.
2. **SSH identities match:** for each entry in `~/.ssh/venomous.pub`, the agent reports the identical public key and can produce a valid signature that verifies against that public key (device present). *Already proven achievable — see §14.*
3. **SSH agent works:** with the restored `trezor-ssh-agent.socket/service` (or equivalent manual run), `SSH_AUTH_SOCK=$XDG_RUNTIME_DIR/trezor-agent/S.ssh ssh-add -L` lists the 5 keys; `ssh -T git@github.com` (or equivalent) authenticates using the device.
4. **GPG agent works:** with the restored `trezor-gpg-agent.socket/service` and `GNUPGHOME=~/.gnupg/trezor`, `gpg --list-keys` shows the existing key, and `echo test | gpg --clearsign` (default key `75B62C946B0A771726E50812E77ACC4B5CF557E8`) produces a valid signature after device confirmation.
5. **No key material on disk:** no new private key files created; existing `pubring.kbx`/`trustdb.gpg` remain usable.
6. **Systemd units unchanged:** restored unit files start/stop/enable cleanly with the new binaries.
7. **No regressions in permissions/logging:** sockets created with `0600`; no secrets in logs.

## 10. Implementation plan (ordered by risk)

1. **Derivation module first.** Port SLIP-0013 + identity parsing + keygrip computation. Add tests asserting the 5 SSH pubkeys and the 10 GPG keygrips match the on-disk values. This is the gate — it is already proven in Python (§14), so make the Rust port reproduce it exactly before anything else.
2. **Device layer.** Wrap `trezor-client`: connect, get session (`PassphraseSetting::AUTO`), cache one session per process, `get_public_node`, `sign_identity`, `get_ecdh_session_key`. Serialize access with a mutex.
3. **SSH agent** (smaller surface). OpenSSH agent protocol, ed25519 sign, socket bind.
4. **GPG agent** (long pole). Assuan subset (§5.2), OpenPGP packet parsing for `gpg --export`, nist256p1 ECDSA + ECDH, iterate-all-UIDs keygrip mapping, gpg 2.4.x interop.
5. **Integration/hardening.** systemd, signals, permissions, error/logging.
6. **Packaging** for Arch (`PKGBUILD`), including udev rules.

## 11. Risks / open questions

Resolved (no longer open): derivation (SLIP-0013), GPG curve (nist256p1), GPG key discovery (export all from GNUPGHOME, iterate UIDs), socket activation (bind path, not fd passing), passphrase (on-device, AUTO), device model (Model T fw 2.13.1).

Remaining:
- `trezor-client` crate API coverage for `sign_identity`/`get_ecdh_session_key` on firmware 2.13.x; may need protobuf-level calls.
- Rust crate choice for OpenPGP packet parsing (for `gpg --export` output) and keygrip computation.
- Whether to shell out to `gpg` for export/version (simplest) or parse `pubring.kbx` natively.
- Handling `personal-digest-preferences SHA512`: gpg may hand a SHA-512 digest (64 bytes) to `SETHASH`; the original truncates to the first 32 bytes for nist256p1. Verify this path against a real `gpg --clearsign` during implementation.
- nist256p1 ECDSA in Rust: `p256` crate produces fixed-width `r‖s`; ensure the Assuan `(1:r32:…)(1:s32:…)` encoding matches (left-pad to 32 bytes).

## 12. Reference (local)

- Restored units: `~/.config/systemd/user/trezor-ssh-agent.{service,socket}`, `~/.config/systemd/user/trezor-gpg-agent.{service,socket}`
- Restored GPG home: `~/.gnupg/trezor/`
- Restored SSH pubkeys: `~/.ssh/venomous.pub`
- Original upstream: https://github.com/romanz/trezor-agent (Python, reference behavior to match; vendored `libagent/`)

## 13. Verified derivation & protocol details (authoritative)

### 13.1 SLIP-0013 path
```
index  = struct.pack('<L', 0)                 # 4-byte LE, always 0 for these identities
addr   = index + identity_string.encode('ascii')
digest = sha256(addr)                         # 32 bytes
words  = struct.unpack('<LLLL', digest)       # 4 x u32 LE
first  = 13                                   # SLIP-0013 identity
#       17 for ECDH (GPG decryption) instead of 13
path   = [0x80000000 | v for v in [first] + list(words)]
```
Identity strings are transliterated with `unidecode` to ASCII before hashing. All 5 SSH and 10 GPG identities here are pure ASCII, so transliteration is a no-op, but the port should assert ASCII or replicate it.

Example paths (device-confirmed):
```
ssh://igor.yanchenko@cybertec.at  -> 8000000d d2992153 9a93deac c0b596e0 86e1463f
gpg://Igor                        -> 8000000d bde33aba cf4a28b9 f01d81d6 87febff5
```

### 13.2 SSH identity parsing
- From each `.pub` line: regex `<(?P<identity>.*?)\|(?P<curve>.*?)>` on the comment.
- `identity` is re-parsed into proto/user/host/port/path and re-serialized for `to_bytes()`. For all current keys the result is the literal `ssh://<user@host>` string.
- Public key blob = `frame("ssh-ed25519") ‖ frame(32-byte pubkey)`; the device returns a 33-byte key `\x00‖pubkey`, strip the prefix.

### 13.3 GPG identity mapping
- Export all pubkeys: `gpg --export` (binary), from `GNUPGHOME`.
- Parse OpenPGP packets; each pubkey/subkey packet has a keygrip computed via the standard `keygrip_nist256` construction (`p,a,b,g,n,q` SHA-1 over the canonical encoding) — matches `gpg --with-keygrip`.
- For a requested keygrip, take its key's UID list; for each UID build `gpg://<uid>`, derive, recompute keygrip, and accept the UID whose derived keygrip AND key_id match. Curve from the packet OID; ECDH when algo id == 18.
- GPG encryption subkeys are ECDH (path uses `17`), signing primaries are ECDSA (path uses `13`).

### 13.4 Signing message flow
- SSH ed25519: `SignIdentity(challenge_hidden=blob, challenge_visual="", ecdsa_curve_name="ed25519")` → 65-byte `\x00‖sig`; return `sig[1:]`.
- GPG nist256p1: `SignIdentity(challenge_hidden=digest32, ...)` → 65-byte `\x00‖r‖s`; return `(r, s)` from `sig[1:]`.
- **The 32 bytes passed are the final digest; the device signs them directly (verified via `Prehashed(SHA256)` verification).**

### 13.5 Session management
- The device caches the passphrase-derived session for a short window after on-device entry, so reconnecting per operation does not re-prompt on every call (verified against the device).
- The Rust `trezor-client` transport (rusb) claims the HID interface exclusively while a handle is open, so the agent opens the device **per operation** and drops it immediately (see §7.1). This lets the SSH and GPG agents coexist, which a long-lived handle would prevent.
- Within one process, a mutex serializes operations so concurrent agent connections don't race for the device.
- (The Python `hidapi` transport allowed a long-lived cached session; the Rust transport cannot, for the reason above.)

## 14. Verification evidence (performed against this machine's device)

- Device: Trezor Model T, label "Venomous", firmware 2.13.1, passphrase protection ON, `Capability.PassphraseEntry` present, passphrase entered on device.
- SSH: all 5 pubkeys derived via `get_public_node(SLIP-0013 path)` match `~/.ssh/venomous.pub` byte-for-byte; ed25519 signatures verify with `nacl`.
- GPG: all 10 keys (5 primary + 5 subkeys) derive to the stored keygrips/key_ids using iterate-all-UIDs; nist256p1 ECDSA signatures verify for all 4 primary identities.
- GPG curve confirmation: algo 19 (ECDSA) for signing, algo 18 (ECDH) for encryption; all nist256p1.
- Tooling used: Python 3.14 venv at `/tmp/opencode/trezor-venv` with `trezorlib 0.20.2`, plus the vendored `libagent` from `romanz/trezor-agent` (`6dd25ea`).
