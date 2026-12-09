# Code Review Report — trezor-agent-rust

Date: 2026-12-09
Reviewer: OpenCode (automated review)
Scope: full repository at `~/Projects/trezor-agent-rust` (commit `d56d2b7`)

## Summary

The project is in good shape structurally: it builds, all headless tests pass, clippy is clean with `-D warnings`, and `cargo fmt --check` passes. The SSH agent path is solid. The GPG agent path has several real correctness bugs, and the repository has a significant hygiene problem (build artifacts committed to git).

**Verdict:** usable for SSH today; GPG needs fixes before it can be trusted with SHA-512 signatures (which is what the restored `gpg.conf` requests).

## Verification performed

| Check | Command | Result |
|---|---|---|
| Tests | `cargo test --locked` | 44 passed, 0 failed, 2 ignored (device tests) |
| Lints | `cargo clippy --all-targets --locked -- -D warnings` | clean |
| Format | `cargo fmt --all -- --check` | clean |
| Tracked files | `git ls-files` | 96 files, 20 of them build artifacts |

## Findings

### Critical

#### C1. SHA-512 digests are silently truncated (GPG signing produces invalid signatures)

`crates/gpg-agent/src/handler.rs:202`

```rust
// nist256p1 signs the first 32 bytes.
let d = &digest[..digest.len().min(32)];
```

The comment is wrong. The device signs the 32 bytes it is given; it does not hash them. For a SHA-256 digest (32 bytes) this is correct. For SHA-512 (64 bytes) truncating to the first 32 bytes is **not** equivalent to any valid signature scheme — the resulting signature will not verify.

This matters directly: the restored `~/.gnupg/trezor/gpg.conf` sets `personal-digest-preferences SHA512`, so gpg will hand the agent 64-byte digests.

**Fix:** either reject digests that are not exactly 32 bytes with a clear error, or implement the correct reduction (e.g. hash the digest with SHA-256 before signing, matching what the reference implementation does). Do not silently truncate.

### High

#### H1. `KeyMap::resolve` ignores `key_id`

`crates/gpg-agent/src/handler.rs:46-63`

SPEC.md §13.3 states: "accept the UID whose derived keygrip **AND key_id** match". The implementation only compares the keygrip. With multiple UIDs on a single key this can resolve to the wrong identity.

**Fix:** after computing the keygrip, also compare the derived key's key ID against `block.key.key_id`.

#### H2. `HAVEKEY --list=` ignores the requested keygrips

`crates/gpg-agent/src/handler.rs:247-255`

```rust
if let Some(rest) = args.strip_prefix(b"--list=") {
    let _ = rest;                       // <-- argument discarded
    let mut all = Vec::new();
    for grip in self.keymap.all_keygrips() { ... }
    return vec![assuan::data(&all), assuan::ok()];
}
```

gpg uses `HAVEKEY --list=` to ask "do you have any of these keys?". Returning every keygrip regardless of the query is wrong and can confuse key selection.

**Fix:** parse the requested grips and return only the intersection.

#### H3. `KEYINFO` returns a hardcoded answer for every keygrip

`crates/gpg-agent/src/handler.rs:270-276`

```rust
fn keyinfo(&self, args: &[u8]) -> Vec<Vec<u8>> {
    let grip = std::str::from_utf8(args).unwrap_or("");
    vec![
        assuan::status(&format!("KEYINFO {grip} X - - - - - - -")),
        assuan::ok(),
    ]
}
```

Every keygrip — including unknown ones — gets `X - - - - - - -`. gpg expects real capability flags (e.g. `s` for signing, `e` for encryption) and an error for grips the agent does not hold.

**Fix:** look the grip up in the keymap, emit the correct flags, and return `ERR` for unknown grips.

#### H4. `PKDECRYPT` assumes exactly two reply lines

`crates/gpg-agent/src/main.rs:168-187`

After sending the `INQUIRE CIPHERTEXT` lines, the loop reads exactly two lines (`D ...` and `END`). If gpg sends `CAN` (cancel) or any additional line, the protocol desynchronises and the connection is left in an undefined state. The `END` line is also never validated.

**Fix:** read until `END` or `CAN`, handle both, and validate the terminator.

#### H5. GPG socket path may not match the systemd unit

`crates/gpg-agent/src/main.rs:444`

The agent binds the path reported by `gpgconf --list-dirs agent-socket`, which is a per-homedir hashed directory under `$XDG_RUNTIME_DIR/gnupg`. The restored unit `trezor-gpg-agent.socket` listens on `%t/gnupg/S.gpg-agent` (the standard path). Depending on `GNUPGHOME` these may or may not coincide.

**Fix:** verify on the target machine, and either make the binary honour an explicit `--sock-path` (like the SSH agent does) or document the requirement that the unit and the binary agree.

### Medium

#### M1. Per-operation device open contradicts the spec's session model

`crates/core/src/device.rs`

SPEC.md §13.5 says: "One cached session per agent process… reconnecting per request would force a passphrase re-entry on every operation — unacceptable."

The implementation opens and drops the USB device on every operation and relies on the device's short-lived session cache. The module comment claims this was verified, but it is exactly the kind of behaviour that degrades after a device timeout or a long idle period.

**Fix:** keep one long-lived `Trezor` handle per process (behind the existing mutex) and let the device expire the session on its own schedule. Add a test that exercises two consecutive operations after an idle period.

#### M2. `curve25519_ecdh` is dead code

`crates/core/src/gpg/encode.rs:162`

`PublicKey::curve25519_ecdh` is never called; GPG init only creates nist256p1 keys. Either wire it up or delete it.

#### M3. Key-creation code is untested

`crates/core/src/gpg/encode.rs:257` (`create_primary`) and `:301` (`create_subkey`)

The most security-sensitive code in the project — self-signature construction, subkey binding signature, fingerprint computation — has no unit tests. The `init` path is only verified manually against a real device.

**Fix:** add tests with a deterministic fake signer that assert the packet structure, the fingerprint, and that the signatures verify against the generated public key.

### Low / hygiene

#### L1. Build artifacts are committed to git

`git ls-files` reports 20 tracked files under `pkg/`, a full 542 MB copy of the source tree under `src/trezor-agent-rust-0.1.1/`, plus `trezor-agent-rust-0.1.1.tar.gz`, `trezor-agent-rust-0.1.1-1-x86_64.pkg.tar.zst`, and `trezor-agent-rust-debug-0.1.1-1-x86_64.pkg.tar.zst`.

`.gitignore` contains only `/target`.

**Fix:**

```sh
printf '/target\n/pkg\n/src\n*.pkg.tar.zst\n*.tar.gz\n' > .gitignore
git rm -r --cached pkg src *.pkg.tar.zst *.tar.gz
git commit -m "chore: stop tracking build artifacts"
```

#### L2. `examples/` is empty but tracked

Either add an example or remove the directory.

#### L3. `PKGBUILD` uses `sha256sums=('SKIP')`

Acceptable for a local build, not for a published package. Pin the checksum before publishing.

## What is good

- **SLIP-0013 derivation** is correct and matches the Python reference; the test vectors in `crates/core/tests/derivation.rs` are meaningful.
- **Identity parsing** mirrors the Python regex faithfully, including the greedy/lazy edge cases (`identity.rs`).
- **SSH agent protocol** framing is clean, bounded by `MAX_FRAME`, and well tested (`ssh/agent.rs`, `ssh-agent/src/handler.rs`).
- **Keygrip computation** for nist256p1 and ed25519 is correct (`gpg/mod.rs`).
- **Socket permissions** are handled properly: directory `0700`, socket `0600` (`socket.rs`).
- **Trait abstraction** (`Signer`, `GpgDevice`) makes both handlers testable without hardware — good design decision.
- **CI** covers tests, MSRV, and an Arch package build.

## Recommended order of work

1. **C1** — SHA-512 truncation. This is a correctness bug that will bite immediately given the restored `gpg.conf`.
2. **L1** — repository bloat. Trivial, and it makes every future clone 550 MB lighter.
3. **M1** — session caching. Most likely to cause "why is it asking for my passphrase every time" pain.
4. **H1–H4** — GPG protocol correctness.
5. **H5** — verify socket path agreement with the systemd unit.
6. **M3** — tests for key creation.
7. **M2, L2, L3** — cleanup.