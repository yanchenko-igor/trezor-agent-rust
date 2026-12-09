# trezor-agent-rust

Rust drop-in replacement for the Python `romanz/trezor-agent` SSH and GPG agents,
backed by a Trezor hardware wallet.

See [`SPEC.md`](SPEC.md) for the full specification. The derivation and protocol
facts in the spec were verified against the real device and the on-disk keys.

## Layout

```
crates/
  core/        # device-independent: SLIP-0013, identity parsing, keygrips
  ssh-agent/   # `trezor-agent` binary (OpenSSH agent protocol)
  gpg-agent/   # `trezor-gpg-agent` binary (Assuan protocol)
```

## Status

- **Derivation** (SLIP-0013, identity parsing, SSH `.pub` parsing, OpenPGP
  keygrips) — verified against the reference Python implementation.
- **Device layer** (`trezor-client` wrapper) — verified against the real
  device: `get_public_key` matches the Python reference byte-for-byte, and
  ed25519 signatures verify.
- **SSH agent** (`trezor-agent`) — works end-to-end: `ssh-add -L` lists the
  configured keys, and `ssh-keygen -Y sign` produces signatures that verify
  against the public keys.
- **GPG agent** (`trezor-gpg-agent`) — works end-to-end: `gpg --clearsign`
  produces a valid nist256p1 signature through the device, and `gpg --decrypt`
  works via the ECDH subkey.
- **Identity creation** — `trezor-agent <identity>` exports an SSH pubkey;
  `trezor-gpg-agent init [--time <epoch>] <user_id>` creates a new GPG home
  (primary signing key + encryption subkey). Verified: a key created by the
  Rust `init` signs and decrypts through the Rust agent, and its fingerprint
  matches the Python reference byte-for-byte.

Both agents are functional. Packaging and systemd units are in `contrib/` and
`PKGBUILD`.

## Packaging

- `PKGBUILD` — Arch package (installs both binaries, udev rules, systemd units).
- `contrib/udev/51-trezor.rules` — Trezor USB permissions.
- `contrib/systemd/` — user service units (see its README).

## Usage

```sh
# Create a new SSH identity (prints the .pub line)
trezor-agent git@github.com > ~/.ssh/trezor-github.pub

# SSH agent (pubkey files as args, or via TREZOR_SSH_PUBKEYS)
trezor-agent --foreground --sock-path /run/user/$UID/trezor-agent/S.ssh ~/.ssh/trezor.pub
SSH_AUTH_SOCK=/run/user/$UID/trezor-agent/S.ssh ssh-add -L

# GPG agent
GNUPGHOME=~/.gnupg/trezor trezor-gpg-agent -vv
echo test | GNUPGHOME=~/.gnupg/trezor gpg --clearsign

# Create a new GPG identity (optional --time <epoch> to reproduce a key)
trezor-gpg-agent init "Alice Example <alice@example.com>"
```

See [`docs/IDENTITIES.md`](docs/IDENTITIES.md) for creating SSH and GPG
identities.

## Device tests

The device integration tests are ignored by default (they need hardware):

```sh
cargo test -p trezor-core --test device -- --ignored --test-threads=1
```

The device must be unlocked; if passphrase protection is on, enter the
passphrase on the device when prompted.

## Build & test

```sh
cargo build
cargo test
```
