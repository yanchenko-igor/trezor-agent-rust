# Creating identities

The agents **serve** existing identities; they do not generate keys on the
device. This page explains how to create a new SSH or GPG identity and how to
wire it into the agents.

## SSH identities

An SSH identity is a string like `git@github.com` or `user@host`. The device
derives a deterministic ed25519 key from it (SLIP-0013), so the same identity
always yields the same key.

### Export the public key

Run `trezor-agent` **without** `--foreground` and pass the identity:

```sh
trezor-agent git@github.com > ~/.ssh/trezor-github.pub
```

The output is a standard `.pub` line with the trezor-agent comment:

```
ssh-ed25519 AAAA... <ssh://git@github.com|ed25519>
```

The device asks for confirmation (and the passphrase, if enabled) once.

### Use it

Add the public key to the remote (e.g. GitHub → Settings → SSH keys), then
serve it with the agent:

```sh
# one-off
trezor-agent --foreground --sock-path /run/user/$UID/trezor-agent/S.ssh ~/.ssh/trezor-github.pub

# or via the systemd unit: set TREZOR_SSH_PUBKEYS in ~/.config/trezor-agent/ssh.env
```

### Multiple identities

Put several `.pub` lines in one file (or pass several files). The agent serves
all of them:

```sh
trezor-agent git@github.com > ~/.ssh/trezor.pub
trezor-agent git@gitlab.com >> ~/.ssh/trezor.pub
```

### Curve

The default curve is `ed25519`. Pass `-e nist256p1` for an ECDSA identity
(nice-to-have; the current setup uses ed25519).

## GPG identities

A GPG identity is a user ID like `Alice Example <alice@example.com>`. The
device derives a nist256p1 key from it.

**Key generation is not implemented in this Rust port.** The original Python
`trezor-gpg-agent init` creates a new GPG home with a primary signing key and
an encryption subkey. Use it once to create the identity, then serve it with
the Rust agent:

```sh
# one-time, with the Python trezor-agent installed:
trezor-gpg-agent init "Alice Example <alice@example.com>"

# afterwards, the Rust agent serves the resulting ~/.gnupg/trezor keyring:
GNUPGHOME=~/.gnupg/trezor trezor-gpg-agent -vv
```

The Rust agent discovers keys by exporting all public keys from `GNUPGHOME`
and mapping each keygrip back to its user ID, so any key created by the Python
tool (or imported) is served automatically.

### Why not generate in Rust?

Creating a GPG key means constructing OpenPGP packets (primary key, user ID,
self-signature, encryption subkey, binding signature) and signing them on the
device. That is a one-time setup step, and the existing keys already exist, so
it is out of scope for the serving agents. See `SPEC.md` §2.

## Verifying an identity

```sh
# SSH: the agent lists the key
SSH_AUTH_SOCK=/run/user/$UID/trezor-agent/S.ssh ssh-add -L

# GPG: the keyring shows the key
GNUPGHOME=~/.gnupg/trezor gpg --list-secret-keys
```
