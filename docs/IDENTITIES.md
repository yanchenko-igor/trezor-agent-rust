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

### Create a new identity

```sh
trezor-gpg-agent init "Alice Example <alice@example.com>"
```

This creates a new GPG home (default `~/.gnupg/trezor`, or `--homedir`), with:

- a **primary key** (nist256p1, certify + sign),
- an **encryption subkey** (nist256p1 ECDH),
- `gpg.conf`, `run-agent.sh`, and `env` helper scripts.

The device asks for confirmation (and the passphrase, if enabled) for each
signature. The command prints the new fingerprint.

Then serve it:

```sh
GNUPGHOME=~/.gnupg/trezor trezor-gpg-agent -vv
```

The agent discovers keys by exporting all public keys from `GNUPGHOME` and
mapping each keygrip back to its user ID, so any key in the home (created here
or imported) is served automatically.

### The creation timestamp matters

The GPG key's **creation timestamp** is part of the signed key material: it is
hashed into the key fingerprint and keygrip. Two keys derived from the same
user ID but with different timestamps are *different keys* (different
fingerprint, different keygrip), even though the underlying device key is the
same.

This matters when you want to **recreate an existing key** (e.g. after losing
the GPG home, or to reproduce a key on another machine). You must pass the
original timestamp:

```sh
# recreate the exact same key: pass the original creation time (Unix epoch)
trezor-gpg-agent init --time 1501200000 "Alice Example <alice@example.com>"
```

`--time` defaults to `0` (1970-01-01), which is what the existing keys in this
setup use. **Record the timestamp when you create a key** — without it you
cannot reproduce the same fingerprint later.

To read the timestamp of an existing key:

```sh
GNUPGHOME=~/.gnupg/trezor gpg --list-keys --with-colons | awk -F: '/^pub/{print $6}'
```

### Options

| Flag | Meaning |
|---|---|
| `--time <epoch>` | Creation timestamp (default `0`). |
| `--ecdsa-curve <name>` | Signing curve (default `nist256p1`). |
| `--homedir <dir>` | GPG home to create (default `~/.gnupg/trezor`). |

The command refuses to overwrite an existing home; remove it manually first.

## Verifying an identity

```sh
# SSH: the agent lists the key
SSH_AUTH_SOCK=/run/user/$UID/trezor-agent/S.ssh ssh-add -L

# GPG: the keyring shows the key
GNUPGHOME=~/.gnupg/trezor gpg --list-secret-keys
```
