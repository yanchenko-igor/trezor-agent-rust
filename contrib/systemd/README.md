# systemd user units

Example units that run the agents as resident user services.

## Install

```sh
mkdir -p ~/.config/systemd/user ~/.config/trezor-agent
cp trezor-ssh-agent.service trezor-gpg-agent.service ~/.config/systemd/user/
cp ssh.env.example ~/.config/trezor-agent/ssh.env
```

Edit `~/.config/trezor-agent/ssh.env` and set `TREZOR_SSH_PUBKEYS` to the
space-separated paths of your exported public key files, e.g.:

```sh
TREZOR_SSH_PUBKEYS=%h/.ssh/trezor.pub
```

The unit reads this file via `EnvironmentFile=`; there is no hardcoded key
filename in the shipped unit. (The binary also accepts pubkey files as
positional arguments, or the `TREZOR_SSH_PUBKEYS` environment variable
directly.)

Then:

```sh
systemctl --user daemon-reload
systemctl --user enable --now trezor-ssh-agent.service
systemctl --user enable --now trezor-gpg-agent.service
```

Point SSH at the agent socket (add to your shell rc):

```sh
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/trezor-agent/S.ssh"
```

## GPG consumers need GNUPGHOME

The GPG agent serves the keyring in `~/.gnupg/trezor`. Programs that use GPG
(gopass, git commit signing, etc.) must point `GNUPGHOME` at that directory,
otherwise they look in the default `~/.gnupg` (which has no secret keys) and
fail with `No secret key`:

```sh
export GNUPGHOME="$HOME/.gnupg/trezor"
```

The agent itself finds its socket via `gpgconf --list-dirs agent-socket`, so
`gpg` connects automatically once `GNUPGHOME` is set. If you only want gopass
to use the trezor keyring, use an alias instead of a global export:

```sh
alias gopass='GNUPGHOME=$HOME/.gnupg/trezor gopass'
```

## Device access

The Trezor is a single USB device. The agents open it per operation and release
it immediately afterwards, so the SSH and GPG agents can run concurrently and
both sign successfully. (The Rust `trezor-client` transport claims the HID
interface exclusively while a handle is open, so holding a long-lived handle
would block the other agent — the per-operation model avoids that.)

## No socket units

The agents bind their own socket paths (they do not use systemd `LISTEN_FDS`
fd passing), so there are no `.socket` units. A `.socket` unit plus a
self-binding service would race and leave two listeners on the same path.
