# systemd user units

Example units that run the agents as resident user services.

## Install

```sh
mkdir -p ~/.config/systemd/user
cp trezor-ssh-agent.service trezor-gpg-agent.service ~/.config/systemd/user/
```

Edit `trezor-ssh-agent.service` and replace `%h/.ssh/venomous.pub` with the
path to your exported public keys (or a single identity).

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

## Device exclusivity

The Trezor is a single exclusive USB resource. Only one process can hold the
HID connection at a time, so the SSH and GPG agents cannot both hold the device
simultaneously. The agents connect lazily and `Restart=always` retries if the
device is busy; in practice this is fine because the device is only held during
a signature. If you hit `Resource busy`, stop the other agent or wait for its
session to time out.

## No socket units

The agents bind their own socket paths (they do not use systemd `LISTEN_FDS`
fd passing), so there are no `.socket` units. A `.socket` unit plus a
self-binding service would race and leave two listeners on the same path.
