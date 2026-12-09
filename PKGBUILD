# Maintainer: Igor Yanchenko <yanchenko.igor@gmail.com>

pkgname=trezor-agent-rust
pkgver=0.1.4
pkgrel=1
pkgdesc="Rust SSH and GPG agents for Trezor hardware wallets (drop-in replacement for trezor-agent)"
arch=('x86_64')
url="https://github.com/yanchenko-igor/trezor-agent-rust"
license=('MIT')
depends=('gcc-libs' 'libusb' 'systemd-libs')
makedepends=('cargo' 'rust')
provides=('trezor-agent' 'trezor-gpg-agent')
conflicts=('trezor-agent' 'python-trezor-agent-git')
source=("$pkgname-$pkgver.tar.gz::$url/archive/v$pkgver.tar.gz")
sha256sums=('SKIP')

build() {
    cd "$pkgname-$pkgver"
    cargo build --release --locked
}

package() {
    cd "$pkgname-$pkgver"

    install -Dm755 target/release/trezor-agent "$pkgdir/usr/bin/trezor-agent"
    install -Dm755 target/release/trezor-gpg-agent "$pkgdir/usr/bin/trezor-gpg-agent"

    install -Dm644 contrib/udev/51-trezor.rules "$pkgdir/usr/lib/udev/rules.d/51-trezor.rules"

    install -Dm644 contrib/systemd/trezor-ssh-agent.service \
        "$pkgdir/usr/lib/systemd/user/trezor-ssh-agent.service"
    install -Dm644 contrib/systemd/trezor-gpg-agent.service \
        "$pkgdir/usr/lib/systemd/user/trezor-gpg-agent.service"
    install -Dm644 contrib/systemd/ssh.env.example \
        "$pkgdir/usr/share/doc/$pkgname/ssh.env.example"

    install -Dm644 README.md "$pkgdir/usr/share/doc/$pkgname/README.md"
    install -Dm644 SPEC.md "$pkgdir/usr/share/doc/$pkgname/SPEC.md"
    install -Dm644 docs/IDENTITIES.md "$pkgdir/usr/share/doc/$pkgname/IDENTITIES.md"
}
