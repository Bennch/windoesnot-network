pkgname=windoesnot-network
pkgver=0.1.0
pkgrel=3
pkgdesc='WinDoesNot Network, adapted from Adwaita Network'
arch=(x86_64)
url='https://github.com/Bennch/windoesnot-network'
license=('GPL-3.0-or-later')
depends=(gtk4 libadwaita networkmanager libsecret polkit nftables python)
install=windoesnot-network.install
makedepends=(rust pkgconf)
options=('!lto' '!debug')
source=("$pkgname-$pkgver.tar.gz::$url/archive/refs/tags/$pkgver.tar.gz" windoesnot-network.install)
sha256sums=('SKIP' 'SKIP')
prepare() {
 cd "$srcdir/$pkgname-$pkgver"
 cargo fetch --locked
}
build() {
 cd "$srcdir/$pkgname-$pkgver"
 cargo build --release --locked
}
check() {
 cd "$srcdir/$pkgname-$pkgver"
 cargo test --release --locked desktop::tests
}
package() {
 cd "$srcdir/$pkgname-$pkgver"
 install -Dm755 target/release/$pkgname "$pkgdir/usr/bin/$pkgname"
 install -Dm644 packaging/me.windoesnot.Network.desktop "$pkgdir/usr/share/applications/me.windoesnot.Network.desktop"
 install -Dm644 packaging/me.windoesnot.Network.svg "$pkgdir/usr/share/icons/hicolor/scalable/apps/me.windoesnot.Network.svg"
 install -Dm755 firewall/windoesnot-firewall "$pkgdir/usr/lib/windoesnot/windoesnot-firewall"
 install -Dm644 packaging/firewall/me.windoesnot.firewall.policy "$pkgdir/usr/share/polkit-1/actions/me.windoesnot.firewall.policy"
 install -Dm644 packaging/firewall/windoesnot-firewall.service "$pkgdir/usr/lib/systemd/system/windoesnot-firewall.service"
 install -Dm755 packaging/firewall/50-windoesnot-firewall "$pkgdir/usr/lib/NetworkManager/dispatcher.d/50-windoesnot-firewall"
 install -Dm644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
}
