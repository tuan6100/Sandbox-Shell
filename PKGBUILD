# Maintainer: Tuan Anh Ho <tuan6100@users.noreply.github.com>
pkgname=sandboxshell
pkgver=0.0.1
pkgrel=1
pkgdesc="Simple sandbox environment creator directly within the terminal"
arch=('x86_64' 'aarch64')
url="https://github.com/tuan6100/Sandbox-Shell"
license=('Apache-2.0')
depends=('glibc' 'libxcrypt')
makedepends=('cmake' 'ninja' 'gcc' 'pkgconf')
optdepends=('shadow: OS password verification via unix_chkpwd')
source=("${pkgname}-${pkgver}.tar.gz::${url}/archive/refs/tags/v${pkgver}.tar.gz")
sha256sums=('SKIP')

build() {
    cd "${srcdir}/Sandbox-Shell-${pkgver}"
    cmake -S . -B build-pkg -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/usr \
        -DCMAKE_INSTALL_LIBDIR=lib \
        -DSANDBOX_BUILD_TESTS=OFF \
        -DSANDBOX_ENABLE_SANITIZERS=OFF
    cmake --build build-pkg
}

check() {
    cd "${srcdir}/Sandbox-Shell-${pkgver}"
    ./build-pkg/sandboxshell --version | grep -q "${pkgver}"
    ./build-pkg/sandboxshell --help >/dev/null
}

package() {
    cd "${srcdir}/Sandbox-Shell-${pkgver}"
    DESTDIR="${pkgdir}" cmake --install build-pkg
    install -Dm644 LICENSE   "${pkgdir}/usr/share/licenses/${pkgname}/LICENSE"
    install -Dm644 NOTICE    "${pkgdir}/usr/share/licenses/${pkgname}/NOTICE"
    install -Dm644 README.md "${pkgdir}/usr/share/doc/${pkgname}/README.md"
    install -Dm644 GUIDE.md  "${pkgdir}/usr/share/doc/${pkgname}/GUIDE.md"
}
