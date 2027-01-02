#!/usr/bin/env bash

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh"

PKGREL="${PKGREL:-0}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sb-pkg-apk.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

sb_require_cmd cmake
sb_require_cmd abuild
sb_require_cmd abuild-keygen
sb_require_cmd apk
sb_require_cmd tar
sb_detect_compilers

APK_ARCH="$(apk --print-arch)"
echo " SandboxShell APK Packaging — v${VERSION}-r${PKGREL} (${APK_ARCH})"

# 1. Strict Unit Tests
sb_run_unit_tests "${ROOT}" "${WORK_DIR}/build-test"

# 2. Prepare abuild workspace and source tarball
PKG_DIR="${WORK_DIR}/aports/${PKG_NAME}"
REPODEST="${WORK_DIR}/packages"
mkdir -p "${PKG_DIR}" "${REPODEST}"

SRC_TAR="${PKG_DIR}/${PKG_NAME}-${VERSION}.tar.gz"
echo "[PACKAGE] Creating source tarball ${SRC_TAR}..."
# BusyBox/GNU tar compatible archive creation
(
    STAGE_SRC="${WORK_DIR}/${PKG_NAME}-${VERSION}"
    mkdir -p "${STAGE_SRC}"
    tar -cf - \
        --exclude='.git' \
        --exclude='build' \
        --exclude='build-*' \
        --exclude='dist' \
        --exclude='docs' \
        -C "${ROOT}" . | tar -xf - -C "${STAGE_SRC}"
    tar -czf "${SRC_TAR}" -C "${WORK_DIR}" "${PKG_NAME}-${VERSION}"
    rm -rf "${STAGE_SRC}"
)

SRC_SHA512="$(sha512sum "${SRC_TAR}" | awk '{print $1}')"

cat > "${PKG_DIR}/APKBUILD" <<EOF
# Maintainer: ${PKG_MAINTAINER}
pkgname=${PKG_NAME}
pkgver=${VERSION}
pkgrel=${PKGREL}
pkgdesc="${PKG_SUMMARY}"
url="${REPO_URL}"
arch="x86_64 aarch64"
license="${PKG_LICENSE}"
makedepends="cmake ninja gcc g++ musl-dev libxcrypt-dev linux-headers pkgconf"
source="${PKG_NAME}-\${pkgver}.tar.gz"
builddir="\${srcdir}/${PKG_NAME}-\${pkgver}"
options="!check"

build() {
    cmake -B build-apk -G Ninja \\
        -DCMAKE_BUILD_TYPE=Release \\
        -DCMAKE_INSTALL_PREFIX=/usr \\
        -DCMAKE_INSTALL_LIBDIR=lib \\
        -DSANDBOX_BUILD_TESTS=OFF \\
        -DSANDBOX_ENABLE_SANITIZERS=OFF
    cmake --build build-apk
    ./build-apk/${PKG_NAME} --version | grep -q "\${pkgver}"
    ./build-apk/${PKG_NAME} --help >/dev/null
}

package() {
    DESTDIR="\${pkgdir}" cmake --install build-apk
    install -Dm644 LICENSE   "\${pkgdir}/usr/share/licenses/\${pkgname}/LICENSE"
    install -Dm644 NOTICE    "\${pkgdir}/usr/share/licenses/\${pkgname}/NOTICE"
    install -Dm644 README.md "\${pkgdir}/usr/share/doc/\${pkgname}/README.md"
    install -Dm644 GUIDE.md  "\${pkgdir}/usr/share/doc/\${pkgname}/GUIDE.md"
}

sha512sums="
${SRC_SHA512}  ${PKG_NAME}-${VERSION}.tar.gz
"
EOF

# 3. Build APK with abuild (ephemeral signing key if none configured)
echo "[PACKAGE] Running abuild -r..."
if [ "$(id -u)" -eq 0 ]; then
    if ! id -u sbbuilder >/dev/null 2>&1; then
        adduser -D -G abuild sbbuilder
    fi
    chmod 0755 "${WORK_DIR}"
    chown -R sbbuilder:abuild "${WORK_DIR}/aports" "${REPODEST}"
    su -s /bin/sh sbbuilder -c "
        set -eu
        export REPODEST='${REPODEST}'
        if [ ! -d \"\$HOME/.abuild\" ] || ! ls \"\$HOME/.abuild\"/*.rsa >/dev/null 2>&1; then
            abuild-keygen -a -n
        fi
        cd '${PKG_DIR}'
        abuild -r
    "
else
    export REPODEST="${REPODEST}"
    if [ ! -d "${HOME}/.abuild" ] || ! ls "${HOME}/.abuild"/*.rsa >/dev/null 2>&1; then
        abuild-keygen -a -n
    fi
    (cd "${PKG_DIR}" && abuild -r)
fi

BUILT_APK="$(find "${REPODEST}" -type f -name "${PKG_NAME}-${VERSION}-r${PKGREL}.apk" | head -n 1)"
if [ -z "${BUILT_APK}" ] || [ ! -f "${BUILT_APK}" ]; then
    echo "[ERROR] Expected Alpine .apk package not found under ${REPODEST}" >&2
    exit 1
fi

mkdir -p "${OUT_DIR}"
PKG_FILE="${OUT_DIR}/${PKG_NAME}-${VERSION}-r${PKGREL}.${APK_ARCH}.apk"
cp -f "${BUILT_APK}" "${PKG_FILE}"

# 4. Strict Post-Package Verification
echo "[VERIFY] Inspecting Alpine .apk payload..."
APK_STREAM="${WORK_DIR}/apk_stream.bin"
gzip -dc "${PKG_FILE}" > "${APK_STREAM}"
grep -a -q "usr/bin/${PKG_NAME}" "${APK_STREAM}"
grep -a -q 'libsandbox_preload\.so' "${APK_STREAM}"
rm -f "${APK_STREAM}"
echo "    verified usr/bin/${PKG_NAME} and libsandbox_preload.so inside ${PKG_FILE}"

if [ "${VERIFY_INSTALL:-0}" = "1" ]; then
    echo "[VERIFY] Installing ${PKG_FILE} via apk add --allow-untrusted..."
    SUDO_CMD=""
    [ "$(id -u)" -ne 0 ] && SUDO_CMD="sudo"
    ${SUDO_CMD} apk add --allow-untrusted "${PKG_FILE}"
    sb_verify_binary "/usr/bin/${PKG_NAME}" "${VERSION}" "/usr"
fi

sb_write_sha256 "${PKG_FILE}"
