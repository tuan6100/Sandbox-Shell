#!/usr/bin/env bash

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh"

PKGREL="${PKGREL:-1}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sb-pkg-aur.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

sb_require_cmd cmake
sb_require_cmd makepkg
sb_require_cmd pacman
sb_require_cmd tar
sb_detect_compilers

ARCH="$(uname -m)"

echo " SandboxShell Arch / CachyOS (AUR) Packaging — v${VERSION}-${PKGREL} (${ARCH})"

# 1. Strict Unit Tests (can be skipped only in post-release AUR publish after upstream CI passed)
if [ "${AUR_SKIP_UNIT_TESTS:-0}" != "1" ]; then
    sb_run_unit_tests "${ROOT}" "${WORK_DIR}/build-test"
fi

# 2. Prepare AUR PKGBUILD workspace
PKG_DIR="${WORK_DIR}/aurpkg"
mkdir -p "${PKG_DIR}"

EXTRACT_DIR="${REPO_DIR_NAME}-\${pkgver}"
if [ "${AUR_PUBLISH:-0}" = "1" ]; then
    sb_require_cmd curl
    TAG_TARBALL_URL="${REPO_URL}/archive/refs/tags/v${VERSION}.tar.gz"
    SRC_TAR="${PKG_DIR}/${PKG_NAME}-${VERSION}.tar.gz"
    echo "[AUR] Fetching official release tag tarball ${TAG_TARBALL_URL}..."
    curl -fsSL "${TAG_TARBALL_URL}" -o "${SRC_TAR}"
    SRC_SHA256="$(sha256sum "${SRC_TAR}" | awk '{print $1}')"
    SOURCE_ENTRY="\"\${pkgname}-\${pkgver}.tar.gz::\${url}/archive/refs/tags/v\${pkgver}.tar.gz\""
else
    SRC_TAR="${PKG_DIR}/${PKG_NAME}-${VERSION}.tar.gz"
    echo "[PACKAGE] Creating local source tarball ${SRC_TAR}..."
    tar --exclude='.git' \
        --exclude='build' \
        --exclude='build-*' \
        --exclude='dist' \
        --exclude='docs' \
        --transform "s,^\.,${REPO_DIR_NAME}-${VERSION}," \
        -czf "${SRC_TAR}" -C "${ROOT}" .
    SRC_SHA256="$(sha256sum "${SRC_TAR}" | awk '{print $1}')"
    SOURCE_ENTRY="\"\${pkgname}-\${pkgver}.tar.gz\""
fi

cat > "${PKG_DIR}/PKGBUILD" <<EOF
# Maintainer: ${PKG_MAINTAINER}
pkgname=${PKG_NAME}
pkgver=${VERSION}
pkgrel=${PKGREL}
pkgdesc="${PKG_SUMMARY}"
arch=('x86_64' 'aarch64')
url="${REPO_URL}"
license=('${PKG_LICENSE}')
depends=('glibc' 'libxcrypt')
makedepends=('cmake' 'ninja' 'gcc' 'pkgconf')
optdepends=('shadow: OS password verification via unix_chkpwd')
source=(${SOURCE_ENTRY})
sha256sums=('${SRC_SHA256}')

build() {
    cd "\${srcdir}/${EXTRACT_DIR}"
    cmake -S . -B build-pkg -G Ninja \\
        -DCMAKE_BUILD_TYPE=Release \\
        -DCMAKE_INSTALL_PREFIX=/usr \\
        -DCMAKE_INSTALL_LIBDIR=lib \\
        -DSANDBOX_BUILD_TESTS=OFF \\
        -DSANDBOX_ENABLE_SANITIZERS=OFF
    cmake --build build-pkg
}

check() {
    cd "\${srcdir}/${EXTRACT_DIR}"
    ./build-pkg/${PKG_NAME} --version | grep -q "\${pkgver}"
    ./build-pkg/${PKG_NAME} --help >/dev/null
}

package() {
    cd "\${srcdir}/${EXTRACT_DIR}"
    DESTDIR="\${pkgdir}" cmake --install build-pkg
    install -Dm644 LICENSE   "\${pkgdir}/usr/share/licenses/\${pkgname}/LICENSE"
    install -Dm644 NOTICE    "\${pkgdir}/usr/share/licenses/\${pkgname}/NOTICE"
    install -Dm644 README.md "\${pkgdir}/usr/share/doc/\${pkgname}/README.md"
    install -Dm644 GUIDE.md  "\${pkgdir}/usr/share/doc/\${pkgname}/GUIDE.md"
}
EOF

# 3. Run makepkg & generate .SRCINFO (makepkg refuses root; use ephemeral non-root builder)
echo "[PACKAGE] Running makepkg and generating .SRCINFO..."
if [ "$(id -u)" -eq 0 ]; then
    if ! id -u sbbuilder >/dev/null 2>&1; then
        useradd -m -s /bin/bash sbbuilder
    fi
    chmod 0755 "${WORK_DIR}"
    chown -R sbbuilder:sbbuilder "${PKG_DIR}"
    su -s /bin/bash sbbuilder -c "cd '${PKG_DIR}' && makepkg -f --noconfirm && makepkg --printsrcinfo > .SRCINFO"
else
    (cd "${PKG_DIR}" && makepkg -f --noconfirm && makepkg --printsrcinfo > .SRCINFO)
fi

BUILT_PKG="$(find "${PKG_DIR}" -maxdepth 1 -type f -name "${PKG_NAME}-${VERSION}-${PKGREL}-*.pkg.tar.*" ! -name '*.sig' | head -n 1)"
if [ -z "${BUILT_PKG}" ] || [ ! -f "${BUILT_PKG}" ]; then
    echo "[ERROR] Expected Arch/CachyOS package not found in ${PKG_DIR}" >&2
    exit 1
fi

mkdir -p "${OUT_DIR}"
PKG_FILE="${OUT_DIR}/$(basename "${BUILT_PKG}")"
cp -f "${BUILT_PKG}" "${PKG_FILE}"
cp -f "${PKG_DIR}/PKGBUILD" "${OUT_DIR}/PKGBUILD"
cp -f "${PKG_DIR}/.SRCINFO" "${OUT_DIR}/.SRCINFO"

# 4. Strict Post-Package Verification
echo "[VERIFY] Inspecting package metadata, .SRCINFO, and payload..."
pacman -Qip "${PKG_FILE}"
CONTENTS="$(pacman -Qlp "${PKG_FILE}")"
echo "${CONTENTS}"
grep -q "usr/bin/${PKG_NAME}" <<< "${CONTENTS}"
grep -q 'libsandbox_preload\.so' <<< "${CONTENTS}"
grep -q "^pkgbase = ${PKG_NAME}" "${OUT_DIR}/.SRCINFO"
grep -q "pkgver = ${VERSION}" "${OUT_DIR}/.SRCINFO"

if [ "${VERIFY_INSTALL:-0}" = "1" ]; then
    echo "[VERIFY] Installing ${PKG_FILE} via pacman -U..."
    SUDO_CMD=""
    [ "$(id -u)" -ne 0 ] && SUDO_CMD="sudo"
    ${SUDO_CMD} pacman -U --noconfirm "${PKG_FILE}"
    sb_verify_binary "/usr/bin/${PKG_NAME}" "${VERSION}" "/usr"
fi

sb_write_sha256 "${PKG_FILE}"

# 5. Optional automated AUR publish (Arch Linux / CachyOS)
if [ "${AUR_PUBLISH:-0}" = "1" ]; then
    if [ -z "${AUR_SSH_PRIVATE_KEY:-}" ]; then
        echo "[AUR] AUR_SSH_PRIVATE_KEY is not set; skipping push to aur.archlinux.org."
        exit 0
    fi
    sb_require_cmd git
    sb_require_cmd ssh
    sb_require_cmd ssh-keyscan

    SSH_DIR="${WORK_DIR}/ssh"
    mkdir -p "${SSH_DIR}"
    chmod 0700 "${SSH_DIR}"
    printf '%s\n' "${AUR_SSH_PRIVATE_KEY}" > "${SSH_DIR}/aur_ed25519"
    chmod 0600 "${SSH_DIR}/aur_ed25519"
    ssh-keyscan -H aur.archlinux.org > "${SSH_DIR}/known_hosts" 2>/dev/null

    export GIT_SSH_COMMAND="ssh -i ${SSH_DIR}/aur_ed25519 -o UserKnownHostsFile=${SSH_DIR}/known_hosts -o IdentitiesOnly=yes"

    AUR_CLONE="${WORK_DIR}/aur-repo"
    echo "[AUR] Cloning ${AUR_REPO_SSH}..."
    git clone "${AUR_REPO_SSH}" "${AUR_CLONE}"
    cp -f "${OUT_DIR}/PKGBUILD" "${AUR_CLONE}/PKGBUILD"
    cp -f "${OUT_DIR}/.SRCINFO" "${AUR_CLONE}/.SRCINFO"

    (
        cd "${AUR_CLONE}"
        git config user.name "${AUR_GIT_NAME:-${PKG_MAINTAINER_NAME}}"
        git config user.email "${AUR_GIT_EMAIL:-${PKG_MAINTAINER_EMAIL}}"
        git add PKGBUILD .SRCINFO
        if git diff --cached --quiet; then
            echo "[AUR] No changes to publish for v${VERSION}-${PKGREL}."
        else
            git commit -m "Release ${PKG_NAME} v${VERSION}-${PKGREL}"
            git push origin HEAD:master
            echo "[AUR] Published ${PKG_NAME} v${VERSION}-${PKGREL} to AUR!"
        fi
    )
fi
