#!/usr/bin/env bash

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sb-pkg-apt.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

sb_require_cmd cmake
sb_require_cmd dpkg-deb
sb_require_cmd dpkg
sb_detect_compilers

DEB_ARCH="$(dpkg --print-architecture)"
PKG_FILE="${OUT_DIR}/${PKG_NAME}_${VERSION}_${DEB_ARCH}.deb"

echo " SandboxShell APT (.deb) Packaging — v${VERSION} (${DEB_ARCH})"

# 1. Strict Unit Tests
sb_run_unit_tests "${ROOT}" "${WORK_DIR}/build-test"

# 2. Clean Release Build & Staging
STAGE="${WORK_DIR}/stage"
sb_build_release_and_stage "${ROOT}" "${WORK_DIR}/build-release" "${STAGE}" "/usr"
sb_verify_binary "${STAGE}/usr/bin/${PKG_NAME}" "${VERSION}" "${STAGE}/usr"

# Strip release artifacts if strip is available
if command -v strip >/dev/null 2>&1; then
    strip --strip-unneeded "${STAGE}/usr/bin/${PKG_NAME}" || true
    find "${STAGE}/usr" -name 'libsandbox_preload.so' -exec strip --strip-unneeded {} + || true
fi

# 3. Install documentation & license files
DOC_DIR="${STAGE}/usr/share/doc/${PKG_NAME}"
install -Dm644 "${ROOT}/LICENSE"   "${DOC_DIR}/copyright"
install -Dm644 "${ROOT}/NOTICE"    "${DOC_DIR}/NOTICE"
install -Dm644 "${ROOT}/README.md" "${DOC_DIR}/README.md"
install -Dm644 "${ROOT}/GUIDE.md"  "${DOC_DIR}/GUIDE.md"

# 4. Generate DEBIAN/control and md5sums
INSTALLED_SIZE="$(du -sk "${STAGE}/usr" | awk '{print $1}')"
DEB_DESC_BODY="$(printf '%s\n' "${PKG_DESCRIPTION}" | sed 's/^/ /')"
mkdir -p "${STAGE}/DEBIAN"
cat > "${STAGE}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_SIZE}
Depends: libc6, libcrypt1 | libcrypt1t64
Recommends: passwd
Maintainer: ${PKG_MAINTAINER}
Homepage: ${REPO_URL}
Description: ${PKG_SUMMARY}
${DEB_DESC_BODY}
EOF

(cd "${STAGE}" && find usr -type f -print0 | sort -z | xargs -0 md5sum > DEBIAN/md5sums)
chmod 0755 "${STAGE}/DEBIAN"
chmod 0644 "${STAGE}/DEBIAN/control" "${STAGE}/DEBIAN/md5sums"

# 5. Build .deb
mkdir -p "${OUT_DIR}"
echo "[PACKAGE] Building ${PKG_FILE}..."
dpkg-deb --root-owner-group --build "${STAGE}" "${PKG_FILE}"

# 6. Strict Post-Package Verification
echo "[VERIFY] Inspecting .deb metadata and payload..."
dpkg-deb --info "${PKG_FILE}"
CONTENTS="$(dpkg-deb --contents "${PKG_FILE}")"
echo "${CONTENTS}"
grep -q "usr/bin/${PKG_NAME}" <<< "${CONTENTS}"
grep -q 'libsandbox_preload\.so' <<< "${CONTENTS}"

if [ "${VERIFY_INSTALL:-0}" = "1" ]; then
    echo "[VERIFY] Installing ${PKG_FILE} via apt-get..."
    SUDO_CMD=""
    [ "$(id -u)" -ne 0 ] && SUDO_CMD="sudo"
    ${SUDO_CMD} apt-get install -y --no-install-recommends "${PKG_FILE}"
    sb_verify_binary "/usr/bin/${PKG_NAME}" "${VERSION}" "/usr"
fi

sb_write_sha256 "${PKG_FILE}"
