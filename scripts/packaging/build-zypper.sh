#!/usr/bin/env bash

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh"

RELEASE="${RELEASE:-1}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sb-pkg-zypper.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

sb_require_cmd cmake
sb_require_cmd rpmbuild
sb_require_cmd rpm
sb_require_cmd tar
sb_detect_compilers

RPM_ARCH="$(rpm --eval '%{_arch}')"
echo " SandboxShell Zypper/openSUSE (.rpm) Packaging — v${VERSION}-${RELEASE} (${RPM_ARCH})"

# 1. Strict Unit Tests
sb_run_unit_tests "${ROOT}" "${WORK_DIR}/build-test"

# 2. Prepare rpmbuild tree and source tarball
TOPDIR="${WORK_DIR}/rpmbuild"
mkdir -p "${TOPDIR}"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}

SRC_TAR="${TOPDIR}/SOURCES/${PKG_NAME}-${VERSION}.tar.gz"
echo "[PACKAGE] Creating source tarball ${SRC_TAR}..."
tar --exclude='.git' \
    --exclude='build' \
    --exclude='build-*' \
    --exclude='dist' \
    --exclude='docs' \
    --transform "s,^\.,${PKG_NAME}-${VERSION}," \
    -czf "${SRC_TAR}" -C "${ROOT}" .

SPEC_FILE="${TOPDIR}/SPECS/${PKG_NAME}.spec"
cat > "${SPEC_FILE}" <<EOF
Name:           ${PKG_NAME}
Version:        ${VERSION}
Release:        ${RELEASE}.opensuse
Summary:        ${PKG_SUMMARY}
License:        ${PKG_LICENSE}
Group:          System/Console
URL:            ${REPO_URL}
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cmake >= 3.20
BuildRequires:  gcc >= 14
BuildRequires:  libxcrypt-devel
BuildRequires:  pkg-config
Recommends:     shadow

%description
${PKG_DESCRIPTION}

%prep
%setup -q -n %{name}-%{version}

%build
CC="${CC}" cmake -S . -B build-rpm \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=%{_prefix} \
    -DCMAKE_INSTALL_LIBDIR=%{_lib} \
    -DSANDBOX_BUILD_TESTS=OFF \
    -DSANDBOX_ENABLE_SANITIZERS=OFF
cmake --build build-rpm -j$(nproc 2>/dev/null || echo 2)

%check
./build-rpm/${PKG_NAME} --version | grep -q "%{version}"
./build-rpm/${PKG_NAME} --help >/dev/null

%install
DESTDIR=%{buildroot} cmake --install build-rpm

%files
%license LICENSE NOTICE
%doc README.md GUIDE.md
%attr(0755,root,root) %{_bindir}/${PKG_NAME}
%dir %{_libdir}/${PKG_NAME}
%{_libdir}/${PKG_NAME}/libsandbox_preload.so
EOF

# 3. Build openSUSE RPM
echo "[PACKAGE] Running rpmbuild -bb (openSUSE)..."
rpmbuild --define "_topdir ${TOPDIR}" \
         --define "debug_package %{nil}" \
         -bb "${SPEC_FILE}"

BUILT_RPM="$(find "${TOPDIR}/RPMS" -maxdepth 2 -type f -name "${PKG_NAME}-${VERSION}-*.rpm" | head -n 1)"
if [ -z "${BUILT_RPM}" ] || [ ! -f "${BUILT_RPM}" ]; then
    echo "[ERROR] Expected openSUSE RPM package not found under ${TOPDIR}/RPMS" >&2
    exit 1
fi

mkdir -p "${OUT_DIR}"
PKG_FILE="${OUT_DIR}/$(basename "${BUILT_RPM}")"
cp -f "${BUILT_RPM}" "${PKG_FILE}"

# 4. Strict Post-Package Verification
echo "[VERIFY] Inspecting openSUSE RPM metadata and payload..."
rpm -qpi "${PKG_FILE}"
CONTENTS="$(rpm -qpl "${PKG_FILE}")"
echo "${CONTENTS}"
grep -q "/usr/bin/${PKG_NAME}" <<< "${CONTENTS}"
grep -q 'libsandbox_preload\.so' <<< "${CONTENTS}"

if [ "${VERIFY_INSTALL:-0}" = "1" ]; then
    echo "[VERIFY] Installing ${PKG_FILE} via zypper..."
    SUDO_CMD=""
    [ "$(id -u)" -ne 0 ] && SUDO_CMD="sudo"
    ${SUDO_CMD} zypper --non-interactive install --allow-unsigned-rpm "${PKG_FILE}"
    sb_verify_binary "/usr/bin/${PKG_NAME}" "${VERSION}" "/usr"
fi

sb_write_sha256 "${PKG_FILE}"
