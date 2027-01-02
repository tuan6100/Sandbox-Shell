#!/usr/bin/env bash

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sb-pkg-nix.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

sb_require_cmd nix
sb_require_cmd tar

if [ ! -f "${ROOT}/flake.nix" ]; then
    echo "[ERROR] Missing ${ROOT}/flake.nix" >&2
    exit 1
fi

ARCH="$(uname -m)"
NIX_FLAGS=(--extra-experimental-features "nix-command flakes")

echo " SandboxShell Nix xPackaging — v${VERSION} (${ARCH})"

# 1. Strict Flake Evaluation & Check (builds derivation + runs checkPhase CTest)
echo "[TEST] Running nix flake check..."
nix "${NIX_FLAGS[@]}" flake check "${ROOT}" --print-build-logs

# 2. Build Default Package into isolated result symlink
RESULT_LINK="${WORK_DIR}/result"
echo "[BUILD] Running nix build .#${PKG_NAME}..."
nix "${NIX_FLAGS[@]}" build "${ROOT}#${PKG_NAME}" --out-link "${RESULT_LINK}" --print-build-logs

# 3. Strict Verification of Nix Store Output
echo "[VERIFY] Verifying Nix store output at $(readlink -f "${RESULT_LINK}")..."
sb_verify_binary "${RESULT_LINK}/bin/${PKG_NAME}" "${VERSION}" "${RESULT_LINK}"

if [ ! -f "${RESULT_LINK}/share/licenses/${PKG_NAME}/LICENSE" ] || \
   [ ! -f "${RESULT_LINK}/share/licenses/${PKG_NAME}/NOTICE" ]; then
    echo "[ERROR] Missing LICENSE or NOTICE in Nix store output" >&2
    exit 1
fi

if [ "${VERIFY_INSTALL:-0}" = "1" ]; then
    echo "[VERIFY] Running nix run .#${PKG_NAME} -- --version..."
    RUN_OUT="$(nix "${NIX_FLAGS[@]}" run "${ROOT}#${PKG_NAME}" -- --version)"
    echo "    nix run ${RUN_OUT}"
    if [[ "${RUN_OUT}" != *"${VERSION}"* ]]; then
        echo "[ERROR] nix run version mismatch: expected '${VERSION}', got '${RUN_OUT}'" >&2
        exit 1
    fi
fi

# 4. Export reproducible Nix binary tarball artifact for GitHub Releases
mkdir -p "${OUT_DIR}"
PKG_FILE="${OUT_DIR}/${PKG_NAME}-${VERSION}-nix-${ARCH}-linux.tar.gz"
echo "[PACKAGE] Packing Nix store output to ${PKG_FILE}..."
tar -chzf "${PKG_FILE}" -C "${RESULT_LINK}" .

sb_write_sha256 "${PKG_FILE}"
