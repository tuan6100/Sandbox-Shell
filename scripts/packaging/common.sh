#!/usr/bin/env bash

set -euo pipefail

sb_on_error() {
    local exit_code=$?
    local line_no="${BASH_LINENO[0]:-unknown}"
    local src_file="${BASH_SOURCE[1]:-$0}"
    local cmd="${BASH_COMMAND:-unknown}"
    echo "[ERROR] ${src_file}:${line_no}: command '${cmd}' failed with exit code ${exit_code}" >&2
    exit "${exit_code}"
}
trap sb_on_error ERR

sb_repo_root() {
    local script_dir
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    (cd "${script_dir}/../.." && pwd)
}

sb_read_version() {
    local root="$1"
    local ver
    ver="$(sed -nE 's/^[[:space:]]*VERSION[[:space:]]+([0-9]+\.[0-9]+\.[0-9]+).*/\1/p' "${root}/CMakeLists.txt" | head -n 1)"
    if [ -z "${ver}" ]; then
        echo "[ERROR] Failed to extract project VERSION from ${root}/CMakeLists.txt" >&2
        return 1
    fi
    printf '%s\n' "${ver}"
}

ROOT="$(sb_repo_root)"
PKG_NAME="${PKG_NAME:-sandboxshell}"
VERSION="${VERSION:-$(sb_read_version "${ROOT}")}"
OUT_DIR="${OUT_DIR:-${ROOT}/dist}"
REPO_URL="${REPO_URL:-https://github.com/tuan6100/Sandbox-Shell}"
REPO_DIR_NAME="${REPO_DIR_NAME:-Sandbox-Shell}"
PKG_LICENSE="${PKG_LICENSE:-Apache-2.0}"
PKG_MAINTAINER_NAME="${PKG_MAINTAINER_NAME:-Tuan Anh Ho}"
PKG_MAINTAINER_EMAIL="${PKG_MAINTAINER_EMAIL:-tuan6100@users.noreply.github.com}"
PKG_MAINTAINER="${PKG_MAINTAINER:-${PKG_MAINTAINER_NAME} <${PKG_MAINTAINER_EMAIL}>}"
PKG_SUMMARY="${PKG_SUMMARY:-Simple sandbox environment creator directly within the terminal}"
PKG_DESCRIPTION="${PKG_DESCRIPTION:-SandboxShell is a Linux command-line tool for safely testing software
installations, package upgrades, scripts, or configuration changes using
unprivileged user/mount namespaces, OverlayFS, and transactional commit/rollback.}"
AUR_REPO_SSH="${AUR_REPO_SSH:-ssh://aur@aur.archlinux.org/${PKG_NAME}.git}"

sb_require_cmd() {
    local cmd="$1"
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "[ERROR] Required command '${cmd}' not found in PATH." >&2
        return 1
    fi
}

sb_detect_compilers() {
    if [ -z "${CC:-}" ]; then
        if command -v gcc-14 >/dev/null 2>&1; then
            export CC=gcc-14
        elif command -v gcc >/dev/null 2>&1; then
            export CC=gcc
        elif command -v clang >/dev/null 2>&1; then
            export CC=clang
        else
            echo "[ERROR] No C23 compiler (gcc 14+ or clang 18+) found." >&2
            return 1
        fi
    fi
    if [ -z "${CXX:-}" ]; then
        if command -v g++-14 >/dev/null 2>&1; then
            export CXX=g++-14
        elif command -v g++ >/dev/null 2>&1; then
            export CXX=g++
        elif command -v clang++ >/dev/null 2>&1; then
            export CXX=clang++
        else
            echo "[ERROR] No C++23 compiler (g++ 14+ or clang++ 18+) found." >&2
            return 1
        fi
    fi
    echo "Using compilers: CC=${CC}, CXX=${CXX}"
}

sb_jobs() {
    nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2
}

sb_generator_args() {
    if command -v ninja >/dev/null 2>&1; then
        printf '%s\n' "-G" "Ninja"
    fi
}

sb_userns_available() {
    if command -v unshare >/dev/null 2>&1 && unshare -Ur true >/dev/null 2>&1; then
        return 0
    fi
    return 1
}

sb_run_unit_tests() {
    local root="$1"
    local build_dir="$2"
    local jobs
    jobs="$(sb_jobs)"
    local gen_args=()
    while IFS= read -r line; do
        [ -n "${line}" ] && gen_args+=("${line}")
    done < <(sb_generator_args)

    echo "[TEST] Configuring CMake test build in ${build_dir}..."
    cmake -S "${root}" -B "${build_dir}" "${gen_args[@]}" \
        -DCMAKE_BUILD_TYPE=Release \
        -DSANDBOX_BUILD_TESTS=ON \
        -DSANDBOX_ENABLE_SANITIZERS=OFF

    echo "[TEST] Compiling targets and GoogleTest suite..."
    cmake --build "${build_dir}" -j"${jobs}"

    echo "[TEST] Running CTest..."
    if [ "${SKIP_USERNS_TESTS:-0}" = "1" ]; then
        echo "    (SKIP_USERNS_TESTS=1: excluding Container_/unotify_ userns tests)"
        ctest --test-dir "${build_dir}" --output-on-failure -E '^(Container_|unotify_)'
    elif sb_userns_available; then
        ctest --test-dir "${build_dir}" --output-on-failure
    elif [ "${REQUIRE_ALL_TESTS:-0}" = "1" ]; then
        echo "[ERROR] Unprivileged user namespaces are unavailable and REQUIRE_ALL_TESTS=1." >&2
        return 1
    else
        echo "    (Warning: unprivileged userns blocked in container; running non-userns unit tests)"
        ctest --test-dir "${build_dir}" --output-on-failure -E '^(Container_|unotify_)'
    fi
}

sb_build_release_and_stage() {
    local root="$1"
    local build_dir="$2"
    local stage_dir="$3"
    local prefix="${4:-/usr}"
    local libdir="${5:-}"
    local jobs
    jobs="$(sb_jobs)"
    local gen_args=()
    while IFS= read -r line; do
        [ -n "${line}" ] && gen_args+=("${line}")
    done < <(sb_generator_args)

    local extra_args=()
    if [ -n "${libdir}" ]; then
        extra_args+=("-DCMAKE_INSTALL_LIBDIR=${libdir}")
    fi

    echo "[BUILD] Configuring Release build (prefix=${prefix})..."
    cmake -S "${root}" -B "${build_dir}" "${gen_args[@]}" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="${prefix}" \
        -DSANDBOX_BUILD_TESTS=OFF \
        -DSANDBOX_ENABLE_SANITIZERS=OFF \
        "${extra_args[@]}"

    echo "[BUILD] Compiling Release binary & libsandbox_preload.so..."
    cmake --build "${build_dir}" -j"${jobs}"

    echo "[STAGE] Installing into ${stage_dir}..."
    rm -rf "${stage_dir}"
    DESTDIR="${stage_dir}" cmake --install "${build_dir}"
}

sb_verify_binary() {
    local bin_path="$1"
    local expected_ver="$2"
    local root_prefix="$3"

    if [ ! -x "${bin_path}" ]; then
        echo "[ERROR] Executable missing or not executable: ${bin_path}" >&2
        return 1
    fi

    local ver_out
    ver_out="$("${bin_path}" --version)"
    echo "    --version: ${ver_out}"
    if [[ "${ver_out}" != *"${expected_ver}"* ]]; then
        echo "[ERROR] Version mismatch: expected '${expected_ver}', got '${ver_out}'" >&2
        return 1
    fi

    "${bin_path}" --help >/dev/null

    local found_preload=""
    for cand in \
        "${root_prefix}/lib/${PKG_NAME}/libsandbox_preload.so" \
        "${root_prefix}/lib64/${PKG_NAME}/libsandbox_preload.so" \
        "${root_prefix}/lib/$(uname -m)-linux-gnu/${PKG_NAME}/libsandbox_preload.so" \
        "${root_prefix}/lib/x86_64-linux-gnu/${PKG_NAME}/libsandbox_preload.so" \
        "${root_prefix}/lib/aarch64-linux-gnu/${PKG_NAME}/libsandbox_preload.so"; do
        if [ -f "${cand}" ]; then
            found_preload="${cand}"
            break
        fi
    done

    if [ -z "${found_preload}" ]; then
        echo "[ERROR] Companion preload library libsandbox_preload.so not found under ${root_prefix}" >&2
        return 1
    fi
    echo "    preload;   ${found_preload}"
}

sb_write_sha256() {
    local artifact="$1"
    local dir base
    dir="$(dirname "${artifact}")"
    base="$(basename "${artifact}")"
    (cd "${dir}" && sha256sum "${base}" > "${base}.sha256")
    echo "[RELEASE] Artifact ready: ${artifact}"
    cat "${artifact}.sha256"
}
