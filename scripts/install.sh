#!/bin/bash
set -eu

REPO_URL="${SANDBOXSHELL_REPO_URL:-https://github.com/tuan6100/Sandbox-Shell.git}"
PREFIX="${PREFIX:-/usr/local}"

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "install.sh: required tool '$1' not found in PATH." >&2
        exit 1
    fi
}

need_cmd cmake
if ! command -v cc >/dev/null 2>&1 && ! command -v gcc >/dev/null 2>&1 && ! command -v clang >/dev/null 2>&1; then
    echo "install.sh: a C23 compiler (gcc 14+ or clang 18+) is required." >&2
    exit 1
fi

SRC_DIR=""
TMP_DIR=""
cleanup() {
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}
trap cleanup EXIT

if [ -f "./CMakeLists.txt" ] && [ -f "./src/main.c" ]; then
    SRC_DIR="$(pwd)"
else
    need_cmd git
    TMP_DIR="$(mktemp -d)"
    SRC_DIR="$TMP_DIR/Sandbox-Shell"
    echo "==> Cloning SandboxShell from $REPO_URL ..."
    git clone --depth 1 "$REPO_URL" "$SRC_DIR"
fi

BUILD_DIR="${TMP_DIR:-$SRC_DIR/build-release}/build"
if [ -z "$TMP_DIR" ]; then
    BUILD_DIR="$SRC_DIR/build-release"
fi

JOBS="$(nproc 2>/dev/null || echo 2)"
echo "==> Building SandboxShell (Release, no tests) ..."
cmake -S "$SRC_DIR" -B "$BUILD_DIR" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$PREFIX" \
    -DSANDBOX_BUILD_TESTS=OFF \
    -DSANDBOX_ENABLE_SANITIZERS=OFF
cmake --build "$BUILD_DIR" -j"$JOBS"

echo "==> Installing to $PREFIX ..."
if [ -w "$PREFIX" ] && [ -w "$PREFIX/bin" ] 2>/dev/null; then
    cmake --install "$BUILD_DIR"
else
    sudo cmake --install "$BUILD_DIR"
fi

echo "==> Installed:"
echo "    - $PREFIX/bin/sandboxshell"
for libdir in "$PREFIX/lib/sandboxshell" "$PREFIX/lib64/sandboxshell"; do
    if [ -f "$libdir/libsandbox_preload.so" ]; then
        echo "    - $libdir/libsandbox_preload.so"
    fi
done
echo "==> Done! Run 'sandboxshell --help' to get started."
