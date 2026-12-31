#!/bin/bash
set -eu

PREFIX="${PREFIX:-/usr/local}"

run_rm() {
    if [ -w "$(dirname "$1")" ]; then
        rm -f "$1"
    else
        sudo rm -f "$1"
    fi
}

run_rmdir() {
    if [ -d "$1" ]; then
        if [ -w "$(dirname "$1")" ]; then
            rmdir "$1" 2>/dev/null || true
        else
            sudo rmdir "$1" 2>/dev/null || true
        fi
    fi
}

REMOVED=0
for f in \
    "$PREFIX/bin/sandboxshell" \
    "$PREFIX/lib/sandboxshell/libsandbox_preload.so" \
    "$PREFIX/lib64/sandboxshell/libsandbox_preload.so"
do
    if [ -e "$f" ] || [ -L "$f" ]; then
        echo "==> Removing $f"
        run_rm "$f"
        REMOVED=1
    fi
done

run_rmdir "$PREFIX/lib/sandboxshell"
run_rmdir "$PREFIX/lib64/sandboxshell"

if [ "$REMOVED" -eq 0 ]; then
    echo "uninstall.sh: no SandboxShell files found under $PREFIX."
else
    echo "==> SandboxShell uninstalled cleanly from $PREFIX."
fi
