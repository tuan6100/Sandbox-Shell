<div align="center">

<img src="assets/icon.svg" alt="SandboxShell Icon" width="128" height="128" />

# SandboxShell

**Simple Sandbox Environment Creator Directly Within the Terminal**

[![Version](https://img.shields.io/badge/version-0.0.1-blue.svg)](https://github.com/tuan6100/Sandbox-Shell/releases)
[![Build](https://github.com/tuan6100/Sandbox-Shell/actions/workflows/ci-and-sync-web.yml/badge.svg)](https://github.com/tuan6100/Sandbox-Shell/actions/workflows/ci-and-sync-web.yml)
[![OS](https://img.shields.io/badge/OS-Linux)](#inspection-status)
[![Explore Now](https://img.shields.io/badge/Explore_Now-Try_in_Browser-2ea44f?logo=linux&logoColor=white)](https://unkernel-sandboxshell.vercel.app/)

[Explore now in your browser →](https://unkernel-sandboxshell.vercel.app/)

</div>

> **Special Thanks:** This project was inspired by a project of [Secona](https://github.com/secona/kerang), and powered in the browser by [unkernel](https://github.com/pithings/unkernel). Many thanks to both projects and their authors!

SandboxShell is a Linux command-line tool for safely testing software installations, package upgrades, scripts, or configuration changes by isolating the filesystem and tracking modifications per file — including graphical (GUI) applications. It reuses the tools and libraries already installed on your host and lets you selectively commit changes you want to keep or discard everything cleanly.

<p align="center">
  <img src="assets/demo.gif" alt="SandboxShell Demo" />
</p>

> [!CAUTION]
> This application is currently under active development. The author is not responsible for any data loss on your filesystem. Exercise caution before executing commands with unknown effects, and always review staged changes carefully before committing them to your real system.

---

## How It Works

- **Unprivileged Namespaces + OverlayFS:** Starts an isolated Linux user/mount namespace and mounts a temporary writable `upperdir` over your real filesystem (`lowerdir`), keeping every new, modified, or deleted file staged in memory/temp storage instead of touching the host.
- **Virtual Privilege Layer (`seccomp_unotify` / `LD_PRELOAD`):** Intercepts root-only package-manager operations (`chown`, `chmod`, `mknod`, RPM/dpkg scriptlets) inside the sandbox so `sudo apt`, `sudo dnf`, `pacman`, and `zypper` work without modifying host system files.
- **Transactional Staging & Atomic Commit:** Tracks every staged file (`NEW`, `MODIFY`, `DELETE`, `CONFLICT`) with disk-size deltas, supports savepoints and command history rewind, verifies your OS password before writing, and rolls back the entire commit batch if any write fails or a concurrent host edit is detected.
- **Flexible Isolation & Strict Mode:** Supports `read-committed` (default), `repeatable-read` (frozen workspace snapshot), `serializable` (single-session lock), and `--strict` mode (cuts off network via `CLONE_NEWNET`, isolates PID/IPC namespaces, masks common credential paths such as `~/.ssh` and `/etc/shadow`, drops all capabilities, and enforces a seccomp-bpf policy).

### Comparison with Windows Sandbox

| Aspect | SandboxShell (Linux) | Windows Sandbox (Windows Pro/Enterprise) |
| --- | --- | --- |
| **Startup & overhead** | **Instant, lightweight** — runs directly on the host Linux kernel via namespaces + OverlayFS with no VM boot or separate OS image. | **Heavier** — boots a full Hyper-V micro-VM (~10–20 s startup, dedicated RAM allocation). |
| **Host tools & files** | **Immediately available** — sees your installed packages, compilers, and workspace files without copying them in. | **Clean-slate OS** — starts from a fresh Windows image every time (better for testing clean-install dependencies, but nothing pre-installed). |
| **Keeping changes** | **Transactional** — inspect diffs, create savepoints, roll back selectively, or atomically commit chosen files back to the host. | **Ephemeral only** — all changes are discarded when the sandbox closes (must manually copy files out). |
| **Security boundary** | **Shared host kernel** — relies on Linux namespaces, capability drop, and seccomp-bpf (`--strict`). Does **not** protect against Linux kernel zero-days like a VM. | **Hardware-virtualized VM** — runs a separate Windows kernel inside Hyper-V, offering a stronger boundary against kernel exploits and malware. |
| **GUI isolation** | **Shared display server** — GUI apps work seamlessly, but in default mode share your host X11/Wayland session. | **Isolated desktop** — provides a completely separate virtual desktop and display session. |

For detailed usage, Ubuntu AppArmor setup, diff inspection, conflict editing, isolation levels, and the full command reference, see the **[User Guide (`GUIDE.md`)](GUIDE.md)**.

---

## Quick Start

You can try SandboxShell directly in [your browser](https://unkernel-sandboxshell.vercel.app), or install it locally on your Linux machine / WSL2.

### Install with One Command

```bash
curl -fsSL https://raw.githubusercontent.com/tuan6100/Sandbox-Shell/main/scripts/install.sh | sh
```

Alternatively, you can download a pre-built package from [GitHub Releases](https://github.com/tuan6100/Sandbox-Shell/releases).

### Packaging Status

<p align="center">
  <a href="https://repology.org/project/sandboxshell/versions">
    <img src="https://repology.org/badge/vertical-allrepos/sandboxshell.svg" alt="Packaging status" />
  </a>
</p>

### First Session Walkthrough

> **Ubuntu 24.04+ users:** On the first launch, SandboxShell automatically detects Ubuntu's AppArmor user-namespace restriction and prompts to install a scoped AppArmor profile (and enable unprivileged `ping` if needed) via `sudo`, then restarts straight into the sandbox — simply answer **`y`** once. See [For Ubuntu Users](GUIDE.md#for-ubuntu-users) in `GUIDE.md` for manual setup options.

```bash
sandboxshell
# Inside the sandbox, switch to your familiar shell, create two files, roll back one, and commit the other in the same session:

# 1. Switch to your default shell inside the sandbox (recommended):
su $USER

# 2. Create two test files safely inside the sandbox:
echo "Goodbye 2026" > outgoing.txt
echo "Hello 2027" > incoming.txt
ls -l

# 3. Return to the SandboxShell prompt:
exit

# 4. Review staged changes, discard outgoing.txt, and commit only incoming.txt:
sbx status
sbx rollback --name outgoing.txt
sbx commit --name incoming.txt   # prompts for your OS password if set

# 5. Exit and verify on your real system:
exit
ls -l incoming.txt outgoing.txt  # only incoming.txt exists on host
cat incoming.txt                 # Hello 2027
```

### Uninstall

```bash
curl -fsSL https://raw.githubusercontent.com/tuan6100/Sandbox-Shell/main/scripts/uninstall.sh | sh
```

Or, if you installed from a local build directory:

```bash
sudo cmake --build build-release --target uninstall
```

---

## Build and Test

### Prerequisites

- A compiler supporting **C23** (GCC 14+ or Clang 18+). **C++23** is additionally required when building the unit test suite (`-DSANDBOX_BUILD_TESTS=ON`, the default).
- **CMake 3.20+**
- **Optional:**
  - [Valgrind](https://valgrind.org/) for memory-leak and memory-safety checks during E2E tests.
  - Python 3 for running `scripts/test/e2e.py`.
  - [Doxygen](https://www.doxygen.nl/) for generating HTML API documentation.
  - [Gcovr](https://gcovr.com/en/stable/) for generating code coverage reports.

### Ubuntu 24.04+ AppArmor Note

Ubuntu 24.04+ restricts unprivileged user namespaces by default. Before running SandboxShell or the test suite on Ubuntu, temporarily allow them for testing — and remember to re-enable the restriction afterward (see [GUIDE.md](GUIDE.md#for-ubuntu-users) for a permanent scoped AppArmor profile):

```bash
# Temporarily allow unprivileged user namespaces before testing:
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0

# Re-enable Ubuntu's default AppArmor restriction after testing:
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=1
```

### Debug Build & Unit Tests

Debug builds automatically enable AddressSanitizer and UndefinedBehaviorSanitizer (`-DSANDBOX_ENABLE_SANITIZERS=AUTO`):

```bash
mkdir build-debug
cmake -S . -B build-debug -DCMAKE_BUILD_TYPE=Debug
cmake --build build-debug -j
ctest --test-dir build-debug --output-on-failure

# End-to-End test (pass --password to also run authenticated commit tests):
python3 scripts/test/e2e.py --bin ./build-debug/sandboxshell --password "<your-password>"
```

### Release Build

```bash
mkdir build-release
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release -DSANDBOX_BUILD_TESTS=OFF
cmake --build build-release -j --target sandboxshell

# Install the executable on your system:
sudo cmake --install build-release
```

### Code Coverage

Uses `gcov` (bundled with GCC) or optionally `gcovr` (`pip install gcovr` / `apt install gcovr`) to summarize reports:

```bash
mkdir build-cov
cmake -S . -B build-cov -DCMAKE_BUILD_TYPE=Debug -DSANDBOX_ENABLE_COVERAGE=ON
cmake --build build-cov -j
ctest --test-dir build-cov --output-on-failure
gcovr -r . --filter 'src/' build-cov
```

> **Note on `container.c` (and `unotify.c`) coverage numbers:** `gcov`/`gcovr` reports lower coverage for `src/sandbox/container.c` even though its tests execute those paths. Most container isolation logic runs inside forked child processes that enter an OverlayFS mount namespace and terminate via `_exit()` or `exec*()` — which skips GCC's `atexit` `.gcda` flush (and any writes made after entering the sandbox are intentionally trapped inside the temporary overlay instead of the host build directory). Production code is kept free of coverage-only hooks; these paths are verified directly by `test_container`, `test_unotify`, and `scripts/test/e2e.py`.

### End-to-End Test Suite

> **Memory tip (browser / low-RAM VMs):** T15 installs `rustup` + `rustc`/`cargo` inside the sandbox overlay on `/tmp`. Before running the full E2E suite in a browser VM (such as `unkernel`), increase VM memory to **at least 3072 MiB** (**Settings → Memory** or `?mem=3072`) to prevent `No space left on device` during Rust linking.

```bash
# Run with ASan/UBSan or Release binary (pass --password to include authenticated commit tests):
python3 scripts/test/e2e.py --bin ./build/sandboxshell --password "<your-password>"

# With Valgrind memory-safety checks:
python3 scripts/test/e2e.py --valgrind-bin ./build-release/sandboxshell --memcheck valgrind --password "<your-password>"
```

### API Documentation

```bash
doxygen Doxyfile
# Or generate a standalone single-file HTML doc:
python3 scripts/docs/build_single_html.py
```

---

## Inspection Status

| No. | Distro | Hardware / Environment | Status |
| :---: | :--- | :--- | :--- |
| 1 | **Fedora 45** | WSL2 on Windows (x86_64) | Passed|
| 2 | **Ubuntu 26.04.1 LTS** (Linux 7.0) | VPS (x86_64) | Passed|
| 3 | **Ubuntu 24.04 LTS** | AWS EC2 (`t3.small` / `t3.medium`, x86_64) | [View log](https://t-s3-sandboxshell.s3.us-east-1.amazonaws.com/ec2/log/ec2_ubuntu2604_lts.log) |
| 4 | **Amazon Linux 2023** | AWS EC2 (`t3.small` / `t3.medium`, x86_64) | [View log](https://t-s3-sandboxshell.s3.us-east-1.amazonaws.com/ec2/log/ec2_amazonlinux2023.log) |
| 5 | **Fedora 44** | AWS EC2 (`t3.small` / `t3.medium`, x86_64) | [View log](https://t-s3-sandboxshell.s3.us-east-1.amazonaws.com/ec2/log/ec2_fedora44_eln_selinux.log) |
| 6 | **openSUSE** | AWS EC2 (`t3.small` / `t3.medium`, x86_64) | [View log](https://t-s3-sandboxshell.s3.us-east-1.amazonaws.com/ec2/log/ec2_sles161_opensuse.log) |
| 7 | **NixOS** | AWS EC2 (`t3.small` / `t3.medium`, x86_64) | [View log](https://t-s3-sandboxshell.s3.us-east-1.amazonaws.com/ec2/log/ec2_nixos2605.log) |
| 8 | **Debian 13 (trixie)** | [unkernel.dev](https://unkernel.dev) (aarch64) | Passed |
| 9 | **Alpine Linux** | [unkernel.dev](https://unkernel.dev) (aarch64) | Passed |
|  10 | **Arch Linux** | [unkernel.swarooppatil.com](https://unkernel.swarooppatil.com) | Passed |

---

## License & Acknowledgments

SandboxShell is licensed under the **Apache License, Version 2.0** — see [LICENSE](./LICENSE) and [NOTICE](./NOTICE) for copyright and third-party attributions.
