from abc import ABC, abstractmethod
import argparse
import base64
import glob
import hashlib
import json
import os
import pty
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Optional

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


class TermColor:
    def __init__(self, mode: str = "auto"):
        if mode == "always":
            self.enabled = True
        elif mode == "never":
            self.enabled = False
        else:
            self.enabled = sys.stdout.isatty() and not os.environ.get("NO_COLOR")

    def wrap(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def green(self, text: str) -> str:
        return self.wrap("32;1", text)

    def red(self, text: str) -> str:
        return self.wrap("31;1", text)

    def yellow(self, text: str) -> str:
        return self.wrap("33;1", text)

    def dim(self, text: str) -> str:
        return self.wrap("2", text)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class PassCache:
    """Persists passed E2E test names keyed by binary + script + mode fingerprint."""

    def __init__(self, path: str, fingerprint: str, enabled: bool = False):
        self.path = path
        self.fingerprint = fingerprint
        self.enabled = enabled
        self.passed: dict = {}
        self._load()

    def _load(self):
        if not self.path or not os.path.isfile(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and data.get("fingerprint") == self.fingerprint:
                entries = data.get("passed", {})
                if isinstance(entries, dict):
                    self.passed = dict(entries)
        except (OSError, ValueError):
            self.passed = {}

    def _save(self):
        if not self.path:
            return
        try:
            parent = os.path.dirname(os.path.abspath(self.path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            tmp = f"{self.path}.tmp.{os.getpid()}"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"fingerprint": self.fingerprint, "passed": self.passed}, f, indent=2)
            os.replace(tmp, self.path)
        except OSError:
            pass

    def has_pass(self, name: str) -> bool:
        return self.enabled and name in self.passed

    def get_detail(self, name: str) -> str:
        return str(self.passed.get(name, ""))

    def record_pass(self, name: str, detail: str):
        self.passed[name] = detail
        self._save()

    def invalidate_case(self, name: str):
        if name in self.passed:
            del self.passed[name]
            self._save()

    @staticmethod
    def clear(path: str):
        if path and os.path.exists(path):
            try:
                os.remove(path)
            except OSError:
                pass
VG_ERR_RE = re.compile(r"ERROR SUMMARY:\s+([\d,]+)\s+errors?")
VG_DEF_LOST_RE = re.compile(r"definitely lost:\s+([\d,]+)\s+bytes")
VG_IND_LOST_RE = re.compile(r"indirectly lost:\s+([\d,]+)\s+bytes")
ASAN_ERR_RE = re.compile(
    r"(ERROR:\s+(?:AddressSanitizer|LeakSanitizer)|SUMMARY:\s+(?:AddressSanitizer|UndefinedBehaviorSanitizer)|runtime error:)"
)


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


def binary_has_asan(binary: str) -> bool:
    try:
        r = subprocess.run(["ldd", binary], capture_output=True, text=True, timeout=10)
        if "libasan" in r.stdout:
            return True
    except Exception:
        pass
    try:
        r = subprocess.run(["nm", "-D", binary], capture_output=True, text=True, timeout=10)
        if "__asan_init" in r.stdout:
            return True
    except Exception:
        pass
    try:
        r = subprocess.run(["readelf", "-sW", binary], capture_output=True, text=True, timeout=10)
        if "__asan_init" in r.stdout:
            return True
    except Exception:
        pass
    return False


def detect_passwordless_user(user: str) -> bool:
    passwd_bin = shutil.which("passwd")
    if not passwd_bin:
        return False
    try:
        env = os.environ.copy()
        env["LC_ALL"] = "C"
        r = subprocess.run([passwd_bin, "-S", user], capture_output=True, text=True, env=env, timeout=5)
        if r.returncode == 0:
            parts = r.stdout.strip().split()
            if len(parts) >= 2 and parts[0] == user and parts[1] in ("NP", "L", "LK"):
                return True
    except Exception:
        pass
    return False


def inspect_asan_logs(log_dir: str, captured_outputs: list, check_leaks: bool = True) -> tuple:
    findings = []
    for path in sorted(glob.glob(os.path.join(log_dir, "**", "asan.log*"), recursive=True) +
                       glob.glob(os.path.join(log_dir, "**", "ubsan.log*"), recursive=True)):
        try:
            with open(path, "r", errors="replace") as f:
                text = f.read().strip()
        except OSError:
            continue
        if not text:
            continue
        if not check_leaks and "ERROR: LeakSanitizer" in text and "ERROR: AddressSanitizer" not in text:
            continue
        findings.append(f"=== {os.path.basename(path)} ===\n{text[:1500]}")

    for idx, out in enumerate(captured_outputs):
        if ASAN_ERR_RE.search(out):
            if not check_leaks and "ERROR: LeakSanitizer" in out and "ERROR: AddressSanitizer" not in out:
                continue
            lines = [ln for ln in out.splitlines() if ASAN_ERR_RE.search(ln) or "SUMMARY:" in ln or "#" in ln]
            findings.append(f"=== PTY output #{idx + 1} ===\n" + "\n".join(lines[:30]))

    if findings:
        return False, "ASan/UBSan error detected", "\n".join(findings[:3])
    return True, "ASan+UBSan: 0 errors, 0 leaks", ""


def inspect_valgrind_logs(log_dir: str, check_leaks: bool = True) -> tuple:
    logs = sorted(glob.glob(os.path.join(log_dir, "**", "valgrind*.log"), recursive=True))
    if not logs:
        return False, "Valgrind produced no log files", "Expected valgrind*.log in " + log_dir

    total_errors = 0
    total_def_lost = 0
    total_ind_lost = 0
    total_procs = 0
    bad_snippets = []
    for path in logs:
        try:
            with open(path, "r", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        err_matches = VG_ERR_RE.findall(text)
        def_matches = VG_DEF_LOST_RE.findall(text)
        ind_matches = VG_IND_LOST_RE.findall(text)
        total_procs += len(err_matches)
        err_cnt = sum(int(m.replace(",", "")) for m in err_matches)
        def_lost = sum(int(m.replace(",", "")) for m in def_matches)
        ind_lost = sum(int(m.replace(",", "")) for m in ind_matches)
        total_errors += err_cnt
        total_def_lost += def_lost
        total_ind_lost += ind_lost
        has_problem = err_cnt > 0 or (check_leaks and (def_lost > 0 or ind_lost > 0))
        if has_problem:
            bad_snippets.append(f"=== {os.path.basename(path)} (errors={err_cnt}, def_lost={def_lost}B, ind_lost={ind_lost}B) ===\n{text[:1800]}")

    if total_procs == 0:
        return False, "Valgrind log missing ERROR SUMMARY", "No ERROR SUMMARY lines found in " + log_dir
    if bad_snippets:
        summary = f"Valgrind: {total_errors} err, {total_def_lost}B def-lost, {total_ind_lost}B ind-lost"
        return False, summary, "\n".join(bad_snippets[:3])
    return True, f"Valgrind: 0 errors, 0B lost ({total_procs} proc)", ""


class SandboxPTY:
    """Interactive PTY driver for SandboxShell with optional ASan/UBSan or Valgrind wrapper."""

    def __init__(
        self,
        binary: str,
        args=None,
        env=None,
        start_timeout=None,
        default_timeout=25.0,
        memcheck: str = "none",
        mem_log_dir: str = None,
    ):
        self.binary = binary
        self.args = args or []
        self.memcheck = memcheck
        self.mem_log_dir = mem_log_dir
        self.captured = []
        if memcheck == "valgrind":
            default_timeout = max(default_timeout * 3.0, 60.0)
        self.default_timeout = default_timeout
        if start_timeout is None:
            start_timeout = max(25.0, default_timeout)

        self.master, slave = pty.openpty()
        run_env = os.environ.copy()
        run_env["TERM"] = "xterm-256color"
        if env:
            run_env.update(env)

        cmd = [binary] + self.args
        pass_fds = ()
        vg_fd = None
        if memcheck == "asan" and mem_log_dir:
            os.makedirs(mem_log_dir, exist_ok=True)
            asan_log = os.path.join(mem_log_dir, "asan.log")
            ubsan_log = os.path.join(mem_log_dir, "ubsan.log")
            run_env["ASAN_OPTIONS"] = (
                f"detect_leaks=1:halt_on_error=0:abort_on_error=0:print_stats=0:log_path={asan_log}"
            )
            run_env["UBSAN_OPTIONS"] = f"print_stacktrace=1:halt_on_error=0:log_path={ubsan_log}"
        elif memcheck == "valgrind" and mem_log_dir:
            os.makedirs(mem_log_dir, exist_ok=True)
            vg_log = os.path.join(mem_log_dir, "valgrind.log")
            # Pass an already-open host FD via --log-fd so forked children inside
            # isolated mount/PID namespaces (including --strict tmpfs /tmp) never
            # fail opening a log path or pollute OverlayFS upperdir.
            vg_fd = os.open(vg_log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            pass_fds = (vg_fd,)
            cmd = [
                "valgrind",
                "--tool=memcheck",
                "--leak-check=full",
                "--show-leak-kinds=definite,indirect",
                "--track-origins=yes",
                "--num-callers=20",
                "--trace-children=no",
                f"--log-fd={vg_fd}",
                binary,
            ] + self.args

        try:
            self.proc = subprocess.Popen(
                cmd,
                stdin=slave,
                stdout=slave,
                stderr=slave,
                env=run_env,
                close_fds=True,
                pass_fds=pass_fds,
            )
        finally:
            if vg_fd is not None:
                os.close(vg_fd)
        os.close(slave)
        self.buf = ""
        self.wait_for("]> ", timeout=start_timeout)

    def wait_for(self, token: str, timeout=None) -> str:
        if timeout is None:
            timeout = self.default_timeout
        else:
            timeout = max(timeout, self.default_timeout)
        out = bytearray()
        end = time.time() + timeout
        while time.time() < end:
            r, _, _ = select.select([self.master], [], [], 0.05)
            if not r:
                if self.proc.poll() is not None:
                    break
                continue
            try:
                chunk = os.read(self.master, 8192)
                if not chunk:
                    break
                out.extend(chunk)
                decoded = strip_ansi(out.decode("utf-8", errors="replace"))
                if token in decoded:
                    time.sleep(0.05)
                    while True:
                        r2, _, _ = select.select([self.master], [], [], 0.02)
                        if not r2:
                            break
                        try:
                            c2 = os.read(self.master, 8192)
                            if not c2:
                                break
                            out.extend(c2)
                        except OSError:
                            break
                    break
            except OSError:
                break
        res = strip_ansi(out.decode("utf-8", errors="replace"))
        self.captured.append(res)
        return res

    def wait_any(self, tokens, timeout=None):
        if timeout is None:
            timeout = self.default_timeout
        else:
            timeout = max(timeout, self.default_timeout)
        out = bytearray()
        matched = None
        end = time.time() + timeout
        while time.time() < end:
            r, _, _ = select.select([self.master], [], [], 0.05)
            if not r:
                if self.proc.poll() is not None:
                    break
                continue
            try:
                chunk = os.read(self.master, 8192)
                if not chunk:
                    break
                out.extend(chunk)
                decoded = strip_ansi(out.decode("utf-8", errors="replace"))
                for tok in tokens:
                    if tok in decoded:
                        matched = tok
                        break
                if matched is not None:
                    time.sleep(0.05)
                    while True:
                        r2, _, _ = select.select([self.master], [], [], 0.02)
                        if not r2:
                            break
                        try:
                            c2 = os.read(self.master, 8192)
                            if not c2:
                                break
                            out.extend(c2)
                        except OSError:
                            break
                    break
            except OSError:
                break
        res = strip_ansi(out.decode("utf-8", errors="replace"))
        self.captured.append(res)
        return matched, res

    def send(self, line: str, expect: str = "]> ", timeout=None) -> str:
        os.write(self.master, (line + "\n").encode("utf-8"))
        return self.wait_for(expect, timeout=timeout)

    def send_body(self, line: str, expect: str = "]> ", timeout=None) -> str:
        raw = self.send(line, expect=expect, timeout=timeout)
        lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        if lines and line[:20] in lines[0]:
            lines = lines[1:]
        if lines and expect in lines[-1]:
            lines = lines[:-1]
        return "\n".join(lines).strip()

    def close(self):
        try:
            if self.proc.poll() is None:
                os.write(self.master, b"exit\n")
                self.proc.wait(timeout=max(12.0, self.default_timeout))
        except Exception:
            try:
                self.proc.kill()
                self.proc.wait(timeout=5)
            except Exception:
                pass

        try:
            while True:
                r, _, _ = select.select([self.master], [], [], 0.05)
                if not r:
                    break
                chunk = os.read(self.master, 8192)
                if not chunk:
                    break
                self.captured.append(strip_ansi(chunk.decode("utf-8", errors="replace")))
        except OSError:
            pass
        try:
            os.close(self.master)
        except OSError:
            pass


def snapshot_sandbox_dirs():
    dirs = set()
    for base in ("/var/tmp", "/dev/shm", "/tmp"):
        dirs.update(glob.glob(os.path.join(base, "sandbox_*")))
    return dirs


def host_sudo_run(argv, password: str = "", timeout: float = 60.0):
    if os.geteuid() == 0:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if subprocess.run(["sudo", "-n", "true"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        return subprocess.run(["sudo", "-n"] + argv, capture_output=True, text=True, timeout=timeout)
    p = subprocess.Popen(["sudo", "-S"] + argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out, err = p.communicate((password + "\n") if password else "", timeout=timeout)
    return subprocess.CompletedProcess(argv, p.returncode, out, err)


class DistroPackageManager(ABC):
    """Abstract base class defining shared package-install & host-verification E2E flows.

    Concrete subclasses encapsulate package-manager-specific install, host DB
    verification, and cleanup commands so test callers stay distro-agnostic.
    """

    name: str = ""
    candidates: tuple = ("tree", "jq", "bc", "pv", "dos2unix", "figlet")
    version_check_pkgs: tuple = ("tree", "jq", "bc", "pv")

    @classmethod
    @abstractmethod
    def is_available(cls):
        """Return True if this package manager is present on the host."""

    @abstractmethod
    def install_command(self, pkg):
        """Shell command to install `pkg` non-interactively inside a sandbox."""

    @abstractmethod
    def verify_host_db(self, pkg):
        """Return (ok: bool, detail: str) checking host package DB registration."""

    @abstractmethod
    def remove_from_host(self, pkg, password):
        """Uninstall `pkg` from the real host during post-commit test cleanup."""

    def supports_sandbox_pkg_install(self):
        return True

    def supports_dynamic_binaries(self):
        return True

    @staticmethod
    def find_host_binary(pkg):
        found = shutil.which(pkg)
        if found:
            return found
        for extra_dir in ("/usr/games", os.path.expanduser("~/.nix-profile/bin")):
            candidate = os.path.join(extra_dir, pkg)
            if os.path.exists(candidate):
                return candidate
        return None

    def is_installed_on_host(self, pkg: str) -> bool:
        return self.find_host_binary(pkg) is not None

    def pick_uninstalled_pkg(self):
        for pkg in self.candidates:
            if not self.is_installed_on_host(pkg):
                return pkg
        return self.candidates[0] if self.candidates else None

    def assert_not_executable_on_host(self, pkg: str) -> None:
        assert not self.is_installed_on_host(pkg), f"{pkg} leaked to host!"
        hr = subprocess.run(
            ["sh", "-c", f'PATH="$PATH:/usr/games:$HOME/.nix-profile/bin" {pkg} --version'],
            capture_output=True, text=True, timeout=10,
        )
        assert hr.returncode != 0, f"rolled-back package '{pkg}' unexpectedly ran on host (rc=0): {hr.stdout}"

    def verify_committed_on_host(self, pkg: str) -> str:
        host_bin = self.find_host_binary(pkg)
        assert host_bin and os.access(host_bin, os.X_OK), f"committed '{pkg}' binary missing or not executable on host!"
        if pkg in self.version_check_pkgs:
            vr = subprocess.run([host_bin, "--version"], capture_output=True, text=True, timeout=10)
            assert vr.returncode == 0, f"host '{pkg} --version' failed (rc={vr.returncode}): {vr.stderr}"
        db_ok, db_detail = self.verify_host_db(pkg)
        assert db_ok, f"host {self.name} DB does not recognize committed '{pkg}': {db_detail}"
        return host_bin

    def run_install_and_rollback_test(self, runner: "Runner") -> str:
        pkg = self.pick_uninstalled_pkg()
        if not pkg:
            return "SKIP"
        was_on_host = self.is_installed_on_host(pkg)
        sh = runner.spawn(["-ws", "/tmp"])
        try:
            install_cmd = self.install_command(pkg)
            out = sh.send_body(f"sh -c '{install_cmd} && echo PKG_INSTALL_OK'", timeout=240.0)
            assert "PKG_INSTALL_OK" in out, f"{self.name} install {pkg} failed:\n{out[-800:]}"
            out_w = sh.send_body(f'sh -c \'PATH="$PATH:/usr/games:$HOME/.nix-profile/bin" command -v {pkg}\'')
            assert f"/{pkg}" in out_w, f"{pkg} not found after install: {out_w!r}"
            out_rb = sh.send_body("sbx rollback", timeout=60.0)
            assert "Rolled back all pending sandbox changes" in out_rb, f"rollback failed: {out_rb!r}"
            out_st = sh.send_body("sbx status")
            assert "Nothing staged" in out_st, f"sandbox not clean after rollback: {out_st!r}"
            if not was_on_host:
                out_gone = sh.send_body(
                    f'sh -c \'PATH="$PATH:/usr/games:$HOME/.nix-profile/bin" command -v {pkg} && echo STILL_PRESENT || echo GONE_OK\''
                )
                assert "GONE_OK" in out_gone, f"{pkg} still present in sandbox after rollback: {out_gone!r}"
        finally:
            sh.close()
        if not was_on_host:
            self.assert_not_executable_on_host(pkg)
        return f"{self.name} installed '{pkg}' -> rolled back cleanly (sandbox & host clean)"

    def run_install_and_commit_test(self, runner: "Runner") -> str:
        pkg = self.pick_uninstalled_pkg()
        if not pkg or self.is_installed_on_host(pkg):
            return "SKIP"
        try:
            sh = runner.spawn(["-ws", "/tmp"])
            try:
                install_cmd = self.install_command(pkg)
                out = sh.send_body(f"sh -c '{install_cmd} && echo PKG_INSTALL_OK'", timeout=240.0)
                assert "PKG_INSTALL_OK" in out, f"{self.name} install {pkg} failed:\n{out[-800:]}"
                out_w = sh.send_body(f'sh -c \'PATH="$PATH:/usr/games:$HOME/.nix-profile/bin" command -v {pkg}\'')
                assert f"/{pkg}" in out_w, f"{pkg} not found in sandbox: {out_w!r}"

                os.write(sh.master, b"sbx commit --replace\n")
                tok, out_c0 = sh.wait_any(["selected] > ", "(y/N): "], timeout=60.0)
                assert tok is not None, f"commit prompt did not appear:\n{out_c0[-600:]}"
                if tok == "selected] > ":
                    out_d = sh.send("d", expect="(y/N): ", timeout=30.0)
                    assert "(y/N): " in out_d, f"commit confirm did not appear:\n{out_d[-400:]}"
                out_done = runner.confirm_and_auth_commit(sh, timeout=120.0)
                assert "Committed " in out_done and "to the real filesystem" in out_done, f"package commit failed:\n{out_done[-800:]}"
            finally:
                sh.close()

            host_bin = self.verify_committed_on_host(pkg)
            return f"{self.name} installed '{pkg}' -> committed to host ({host_bin}, DB valid) & cleaned up"
        finally:
            if self.is_installed_on_host(pkg) or self.verify_host_db(pkg)[0]:
                self.remove_from_host(pkg, runner.password)


class RpmPackageManager(DistroPackageManager):
    """Shared base for RPM-based distros (Fedora, RHEL, Amazon Linux, openSUSE, SLES)."""

    def verify_host_db(self, pkg: str) -> tuple:
        r = subprocess.run(["rpm", "-q", pkg], capture_output=True, text=True, timeout=15)
        return r.returncode == 0, (r.stdout or r.stderr).strip()


class DnfPackageManager(RpmPackageManager):
    name = "dnf"

    @classmethod
    def is_available(cls):
        return bool(shutil.which("dnf") or shutil.which("dnf5") or shutil.which("yum"))

    def install_command(self, pkg):
        extra = ""
        try:
            with open("/etc/os-release") as f:
                if "Fedora ELN" in f.read():
                    extra = " --nogpgcheck"
        except OSError:
            pass
        return f"sudo dnf install -y{extra} {pkg}"

    def remove_from_host(self, pkg, password):
        host_sudo_run(["dnf", "remove", "-y", pkg], password, timeout=90)


class ZypperPackageManager(RpmPackageManager):
    name = "zypper"

    @classmethod
    def is_available(cls):
        return bool(shutil.which("zypper"))

    def install_command(self, pkg):
        return f"sudo zypper --non-interactive install {pkg}"

    def remove_from_host(self, pkg, password) -> None:
        host_sudo_run(["zypper", "--non-interactive", "remove", pkg], password, timeout=90)


class AptPackageManager(DistroPackageManager):
    name = "apt"

    @classmethod
    def is_available(cls):
        return bool(shutil.which("apt-get"))

    def install_command(self, pkg):
        return (
            'if [ -z "$(ls -A /var/lib/apt/lists 2>/dev/null)" ]; then sudo apt-get update -qq; fi && '
            f"sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {pkg}"
        )

    def verify_host_db(self, pkg):
        r = subprocess.run(["dpkg", "-s", pkg], capture_output=True, text=True, timeout=15)
        ok = r.returncode == 0 and "Status: install ok installed" in r.stdout
        return ok, (r.stdout or r.stderr).strip()[:200]

    def remove_from_host(self, pkg, password) -> None:
        host_sudo_run(["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "purge", "-y", pkg], password, timeout=90)


class PacmanPackageManager(DistroPackageManager):
    name = "pacman"

    @classmethod
    def is_available(cls):
        return bool(shutil.which("pacman"))

    def install_command(self, pkg):
        return f"sudo pacman -S --noconfirm {pkg}"

    def verify_host_db(self, pkg):
        r = subprocess.run(["pacman", "-Q", pkg], capture_output=True, text=True, timeout=15)
        return r.returncode == 0, (r.stdout or r.stderr).strip()

    def remove_from_host(self, pkg, password) -> None:
        host_sudo_run(["pacman", "-Rns", "--noconfirm", pkg], password, timeout=90)


class ApkPackageManager(DistroPackageManager):
    name = "apk"

    @classmethod
    def is_available(cls) -> bool:
        return bool(shutil.which("apk"))

    def install_command(self, pkg) -> str:
        return f"sudo apk add --no-cache {pkg}"

    def verify_host_db(self, pkg) -> tuple:
        r = subprocess.run(["apk", "info", "-e", pkg], capture_output=True, text=True, timeout=15)
        return r.returncode == 0, (r.stdout or r.stderr).strip()

    def remove_from_host(self, pkg, password: str) -> None:
        host_sudo_run(["apk", "del", pkg], password, timeout=90)


class NixPackageManager(DistroPackageManager):
    """NixOS / Nix per-user profile package manager (`nix-env` / `nix profile`)."""

    name = "nix"

    @classmethod
    def is_available(cls):
        return os.path.exists("/etc/NIXOS") or bool(shutil.which("nix-env"))

    def supports_sandbox_pkg_install(self):
        return bool(shutil.which("nix-env") or shutil.which("nix"))

    def supports_dynamic_binaries(self):
        if not os.path.exists("/etc/NIXOS"):
            return True
        return os.path.exists("/run/current-system/sw/lib/nix-ld")

    def install_command(self, pkg):
        return (
            f'(nix-env -iA nixos.{pkg} 2>/dev/null '
            f'|| nix-env -iA nixpkgs.{pkg} 2>/dev/null '
            f'|| nix --extra-experimental-features "nix-command flakes" profile install nixpkgs#{pkg})'
        )

    def verify_host_db(self, pkg):
        if shutil.which("nix-env"):
            r = subprocess.run(["nix-env", "-q"], capture_output=True, text=True, timeout=20)
            if r.returncode == 0 and any(line.startswith(f"{pkg}-") or line == pkg for line in r.stdout.splitlines()):
                return True, r.stdout.strip()[:200]
        if shutil.which("nix"):
            r = subprocess.run(
                ["nix", "--extra-experimental-features", "nix-command flakes", "profile", "list"],
                capture_output=True, text=True, timeout=20,
            )
            if r.returncode == 0 and pkg in r.stdout:
                return True, r.stdout.strip()[:200]
        return False, f"'{pkg}' not present in nix user profile"

    def remove_from_host(self, pkg, password) -> None:
        if shutil.which("nix-env"):
            subprocess.run(["nix-env", "-e", pkg], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        if shutil.which("nix"):
            subprocess.run(
                ["nix", "--extra-experimental-features", "nix-command flakes", "profile", "remove", pkg],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60,
            )


PACKAGE_MANAGERS = (
    DnfPackageManager,
    AptPackageManager,
    PacmanPackageManager,
    ZypperPackageManager,
    ApkPackageManager,
    NixPackageManager,
)


def detect_pkg_manager() -> Optional[DistroPackageManager]:
    for cls in PACKAGE_MANAGERS:
        if cls.is_available():
            return cls()
    return None


class Runner:
    def __init__(
        self,
        binary: str,
        password: str,
        skip_pkg: bool,
        skip_root_commit: bool,
        cmd_timeout: float = 25.0,
        memcheck: str = "none",
        check_leaks: bool = True,
        keep_mem_logs: str = "",
        name_filter: str = "",
        color_mode: str = "auto",
        cache_file: str = "",
        resume_cached: bool = False,
    ):
        self.binary = os.path.abspath(binary)
        self.password = password
        self.skip_pkg = skip_pkg
        self.skip_root_commit = skip_root_commit
        self.cmd_timeout = cmd_timeout
        self.memcheck = memcheck
        self.check_leaks = check_leaks
        self.keep_mem_logs = keep_mem_logs
        self.name_filter = re.compile(name_filter) if name_filter else None
        self.color = TermColor(color_mode)
        self.results = []
        self.user = os.environ.get("USER") or subprocess.check_output(["id", "-un"], text=True).strip()
        self.home = os.path.expanduser("~")
        self.passwordless = detect_passwordless_user(self.user)
        self.pm = detect_pkg_manager()
        self._cur_mem_dir = None
        self._cur_spawn_idx = 0
        self._cur_spawns = []
        self.cache = PassCache(cache_file, self._build_cache_fingerprint(), enabled=resume_cached) if cache_file else None

    def _build_cache_fingerprint(self) -> str:
        h = hashlib.sha256()
        h.update(sha256_file(self.binary).encode())
        h.update(sha256_file(os.path.abspath(__file__)).encode())
        preload = os.path.join(os.path.dirname(self.binary), "libsandbox_preload.so")
        if os.path.isfile(preload):
            h.update(sha256_file(preload).encode())
        h.update(f"|{self.memcheck}|{self.check_leaks}|{self.can_commit()}|{self.skip_root_commit}".encode())
        return h.hexdigest()[:24]

    def can_commit(self) -> bool:
        return bool(self.password) or self.passwordless

    def confirm_and_auth_commit(self, sh: SandboxPTY, timeout = 60.0) -> str:
        """Send 'y' to commit confirmation and supply password if prompted."""
        os.write(sh.master, b"y\n")
        tok, out = sh.wait_any(["password:", "]> "], timeout=timeout)
        assert tok is not None, f"commit confirm did not reach password or prompt:\n{out[-600:]}"
        if tok == "password:":
            out2 = sh.send(self.password, expect="]> ", timeout=timeout)
            return out + "\n" + out2
        return out

    def spawn(self, args, env=None):
        run_dir = None
        if self._cur_mem_dir and self.memcheck in ("asan", "valgrind"):
            self._cur_spawn_idx += 1
            run_dir = os.path.join(self._cur_mem_dir, f"run_{self._cur_spawn_idx}")
        sh = SandboxPTY(
            self.binary,
            args,
            env=env,
            default_timeout=self.cmd_timeout,
            memcheck=self.memcheck,
            mem_log_dir=run_dir,
        )
        self._cur_spawns.append(sh)
        return sh

    def run_case(self, name: str, fn):
        if self.name_filter and not self.name_filter.search(name):
            return
        tag = f"[{self.memcheck.upper()}] " if self.memcheck != "none" else ""
        if self.cache and self.cache.has_pass(name):
            cached_detail = self.cache.get_detail(name)
            self.results.append((name, "PASS_CACHED", 0.0, cached_detail))
            msg = f" — {cached_detail}" if cached_detail else ""
            print(f"[{self.color.green('PASS')}] {tag}{name} {self.color.dim('(cached)')}{msg}", flush=True)
            return
        t0 = time.time()
        safe_tag = re.sub(r"[^A-Za-z0-9_]+", "_", name)[:40].strip("_")
        if self.keep_mem_logs and self.memcheck in ("asan", "valgrind"):
            self._cur_mem_dir = os.path.join(self.keep_mem_logs, f"{self.memcheck}_{safe_tag}")
            shutil.rmtree(self._cur_mem_dir, ignore_errors=True)
            os.makedirs(self._cur_mem_dir, exist_ok=True)
            cleanup_mem_dir = False
        elif self.memcheck in ("asan", "valgrind"):
            self._cur_mem_dir = tempfile.mkdtemp(prefix=f"sb_mem_{self.memcheck}_")
            cleanup_mem_dir = True
        else:
            self._cur_mem_dir = None
            cleanup_mem_dir = False

        self._cur_spawn_idx = 0
        self._cur_spawns = []
        try:
            detail = fn()
            dt = time.time() - t0
            if detail == "SKIP":
                self.results.append((name, "SKIP", dt, ""))
                print(f"[{self.color.yellow('SKIP')}] {tag}{name} ({dt:.2f}s)", flush=True)
                return

            # Ensure all spawned shells are closed before checking memory reports
            for sh in self._cur_spawns:
                if sh.proc.poll() is None:
                    sh.close()

            mem_badge = ""
            if self.memcheck == "asan" and self._cur_mem_dir and self._cur_spawn_idx > 0:
                captured = [s for sh in self._cur_spawns for s in sh.captured]
                ok, mem_summary, mem_detail = inspect_asan_logs(
                    self._cur_mem_dir, captured, check_leaks=self.check_leaks
                )
                if not ok:
                    raise AssertionError(f"{mem_summary}\n{mem_detail}")
                mem_badge = f" | {mem_summary}"
            elif self.memcheck == "valgrind" and self._cur_mem_dir and self._cur_spawn_idx > 0:
                ok, mem_summary, mem_detail = inspect_valgrind_logs(
                    self._cur_mem_dir, check_leaks=self.check_leaks
                )
                if not ok:
                    raise AssertionError(f"{mem_summary}\n{mem_detail}")
                mem_badge = f" | {mem_summary}"

            full_detail = (detail or "") + mem_badge
            self.results.append((name, "PASS", dt, full_detail))
            if self.cache:
                self.cache.record_pass(name, full_detail)
            msg = f" — {full_detail}" if full_detail else ""
            print(f"[{self.color.green('PASS')}] {tag}{name} ({dt:.2f}s){msg}", flush=True)
        except Exception as e:
            dt = time.time() - t0
            self.results.append((name, "FAIL", dt, str(e)))
            if self.cache:
                self.cache.invalidate_case(name)
            print(f"[{self.color.red('FAIL')}] {tag}{name} ({dt:.2f}s) — {e}", flush=True)
        finally:
            if cleanup_mem_dir and self._cur_mem_dir:
                shutil.rmtree(self._cur_mem_dir, ignore_errors=True)
            self._cur_mem_dir = None
            self._cur_spawns = []

    # T1: Basic shell builtins, pipes, redirections, env vars, subshell
    def t01_shell_basics(self):
        wd = tempfile.mkdtemp(prefix="sb_e2e_t1_")
        try:
            sh = self.spawn(["-ws", wd])
            try:
                out = sh.send_body("pwd")
                assert wd in out, f"pwd mismatch: {out!r}"
                sh.send("export E2E_VAR=hello_sandbox")
                out = sh.send_body('sh -c \'echo "$E2E_VAR"\' | tr a-z A-Z')
                assert "HELLO_SANDBOX" in out, f"pipe/env failed: {out!r}"
                sh.send("unset E2E_VAR")
                sh.send("echo line1 > out.txt; echo line2 >> out.txt")
                out = sh.send_body("wc -l < out.txt")
                assert out.strip() == "2", f"redir failed: {out!r}"
                out = sh.send_body("cat out.txt | grep -c line")
                assert out.strip() == "2", f"pipeline failed: {out!r}"
            finally:
                sh.close()
            assert not os.path.exists(os.path.join(wd, "out.txt")), "out.txt leaked to host!"
            return "pipes, redir, env, semicolon OK"
        finally:
            shutil.rmtree(wd, ignore_errors=True)

    # T2: Filesystem isolation across workspace, /tmp, and /etc/hosts
    def t02_fs_isolation(self):
        wd = tempfile.mkdtemp(prefix="sb_e2e_t2_")
        host_existing = os.path.join(wd, "existing.txt")
        with open(host_existing, "w") as f:
            f.write("host_original\n")
        marker = f"sb_e2e_marker_{os.getpid()}"
        tmp_probe = f"/tmp/{marker}.txt"
        try:
            sh = self.spawn(["-ws", wd])
            try:
                sh.send("echo modified > existing.txt")
                sh.send("echo created > new_ws.txt")
                sh.send(f"echo tmp_secret > {tmp_probe}")
                sh.send(f"echo '# {marker}' >> /etc/hosts")
                out = sh.send_body(f"grep -c {marker} /etc/hosts")
                assert out.strip() == "1", f"/etc/hosts copy-up failed: {out!r}"
                out = sh.send_body("cat existing.txt")
                assert "modified" in out, f"workspace modify failed: {out!r}"
                out = sh.send("sbx status", expect="Inspect [")
                sh.send("q")
                hosts_real = os.path.realpath("/etc/hosts")
                assert ("/etc/hosts" in out or hosts_real in out) and "existing.txt" in out and "new_ws.txt" in out, f"status missing entries: {out}"
            finally:
                sh.close()
            with open(host_existing) as f:
                assert f.read() == "host_original\n", "host existing.txt modified!"
            assert not os.path.exists(os.path.join(wd, "new_ws.txt")), "new_ws.txt leaked!"
            assert not os.path.exists(tmp_probe), f"{tmp_probe} leaked to host /tmp!"
            with open("/etc/hosts") as f:
                assert marker not in f.read(), "host /etc/hosts modified!"
            return "workspace + /tmp + /etc/hosts isolated"
        finally:
            shutil.rmtree(wd, ignore_errors=True)

    # T3: Filter (path/name/status) & Sort (CLI + interactive prompt)
    def t03_filter_and_sort(self):
        wd = tempfile.mkdtemp(prefix="sb_e2e_t3_")
        os.makedirs(os.path.join(wd, "dir_a"))
        os.makedirs(os.path.join(wd, "dir_b"))
        with open(os.path.join(wd, "dir_a", "mod.txt"), "w") as f:
            f.write("old\n")
        os.utime(os.path.join(wd, "dir_a", "mod.txt"), (time.time() - 10, time.time() - 10))
        try:
            sh = self.spawn(["-ws", wd])
            try:
                sh.send("python3 -c \"open('dir_a/big.log','w').write('A'*300)\"")
                sh.send("python3 -c \"open('dir_a/mod.txt','w').write('M'*50)\"")
                sh.send("python3 -c \"open('dir_b/mid.log','w').write('B'*100)\"")
                sh.send("echo x > dir_b/tiny.tmp")

                out1 = sh.send("sbx status --path dir_a --sort size:desc", expect="Inspect [")
                sh.send("q")
                assert "big.log" in out1 and "mod.txt" in out1 and "mid.log" not in out1, f"path filter failed: {out1}"
                assert out1.index("big.log") < out1.index("mod.txt"), f"size:desc order wrong: {out1}"

                out2 = sh.send("sbx status --name '*.log' --sort name", expect="Inspect [")
                assert "big.log" in out2 and "mid.log" in out2 and "tiny.tmp" not in out2, f"name filter failed: {out2}"
                out3 = sh.send("fp dir_b", expect="Inspect [")
                assert "mid.log" in out3 and "big.log" not in out3, f"interactive fp failed: {out3}"
                out4 = sh.send("fc", expect="Inspect [")
                assert "tiny.tmp" in out4 and "big.log" in out4, f"interactive fc failed: {out4}"
                sh.send("q")
            finally:
                sh.close()
            return "CLI & interactive fp/fn/fc/sort verified"
        finally:
            shutil.rmtree(wd, ignore_errors=True)

    # T4: Savepoint & history rollback
    def t04_savepoint_and_history_rollback(self):
        wd = tempfile.mkdtemp(prefix="sb_e2e_t4_")
        try:
            sh = self.spawn(["-ws", wd])
            try:
                sh.send("echo keep > keep.txt")
                out = sh.send("sbx savepoint sp1")
                assert "sp1" in out, f"savepoint failed: {out}"
                sh.send("echo drop > drop.txt")
                sh.send("sbx rollback sp1")
                out = sh.send("ls -1")
                assert "keep.txt" in out and "drop.txt" not in out, f"savepoint rollback failed: {out}"
                sh.send("echo step2 > step2.txt")
                sh.send("sbx rollback ~1")
                out = sh.send("ls -1")
                assert "keep.txt" in out and "step2.txt" not in out, f"history ~1 rollback failed: {out}"
            finally:
                sh.close()
            return "savepoint + history ~1 OK"
        finally:
            shutil.rmtree(wd, ignore_errors=True)

    # T5: Selective rollback (rollback -i --name and rollback -f)
    def t05_selective_rollback(self):
        wd = tempfile.mkdtemp(prefix="sb_e2e_t5_")
        try:
            sh = self.spawn(["-ws", wd])
            try:
                sh.send("echo a > alpha.tmp")
                sh.send("echo b > beta.log")
                sh.send("echo c > gamma.txt")
                out = sh.send("sbx rollback -i --name '*.tmp'", expect="shown] > ")
                assert "alpha.tmp" in out and "beta.log" not in out, f"rollback filter failed: {out}"
                sh.send("d", expect="(y/N): ")
                out = sh.send("y")
                assert "Rolled back 1 selected file" in out, f"rollback -i failed: {out}"
                sh.send("sbx rollback -f beta.log", expect="(y/N): ")
                out = sh.send("y")
                assert "Rolled back 1 selected file" in out, f"rollback -f failed: {out}"
                out = sh.send("sbx status", expect="Inspect [")
                sh.send("q")
                assert "gamma.txt" in out and "alpha.tmp" not in out and "beta.log" not in out, f"wrong remaining files: {out}"
            finally:
                sh.close()
            return "rollback -i --name + rollback -f OK"
        finally:
            shutil.rmtree(wd, ignore_errors=True)

    # T6: Selective commit to $HOME with PAM/passwordless auth & dynamic Disk size change
    def t06_selective_commit_home(self):
        if not self.can_commit():
            return "SKIP"
        wd = tempfile.mkdtemp(prefix="sb_e2e_t6_", dir=self.home)
        try:
            sh = self.spawn(["-ws", wd])
            try:
                sh.send("python3 -c \"open('a_first.txt','w').write('A'*100)\"")
                sh.send("python3 -c \"open('b_second.txt','w').write('B'*200)\"")
                sh.send("python3 -c \"open('c_third.txt','w').write('C'*400)\"")
                sh.send("sbx commit", expect="selected] > ")
                sh.send("s name asc", expect="selected] > ")
                out_sel = sh.send("1-2", expect="selected] > ")
                assert "2/3 selected" in out_sel and "+300 B" in out_sel, f"dynamic size wrong: {out_sel}"
                sh.send("d", expect="(y/N): ")
                out_c = self.confirm_and_auth_commit(sh, timeout=30.0)
                assert "Committed 2 file(s)" in out_c, f"commit failed: {out_c}"
                out_st = sh.send("sbx status", expect="Inspect [")
                sh.send("q")
                assert "c_third.txt" in out_st and "a_first.txt" not in out_st, f"post-commit status wrong: {out_st}"
            finally:
                sh.close()
            assert os.path.exists(os.path.join(wd, "a_first.txt"))
            assert os.path.exists(os.path.join(wd, "b_second.txt"))
            assert not os.path.exists(os.path.join(wd, "c_third.txt"))
            return "selective 1-2 commit + dynamic Disk size change OK"
        finally:
            shutil.rmtree(wd, ignore_errors=True)

    # T7: Root-assisted commit to system path outside $HOME (/etc/...)
    def t07_root_assisted_commit(self):
        if not self.can_commit() or self.skip_root_commit:
            return "SKIP"
        target = f"/etc/sb_e2e_root_{os.getpid()}.conf"
        try:
            sh = self.spawn(["-ws", "/tmp"])
            try:
                sh.send(f"echo root_commit_ok > {target}")
                sh.send(f"sbx commit --path {target}", expect="(y/N): ")
                out = self.confirm_and_auth_commit(sh, timeout=30.0)
                assert "Committed 1 file(s)" in out, f"root-assisted commit failed: {out}"
            finally:
                sh.close()
            assert os.path.exists(target), f"{target} not committed to host!"
            with open(target) as f:
                assert "root_commit_ok" in f.read()
            st = os.stat(target)
            assert st.st_uid == 0, f"expected root owner, got uid={st.st_uid}"
            return f"committed {target} (uid=0) cleanly"
        finally:
            if os.path.exists(target):
                if subprocess.run(["sudo", "-n", "rm", "-f", target], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0:
                    p = subprocess.Popen(["sudo", "-S", "rm", "-f", target], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    p.communicate((self.password + "\n").encode(), timeout=10)

    # T8: Conflict detection & merge (--markers)
    def t08_conflict_detection_and_merge(self):
        if not self.can_commit():
            return "SKIP"
        wd = tempfile.mkdtemp(prefix="sb_e2e_t8_", dir=self.home)
        fhost = os.path.join(wd, "shared.txt")
        with open(fhost, "w") as f:
            f.write("base_line\n")
        os.utime(fhost, (time.time() - 10, time.time() - 10))
        try:
            sh = self.spawn(["-ws", wd])
            try:
                sh.send("echo sandbox_edit > shared.txt")
                time.sleep(0.05)
                with open(fhost, "w") as f:
                    f.write("host_concurrent_edit\n")
                out = sh.send("sbx status", expect="Inspect [")
                sh.send("q")
                assert "CONFLICT" in out, f"expected CONFLICT in status: {out}"
                sh.send("sbx commit --markers", expect="(y/N): ")
                out_c = self.confirm_and_auth_commit(sh, timeout=30.0)
                assert "Committed 1 file(s)" in out_c, f"conflict commit failed: {out_c}"
            finally:
                sh.close()
            with open(fhost) as f:
                content = f.read()
            assert "host_concurrent_edit" in content and "sandbox_edit" in content and "<<<<<<<" in content, f"markers merge missing: {content}"
            return "CONFLICT detected + --markers merged"
        finally:
            shutil.rmtree(wd, ignore_errors=True)

    # T9: --allow-write direct pass-through
    def t09_allow_write(self):
        wd = tempfile.mkdtemp(prefix="sb_e2e_t9_")
        allowed = os.path.join(wd, "direct")
        blocked = os.path.join(wd, "isolated")
        os.makedirs(allowed)
        os.makedirs(blocked)
        try:
            sh = self.spawn(["-ws", wd, "--allow-write", allowed])
            try:
                sh.send("echo live > direct/live.txt")
                sh.send("echo staged > isolated/staged.txt")
                assert os.path.exists(os.path.join(allowed, "live.txt")), "--allow-write did not pass through!"
                assert not os.path.exists(os.path.join(blocked, "staged.txt")), "non-allowed path leaked!"
            finally:
                sh.close()
            return "--allow-write live + isolated verified"
        finally:
            shutil.rmtree(wd, ignore_errors=True)

    # T10: Privilege virtualization (sudo, su $USER, sudo under su, unmapped chown)
    def t10_sudo_su_chown(self):
        wd = tempfile.mkdtemp(prefix="sb_e2e_t10_")
        try:
            sh = self.spawn(["-ws", wd])
            try:
                out = sh.send_body("whoami")
                assert out.strip() == "root", f"expected root in sandbox: {out!r}"
                out = sh.send_body("sudo id -u")
                assert out.strip() == "0", f"sudo id -u failed: {out!r}"
                out = sh.send_body(f"su {self.user} -c 'id -un'")
                assert self.user in out, f"su {self.user} failed: {out!r}"
                out = sh.send_body(f"su {self.user} -c 'sudo id -u'")
                assert out.strip().endswith("0"), f"sudo under su failed: {out!r}"
                out = sh.send_body("sh -c 'touch /tmp/sb_chown_e2e && chown 105:108 /tmp/sb_chown_e2e && echo CHOWN_OK'")
                assert "CHOWN_OK" in out, f"unmapped chown failed: {out!r}"
            finally:
                sh.close()
            return f"root + sudo + su {self.user} + chown 105:108 OK"
        finally:
            shutil.rmtree(wd, ignore_errors=True)

    # T11a: Real distro package install + in-session rollback + host isolation
    def t11a_package_install_and_rollback(self):
        if self.skip_pkg or not self.pm or not self.pm.supports_sandbox_pkg_install():
            return "SKIP"
        return self.pm.run_install_and_rollback_test(self)

    # T11b: Real distro package install + commit to real host + verify + cleanup
    def t11b_package_install_and_commit(self):
        if (
            self.skip_pkg
            or not self.can_commit()
            or self.skip_root_commit
            or not self.pm
            or not self.pm.supports_sandbox_pkg_install()
        ):
            return "SKIP"
        return self.pm.run_install_and_commit_test(self)

    # T12: Strict / untrusted mode security invariants
    def t12_strict_mode(self):
        wd = tempfile.mkdtemp(prefix="sb_e2e_t12_")
        try:
            sh = self.spawn(["-ws", wd, "--strict"])
            try:
                out = sh.send_body("grep -E 'CapEff|CapBnd' /proc/self/status")
                assert "0000000000000000" in out, f"caps not dropped: {out!r}"
                out = sh.send_body("wc -c /etc/shadow")
                assert out.startswith("0 "), f"/etc/shadow not masked: {out!r}"
                out = sh.send_body("sh -c 'python3 -c \"import socket,sys; s=socket.socket(); s.settimeout(2); sys.exit(0 if s.connect_ex((socket.inet_ntoa(bytes([1,1,1,1])),80))==0 else 1)\" && echo NET_OPEN || echo NET_BLOCKED'")
                assert "NET_BLOCKED" in out, f"network NOT blocked in strict mode: {out!r}"
                out = sh.send_body("sh -c 'unshare -U true 2>/dev/null && echo UNSHARE_OK || echo UNSHARE_BLOCKED'")
                assert "UNSHARE_BLOCKED" in out, f"unshare NOT blocked by seccomp: {out!r}"
                out = sh.send_body("sh -c 'ls -d /proc/[0-9]* | wc -l'")
                nums = re.findall(r"\b(\d+)\b", out)
                assert nums and int(nums[-1]) < 15, f"PID namespace leak ({out!r})"
            finally:
                sh.close()
            if self.password:
                p = subprocess.Popen(
                    ["sudo", "-S", self.binary, "--strict"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
                )
                _, err = p.communicate(self.password + "\n", timeout=10)
                assert p.returncode != 0, f"--strict should refuse UID 0! stderr={err}"
            elif subprocess.run(["sudo", "-n", "true"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
                p = subprocess.run(["sudo", "-n", self.binary, "--strict"], capture_output=True, text=True, timeout=10)
                assert p.returncode != 0, f"--strict should refuse UID 0! stderr={p.stderr}"
            return "no-net + zero-caps + seccomp + PID + shadow-mask OK"
        finally:
            shutil.rmtree(wd, ignore_errors=True)

    # T13: Cleanup on normal exit AND SIGTERM (zero leaked sandbox_* dirs)
    def t13_cleanup_no_leaks(self):
        before = snapshot_sandbox_dirs()
        sh = self.spawn(["-ws", "/tmp"])
        sh.send("echo hi > /tmp/sb_cleanup_probe")
        sh.close()
        after_normal = snapshot_sandbox_dirs() - before
        assert not after_normal, f"leaked after normal exit: {after_normal}"

        sh2 = self.spawn(["-ws", "/tmp"])
        sh2.send("echo hi > /tmp/sb_cleanup_sigterm")
        sh2.proc.send_signal(signal.SIGTERM)
        sh2.proc.wait(timeout=max(15.0, sh2.default_timeout))
        sh2.close()
        after_term = snapshot_sandbox_dirs() - before
        assert not after_term, f"leaked after SIGTERM: {after_term}"
        return "0 leaked sandbox dirs (exit + SIGTERM)"

    # T14: Scripted app install via curl (nvm + Node.js LTS) -> run JS programs -> rollback
    def t14_curl_install_nvm_rollback(self):
        if self.skip_pkg:
            return "SKIP"
        if self.pm and not self.pm.supports_dynamic_binaries():
            return "SKIP"
        if not shutil.which("curl") and not shutil.which("wget"):
            return "SKIP"
        if not shutil.which("bash"):
            return "SKIP"
        wd = tempfile.mkdtemp(prefix="sb_e2e_t14_", dir=self.home)
        nvm_dir = os.path.join(self.home, f".sb_e2e_nvm_{os.getpid()}")
        assert not os.path.exists(nvm_dir), f"stale dir exists: {nvm_dir}"
        url = "https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh"
        fetch = f"curl -fsSL {url}" if shutil.which("curl") else f"wget -qO- {url}"
        tool = "curl" if shutil.which("curl") else "wget"
        try:
            sh = self.spawn(["-ws", wd])
            try:
                cmd = (
                    f"sh -c 'mkdir -p \"{nvm_dir}\" && "
                    f"NVM_DIR=\"{nvm_dir}\" PROFILE=/dev/null METHOD=script "
                    f"bash -c \"{fetch} | bash\" && echo NVM_INSTALL_OK'"
                )
                out = sh.send_body(cmd, timeout=180.0)
                assert "NVM_INSTALL_OK" in out, f"nvm install via {tool} failed:\n{out[-800:]}"

                out_node = sh.send_body(
                    f"bash -c 'export NVM_DIR=\"{nvm_dir}\"; . \"$NVM_DIR/nvm.sh\" && "
                    f"nvm install --lts && node -v && echo NODE_INSTALL_OK'",
                    timeout=300.0,
                )
                assert "NODE_INSTALL_OK" in out_node, f"nvm install --lts failed:\n{out_node[-800:]}"
                m_nv = re.search(r"v\d+\.\d+\.\d+", out_node)
                node_ver = m_nv.group(0) if m_nv else "unknown"

                js_prog = (
                    "const fs = require('fs');\n"
                    "const fib = n => n < 2 ? n : fib(n-1) + fib(n-2);\n"
                    "const res = { fib12: fib(12), node: process.version };\n"
                    "fs.writeFileSync('js_out.json', JSON.stringify(res));\n"
                    "console.log('JS_PROG1_OK fib12=' + res.fib12);\n"
                )
                b64_js1 = base64.b64encode(js_prog.encode()).decode()
                sh.send(f"python3 -c \"import base64; open('app.js','wb').write(base64.b64decode('{b64_js1}'))\"")
                out_js1 = sh.send_body(
                    f"bash -c 'export NVM_DIR=\"{nvm_dir}\"; . \"$NVM_DIR/nvm.sh\" && node app.js'"
                )
                assert "JS_PROG1_OK fib12=144" in out_js1, f"JS program 1 failed: {out_js1!r}"

                js_prog2 = (
                    "const fs = require('fs').promises;\n"
                    "(async () => {\n"
                    "  const data = JSON.parse(await fs.readFile('js_out.json', 'utf8'));\n"
                    "  console.log('JS_PROG2_OK verified=' + (data.fib12 === 144));\n"
                    "})();\n"
                )
                b64_js2 = base64.b64encode(js_prog2.encode()).decode()
                sh.send(f"python3 -c \"import base64; open('verify.js','wb').write(base64.b64decode('{b64_js2}'))\"")
                out_js2 = sh.send_body(
                    f"bash -c 'export NVM_DIR=\"{nvm_dir}\"; . \"$NVM_DIR/nvm.sh\" && node verify.js'"
                )
                assert "JS_PROG2_OK verified=true" in out_js2, f"JS program 2 failed: {out_js2!r}"

                assert not os.path.exists(nvm_dir), f"{nvm_dir} leaked to host before rollback!"
                assert not os.path.exists(os.path.join(wd, "js_out.json")), "js_out.json leaked to host!"

                out_rb = sh.send_body("sbx rollback", timeout=90.0)
                assert "Rolled back all pending sandbox changes" in out_rb, f"rollback failed: {out_rb!r}"
                out_st = sh.send_body("sbx status")
                assert "Nothing staged" in out_st, f"sandbox not clean after rollback: {out_st!r}"
                out_gone = sh.send_body(
                    f"sh -c '(test -d \"{nvm_dir}\" || test -f js_out.json) && echo STILL_PRESENT || echo GONE_OK'"
                )
                assert "GONE_OK" in out_gone, f"nvm/js artifacts still present after rollback: {out_gone!r}"
            finally:
                sh.close()
            assert not os.path.exists(nvm_dir), f"{nvm_dir} leaked to host after exit!"
            assert not os.path.exists(os.path.join(wd, "js_out.json")), "js_out.json leaked to host after exit!"
            # Re-run nvm/node command on real host after exiting sandbox and expect failure (no leak)
            hr = subprocess.run(
                ["bash", "-c", f'export NVM_DIR="{nvm_dir}"; . "$NVM_DIR/nvm.sh" && node app.js'],
                cwd=wd, capture_output=True, text=True, timeout=15,
            )
            assert hr.returncode != 0 and "JS_PROG1_OK" not in hr.stdout, (
                f"rolled-back nvm/node unexpectedly succeeded on host (rc={hr.returncode}): {hr.stdout} {hr.stderr}"
            )
        finally:
            shutil.rmtree(nvm_dir, ignore_errors=True)
            shutil.rmtree(wd, ignore_errors=True)
        return f"{tool} installed nvm + node {node_ver} -> ran 2 JS programs -> rolled back cleanly (host exec rejected)"

    # T15: Scripted app install via wget/curl (rustup + rustc/cargo) -> compile & run Rust programs -> commit/rollback
    def t15_curl_wget_install_rustup(self):
        if self.skip_pkg:
            return "SKIP"
        if self.pm and not self.pm.supports_dynamic_binaries():
            return "SKIP"
        if not shutil.which("wget") and not shutil.which("curl"):
            return "SKIP"
        wd = tempfile.mkdtemp(prefix="sb_e2e_t15_", dir=self.home)
        rustup_home = os.path.join(self.home, f".sb_e2e_rustup_{os.getpid()}")
        cargo_home = os.path.join(self.home, f".sb_e2e_cargo_{os.getpid()}")
        assert not os.path.exists(rustup_home) and not os.path.exists(cargo_home)
        url = "https://sh.rustup.rs"
        if shutil.which("wget"):
            fetch = f"wget -qO- {url}"
            tool = "wget"
        else:
            fetch = f"curl --proto =https --tlsv1.2 -sSf {url}"
            tool = "curl"
        do_commit = self.can_commit()
        try:
            sh = self.spawn(["-ws", wd])
            try:
                cmd = (
                    f"sh -c 'RUSTUP_HOME=\"{rustup_home}\" CARGO_HOME=\"{cargo_home}\" "
                    f"sh -c \"{fetch} | sh -s -- -y --no-modify-path --profile minimal\" "
                    f"&& echo RUSTUP_INSTALL_OK'"
                )
                out = sh.send_body(cmd, timeout=360.0)
                assert "RUSTUP_INSTALL_OK" in out, f"rustup install via {tool} failed:\n{out[-800:]}"

                env_prefix = f"RUSTUP_HOME=\"{rustup_home}\" CARGO_HOME=\"{cargo_home}\" PATH=\"{cargo_home}/bin:$PATH\""
                out_v = sh.send_body(f"sh -c '{env_prefix} rustc --version'")
                assert "rustc " in out_v, f"rustc --version failed inside sandbox: {out_v!r}"
                rustc_ver = out_v.splitlines()[-1].strip()

                rs_prog1 = (
                    "use std::fs;\n"
                    "fn fact(n: u64) -> u64 { (1..=n).product() }\n"
                    "fn main() {\n"
                    "    let v = fact(6);\n"
                    "    fs::write(\"rust_out.txt\", format!(\"fact6={}\\n\", v)).unwrap();\n"
                    "    println!(\"RUSTC_PROG1_OK fact6={}\", v);\n"
                    "}\n"
                )
                b64_rs1 = base64.b64encode(rs_prog1.encode()).decode()
                sh.send(f"python3 -c \"import base64; open('hello.rs','wb').write(base64.b64decode('{b64_rs1}'))\"")
                out_r1 = sh.send_body(
                    f"sh -c '{env_prefix} rustc hello.rs -o hello && ./hello && cat rust_out.txt'",
                    timeout=120.0,
                )
                assert "RUSTC_PROG1_OK fact6=720" in out_r1 and "fact6=720" in out_r1, f"Rust program 1 failed: {out_r1!r}"

                cargo_toml = (
                    "[package]\n"
                    "name = \"sb_demo\"\n"
                    "version = \"0.1.0\"\n"
                    "edition = \"2021\"\n"
                )
                rs_prog2 = (
                    "fn main() {\n"
                    "    let sum: i32 = (1..=10).sum();\n"
                    "    println!(\"CARGO_PROG2_OK sum={}\", sum);\n"
                    "}\n"
                )
                b64_toml = base64.b64encode(cargo_toml.encode()).decode()
                b64_rs2 = base64.b64encode(rs_prog2.encode()).decode()
                sh.send(
                    f"python3 -c \"import base64, os; os.makedirs('demo_app/src', exist_ok=True); "
                    f"open('demo_app/Cargo.toml','wb').write(base64.b64decode('{b64_toml}')); "
                    f"open('demo_app/src/main.rs','wb').write(base64.b64decode('{b64_rs2}'))\""
                )
                out_r2 = sh.send_body(
                    f"sh -c 'cd demo_app && {env_prefix} cargo run --quiet'",
                    timeout=180.0,
                )
                assert "CARGO_PROG2_OK sum=55" in out_r2, f"Rust Cargo program 2 failed: {out_r2!r}"

                assert not os.path.exists(rustup_home) and not os.path.exists(cargo_home), "rustup leaked to host!"
                assert not os.path.exists(os.path.join(wd, "rust_out.txt")), "rust_out.txt leaked to host!"

                if do_commit:
                    os.write(sh.master, b"sbx commit --replace\n")
                    tok, out_c0 = sh.wait_any(["selected] > ", "(y/N): "], timeout=90.0)
                    assert tok is not None, f"commit prompt did not appear:\n{out_c0[-600:]}"
                    if tok == "selected] > ":
                        out_d = sh.send("d", expect="(y/N): ", timeout=60.0)
                        assert "(y/N): " in out_d, f"commit confirm did not appear:\n{out_d[-400:]}"
                    out_done = self.confirm_and_auth_commit(sh, timeout=240.0)
                    assert "Committed " in out_done and "to the real filesystem" in out_done, f"rustup commit failed:\n{out_done[-800:]}"
                else:
                    out_rb = sh.send_body("sbx rollback", timeout=90.0)
                    assert "Rolled back all pending sandbox changes" in out_rb, f"rollback failed: {out_rb!r}"
                    out_gone = sh.send_body(
                        f"sh -c '(test -d \"{cargo_home}\" || test -f hello) && echo STILL_PRESENT || echo GONE_OK'"
                    )
                    assert "GONE_OK" in out_gone, f"rustup/build artifacts still present after rollback: {out_gone!r}"
            finally:
                sh.close()

            if do_commit:
                host_bin = os.path.join(cargo_home, "bin", "rustc")
                host_cargo = os.path.join(cargo_home, "bin", "cargo")
                host_hello = os.path.join(wd, "hello")
                assert os.path.isfile(host_bin) and os.access(host_bin, os.X_OK), f"committed rustc missing on host: {host_bin}"
                assert os.path.isfile(host_hello) and os.access(host_hello, os.X_OK), "committed hello binary missing on host"
                env_host = os.environ.copy()
                env_host["RUSTUP_HOME"] = rustup_home
                env_host["CARGO_HOME"] = cargo_home
                env_host["PATH"] = f"{os.path.join(cargo_home, 'bin')}:{env_host.get('PATH', '')}"
                vr = subprocess.run([host_bin, "--version"], env=env_host, capture_output=True, text=True, timeout=15)
                assert vr.returncode == 0 and "rustc " in vr.stdout, f"host rustc --version failed: {vr.stdout} {vr.stderr}"
                hr = subprocess.run([host_hello], cwd=wd, capture_output=True, text=True, timeout=15)
                assert hr.returncode == 0 and "RUSTC_PROG1_OK fact6=720" in hr.stdout, f"host ./hello failed: {hr.stdout} {hr.stderr}"
                cr = subprocess.run([host_cargo, "run", "--quiet"], cwd=os.path.join(wd, "demo_app"), env=env_host, capture_output=True, text=True, timeout=60)
                assert cr.returncode == 0 and "CARGO_PROG2_OK sum=55" in cr.stdout, f"host cargo run failed: {cr.stdout} {cr.stderr}"
                return f"{tool} installed {rustc_ver} -> ran rustc+cargo -> committed to host & verified"
            else:
                assert not os.path.exists(rustup_home) and not os.path.exists(cargo_home), "rustup leaked to host!"
                assert not os.path.exists(os.path.join(wd, "hello")), "hello leaked to host!"
                # Re-run rustc and ./hello on real host after exiting sandbox and expect failure (no leak)
                env_host = os.environ.copy()
                env_host["RUSTUP_HOME"] = rustup_home
                env_host["CARGO_HOME"] = cargo_home
                rr = subprocess.run(
                    ["sh", "-c", f'"{os.path.join(cargo_home, "bin", "rustc")}" --version'],
                    cwd=wd, env=env_host, capture_output=True, text=True, timeout=15,
                )
                assert rr.returncode != 0 and "rustc " not in rr.stdout, (
                    f"rolled-back rustc unexpectedly ran on host (rc={rr.returncode}): {rr.stdout} {rr.stderr}"
                )
                hr = subprocess.run(
                    ["sh", "-c", "./hello"],
                    cwd=wd, capture_output=True, text=True, timeout=15,
                )
                assert hr.returncode != 0 and "RUSTC_PROG1_OK" not in hr.stdout, (
                    f"rolled-back ./hello unexpectedly ran on host (rc={hr.returncode}): {hr.stdout} {hr.stderr}"
                )
                return f"{tool} installed {rustc_ver} -> ran rustc+cargo -> rolled back cleanly (host exec rejected)"
        finally:
            shutil.rmtree(rustup_home, ignore_errors=True)
            shutil.rmtree(cargo_home, ignore_errors=True)
            shutil.rmtree(wd, ignore_errors=True)

    # T16: Unified `sb` help, non-collision, and redesigned toggleable auto-commit
    def t16_sb_help_and_auto_commit_toggle(self):
        wd = tempfile.mkdtemp(prefix="sb_e2e_t16_", dir=self.home)
        try:
            # 1. Verify `sbx help`, `sbx help commit`, and `sbx auto-commit status`
            sh = self.spawn(["-ws", wd])
            try:
                out_h = sh.send_body("sbx help")
                for expected_cmd in ("sbx status", "sbx commit", "sbx rollback", "sbx savepoint", "sbx auto-commit"):
                    assert expected_cmd in out_h, f"sbx help missing {expected_cmd!r}: {out_h!r}"
                out_hc = sh.send_body("sbx help commit")
                assert "--markers" in out_hc and "Auto-Commit" in out_hc, f"sbx help commit incomplete: {out_hc!r}"
                out_ac0 = sh.send_body("sbx auto-commit status")
                assert "disabled" in out_ac0, f"expected auto-commit disabled initially: {out_ac0!r}"
                out_bare = sh.send_body("help savepoint")
                assert "sbx savepoint" in out_bare, f"help savepoint failed: {out_bare!r}"
            finally:
                sh.close()

            # 2. Redesigned -ac mode: does NOT auto-commit after normal commands, commits prompt-free on `sbx commit`, and can be turned off
            if self.can_commit():
                env_ac = {"SANDBOX_PASSWORD": self.password} if self.password else None
                sh2 = self.spawn(["-ws", wd, "--auto-commit"], env=env_ac)
                try:
                    sh2.send("echo staged_only > f1.txt")
                    assert not os.path.exists(os.path.join(wd, "f1.txt")), "auto-commit leaked f1.txt before 'sbx commit'!"
                    out_c1 = sh2.send_body("sbx commit", timeout=30.0)
                    assert "Committed 1 file(s)" in out_c1, f"prompt-free sbx commit failed: {out_c1!r}"
                    assert os.path.exists(os.path.join(wd, "f1.txt")), "f1.txt not committed after 'sbx commit'!"

                    out_off = sh2.send_body("sbx auto-commit off")
                    assert "disabled" in out_off, f"sbx auto-commit off failed: {out_off!r}"
                    sh2.send("echo needs_confirm > f2.txt")
                    out_c2 = sh2.send("sbx commit", expect="(y/N): ", timeout=20.0)
                    assert "(y/N): " in out_c2, f"expected confirmation prompt after auto-commit off: {out_c2!r}"
                    sh2.send("n")
                    assert not os.path.exists(os.path.join(wd, "f2.txt")), "cancelled commit wrote f2.txt!"
                finally:
                    sh2.close()
                return "sbx help + prompt-free -ac + sbx auto-commit off verified"
            return "sbx help + help <cmd> + sbx auto-commit status verified"
        finally:
            shutil.rmtree(wd, ignore_errors=True)

    def run_all(self):
        cases = [
            ("T01 Shell basics (pipes/redir/env/cmdsub)", self.t01_shell_basics),
            ("T02 FS isolation (workspace + /tmp + /etc/hosts)", self.t02_fs_isolation),
            ("T03 Filter & Sort (CLI + interactive prompt)", self.t03_filter_and_sort),
            ("T04 Savepoint & history rollback", self.t04_savepoint_and_history_rollback),
            ("T05 Selective rollback (-i --name & -f)", self.t05_selective_rollback),
            ("T06 Selective commit ($HOME + PAM + disk size)", self.t06_selective_commit_home),
            ("T07 Root-assisted commit (/etc system path)", self.t07_root_assisted_commit),
            ("T08 Conflict detection & --markers merge", self.t08_conflict_detection_and_merge),
            ("T09 --allow-write direct pass-through", self.t09_allow_write),
            ("T10 Privilege virtualization (sudo/su/chown)", self.t10_sudo_su_chown),
            ("T11a Package install + in-session rollback", self.t11a_package_install_and_rollback),
            ("T11b Package install + commit to real host", self.t11b_package_install_and_commit),
            ("T12 Strict / untrusted mode hardening", self.t12_strict_mode),
            ("T13 Cleanup zero leaks (exit + SIGTERM)", self.t13_cleanup_no_leaks),
            ("T14 Curl/wget install (nvm + Node.js) -> JS programs -> rollback", self.t14_curl_install_nvm_rollback),
            ("T15 Wget/curl install (rustup + rustc/cargo) -> Rust programs", self.t15_curl_wget_install_rustup),
            ("T16 Unified sbx help & toggleable auto-commit", self.t16_sb_help_and_auto_commit_toggle),
        ]
        for name, fn in cases:
            self.run_case(name, fn)

        passed = sum(1 for _, st, _, _ in self.results if st in ("PASS", "PASS_CACHED"))
        cached = sum(1 for _, st, _, _ in self.results if st == "PASS_CACHED")
        failed = sum(1 for _, st, _, _ in self.results if st == "FAIL")
        skipped = sum(1 for _, st, _, _ in self.results if st == "SKIP")
        mode_hdr = f" ({self.memcheck.upper()})" if self.memcheck != "none" else ""
        pass_lbl = f"{self.color.green('PASS')}: {passed}" + (f" ({cached} cached)" if cached else "")
        fail_lbl = f"{self.color.red('FAIL') if failed else 'FAIL'}: {failed}"
        skip_lbl = f"{self.color.yellow('SKIP') if skipped else 'SKIP'}: {skipped}"
        print(f"\nSUMMARY{mode_hdr}")
        print(f"Total: {len(self.results)} | {pass_lbl} | {fail_lbl} | {skip_lbl}")
        if failed:
            for name, st, _, err in self.results:
                if st == "FAIL":
                    print(f"  {self.color.red('FAILED')} -> {name}: {err}")
            if self.cache:
                print(self.color.dim(f"  Tip: re-run with --resume to skip already-passed tests (cache: {self.cache.path})"))
        return 1 if failed else 0


def resolve_runs(args) -> list:
    """Resolve list of (memcheck_mode, binary_path) runs from CLI arguments."""
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    default_asan = os.path.join(repo_root, "build", "sandboxshell")
    default_vg_candidates = [
        os.path.join(repo_root, "build-valgrind", "sandboxshell"),
        os.path.join(repo_root, "build-release", "sandboxshell"),
    ]
    default_vg = next((p for p in default_vg_candidates if os.path.isfile(p)), "")

    mode = args.memcheck
    if mode == "auto":
        if args.asan_bin or args.valgrind_bin:
            mode = "both" if (args.asan_bin and args.valgrind_bin) else ("asan" if args.asan_bin else "valgrind")
        elif args.bin:
            if binary_has_asan(args.bin):
                mode = "asan"
            elif shutil.which("valgrind"):
                mode = "valgrind"
            else:
                mode = "none"
        else:
            has_a = os.path.isfile(default_asan) and binary_has_asan(default_asan)
            has_v = bool(default_vg) and bool(shutil.which("valgrind")) and not binary_has_asan(default_vg)
            if has_a and has_v:
                mode = "both"
            elif has_a:
                mode = "asan"
            elif has_v:
                mode = "valgrind"
            else:
                raise SystemExit("No sandboxshell binary found; pass --bin, --asan-bin, or --valgrind-bin.")

    runs = []
    if mode in ("asan", "both"):
        asan_bin = args.asan_bin or (args.bin if args.bin and binary_has_asan(args.bin) else default_asan)
        if not asan_bin or not os.path.isfile(asan_bin):
            raise SystemExit(f"ASan binary not found: {asan_bin!r} (build Debug with -DSANDBOX_ENABLE_SANITIZERS=ON)")
        if not binary_has_asan(asan_bin):
            raise SystemExit(f"Binary {asan_bin} is NOT instrumented with ASan; pass --asan-bin pointing to a Debug/ASan build.")
        runs.append(("asan", asan_bin))

    if mode in ("valgrind", "both"):
        if not shutil.which("valgrind"):
            raise SystemExit("valgrind is not installed on PATH.")
        vg_bin = args.valgrind_bin or (args.bin if args.bin and not binary_has_asan(args.bin) else default_vg)
        if not vg_bin or not os.path.isfile(vg_bin):
            raise SystemExit(f"Non-ASan binary for Valgrind not found: {vg_bin!r} (build with -DSANDBOX_ENABLE_SANITIZERS=OFF)")
        if binary_has_asan(vg_bin):
            raise SystemExit(f"Binary {vg_bin} is instrumented with ASan and cannot run under Valgrind; pass --valgrind-bin pointing to a non-ASan build.")
        runs.append(("valgrind", vg_bin))

    if mode == "none":
        b = args.bin or default_vg or default_asan
        if not b or not os.path.isfile(b):
            raise SystemExit(f"sandboxshell binary not found: {b!r}")
        runs.append(("none", b))

    return runs


def main():
    ap = argparse.ArgumentParser(description="SandboxShell E2E test suite with per-test ASan/UBSan and Valgrind checks")
    ap.add_argument("--bin", default="", help="Path to sandboxshell binary (for single-mode runs)")
    ap.add_argument("--asan-bin", default="", help="Path to ASan+UBSan-instrumented sandboxshell binary")
    ap.add_argument("--valgrind-bin", default="", help="Path to non-ASan sandboxshell binary (with debug symbols) for Valgrind")
    ap.add_argument(
        "--memcheck",
        choices=("auto", "none", "asan", "valgrind", "both"),
        default="auto",
        help="Memory safety checker per test: auto, none, asan, valgrind, or both (default: auto)",
    )
    ap.add_argument("--no-leak-fail", action="store_true", help="Do not fail tests on memory leaks (still fail on invalid memory accesses)")
    ap.add_argument("--keep-mem-logs", default="", help="Directory to retain per-test ASan/Valgrind logs")
    ap.add_argument("--filter", default="", help="Regex filter on test names (e.g. 'T01|T02|T13')")
    ap.add_argument("--password", default=os.environ.get("E2E_PASSWORD", ""), help="User login/sudo password")
    ap.add_argument("--skip-pkg", action="store_true", help="Skip live package/script install tests (T11, T14, T15)")
    ap.add_argument("--skip-root-commit", action="store_true", help="Skip /etc root-assisted commit test")
    ap.add_argument("--cmd-timeout", type=float, default=25.0, help="Default PTY command/start timeout in seconds")
    ap.add_argument("--resume", action="store_true", help="Skip tests that already passed in the pass cache for this binary & script")
    ap.add_argument(
        "--cache-file",
        default=os.path.join(tempfile.gettempdir(), "sandboxshell_e2e_pass_cache.json"),
        help="Path to pass-cache JSON file (default: /tmp/sandboxshell_e2e_pass_cache.json)",
    )
    ap.add_argument("--clear-cache", action="store_true", help="Clear the pass cache before running")
    ap.add_argument(
        "--color",
        choices=("auto", "always", "never"),
        default="auto",
        help="Colorize PASS/FAIL/SKIP output (default: auto)",
    )
    args = ap.parse_args()

    if args.clear_cache:
        PassCache.clear(args.cache_file)

    if not args.skip_pkg:
        try:
            st = os.statvfs("/tmp")
            free_mib = (st.f_bavail * st.f_frsize) // (1024 * 1024)
            if free_mib < 1500:
                print(
                    f"\033[33m[NOTE] /tmp currently has only {free_mib} MiB free.\n"
                    f"       If running inside a browser/VM (e.g. unkernel), increase VM memory to >= 3072 MiB\n"
                    f"       (Settings -> Memory or ?mem=3072) before running E2E tests to avoid\n"
                    f"       'No space left on device' in T15 (rustup/cargo).\033[0m",
                    flush=True,
                )
        except OSError:
            pass

    runs = resolve_runs(args)
    overall_rc = 0
    for mem_mode, bin_path in runs:
        print(f"\n>>> Running E2E suite [memcheck={mem_mode}] binary={bin_path}", flush=True)
        runner = Runner(
            bin_path,
            args.password,
            args.skip_pkg,
            args.skip_root_commit,
            cmd_timeout=args.cmd_timeout,
            memcheck=mem_mode,
            check_leaks=not args.no_leak_fail,
            keep_mem_logs=args.keep_mem_logs,
            name_filter=args.filter,
            color_mode=args.color,
            cache_file=args.cache_file,
            resume_cached=args.resume,
        )
        rc = runner.run_all()
        if rc != 0:
            overall_rc = rc
    sys.exit(overall_rc)


if __name__ == "__main__":
    main()
