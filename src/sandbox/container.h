#ifndef CONTAINER_H
#define CONTAINER_H

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @file container.h
 * @brief Linux Namespace-Based Process Container for SandboxShell
 *
 * This header defines the interface for creating, managing, and entering
 * unprivileged process containers in SandboxShell. Containerization leverages
 * Linux kernel namespaces and OverlayFS / bind-mounts to provide per-process
 * isolation without requiring system-wide root privileges.
 *
 * About STRICT MODE:
 *      - Fail-Closed Policy: Refuses to start as real root (UID 0), rejects `--allow-write`
 *        and `--auto-commit`, and aborts child startup if `CLONE_NEWNS` is unavailable.
 *      - Extra Kernel Namespaces:
 *          * `CLONE_NEWNET`: Completely detaches host network interfaces (no outbound/LAN access).
 *          * `CLONE_NEWIPC`: Isolates System V IPC and POSIX message queues.
 *          * `CLONE_NEWPID`: Spawns a private PID 1 init shim mounting a fresh `/proc` and
 *            setting `PR_SET_PDEATHSIG(SIGKILL)` so every background/orphan child is
 *            reaped immediately when the command exits.
 *      - Filesystem & Credential Masking:
 *          * `/tmp` mounts with an empty lowerdir (hiding `/tmp/.X11-unix` and host temp files).
 *          * `/var/log`, `/run`, `/dev/shm`, and `/var/tmp` (or `sandbox_root` directly if
 *            CWD lies under `/var/tmp`) are replaced with empty volatile `tmpfs` mounts.
 *          * `/mnt/wslg` and `/sys` are masked read-only; `/etc/shadow` and `/etc/gshadow`
 *            are bind-mounted to read-only `/dev/null`.
 *          * Sensitive `$HOME` credential directories (`~/.ssh`, `~/.gnupg`, `~/.aws`,
 *            `~/.kube`, `~/.docker`, `~/.config/gcloud`, `~/.azure`, `~/.pki`) are masked
 *            with empty read-only `tmpfs`, and credential files (`~/.netrc`,
 *            `~/.git-credentials`, `~/.npmrc`, `~/.pypirc`) with read-only `/dev/null`.
 *      - Environment & Shim Hardening:
 *          * Maps the user namespace directly to the real non-root UID/GID (never UID 0)
 *            for regular commands; when a command is explicitly launched with `sudo` at
 *            the SandboxShell prompt (`strict_sudo`), maps container UID 0 to the caller's
 *            unprivileged host UID so offline local installers (`rpm -i`, `dpkg -i`,
 *            `make install`) can write into OverlayFS system paths while retaining zero
 *            host privileges, offline networking, secret masking, PID/IPC isolation,
 *            zero capabilities, `NO_NEW_PRIVS`, and the strict `seccomp-bpf` filter.
 *          * Scrubs `DISPLAY`, `WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR`, `XAUTHORITY`,
 *            `PULSE_SERVER`, `DBUS_SESSION_BUS_ADDRESS`, `SSH_AUTH_SOCK`, `SSH_AGENT_PID`,
 *            `GPG_AGENT_INFO`, and `DOCKER_HOST`; sets `SANDBOXSHELL_STRICT=1`.
 *          * Binds a read-only self-only `su` shim over `/usr/bin/su` (and `/bin/su`) so
 *            `su $USER` can launch the user's interactive shell inside the same strict
 *            sandbox while rejecting switching to `root` or any other user, and binds a
 *            read-only `sudo` stub (denying elevation inside subshells, or executing
 *            directly in sandbox-only UID 0 when `strict_sudo` is active).
 *      - Capability Drop & Seccomp-BPF Filter:
 *          * Clears ambient, bounding, effective, permitted, and inheritable Linux
 *            capabilities to zero (`CapEff = 0`, `CapBnd = 0`).
 *          * Enables `PR_SET_NO_NEW_PRIVS` and installs an architecture-verified
 *            `seccomp-bpf` filter returning `EPERM` on high-risk kernel/escape syscalls
 *            (`ptrace`, `process_vm_readv/writev`, `bpf`, `io_uring_*`, `userfaultfd`,
 *            `perf_event_open`, `kexec_*`, `init/finit/delete_module`, `mount`/`umount2`/
 *            `fsopen`/`move_mount`/`pivot_root`/`chroot`, `unshare`/`setns`, `mknod*`,
 *            `open_by_handle_at`, `keyctl`/`add_key`/`request_key`, `quotactl*`, `syslog`,
 *            `reboot`, `swapon`/`swapoff`, `iopl`/`ioperm`).
 */

/**
 * @struct Container
 * @brief Encapsulates container configuration and namespace capabilities.
 */
typedef struct {
    char sandbox_root[4096]; // Absolute host path holding overlay upper/, .work/, .sandbox_meta/, and shims (PATH_MAX)
    int can_newuser; // 1 if unprivileged CLONE_NEWUSER is permitted, 0 if unsupported/prohibited
    int can_newns; // 1 if private mount namespaces (CLONE_NEWNS) can be created, 0 otherwise
    int can_newuts; // 1 if UTS namespaces (CLONE_NEWUTS) can isolate hostname, 0 otherwise
    int can_newnet; // 1 if network namespaces (CLONE_NEWNET) can be created (used in strict mode), 0 otherwise
    int can_newipc; // 1 if IPC namespaces (CLONE_NEWIPC) can be created (used in strict mode), 0 otherwise
    int can_newpid; // 1 if PID namespaces (CLONE_NEWPID) can be created (used in strict mode), 0 otherwise
    int strict_mode; // 1 to enforce hardened isolation (net/ipc/pid/seccomp/masking), 0 for default dev mode
    int strict_sudo; // 1 for per-command offline local install via `sudo` inside strict mode (sandbox UID 0, still 0 caps/seccomp/offline)
    int apparmor_userns_restricted; // 1 if kernel.apparmor_restrict_unprivileged_userns blocks unprivileged userns
    char *allowed_writes[256]; // Canonical host paths bind-mounted directly through the overlay (ignored in strict mode)
    int allowed_write_count; // Number of registered paths in allowed_writes (max 256)
    char *snapshot_roots[32]; // Canonical host paths overlaid using immutable <sandbox_root>/lower_snap<path>
    int snapshot_root_count; // Number of registered paths in snapshot_roots (max 32)
} Container;

/**
 * @brief Probe available Linux kernel namespaces and allocate a Container handle.
 * @param sandbox_root  Absolute path to the sandbox mirror root directory.
 * @return Heap-allocated Container pointer (never NULL under normal memory conditions).
 */
Container *Container_create(const char *sandbox_root);

/**
 * @brief Register a canonical host path to pass through directly (bypass OverlayFS).
 * Ignored when strict mode is enabled.
 * @param c     Pointer to Container struct.
 * @param path  Canonical absolute path on the host filesystem.
 */
void Container_add_allow_write(Container *c, const char *path);

/**
 * @brief Register a canonical host directory whose OverlayFS lowerdir should be
 *        backed by `<sandbox_root>/lower_snap<path>` (Snapshot Isolation / Repeatable Read)
 *        instead of the live host directory.
 * @param c     Pointer to Container struct.
 * @param path  Canonical absolute directory path previously captured by Sandbox_create_snapshot().
 */
void Container_add_snapshot_root(Container *c, const char *path);

/**
 * @brief Enable or disable hardened strict/untrusted isolation mode.
 * When enabled, Container_enter() activates CLONE_NEWNET, CLONE_NEWIPC,
 * CLONE_NEWPID (with fresh /proc and automatic child reaping on exit),
 * masks /run, /dev/shm, /var/tmp, GUI sockets and sensitive $HOME credential
 * paths, drops GUI/agent environment variables, sets PR_SET_NO_NEW_PRIVS,
 * and installs a seccomp-bpf syscall filter.
 * @param c Pointer to Container struct.
 * @param enable Non-zero to enable strict mode, 0 for default dev mode.
 */
void Container_set_strict(Container *c, int enable);

/**
 * @brief Enable sandbox-only fake-root (`sudo`) for a single strict-mode command
 *        invoked directly at the SandboxShell prompt (e.g. offline `sudo rpm -i`
 *        or `sudo dpkg -i`).
 *
 * Preserves all strict-mode kernel boundaries: offline network (`CLONE_NEWNET`),
 * isolated IPC & PID namespaces (with orphan reaping), masked `$HOME` credentials,
 * scrubbed GUI/agent env, zero Linux capabilities (`CapEff=0`, `CapBnd=0`),
 * `PR_SET_NO_NEW_PRIVS`, and the strict `seccomp-bpf` syscall filter.
 * Ignored unless strict mode is also enabled.
 *
 * @param c Pointer to Container struct (safely ignored if NULL).
 * @param enable Non-zero to enable strict-mode local install `sudo`, 0 to disable.
 */
void Container_set_strict_sudo(Container *c, int enable);

/**
 * @brief Enter the isolated container environment.
 * Must be executed in the child process immediately after fork(2) and before
 * execvp(2). Configures namespaces, identity mapping, OverlayFS layers, volatile
 * tmpfs mounts, DrvFS bind-mounts, and the fake sudo execution shim.
 * @param c Pointer to Container struct initialized by Container_create().
 * @return 0 on success, -1 on failure (degraded execution should proceed).
 */
int Container_enter(Container *c);

/**
 * @brief Release memory associated with the Container handle.
 * Because namespace and mount configurations are maintained by the kernel
 * per-process, destroying the parent-side struct has no effect on running
 * child processes.
 * @param c Pointer to Container struct (safely ignored if NULL).
 */
void Container_destroy(Container *c);

#ifdef __cplusplus
}
#endif

#endif /* CONTAINER_H */
