#ifndef CONTAINER_H
#define CONTAINER_H

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Linux Namespace-Based Process Container for SandboxShell
 * This header defines the interface for creating, managing, and entering
 * unprivileged process containers in SandboxShell. Containerization leverages
 * Linux kernel namespaces (CLONE_NEWUSER, CLONE_NEWNS, CLONE_NEWUTS) and
 * OverlayFS / bind-mounts to provide per-process filesystem isolation without
 * requiring system-wide root privileges.
 *
 * Kernel Subsystems & Features:
 *   - User Namespaces (user_namespaces(7)): Maps host UID to root (UID 0) inside.
 *   - Mount Namespaces (mount_namespaces(7)): Detaches private mounts from host.
 *   - UTS Namespaces (uts_namespaces(7)): Isolates host and domain names.
 *   - OverlayFS (Documentation/filesystems/overlayfs.rst): Transparent COW layer.
 */

/**
 * @struct Container
 * @brief Encapsulates container configuration and namespace capabilities.
 *
 * @var Container::sandbox_root
 *   Absolute path on the host filesystem where sandbox working files,
 *   overlay upper layers (upper/), workdirs (.work/), sidecar metadata
 *   (.sandbox_meta/), and execution shims (.sandbox_bin/) reside.
 *   Buffer size 4096 matches Linux PATH_MAX.
 *
 * @var Container::can_newuser
 *   Capability flag (1 = permitted, 0 = unsupported/prohibited).
 *   Indicates whether CLONE_NEWUSER can be invoked via unshare(2).
 *   Required on unprivileged systems to create mount and UTS namespaces.
 *
 * @var Container::can_newns
 *   Capability flag (1 = permitted, 0 = unsupported/prohibited).
 *   Indicates whether private mount namespaces (CLONE_NEWNS) can be created.
 *   Enables private OverlayFS, tmpfs, and bind-mount configurations.
 *
 * @var Container::can_newuts
 *   Capability flag (1 = permitted, 0 = unsupported/prohibited).
 *   Indicates whether UTS namespaces (CLONE_NEWUTS) can be created to isolate
 *   the hostname (e.g. sethostname("sandbox")).
 */
typedef struct {
    char sandbox_root[4096];
    int can_newuser;
    int can_newns;
    int can_newuts;
    int can_newnet;
    int can_newipc;
    int can_newpid;
    int strict_mode;
    int apparmor_userns_restricted;
    char *allowed_writes[256];
    int allowed_write_count;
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
 * @brief Enable or disable hardened strict/untrusted isolation mode.
 * When enabled, Container_enter() activates CLONE_NEWNET, CLONE_NEWIPC,
 * CLONE_NEWPID (with fresh /proc and automatic child reaping on exit),
 * masks /run, /dev/shm, /var/tmp, GUI sockets and sensitive $HOME credential
 * paths, drops GUI/agent environment variables, sets PR_SET_NO_NEW_PRIVS,
 * and installs a seccomp-bpf syscall filter.
 * @param c       Pointer to Container struct.
 * @param enable  Non-zero to enable strict mode, 0 for default dev mode.
 */
void Container_set_strict(Container *c, int enable);

/**
 * @brief Enter the isolated container environment.
 * Must be executed in the child process immediately after fork(2) and before
 * execvp(2). Configures namespaces, identity mapping, OverlayFS layers, volatile
 * tmpfs mounts, DrvFS bind-mounts, and the fake sudo execution shim.
 * @param c  Pointer to Container struct initialized by Container_create().
 * @return 0 on success, -1 on failure (degraded execution should proceed).
 */
int Container_enter(Container *c);

/**
 * @brief Release memory associated with the Container handle.
 * Because namespace and mount configurations are maintained by the kernel
 * per-process, destroying the parent-side struct has no effect on running
 * child processes.
 * @param c  Pointer to Container struct (safely ignored if NULL).
 */
void Container_destroy(Container *c);

#ifdef __cplusplus
}
#endif

#endif /* CONTAINER_H */
