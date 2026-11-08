#ifndef CONTAINER_H
#define CONTAINER_H

/**
 * ============================================================================
 * Linux Namespace-Based Process Container for SandboxShell
 * ============================================================================
 *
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
 * ============================================================================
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
    char sandbox_root[4096]; /* Path to sandbox root directory (PATH_MAX) */
    int can_newuser;         /* 1 = CLONE_NEWUSER is permitted            */
    int can_newns;           /* 1 = CLONE_NEWNS  is permitted             */
    int can_newuts;          /* 1 = CLONE_NEWUTS is permitted             */
} Container;

/**
 * @brief Probe available Linux kernel namespaces and allocate a Container handle.
 *
 * Algorithm:
 *   1. Allocates a zero-initialized `Container` instance on the heap using calloc.
 *   2. Copies the sanitized `sandbox_root` path into the container struct.
 *   3. Probes kernel namespace availability in a safe, throw-away child process
 *      using `probe_unshare()` to prevent altering the parent process's state:
 *        a. Tests `CLONE_NEWUSER` capability.
 *        b. If user namespaces are supported, tests combined unshares
 *           (`CLONE_NEWUSER | CLONE_NEWNS` and `CLONE_NEWUSER | CLONE_NEWUTS`).
 *        c. If user namespaces are unavailable (e.g., restricted by sysctl
 *           kernel.unprivileged_userns_clone=0), tests if the process already
 *           possesses `CAP_SYS_ADMIN` to unshare mount/UTS directly.
 *   4. Returns the initialized handle.
 *
 * @param sandbox_root  Absolute path to the sandbox mirror root directory.
 * @return Heap-allocated Container pointer (never NULL under normal memory conditions).
 */
Container *Container_create(const char *sandbox_root);

/**
 * @brief Enter the isolated container environment.
 *
 * Must be executed in the child process immediately after fork(2) and before
 * execvp(2). Configures namespaces, identity mapping, OverlayFS layers, volatile
 * tmpfs mounts, DrvFS bind-mounts, and the fake sudo execution shim.
 *
 * Step-by-Step Algorithm:
 *   1. Pre-capture real UID and GID before namespace decoupling.
 *   2. Assemble namespace flags based on capabilities probed during creation:
 *      `CLONE_NEWUSER`, `CLONE_NEWNS`, and `CLONE_NEWUTS`.
 *   3. Invoke `unshare(flags)`:
 *      - If unshare fails or flags==0, falls back gracefully to degraded mode
 *        (sets SANDBOXSHELL_ACTIVE=1, returns -1 or 0).
 *   4. Remap User and Group Identities (`setup_id_maps`):
 *      - Writes "deny" to `/proc/self/setgroups` (Linux >= 3.19 requirement).
 *      - Writes "0 <real_uid> 1" to `/proc/self/uid_map` (maps caller to UID 0).
 *      - Writes "0 <real_gid> 1" to `/proc/self/gid_map` (maps caller to GID 0).
 *   5. Configure Private Mount Namespace:
 *      a. Marks the root mount hierarchy recursively private:
 *         `mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)`
 *         ensuring no sandbox mount events leak back to host mount tables.
 *      b. Generates and installs the fake sudo wrapper script into
 *         `<sandbox_root>/.sandbox_bin/sudo` and prepends it to `$PATH`.
 *      c. Mounts OverlayFS layers over system directories:
 *         `$HOME`, `/usr`, `/usr/local`, `/opt`, `/etc`, `/var/lib`.
 *         Each overlay combines a host lowerdir, an isolated upperdir in the
 *         sandbox, and a dedicated workdir with `userxattr` support.
 *      d. Mounts in-memory tmpfs over volatile runtime directories:
 *         `/var/log`, `/var/cache`, `/run` (never touching disk).
 *      e. Handles Current Working Directory (CWD):
 *         - For Windows DrvFS mounts (`/mnt/*` in WSL): establishes recursive
 *           private bind-mounts to the sandbox mirror directory.
 *         - For Linux native paths: layers OverlayFS directly over CWD.
 *         - Re-enters `chdir(cwd)` so `current->fs->pwd` in the kernel
 *           points inside the newly attached mount layer.
 *   6. Configure UTS Namespace:
 *      - Invokes `sethostname("sandbox", 7)` to isolate container identity.
 *   7. Inherits Network & GUI:
 *      - Leaves network namespace attached (CLONE_NEWNET is omitted) so curl,
 *        wget, and git function seamlessly.
 *      - Leaves DISPLAY and WAYLAND_DISPLAY environment variables intact.
 *   8. Sets `SANDBOXSHELL_ACTIVE=1` in the environment.
 *
 * @param c  Pointer to Container struct initialized by Container_create().
 * @return 0 on success, -1 on failure (degraded execution should proceed).
 */
int Container_enter(Container *c);

/**
 * @brief Release memory associated with the Container handle.
 *
 * Because namespace and mount configurations are maintained by the kernel
 * per-process, destroying the parent-side struct has no effect on running
 * child processes.
 *
 * @param c  Pointer to Container struct (safely ignored if NULL).
 */
void Container_destroy(Container *c);

#endif /* CONTAINER_H */
