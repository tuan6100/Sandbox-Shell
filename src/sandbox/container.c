/**
 * ============================================================================
 * Linux Namespace-Based Process Container Implementation
 * ============================================================================
 *
 * This module provides process-level containerization and filesystem isolation
 * for commands executed inside SandboxShell.
 *
 * Core Architectural Concepts:
 * ----------------------------
 * 1. Rootless User Namespaces (CLONE_NEWUSER):
 *    Allows an unprivileged user process to create a private user namespace where
 *    its real host UID/GID is mapped to root (UID 0 / GID 0). This grants the
 *    capabilities CAP_SYS_ADMIN, CAP_DAC_OVERRIDE, etc., confined strictly to
 *    the namespace, allowing mount and filesystem configuration without sudo.
 *
 * 2. Mount Namespaces (CLONE_NEWNS) & Mount Propagation:
 *    Creates a private mount hierarchy detached from the host. Applying
 *    `MS_REC | MS_PRIVATE` prevents mount events within the sandbox from
 *    propagating to the parent or host operating system.
 *
 * 3. OverlayFS (Copy-On-Write Filesystem):
 *    Layers an upper directory (writable, stored under <sandbox_root>/upper) over
 *    host system directories (lowerdir, read-only). Any write, modification, or
 *    package installation takes place in the upper layer without touching the host.
 *
 * 4. Fake Sudo Shim Injection:
 *    Because the Linux kernel automatically disables setuid execution inside
 *    user namespaces, the real /usr/bin/sudo fails. SandboxShell generates a
 *    lightweight POSIX shell script shim at `<sandbox_root>/.sandbox_bin/sudo`
 *    and prepends it to $PATH so nested sudo calls execute transparently.
 *
 * 5. Volatile Memory Tmpfs:
 *    Mounts temporary, memory-backed filesystems over ephemeral directories
 *    (/var/log, /var/cache, /run) to eliminate unnecessary disk I/O and isolate
 *    runtime lock/pid files.
 * ============================================================================
 */

/* Feature test macro: enables non-standard GNU/Linux extensions (unshare, sethostname, etc.) */
#define _GNU_SOURCE
#include "container.h"

/*
 * ----------------------------------------------------------------------------
 * Kernel and System Header Dependencies
 * ----------------------------------------------------------------------------
 */
#include <dirent.h>    /* opendir, readdir, closedir, struct dirent: directory traversal */
#include <errno.h>     /* errno, EEXIST, ENOENT, EPERM: system call error reporting      */
#include <fcntl.h>     /* open, O_WRONLY, O_CREAT, O_TRUNC: low-level file descriptors   */
#include <sched.h>     /* unshare, CLONE_NEWUSER, CLONE_NEWNS, CLONE_NEWUTS: namespaces  */
#include <stdio.h>     /* snprintf, perror, fprintf: formatted I/O                       */
#include <stdlib.h>    /* calloc, free, getenv, setenv: memory & environment management  */
#include <string.h>    /* strlen, strncmp, strncpy: string manipulation                  */
#include <sys/mount.h> /* mount, MS_BIND, MS_REC, MS_PRIVATE, MS_NOSUID, MS_NODEV: VFS   */
#include <sys/stat.h>  /* stat, lstat, mkdir, chmod, struct stat, S_ISDIR: file metadata */
#include <sys/types.h> /* uid_t, gid_t, pid_t, ssize_t, size_t: POSIX system types       */
#include <sys/wait.h>  /* waitpid, WIFEXITED, WEXITSTATUS: process status inspection      */
#include <unistd.h>    /* fork, _exit, getuid, getgid, chdir, getcwd, write, close       */

/* Forward declaration for internal recursive directory helper */
static void ovl_mkdir_p(const char *path);

/**
 * ============================================================================
 * Internal Function Implementations & Algorithms
 * ============================================================================
 */

/**
 * @brief Probe whether a specific kernel namespace unshare flag is supported.
 *
 * Algorithm:
 *   1. Forks a throw-away child process via `fork()`.
 *      - Rationale: Attempting `unshare()` modifies the caller's process state
 *        irreversibly. Probing inside an isolated child ensures the parent shell
 *        remains completely unaffected regardless of success or failure.
 *   2. Child process:
 *      - Invokes `unshare(flag)`.
 *      - Terminates immediately using `_exit(0)` on success or `_exit(1)` on error.
 *   3. Parent process:
 *      - Waits for child termination via `waitpid()`.
 *      - Inspects status using `WIFEXITED(status)` and `WEXITSTATUS(status)`.
 *      - Returns 1 if child exited with code 0 (permitted), or 0 otherwise.
 *
 * @param flag  Bitwise flag for unshare(2), e.g. CLONE_NEWUSER or CLONE_NEWNS.
 * @return 1 if the namespace flag is permitted; 0 if denied or unsupported.
 */
static int probe_unshare(int flag) {
    pid_t pid = fork();
    if (pid < 0) return 0;
    if (pid == 0) {
        /* Child: try to unshare, then exit 0=success / 1=fail */
        int rc = unshare(flag);
        _exit(rc == 0 ? 0 : 1);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/**
 * @brief Write a string buffer to a /proc pseudo-filesystem path.
 *
 * Algorithm:
 *   1. Opens the target `/proc` pseudo-file in write-only mode (`O_WRONLY`).
 *   2. Computes the buffer byte length via `strlen()`.
 *   3. Emits data using a synchronous `write()` syscall.
 *   4. Closes the file descriptor.
 *   5. Returns 0 if bytes written equals buffer length; -1 on open or write error.
 *
 * @param path     Absolute path to pseudo-file (e.g. "/proc/self/uid_map").
 * @param content  Null-terminated string to write.
 * @return 0 on full write success; -1 on failure.
 */
static int write_proc_file(const char *path, const char *content) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -1;
    ssize_t len = (ssize_t)strlen(content);
    ssize_t n = write(fd, content, (size_t)len);
    close(fd);
    return (n == len) ? 0 : -1;
}

/**
 * @brief Set up rootless user and group mappings inside the user namespace.
 *
 * Protocol & Security Context (see user_namespaces(7)):
 *   When a user namespace is decoupled via `CLONE_NEWUSER`:
 *   - The process initially lacks identity mapping; `getuid()`/`getgid()` return
 *     `65534` (overflow UID / nobody).
 *   - Kernel security requires writing "deny" to `/proc/self/setgroups` before
 *     writing `gid_map` to prevent unprivileged processes from dropping auxiliary
 *     groups to bypass negative permission checks (enforced since Linux 3.19).
 *   - Mapping format: `<container_id> <host_id> <count>\n`.
 *     Writing "0 <real_uid> 1" maps container UID 0 (root) directly to the
 *     user's host UID, granting full container-confined pseudo-root access.
 *
 * Algorithm:
 *   1. Writes "deny" to `/proc/self/setgroups`.
 *   2. Formats mapping string "0 <real_uid> 1\n" and writes to `/proc/self/uid_map`.
 *   3. Formats mapping string "0 <real_gid> 1\n" and writes to `/proc/self/gid_map`.
 *
 * Invariant:
 *   `uid` and `gid` parameters must be the real IDs captured BEFORE unshare(2),
 *   because post-unshare getuid() calls return 65534 before maps are configured.
 *
 * @param uid  Real host User ID of the caller.
 * @param gid  Real host Group ID of the caller.
 */
static void setup_id_maps(uid_t uid, gid_t gid) {
    write_proc_file("/proc/self/setgroups", "deny");

    char buf[64];
    snprintf(buf, sizeof(buf), "0 %u 1\n", (unsigned)uid);
    write_proc_file("/proc/self/uid_map", buf);

    snprintf(buf, sizeof(buf), "0 %u 1\n", (unsigned)gid);
    write_proc_file("/proc/self/gid_map", buf);
}

/**
 * @brief Recursively create directory hierarchies (mkdir -p semantics).
 *
 * Algorithm:
 *   1. Copies `path` into a local mutable buffer.
 *   2. Strips trailing slashes to normalize path boundaries.
 *   3. Iterates through the path string character by character:
 *      - Upon encountering a slash separator (`/`), temporarily replaces it
 *        with a null terminator `\0`.
 *      - Calls `mkdir(tmp, 0755)` for the sub-path component, ignoring `EEXIST`.
 *      - Restores the slash character `/` and resumes scanning.
 *   4. Performs final `mkdir()` on the complete path with mode 0755.
 *
 * @param path  Path of directory to create recursively.
 */
static void ovl_mkdir_p(const char *path) {
    char tmp[8192];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    if (len == 0) return;
    if (tmp[len - 1] == '/') tmp[len - 1] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
    mkdir(tmp, 0755);
}

/**
 * @brief Pre-create directory stubs into the OverlayFS upper layer with permissive modes.
 *
 * Background & Kernel Problem:
 *   In an unprivileged user namespace, files and directories on the lowerdir owned
 *   by host root appear owned by UID 65534 (nobody). When an unprivileged process
 *   tries to create a file in a subdirectory (e.g. `/usr/local/bin`), the kernel's
 *   OverlayFS copy-up logic attempts to replicate the parent directory into `upperdir`.
 *   If the host directory has restrictive permissions, the copy-up can fail with EACCES.
 *
 * Algorithm:
 *   1. Checks recursion recursion depth boundary (`depth <= 0`); aborts if limit reached.
 *   2. Opens `real_dir` using `opendir()`.
 *   3. Iterates through directory entries with `readdir()`:
 *      - Skips navigation entries `.` and `..`.
 *      - Checks file type with `lstat()`.
 *      - If entry is a subdirectory (`S_ISDIR`):
 *          a. Creates the corresponding stub directory in `upper_dir` with mode 0777.
 *          b. Applies `chmod(dst, 0777)` to ensure wide write permission in user namespace.
 *          c. Recurses into the child directory with decrementing depth (`depth - 1`).
 *   4. Closes directory stream with `closedir()`.
 *
 * @param real_dir   Host directory path serving as lower layer.
 * @param upper_dir  Sandbox upper directory where writable stubs will be created.
 * @param depth      Maximum recursion depth (e.g. 3 levels).
 */
static void pre_populate_upper_dirs(const char *real_dir, const char *upper_dir, int depth) {
    if (depth <= 0) return;
    DIR *dp = opendir(real_dir);
    if (!dp) return;
    struct dirent *ent;
    while ((ent = readdir(dp)) != NULL) {
        if (ent->d_name[0] == '.' &&
            (ent->d_name[1] == '\0' ||
             (ent->d_name[1] == '.' && ent->d_name[2] == '\0')))
            continue;
        char src[8192], dst[8192];
        snprintf(src, sizeof(src), "%s/%s", real_dir, ent->d_name);
        snprintf(dst, sizeof(dst), "%s/%s", upper_dir, ent->d_name);
        struct stat st;
        if (lstat(src, &st) != 0) continue;

        if (S_ISDIR(st.st_mode)) {
            /* Directory: create stub and recurse */
            if (mkdir(dst, 0777) != 0 && errno != EEXIST) continue;
            chmod(dst, 0777);
            pre_populate_upper_dirs(src, dst, depth - 1);
        }
    }
    closedir(dp);
}

/**
 * @brief Mount an OverlayFS filesystem over a system directory.
 *
 * Algorithm:
 *   1. Validates that `real_dir` exists and is a valid directory via `stat()`.
 *   2. Constructs paths for `upperdir` and `workdir` inside `sandbox_root`:
 *      - `upper` = `<sandbox_root>/upper<real_dir>`
 *      - `work`  = `<sandbox_root>/.work<real_dir>`
 *   3. Pre-creates directories recursively using `ovl_mkdir_p()`.
 *   4. Pre-creates stub hierarchy in the upper layer using `pre_populate_upper_dirs()`
 *      to ensure unprivileged write operations succeed during copy-up.
 *   5. Attempts primary mount:
 *      - Options: `lowerdir=<real_dir>,upperdir=<upper>,workdir=<work>,userxattr`
 *      - `userxattr`: Linux 5.11+ option allowing OverlayFS extended attributes
 *        (`user.overlay.*`) to be stored in unprivileged user namespaces.
 *   6. Fallback mount:
 *      - If primary mount fails, attempts mount without `userxattr` (for root or
 *        kernels where userxattr is unsupported).
 *   7. Returns 0 on success, -1 on failure.
 *
 * @param sandbox_root  Path to the sandbox root directory.
 * @param real_dir      Host directory to overlay (e.g. "/usr", "/etc").
 * @return 0 on success, -1 on failure.
 */
static int mount_overlay(const char *sandbox_root, const char *real_dir) {
    struct stat st;
    if (stat(real_dir, &st) != 0 || !S_ISDIR(st.st_mode)) return -1;

    char upper[8192], work[8192];
    snprintf(upper, sizeof(upper), "%s/upper%s", sandbox_root, real_dir);
    snprintf(work, sizeof(work), "%s/.work%s", sandbox_root, real_dir);

    ovl_mkdir_p(upper);
    ovl_mkdir_p(work);

    /* Pre-create upper dirs BEFORE mount so copy-up is never triggered
     * on directories owned by host-root.                                 */
    pre_populate_upper_dirs(real_dir, upper, 3);

    char opts[20480];
    /* userxattr is required for unprivileged user-namespace overlay (>=5.11) */
    snprintf(opts, sizeof(opts), "lowerdir=%s,upperdir=%s,workdir=%s,userxattr", real_dir, upper, work);
    if (mount("overlay", real_dir, "overlay", 0, opts) == 0) return 0;

    /* Fallback: without userxattr (root or older kernel) */
    snprintf(opts, sizeof(opts), "lowerdir=%s,upperdir=%s,workdir=%s", real_dir, upper, work);
    return mount("overlay", real_dir, "overlay", 0, opts);
}

/**
 * @brief Mount an in-memory tmpfs filesystem over a volatile path.
 *
 * Algorithm:
 *   1. Verifies that `path` exists and is a directory via `stat()`.
 *   2. Invokes `mount("tmpfs", path, "tmpfs", MS_NOSUID | MS_NODEV, "size=256m,mode=0755")`.
 *      - `MS_NOSUID`: Prohibits setuid privilege escalation inside tmpfs.
 *      - `MS_NODEV`: Prohibits device node creation in tmpfs.
 *      - `size=256m`: Caps memory utilization to 256 megabytes.
 *   3. Returns 0 on success, -1 on failure.
 *
 * Invariant:
 *   Never mount tmpfs over `/tmp` or `/var/tmp` directly, as `sandbox_root`
 *   resides under `/tmp`; doing so would conceal the sandbox directory hierarchy.
 *
 * @param path  Target directory (e.g. "/var/log", "/var/cache", "/run").
 * @return 0 on success, -1 on failure.
 */
static int mount_tmpfs(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISDIR(st.st_mode)) return -1;
    return mount("tmpfs", path, "tmpfs", MS_NOSUID | MS_NODEV, "size=256m,mode=0755");
}

/**
 * @brief Determine whether a path resides on Windows DrvFS mounts in WSL.
 *
 * Rationale:
 *   WSL maps Windows drive letters under `/mnt/<c,d,...>`. DrvFS does not support
 *   Linux OverlayFS extended attributes or standard POSIX filesystem semantics.
 *   These paths cannot use OverlayFS and must be isolated using recursive bind-mounts.
 *
 * @param cwd  Path to test.
 * @return 1 if path starts with "/mnt/"; 0 otherwise.
 */
static int cwd_needs_bind_mount(const char *cwd) {
    return strncmp(cwd, "/mnt/", 5) == 0;
}

/**
 * @brief Bind-mount the sandbox mirror directory over the real directory.
 *
 * Algorithm:
 *   1. Formats mirror source path: `src = <sandbox_root><real_dir>`.
 *   2. Ensures the mirror directory exists using `ovl_mkdir_p()`.
 *   3. Invokes `mount(src, real_dir, NULL, MS_BIND | MS_REC, NULL)`:
 *      - `MS_BIND`: Establishes a mount alias.
 *      - `MS_REC`: Applies bind recursively across child mountpoints.
 *   4. Returns 0 on success, -1 on failure.
 *
 * @param sandbox_root  Path to the sandbox root.
 * @param real_dir      Real directory to cover (e.g. Windows working directory).
 * @return 0 on success, -1 on failure.
 */
static int bind_mount_sandbox(const char *sandbox_root, const char *real_dir) {
    if (!sandbox_root || !real_dir) return -1;

    char src[8192];
    snprintf(src, sizeof(src), "%s%s", sandbox_root, real_dir);

    /* Ensure the sandbox mirror directory exists */
    struct stat st;
    if (stat(src, &st) != 0) {
        ovl_mkdir_p(src);
    }

    /* Perform the bind mount */
    if (mount(src, real_dir, NULL, MS_BIND | MS_REC, NULL) != 0)
        return -1;

    return 0;
}

/**
 * @brief Minimal POSIX-shell script wrapper embedded as fake sudo shim.
 *
 * Behavior:
 *   - Parses and strips common sudo flags:
 *     - Environment and non-interactive flags: -E, -n, -H, -k, -K
 *     - User and group flags: -u <user>, -g <group>, etc.
 *     - Interactive shell requests: -i, -s (launches $SHELL)
 *   - Directly executes the requested command using `exec "$@"`.
 */
static const char FAKE_SUDO[] =
    "#!/bin/sh\n"
    "# sandboxshell fake sudo\n"
    "# Inside the user namespace we are already UID 0.\n"
    "# Strip common flags and exec the real command.\n"
    "while [ $# -gt 0 ]; do\n"
    "    case \"$1\" in\n"
    "        -E|-n|-H|-k|-K) shift ;;\n"
    "        -u|-g|-r|-t|-p|-c|-h|-P) shift; shift 2>/dev/null || shift ;;\n"
    "        -i|-s) shift; exec \"${SHELL:-/bin/sh}\" \"$@\" ;;\n"
    "        --) shift; break ;;\n"
    "        -*) shift ;;\n"
    "        *) break ;;\n"
    "    esac\n"
    "done\n"
    "exec \"$@\"\n";

/**
 * @brief Install fake sudo wrapper script into <sandbox_root>/.sandbox_bin and prepend to PATH.
 *
 * Algorithm:
 *   1. Formats bin directory path `<sandbox_root>/.sandbox_bin`.
 *   2. Creates directory with `ovl_mkdir_p()`.
 *   3. Creates executable script file `<sandbox_root>/.sandbox_bin/sudo` with permissions 0755.
 *   4. Writes `FAKE_SUDO` template string and closes file descriptor.
 *   5. Retrieves current `PATH` environment variable.
 *   6. Prepends `<sandbox_root>/.sandbox_bin` to `PATH` via `setenv(..., 1)` so all child
 *      processes locate the shim before the real `/usr/bin/sudo`.
 *
 * @param sandbox_root  Path to the sandbox root directory.
 */
static void install_fake_sudo(const char *sandbox_root) {
    /* Place the wrapper in a hidden infrastructure directory that is
     * excluded from commit walks (see sandbox_walk_cb skip list). */
    char bin_dir[8192];
    snprintf(bin_dir, sizeof(bin_dir), "%s/.sandbox_bin", sandbox_root);
    ovl_mkdir_p(bin_dir);

    char dest[8192];
    snprintf(dest, sizeof(dest), "%s/sudo", bin_dir);

    int fd = open(dest, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0) return;
    write(fd, FAKE_SUDO, sizeof(FAKE_SUDO) - 1);
    close(fd);

    /* Prepend .sandbox_bin to PATH so every subprocess finds it first */
    const char *cur_path = getenv("PATH");
    char new_path[8192];
    snprintf(new_path, sizeof(new_path), "%s:%s", bin_dir, cur_path ? cur_path : "/usr/local/bin:/usr/bin:/bin");
    setenv("PATH", new_path, 1 /* overwrite */);
}

/**
 * ============================================================================
 * Public Container API Implementations
 * ============================================================================
 */

Container *Container_create(const char *sandbox_root) {
    Container *c = calloc(1, sizeof(Container));
    if (!c) {
        perror("calloc");
        return NULL;
    }

    if (sandbox_root) {
        strncpy(c->sandbox_root, sandbox_root, sizeof(c->sandbox_root) - 1);
        c->sandbox_root[sizeof(c->sandbox_root) - 1] = '\0';
    }

    /* Probe available namespaces.
     * NOTE: CLONE_NEWNET is intentionally NOT probed or used.
     *       Children inherit the real network stack so that all
     *       networking commands (curl, git, wget, ping, …) work normally. */
    c->can_newuser = probe_unshare(CLONE_NEWUSER);
    /* NEWNS and NEWUTS often require NEWUSER first on unprivileged systems */
    if (c->can_newuser) {
        c->can_newns = probe_unshare(CLONE_NEWUSER | CLONE_NEWNS);
        c->can_newuts = probe_unshare(CLONE_NEWUSER | CLONE_NEWUTS);
    } else {
        /* Try with CAP_SYS_ADMIN (root or privileged) */
        c->can_newns = probe_unshare(CLONE_NEWNS);
        c->can_newuts = probe_unshare(CLONE_NEWUTS);
    }
    return c;
}

int Container_enter(Container *c) {
    if (!c) return 0;

    /* Capture real UID/GID before unshare */
    uid_t real_uid = getuid();
    gid_t real_gid = getgid();

    int flags = 0;
    /* On unprivileged accounts (real_uid != 0), CLONE_NEWUSER is required so the
     * kernel permits unprivileged processes to create private mount/UTS namespaces.
     * When already running as root (real_uid == 0), unsharing CLONE_NEWUSER with
     * only a single UID mapped strips root's host DAC override over all non-root
     * files (rendering user directories like /home/<user> owned by overflow UID
     * 65534 nobody, causing EACCES on mode 0700 files). Since root already holds
     * CAP_SYS_ADMIN in the initial user namespace, CLONE_NEWUSER is omitted.   */
    if (c->can_newuser && real_uid != 0) flags |= CLONE_NEWUSER;
    if (c->can_newns) flags |= CLONE_NEWNS;
    if (c->can_newuts) flags |= CLONE_NEWUTS;

    if (flags == 0) {
        setenv("SANDBOXSHELL_ACTIVE", "1", 1);
        return 0;
    }

    if (unshare(flags) != 0) {
        setenv("SANDBOXSHELL_ACTIVE", "1", 1);
        return -1;
    }

    /* Remap UID/GID in user namespace */
    if (flags & CLONE_NEWUSER)
        setup_id_maps(real_uid, real_gid);

    /* Set up mount namespace overlayfs */
    if (c->can_newns && c->sandbox_root[0] != '\0') {
        /* Make mounts private to prevent host mount event leakage/propagation */
        mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);

        install_fake_sudo(c->sandbox_root);

        const char *home = getenv("HOME");
        if (home && home[0] == '/') {
            mount_overlay(c->sandbox_root, home);
        }

        /* When running as root, also overlay /home so user directories are sandboxed */
        if (real_uid == 0) {
            mount_overlay(c->sandbox_root, "/home");
        }

        if (mount_overlay(c->sandbox_root, "/usr") != 0) {
            mount_overlay(c->sandbox_root, "/usr/local");
        }

        mount_overlay(c->sandbox_root, "/opt");
        mount_overlay(c->sandbox_root, "/etc");
        mount_overlay(c->sandbox_root, "/var/lib");

        /* Volatile memory-backed temporary paths */
        static const char *var_tmpfs[] = {
            "/var/log",
            "/var/cache",
            "/run",
            NULL
        };
        for (int i = 0; var_tmpfs[i]; i++) {
            mount_tmpfs(var_tmpfs[i]);
        }
        /* NOTE: Do NOT mount tmpfs over /tmp or /var/tmp because c->sandbox_root
         * resides in /tmp (e.g. /tmp/sandbox_XXXXXX). Mounting tmpfs over /tmp
         * would hide the sandbox root and break mirror and overlay access. */
    }

    /* Bind-mount for Windows DrvFS paths or CWD handling */
    if (c->can_newns && c->sandbox_root[0] != '\0') {
        char cwd[4096];
        if (getcwd(cwd, sizeof(cwd)) != NULL) {
            if (cwd_needs_bind_mount(cwd)) {
                if (bind_mount_sandbox(c->sandbox_root, cwd) == 0) {
                    chdir(cwd);
                } else {
                    /* Fallback to direct chdir into mirror directory */
                    char mirror_cwd[8192];
                    snprintf(mirror_cwd, sizeof(mirror_cwd), "%s%s", c->sandbox_root, cwd);
                    chdir(mirror_cwd);
                }
            } else {
                /* Non-DrvFS path: if cwd is not already under /tmp, ensure it's overlayed */
                if (strncmp(cwd, "/tmp", 4) != 0) {
                    mount_overlay(c->sandbox_root, cwd);
                }
                /* Re-enter cwd so current->fs->pwd moves into the mounted layer */
                chdir(cwd);
            }
        }
    } else if (c->sandbox_root[0] != '\0') {
        /* No mount namespace available: fallback to direct mirror chdir */
        char cwd[4096];
        if (getcwd(cwd, sizeof(cwd)) != NULL) {
            char mirror_cwd[8192];
            snprintf(mirror_cwd, sizeof(mirror_cwd), "%s%s", c->sandbox_root, cwd);
            chdir(mirror_cwd);
        }
    }

    if (c->can_newuts)
        sethostname("sandbox", 7);

    setenv("SANDBOXSHELL_ACTIVE", "1", 1);

    return 0;
}

void Container_destroy(Container *c) {
    free(c);
}
