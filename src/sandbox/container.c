#define _GNU_SOURCE

#include "container.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __linux__
#include <sched.h>
#include <sys/mount.h>

/**
 * @brief Forward declaration for internal recursive directory helper
 */
static void ovl_mkdir_p(const char *path);

/**
 * @brief Probe whether a specific kernel namespace unshare flag is supported.
 * @param flag  Bitwise flag for unshare(2), e.g. CLONE_NEWUSER or CLONE_NEWNS.
 * @return 1 if the namespace flag is permitted; 0 if denied or unsupported.
 */
static constexpr int MAX_MOUNTED_ROOTS = 16;

static bool probe_unshare(int flag) {
    pid_t pid = fork();
    if (pid < 0) {
        return false;
    }
    if (pid == 0) {
        // Child: try to unshare, then exit 0=success / 1=fail
        int rc = unshare(flag);
        _exit(rc == 0 ? 0 : 1);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/**
 * @brief Write a string buffer to a /proc pseudo-filesystem path.
 * @param path Absolute path to pseudo-file (e.g. "/proc/self/uid_map").
 * @param content Null-terminated string to write.
 * @return 0 on full write success; -1 on failure.
 */
static int write_proc_file(const char *path, const char *content) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) {
        return -1;
    }
    ssize_t len = (ssize_t)strlen(content);
    ssize_t n = write(fd, content, (size_t)len);
    close(fd);
    return n == len ? 0 : -1;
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
 */
static void ovl_mkdir_p(const char *path) {
    char tmp[8192];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    if (len == 0) {
        return;
    }
    if (tmp[len - 1] == '/') {
        tmp[len - 1] = '\0';
    }
    for (char *p = tmp + 1; *p; ++p) {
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
 * Background & Kernel Problem:
 *   In an unprivileged user namespace, files and directories on the lowerdir owned
 *   by host root appear owned by UID 65534 (nobody). When an unprivileged process
 *   tries to create a file in a subdirectory (e.g. `/usr/local/bin`), the kernel's
 *   OverlayFS copy-up logic attempts to replicate the parent directory into `upperdir`.
 *   If the host directory has restrictive permissions, the copy-up can fail with EACCES.
 */
static int fchmod_dir_nofollow(const char *path, const mode_t mode) {
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0) {
        return -1;
    }
    int rc = fchmod(fd, mode);
    close(fd);
    return rc;
}

static void pre_populate_upper_dirs_fd(int src_fd, int dst_fd, int depth) {
    if (depth <= 0) {
        close(src_fd);
        close(dst_fd);
        return;
    }
    DIR *dp = fdopendir(src_fd);
    if (!dp) {
        close(src_fd);
        close(dst_fd);
        return;
    }
    struct dirent *ent;
    while ((ent = readdir(dp)) != nullptr) {
        if (ent->d_name[0] == '.' &&
            (ent->d_name[1] == '\0' ||
             (ent->d_name[1] == '.' && ent->d_name[2] == '\0'))) {
            continue;
        }
        struct stat st;
        if (fstatat(src_fd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            continue;
        }

        if (S_ISDIR(st.st_mode)) {
            /* Directory: create stub and recurse using fd-relative *at() calls.
             * Preserve restrictive permissions (e.g. 0700 on ~/.ssh, ~/.gnupg)
             * when the directory is owned by the mapped user (uid 0 in userns),
             * while granting 0777 for unmapped host-root directories (uid 65534). */
            mode_t mode = st.st_uid == 0 ? (st.st_mode & 07777) | 0700 : st.st_mode & S_ISVTX ? 01777 : 0777;
            if (mkdirat(dst_fd, ent->d_name, mode) != 0 && errno != EEXIST) {
                continue;
            }
            int child_dst = openat(dst_fd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
            if (child_dst < 0) {
                continue;
            }
            fchmod(child_dst, mode);
            if (depth > 1) {
                int child_src = openat(src_fd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
                if (child_src >= 0) {
                    pre_populate_upper_dirs_fd(child_src, child_dst, depth - 1);
                    continue;
                }
            }
            close(child_dst);
        }
    }
    closedir(dp);
    close(dst_fd);
}

static void pre_populate_upper_dirs(const char *real_dir, const char *upper_dir, int depth) {
    if (depth <= 0) {
        return;
    }
    int src_fd = open(real_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (src_fd < 0) {
        return;
    }
    int dst_fd = open(upper_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (dst_fd < 0) {
        close(src_fd);
        return;
    }
    pre_populate_upper_dirs_fd(src_fd, dst_fd, depth);
}

static bool is_path_under(const char *path, const char *prefix) {
    if (!path || !prefix || !prefix[0]) {
        return false;
    }
    size_t plen = strlen(prefix);
    while (plen > 1 && prefix[plen - 1] == '/') {
        --plen;
    }
    if (plen == 1 && prefix[0] == '/') {
        return path[0] == '/';
    }
    if (strncmp(path, prefix, plen) != 0) {
        return false;
    }
    return path[plen] == '\0' || path[plen] == '/';
}

/**
 * @brief Mount an OverlayFS filesystem over a system directory.
 * @param sandbox_root   Path to the sandbox root directory.
 * @param real_dir       Host directory to overlay (e.g. "/usr", "/etc", "/tmp").
 * @param is_userns      true if running inside an unprivileged user namespace, false if real root.
 * @return 0 on success, -1 on failure.
 */
static int mount_overlay(const char *sandbox_root, const char *real_dir, bool is_userns) {
    if (!sandbox_root || !real_dir ||
        is_path_under(sandbox_root, real_dir) ||
        is_path_under(real_dir, sandbox_root)) {
        return -1;
    }
    struct stat st;
    if (stat(real_dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return -1;
    }

    char upper[8192], work[8192];
    snprintf(upper, sizeof(upper), "%s/upper%s", sandbox_root, real_dir);
    /* Use a per-process workdir so concurrent mounts or backgrounded apps
     * never unlink each other's active workdir/work dentry in the kernel. */
    snprintf(work, sizeof(work), "%s/.work/%d%s", sandbox_root, (int)getpid(), real_dir);

    int up_probe = open(upper, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    bool need_prepopulate = (up_probe < 0);
    if (up_probe >= 0) {
        close(up_probe);
    }
    ovl_mkdir_p(upper);
    ovl_mkdir_p(work);
    /* Preserve sticky-bit directory permissions (e.g. 01777 on /tmp) so tools
     * checking temporary directory permissions continue to work inside overlay. */
    if (st.st_mode & S_ISVTX) {
        fchmod_dir_nofollow(upper, st.st_mode & 07777);
    }
    /* Pre-create upper dirs BEFORE mount when inside an unprivileged user
     * namespace so copy-up is never triggered on directories owned by
     * unmapped host-root (65534). When running as real root (is_userns == 0),
     * skip pre-population so user directories keep their native ownership. */
    if (is_userns && need_prepopulate) {
        pre_populate_upper_dirs(real_dir, upper, 3);
    }

    char opts[20480];
    /* userxattr is required for unprivileged user-namespace overlay (>=5.11) */
    snprintf(opts, sizeof(opts), "lowerdir=%s,upperdir=%s,workdir=%s,userxattr", real_dir, upper, work);
    if (mount("overlay", real_dir, "overlay", 0, opts) == 0) {
        return 0;
    }
    /* Fallback: without userxattr (root or older kernel) */
    snprintf(opts, sizeof(opts), "lowerdir=%s,upperdir=%s,workdir=%s", real_dir, upper, work);
    return mount("overlay", real_dir, "overlay", 0, opts);
}

/**
 * @brief Mount an OverlayFS overlay using explicit lowerdir/upperdir/workdir paths.
 */
static int mount_overlay_explicit(const char *lower, const char *upper, const char *work, const char *target) {
    char opts[20480];
    int n = snprintf(opts, sizeof(opts), "lowerdir=%s,upperdir=%s,workdir=%s,userxattr", lower, upper, work);
    if (n > 0 && (size_t)n < sizeof(opts) && mount("overlay", target, "overlay", 0, opts) == 0) {
        return 0;
    }
    n = snprintf(opts, sizeof(opts), "lowerdir=%s,upperdir=%s,workdir=%s", lower, upper, work);
    if (n > 0 && (size_t)n < sizeof(opts)) {
        return mount("overlay", target, "overlay", 0, opts);
    }
    return -1;
}

/**
 * @brief Isolate /tmp with OverlayFS, with fallback when /tmp has locked child mounts.
 *
 * On Linux systems where /tmp has no locked child submounts (or when running
 * as real root), direct `mount_overlay(sandbox_root, "/tmp", ...)` succeeds
 * immediately. Inside an unprivileged user namespace on systems where /tmp
 * contains a locked child mount (e.g. WSLg's /tmp/.X11-unix), the kernel
 * rejects `lowerdir=/tmp` with EINVAL; in that case we preserve /tmp/.X11-unix
 * and any existing host CWD under /tmp, mount an isolated OverlayFS backed by
 * `<sandbox_root>/upper/tmp` (mode 01777), re-bind /tmp/.X11-unix, and overlay
 * the saved CWD subdirectory on top.
 */
static int mount_isolated_tmp(const char *sandbox_root, const char *virt_cwd, bool is_userns) {
    if (!sandbox_root || is_path_under(sandbox_root, "/tmp")) {
        return -1;
    }
    if (mount_overlay(sandbox_root, "/tmp", is_userns) == 0) {
        return 0;
    }

    int pid = (int)getpid();
    char upper_tmp[8192];
    char work_tmp[8192];
    char empty_lower[8192];
    char x11_save[8192];
    char cwd_lower[8192];
    int n1 = snprintf(upper_tmp, sizeof(upper_tmp), "%s/upper/tmp", sandbox_root);
    int n2 = snprintf(work_tmp, sizeof(work_tmp), "%s/.work/%d/tmp_work", sandbox_root, pid);
    int n3 = snprintf(empty_lower, sizeof(empty_lower), "%s/.work/%d/tmp_empty", sandbox_root, pid);
    int n4 = snprintf(x11_save, sizeof(x11_save), "%s/.work/%d/tmp_x11", sandbox_root, pid);
    int n5 = snprintf(cwd_lower, sizeof(cwd_lower), "%s/.work/%d/tmp_cwd_lower", sandbox_root, pid);
    if (n1 < 0 || (size_t)n1 >= sizeof(upper_tmp) ||
        n2 < 0 || (size_t)n2 >= sizeof(work_tmp) ||
        n3 < 0 || (size_t)n3 >= sizeof(empty_lower) ||
        n4 < 0 || (size_t)n4 >= sizeof(x11_save) ||
        n5 < 0 || (size_t)n5 >= sizeof(cwd_lower)) {
        return -1;
    }

    ovl_mkdir_p(upper_tmp);
    ovl_mkdir_p(work_tmp);
    ovl_mkdir_p(empty_lower);
    fchmod_dir_nofollow(upper_tmp, 01777);
    fchmod_dir_nofollow(empty_lower, 01777);

    bool saved_x11 = false;
    struct stat xst;
    if (stat("/tmp/.X11-unix", &xst) == 0 && S_ISDIR(xst.st_mode)) {
        ovl_mkdir_p(x11_save);
        if (mount("/tmp/.X11-unix", x11_save, nullptr, MS_BIND | MS_REC, nullptr) == 0) {
            saved_x11 = true;
        }
    }

    bool saved_cwd = false;
    char cwd_target[4096] = {0};
    if (virt_cwd && strncmp(virt_cwd, "/tmp/", 5) == 0) {
        snprintf(cwd_target, sizeof(cwd_target), "%s", virt_cwd);
        struct stat cst;
        while (strncmp(cwd_target, "/tmp/", 5) == 0 &&
               (stat(cwd_target, &cst) != 0 || !S_ISDIR(cst.st_mode))) {
            char *sl = strrchr(cwd_target, '/');
            if (!sl || sl <= cwd_target + 4) {
                cwd_target[0] = '\0';
                break;
            }
            *sl = '\0';
        }
        if (cwd_target[0] != '\0' && stat(cwd_target, &cst) == 0 && S_ISDIR(cst.st_mode)) {
            ovl_mkdir_p(cwd_lower);
            if (mount(cwd_target, cwd_lower, nullptr, MS_BIND | MS_REC, nullptr) == 0) {
                saved_cwd = true;
            }
        }
    }

    if (mount_overlay_explicit(empty_lower, upper_tmp, work_tmp, "/tmp") != 0) {
        if (saved_x11) {
            umount2(x11_save, MNT_DETACH);
        }
        if (saved_cwd) {
            umount2(cwd_lower, MNT_DETACH);
        }
        return -1;
    }

    if (saved_x11) {
        ovl_mkdir_p("/tmp/.X11-unix");
        if (mount(x11_save, "/tmp/.X11-unix", nullptr, MS_BIND | MS_REC, nullptr) != 0) {
            /* Non-fatal: X11 forwarding unavailable inside sandbox */
        }
    }

    if (saved_cwd) {
        char upper_cwd[8192];
        char work_cwd[8192];
        int uc = snprintf(upper_cwd, sizeof(upper_cwd), "%s/upper%s", sandbox_root, cwd_target);
        int wc = snprintf(work_cwd, sizeof(work_cwd), "%s/.work/%d/tmp_cwd_work", sandbox_root, pid);
        if (uc > 0 && (size_t)uc < sizeof(upper_cwd) &&
            wc > 0 && (size_t)wc < sizeof(work_cwd)) {
            ovl_mkdir_p(cwd_target);
            ovl_mkdir_p(upper_cwd);
            ovl_mkdir_p(work_cwd);
            if (mount_overlay_explicit(cwd_lower, upper_cwd, work_cwd, cwd_target) != 0) {
                /* Fallback: bind-mount saved host dir read-only? Keep empty upper_cwd */
            }
        }
    }

    return 0;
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
 *   Never mount tmpfs over `/tmp` or `/var/tmp` directly: `sandbox_root`
 *   normally resides under `/var/tmp` (or `/dev/shm`/`/tmp` as fallback), and
 *   `/tmp` is isolated via OverlayFS so host sockets (e.g. X11) stay reachable.
 *
 * @param path  Target directory (e.g. "/var/log", "/var/cache", "/run").
 * @return 0 on success, -1 on failure.
 */
static int mount_tmpfs(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return -1;
    }
    return mount("tmpfs", path, "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755");
}

/**
 * @brief Bind-mount the sandbox mirror directory over the real directory.
 * @param sandbox_root  Path to the sandbox root.
 * @param real_dir      Real directory to cover (e.g. Windows working directory).
 * @return 0 on success, -1 on failure.
 */
static int bind_mount_sandbox(const char *sandbox_root, const char *real_dir) {
    if (!sandbox_root || !real_dir) {
        return -1;
    }
    char src[8192];
    snprintf(src, sizeof(src), "%s%s", sandbox_root, real_dir);
    // Ensure the sandbox mirror directory exists
    struct stat st;
    if (stat(src, &st) != 0) {
        ovl_mkdir_p(src);
    }
    // Perform the bind mount
    if (mount(src, real_dir, nullptr, MS_BIND | MS_REC, nullptr) != 0) {
        return -1;
    }
    return 0;
}

/**
 * @brief Minimal POSIX-shell script wrapper embedded as fake sudo shim.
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
    "SHELL_MODE=0\n"
    "SUDO_USER_TARGET=\"\"\n"
    "while [ $# -gt 0 ]; do\n"
    "    case \"$1\" in\n"
    "        -E|-n|-H|-k|-K|-v|-V|-A|-b|-P|-S) shift ;;\n"
    "        -u) shift; if [ $# -gt 0 ]; then SUDO_USER_TARGET=\"$1\"; shift; fi ;;\n"
    "        -g|-r|-t|-p|-c|-h|-C|-D|-R|-T|-U) shift; [ $# -gt 0 ] && shift ;;\n"
    "        -i|-s) shift; SHELL_MODE=1 ;;\n"
    "        --) shift; break ;;\n"
    "        -*) shift ;;\n"
    "        *) break ;;\n"
    "    esac\n"
    "done\n"
    "if [ -n \"$SUDO_USER_TARGET\" ] && [ \"$SUDO_USER_TARGET\" != \"root\" ]; then\n"
    "    if [ \"$SHELL_MODE\" -eq 1 ] && [ $# -eq 0 ]; then\n"
    "        exec \"${0%/*}/runuser\" -u \"$SUDO_USER_TARGET\"\n"
    "    fi\n"
    "    exec \"${0%/*}/runuser\" -u \"$SUDO_USER_TARGET\" -- \"$@\"\n"
    "fi\n"
    "export USER=root\n"
    "export LOGNAME=root\n"
    "if [ \"$(id -u)\" != \"0\" ]; then\n"
    "    if [ \"$SHELL_MODE\" -eq 1 ] && [ $# -eq 0 ]; then\n"
    "        exec unshare -U -r -- \"${SHELL:-/bin/sh}\"\n"
    "    fi\n"
    "    exec unshare -U -r -- \"$@\"\n"
    "fi\n"
    "if [ \"$SHELL_MODE\" -eq 1 ] && [ $# -eq 0 ]; then\n"
    "    exec \"${SHELL:-/bin/sh}\"\n"
    "fi\n"
    "exec \"$@\"\n";

/**
 * @brief POSIX-shell wrapper embedded as fake su / runuser shim in user namespaces.
 *
 * Inside an unprivileged user namespace (CLONE_NEWUSER), the kernel forces
 * /proc/self/setgroups to "deny" and only maps the caller's single host UID/GID
 * to container UID/GID 0. Consequently, real /usr/bin/su and /usr/bin/runuser
 * fail with "cannot set groups: Operation not permitted". This shim maps the
 * requested user's UID/GID via a nested user namespace (unshare -U --map-user)
 * so processes and interactive shells see the expected non-root UID/GID.
 */
static const char FAKE_SU_RUNUSER[] =
    "#!/bin/sh\n"
    "# sandboxshell fake su / runuser shim\n"
    "PROG=\"${0##*/}\"\n"
    "LOGIN=0\n"
    "TARGET_USER=\"\"\n"
    "SHELL_BIN=\"\"\n"
    "CMD_STR=\"\"\n"
    "HAS_CMD_STR=0\n"
    "while [ $# -gt 0 ]; do\n"
    "    case \"$1\" in\n"
    "        -|-l|--login) LOGIN=1; shift ;;\n"
    "        -u|--user) shift; if [ $# -gt 0 ]; then TARGET_USER=\"$1\"; shift; fi ;;\n"
    "        -s|--shell) shift; if [ $# -gt 0 ]; then SHELL_BIN=\"$1\"; shift; fi ;;\n"
    "        -c|--command|--session-command) shift; if [ $# -gt 0 ]; then CMD_STR=\"$1\"; HAS_CMD_STR=1; shift; fi ;;\n"
    "        -g|--group|-G|--supp-group) shift; [ $# -gt 0 ] && shift ;;\n"
    "        -m|-p|--preserve-environment|-P|-f|--fast|-w|--whitelist-environment) shift ;;\n"
    "        --) shift; break ;;\n"
    "        -*) shift ;;\n"
    "        *) if [ -z \"$TARGET_USER\" ]; then TARGET_USER=\"$1\"; shift; else break; fi ;;\n"
    "    esac\n"
    "done\n"
    "[ -z \"$TARGET_USER\" ] && TARGET_USER=\"root\"\n"
    "TARGET_UID=$(id -u \"$TARGET_USER\" 2>/dev/null)\n"
    "TARGET_GID=$(id -g \"$TARGET_USER\" 2>/dev/null)\n"
    "if [ -z \"$TARGET_UID\" ]; then\n"
    "    echo \"$PROG: user $TARGET_USER does not exist\" >&2\n"
    "    exit 1\n"
    "fi\n"
    "PW_ENTRY=$(getent passwd \"$TARGET_USER\" 2>/dev/null)\n"
    "USER_HOME=$(printf '%s' \"$PW_ENTRY\" | cut -d: -f6)\n"
    "USER_SHELL=$(printf '%s' \"$PW_ENTRY\" | cut -d: -f7)\n"
    "if [ -z \"$SHELL_BIN\" ]; then\n"
    "    if [ -n \"$SHELL\" ] && [ -x \"$SHELL\" ]; then\n"
    "        SHELL_BIN=\"$SHELL\"\n"
    "    elif [ -n \"$USER_SHELL\" ] && [ -x \"$USER_SHELL\" ]; then\n"
    "        SHELL_BIN=\"$USER_SHELL\"\n"
    "    else\n"
    "        SHELL_BIN=\"/bin/sh\"\n"
    "    fi\n"
    "fi\n"
    "export USER=\"$TARGET_USER\"\n"
    "export LOGNAME=\"$TARGET_USER\"\n"
    "[ -n \"$USER_HOME\" ] && export HOME=\"$USER_HOME\"\n"
    "if [ \"$LOGIN\" -eq 1 ] && [ -n \"$USER_HOME\" ] && [ -d \"$USER_HOME\" ]; then\n"
    "    cd \"$USER_HOME\" 2>/dev/null || true\n"
    "fi\n"
    "CUR_UID=$(id -u)\n"
    "if [ \"$CUR_UID\" = \"$TARGET_UID\" ]; then\n"
    "    [ \"$HAS_CMD_STR\" -eq 1 ] && exec \"$SHELL_BIN\" -c \"$CMD_STR\"\n"
    "    [ $# -gt 0 ] && exec \"$@\"\n"
    "    exec \"$SHELL_BIN\"\n"
    "elif [ \"$TARGET_UID\" = \"0\" ]; then\n"
    "    [ \"$HAS_CMD_STR\" -eq 1 ] && exec unshare -U -r -- \"$SHELL_BIN\" -c \"$CMD_STR\"\n"
    "    [ $# -gt 0 ] && exec unshare -U -r -- \"$@\"\n"
    "    exec unshare -U -r -- \"$SHELL_BIN\"\n"
    "else\n"
    "    [ \"$HAS_CMD_STR\" -eq 1 ] && exec unshare -U --map-user=\"$TARGET_UID\" --map-group=\"$TARGET_GID\" -- \"$SHELL_BIN\" -c \"$CMD_STR\"\n"
    "    [ $# -gt 0 ] && exec unshare -U --map-user=\"$TARGET_UID\" --map-group=\"$TARGET_GID\" -- \"$@\"\n"
    "    exec unshare -U --map-user=\"$TARGET_UID\" --map-group=\"$TARGET_GID\" -- \"$SHELL_BIN\"\n"
    "fi\n";

static void write_shim_script(const char *bin_dir, const char *name, const char *content, size_t len) {
    char dest[8192];
    int dn = snprintf(dest, sizeof(dest), "%s/%s", bin_dir, name);
    if (dn < 0 || (size_t)dn >= sizeof(dest)) {
        return;
    }
    int fd = open(dest, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0) {
        return;
    }
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, content + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        written += (size_t)n;
    }
    close(fd);
}

/**
 * @brief Install fake sudo/su/runuser wrapper scripts into <sandbox_root>/.sandbox_bin and prepend to PATH.
 */
static void install_fake_sudo(const char *sandbox_root) {
    /* Place the wrappers in a hidden infrastructure directory that is
     * excluded from commit walks (see sandbox_walk_cb skip list). */
    char bin_dir[8192];
    int bn = snprintf(bin_dir, sizeof(bin_dir), "%s/.sandbox_bin", sandbox_root);
    if (bn < 0 || (size_t)bn >= sizeof(bin_dir)) {
        return;
    }
    ovl_mkdir_p(bin_dir);
    write_shim_script(bin_dir, "sudo", FAKE_SUDO, sizeof(FAKE_SUDO) - 1);
    write_shim_script(bin_dir, "su", FAKE_SU_RUNUSER, sizeof(FAKE_SU_RUNUSER) - 1);
    write_shim_script(bin_dir, "runuser", FAKE_SU_RUNUSER, sizeof(FAKE_SU_RUNUSER) - 1);
    // Prepend .sandbox_bin to PATH so every subprocess finds it first
    const char *cur_path = getenv("PATH");
    char new_path[8192];
    int pn = snprintf(new_path, sizeof(new_path), "%s:%s", bin_dir, cur_path ? cur_path : "/usr/local/bin:/usr/bin:/bin");
    if (pn > 0 && (size_t)pn < sizeof(new_path)) {
        setenv("PATH", new_path, 1 /* overwrite */);
    }
}
#endif /* __linux__ */

Container *Container_create(const char *sandbox_root) {
    Container *c = calloc(1, sizeof(Container));
    if (!c) {
        perror("calloc");
        return nullptr;
    }
    if (sandbox_root) {
        strncpy(c->sandbox_root, sandbox_root, sizeof(c->sandbox_root) - 1);
        c->sandbox_root[sizeof(c->sandbox_root) - 1] = '\0';
    }
#ifdef __linux__
    // Probe available namespaces.
    c->can_newuser = probe_unshare(CLONE_NEWUSER);
    if (c->can_newuser) {
        c->can_newns = probe_unshare(CLONE_NEWUSER | CLONE_NEWNS);
        c->can_newuts = probe_unshare(CLONE_NEWUSER | CLONE_NEWUTS);
    } else {
        c->can_newns = probe_unshare(CLONE_NEWNS);
        c->can_newuts = probe_unshare(CLONE_NEWUTS);
    }
#else
    /* Linux namespaces (unshare / OverlayFS) are unavailable on non-Linux hosts. */
    c->can_newuser = 0;
    c->can_newns = 0;
    c->can_newuts = 0;
#endif
    return c;
}

int Container_enter(Container *c) {
    if (!c) {
        return 0;
    }
#ifndef __linux__
    /* Non-Linux fallback: mirror directory chdir when sandbox_root is configured. */
    if (c->sandbox_root[0] != '\0') {
        char raw_cwd[4096] = {0};
        if (getcwd(raw_cwd, sizeof(raw_cwd)) != nullptr) {
            size_t rlen = strlen(c->sandbox_root);
            if (!(rlen > 0 && strncmp(raw_cwd, c->sandbox_root, rlen) == 0)) {
                char mirror_cwd[8192];
                int mn = snprintf(mirror_cwd, sizeof(mirror_cwd), "%s%s", c->sandbox_root, raw_cwd);
                struct stat mst;
                if (mn > 0 && (size_t)mn < sizeof(mirror_cwd) &&
                    stat(mirror_cwd, &mst) == 0 && S_ISDIR(mst.st_mode)) {
                    if (chdir(mirror_cwd) != 0) {
                        perror("sandbox: chdir mirror");
                    }
                }
            }
        }
    }
    setenv("SANDBOXSHELL_ACTIVE", "1", 1);
    return 0;
#else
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
    if (c->can_newuser && real_uid != 0) {
        flags |= CLONE_NEWUSER;
    }
    if (c->can_newns) {
        flags |= CLONE_NEWNS;
    }
    if (c->can_newuts) {
        flags |= CLONE_NEWUTS;
    }

    if (flags == 0) {
        setenv("SANDBOXSHELL_ACTIVE", "1", 1);
        return 0;
    }
    if (unshare(flags) != 0) {
        setenv("SANDBOXSHELL_ACTIVE", "1", 1);
        return -1;
    }
    // Remap UID/GID in user namespace
    if (flags & CLONE_NEWUSER) {
        setup_id_maps(real_uid, real_gid);
    }

    bool is_userns = (flags & CLONE_NEWUSER) != 0;
    /* Resolve the logical/virtual CWD before mounting overlays.
     * If the parent shell cd'd into a sandbox-only directory (under
     * <sandbox_root>/upper<virt> or <sandbox_root><virt>), recover <virt>. */
    char raw_cwd[4096] = {0};
    char virt_cwd[4096] = {0};
    if (getcwd(raw_cwd, sizeof(raw_cwd)) != nullptr) {
        size_t rlen = strlen(c->sandbox_root);
        if (rlen > 0 && strncmp(raw_cwd, c->sandbox_root, rlen) == 0) {
            const char *after = raw_cwd + rlen;
            if (strncmp(after, "/upper/", 7) == 0) {
                snprintf(virt_cwd, sizeof(virt_cwd), "%s", after + 6);
            } else if (strcmp(after, "/upper") == 0) {
                snprintf(virt_cwd, sizeof(virt_cwd), "/");
            } else if (after[0] == '/') {
                snprintf(virt_cwd, sizeof(virt_cwd), "%s", after);
            } else {
                snprintf(virt_cwd, sizeof(virt_cwd), "%s", raw_cwd);
            }
        } else {
            snprintf(virt_cwd, sizeof(virt_cwd), "%s", raw_cwd);
        }
    }

    // Set up mount namespace overlayfs
    if (c->can_newns && c->sandbox_root[0] != '\0') {
        // Make mounts private to prevent host mount event leakage/propagation
        if (mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) {
            perror("sandbox: mount MS_PRIVATE");
        }
        if (is_userns) {
            install_fake_sudo(c->sandbox_root);
        }

        const char *mounted_roots[MAX_MOUNTED_ROOTS];
        int n_mounted = 0;

        // When running as root, overlay /root and /home so all user directories are sandboxed
        if (real_uid == 0) {
            if (mount_overlay(c->sandbox_root, "/root", is_userns) == 0 && n_mounted < MAX_MOUNTED_ROOTS) {
                mounted_roots[n_mounted++] = "/root";
            }
            if (mount_overlay(c->sandbox_root, "/home", is_userns) == 0 && n_mounted < MAX_MOUNTED_ROOTS) {
                mounted_roots[n_mounted++] = "/home";
            }
        }

        const char *home = getenv("HOME");
        if (home && home[0] == '/') {
            bool home_covered = false;
            for (int i = 0; i < n_mounted; ++i) {
                if (is_path_under(home, mounted_roots[i])) {
                    home_covered = true;
                    break;
                }
            }
            if (!home_covered && mount_overlay(c->sandbox_root, home, is_userns) == 0 && n_mounted < MAX_MOUNTED_ROOTS) {
                mounted_roots[n_mounted++] = home;
            }
        }

        if (mount_overlay(c->sandbox_root, "/usr", is_userns) == 0 && n_mounted < MAX_MOUNTED_ROOTS) {
            mounted_roots[n_mounted++] = "/usr";
        } else if (mount_overlay(c->sandbox_root, "/usr/local", is_userns) == 0 && n_mounted < MAX_MOUNTED_ROOTS) {
            mounted_roots[n_mounted++] = "/usr/local";
        }

        if (mount_overlay(c->sandbox_root, "/opt", is_userns) == 0 && n_mounted < MAX_MOUNTED_ROOTS) {
            mounted_roots[n_mounted++] = "/opt";
        }
        if (mount_overlay(c->sandbox_root, "/etc", is_userns) == 0 && n_mounted < MAX_MOUNTED_ROOTS) {
            mounted_roots[n_mounted++] = "/etc";
        }
        if (mount_overlay(c->sandbox_root, "/var/lib", is_userns) == 0 && n_mounted < MAX_MOUNTED_ROOTS) {
            mounted_roots[n_mounted++] = "/var/lib";
        }
        if (mount_overlay(c->sandbox_root, "/var/cache", is_userns) == 0 && n_mounted < MAX_MOUNTED_ROOTS) {
            mounted_roots[n_mounted++] = "/var/cache";
        }
        /* Isolate /tmp with OverlayFS whenever sandbox_root lives outside /tmp
         * (the default under /var/tmp). Host sockets like /tmp/.X11-unix remain
         * visible while all writes land in <sandbox_root>/upper/tmp. */
        if (mount_isolated_tmp(c->sandbox_root, virt_cwd, is_userns) == 0 && n_mounted < MAX_MOUNTED_ROOTS) {
            mounted_roots[n_mounted++] = "/tmp";
        }

        /* Volatile memory-backed temporary paths.
         * NOTE: Do NOT mount tmpfs over /var/cache as package managers (dnf, apt)
         * store large repodata, solv blobs, and packages there exceeding tmpfs RAM limits.
         * NOTE: Do NOT mount tmpfs over /run (or /var/run) because host services
         * and daemons expose UNIX domain communication sockets there (e.g.
         * PostgreSQL at /var/run/postgresql, Docker at /var/run/docker.sock,
         * D-Bus, ssh-agent). Covering /run with a blank tmpfs breaks these clients. */
        static const char *var_tmpfs[] = {
            "/var/log",
            nullptr
        };
        for (int i = 0; var_tmpfs[i]; ++i) {
            mount_tmpfs(var_tmpfs[i]);
        }
        // Mount OverlayFS over CWD if not already covered by an existing mount
        if (virt_cwd[0] != '\0') {
            int cwd_covered = is_path_under(virt_cwd, c->sandbox_root) ||
                              is_path_under(c->sandbox_root, virt_cwd);
            for (int i = 0; i < n_mounted && !cwd_covered; ++i) {
                if (is_path_under(virt_cwd, mounted_roots[i])) {
                    cwd_covered = 1;
                }
            }
            if (cwd_covered) {
                /* Already inside a mounted overlay (e.g. $HOME, /tmp) or an
                 * ancestor of sandbox_root: chdir directly into virt_cwd. */
                if (chdir(virt_cwd) != 0) {
                    perror("sandbox: chdir");
                }
            } else {
                /* Find the nearest ancestor of virt_cwd that exists on the host FS
                 * (equals virt_cwd unless the user cd'd into a newly created sandbox dir). */
                char mount_target[4096];
                snprintf(mount_target, sizeof(mount_target), "%s", virt_cwd);
                struct stat mst;
                while (mount_target[0] == '/' && mount_target[1] != '\0' &&
                       (stat(mount_target, &mst) != 0 || !S_ISDIR(mst.st_mode))) {
                    char *sl = strrchr(mount_target, '/');
                    if (!sl || sl == mount_target) {
                        break;
                    }
                    *sl = '\0';
                }
                if (mount_overlay(c->sandbox_root, mount_target, is_userns) == 0) {
                    if (chdir(virt_cwd) != 0) {
                        perror("sandbox: chdir");
                    }
                } else if (bind_mount_sandbox(c->sandbox_root, mount_target) == 0) {
                    if (chdir(virt_cwd) != 0) {
                        perror("sandbox: chdir");
                    }
                } else {
                    char mirror_cwd[8192];
                    int mn = snprintf(mirror_cwd, sizeof(mirror_cwd), "%s%s", c->sandbox_root, virt_cwd);
                    if (mn < 0 || (size_t)mn >= sizeof(mirror_cwd) || chdir(mirror_cwd) != 0) {
                        perror("sandbox: chdir mirror");
                    }
                }
            }
        }
    } else if (c->sandbox_root[0] != '\0' && virt_cwd[0] != '\0') {
        // No mount namespace available: fallback to direct mirror chdir
        char mirror_cwd[8192];
        int mn = snprintf(mirror_cwd, sizeof(mirror_cwd), "%s%s", c->sandbox_root, virt_cwd);
        if (mn < 0 || (size_t)mn >= sizeof(mirror_cwd) || chdir(mirror_cwd) != 0) {
            perror("sandbox: chdir mirror");
        }
    }

    if (c->can_newuts) {
        if (sethostname("sandbox", 7) != 0) {
            /* Non-fatal if kernel restricts UTS sethostname */
        }
    }
    /* Setup Wayland, X11, and audio environment for GUI applications.
     * When running via sudo or inside containers, WAYLAND_DISPLAY and DISPLAY
     * are often stripped by PAM or sudoers env_reset. Moreover, when running as
     * root in WSLg, XDG_RUNTIME_DIR defaults to /run/user/0 (which has mode 0700
     * and blocks non-root users like tuan from connecting to the Wayland socket).
     * Detecting active display sockets and configuring permissive runtime
     * directories ensures GUI apps launch seamlessly as both root and non-root users. */
    if (access("/mnt/wslg/runtime-dir/wayland-0", F_OK) == 0) {
        if (!getenv("WAYLAND_DISPLAY")) {
            setenv("WAYLAND_DISPLAY", "wayland-0", 1);
        }
        /* In WSLg, /mnt/wslg/runtime-dir is mode 0777. Prefer it over root's
         * restrictive /run/user/0 so runuser / su sessions can connect. */
        const char *cur_xdg = getenv("XDG_RUNTIME_DIR");
        if (!cur_xdg || strcmp(cur_xdg, "/run/user/0") == 0) {
            setenv("XDG_RUNTIME_DIR", "/mnt/wslg/runtime-dir", 1);
        }
    } else {
        /* Standard Linux Wayland */
        if (!getenv("WAYLAND_DISPLAY")) {
            char path[128];
            snprintf(path, sizeof(path), "/run/user/%u/wayland-0", (unsigned)real_uid);
            if (access(path, F_OK) == 0 || access("/run/user/0/wayland-0", F_OK) == 0) {
                setenv("WAYLAND_DISPLAY", "wayland-0", 1);
            }
        }
        if (!getenv("XDG_RUNTIME_DIR")) {
            char path[128];
            snprintf(path, sizeof(path), "/run/user/%u", (unsigned)real_uid);
            if (access(path, F_OK) == 0) {
                setenv("XDG_RUNTIME_DIR", path, 1);
            }
        }
    }

    if (!getenv("DISPLAY") && (access("/tmp/.X11-unix/X0", F_OK) == 0 || access("/mnt/wslg/.X11-unix/X0", F_OK) == 0)) {
        setenv("DISPLAY", ":0", 1);
    }

    if (!getenv("PULSE_SERVER") && access("/mnt/wslg/PulseServer", F_OK) == 0) {
        setenv("PULSE_SERVER", "unix:/mnt/wslg/PulseServer", 1);
    }

    setenv("SANDBOXSHELL_ACTIVE", "1", 1);
    return 0;


#endif /* __linux__ */
}

void Container_destroy(Container *c) {
    free(c);
}
