#define _GNU_SOURCE

#include "container.h"
#include "sandbox.h"
#include "unotify.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <time.h>

/**
 * @brief Forward declaration for internal recursive directory helper
 */
static bool ovl_mkdir_p(const char *path);

/**
 * @brief Probe whether a specific kernel namespace unshare flag is supported.
 * @param flag  Bitwise flag for unshare(2), e.g. CLONE_NEWUSER or CLONE_NEWNS.
 * @return 1 if the namespace flag is permitted; 0 if denied or unsupported.
 */
static constexpr int MAX_MOUNTED_ROOTS = 256;

static int write_proc_file(const char *path, const char *content);

static bool probe_unshare(int flag) {
    uid_t real_uid = getuid();
    pid_t pid = fork();
    if (pid < 0) {
        return false;
    }
    if (pid == 0) {
        /* Child: verify unshare(2), uid_map write (Ubuntu 24.04+/26.04 AppArmor
         * allows unshare(CLONE_NEWUSER) itself but restricts writing uid_map and
         * mount(2) inside the resulting userns, leaving processes as uid 65534),
         * and mount(MS_PRIVATE) when probing CLONE_NEWNS. */
        if (unshare(flag) != 0) {
            _exit(1);
        }
        if ((flag & CLONE_NEWUSER) != 0) {
            char map_buf[64];
            snprintf(map_buf, sizeof(map_buf), "0 %u 1\n", (unsigned)real_uid);
            if (write_proc_file("/proc/self/uid_map", map_buf) != 0) {
                _exit(1);
            }
        }
        if ((flag & CLONE_NEWNS) != 0 &&
            mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) {
            _exit(1);
        }
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool is_apparmor_userns_restricted() {
    int fd = open("/proc/sys/kernel/apparmor_restrict_unprivileged_userns", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    char ch = '\0';
    ssize_t n = read(fd, &ch, 1);
    close(fd);
    return n == 1 && ch == '1';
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
static void setup_id_maps(uid_t uid, gid_t gid, bool map_as_root) {
    write_proc_file("/proc/self/setgroups", "deny");

    unsigned inner_uid = map_as_root ? 0u : (unsigned)uid;
    unsigned inner_gid = map_as_root ? 0u : (unsigned)gid;

    char buf[64];
    snprintf(buf, sizeof(buf), "%u %u 1\n", inner_uid, (unsigned)uid);
    write_proc_file("/proc/self/uid_map", buf);

    snprintf(buf, sizeof(buf), "%u %u 1\n", inner_gid, (unsigned)gid);
    write_proc_file("/proc/self/gid_map", buf);
}

/**
 * @brief Recursively create directory hierarchies (mkdir -p semantics).
 * @return true if the leaf directory was newly created, false if it already existed or failed.
 */
static bool ovl_mkdir_p(const char *path) {
    char tmp[8192];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    if (len == 0) {
        return false;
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
    return mkdir(tmp, 0755) == 0;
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

static int64_t monotonic_ms() {
    struct timespec ts = {0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000L;
}

typedef struct {
    char *rel_path;
    int depth;
} PrepopNode;

/**
 * @brief True level-order (BFS) pre-population of upperdir directories up to `max_depth`,
 * bounded by both a directory budget and a monotonic deadline so fast SSDs cover
 * all levels cleanly while low-IOPS systems never stall.
 */
static void pre_populate_upper_dirs_fd(int root_src_fd, int root_dst_fd, int max_depth,
                                       int *budget, int64_t deadline_ms) {
    if (max_depth <= 0 || (budget && *budget <= 0) || (deadline_ms > 0 && monotonic_ms() >= deadline_ms)) {
        close(root_src_fd);
        close(root_dst_fd);
        return;
    }

    int q_cap = 256;
    int q_head = 0;
    int q_tail = 0;
    PrepopNode *queue = malloc((size_t)q_cap * sizeof(PrepopNode));
    if (!queue) {
        close(root_src_fd);
        close(root_dst_fd);
        return;
    }
    queue[q_tail].rel_path = strdup(".");
    queue[q_tail].depth = max_depth;
    ++q_tail;

    while (q_head < q_tail) {
        PrepopNode cur = queue[q_head];
        ++q_head;
        if (!cur.rel_path || cur.depth <= 0 ||
            (budget && *budget <= 0) ||
            (deadline_ms > 0 && monotonic_ms() >= deadline_ms)) {
            free(cur.rel_path);
            continue;
        }

        int src_fd = strcmp(cur.rel_path, ".") == 0
                         ? dup(root_src_fd)
                         : openat(root_src_fd, cur.rel_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        if (src_fd < 0) {
            free(cur.rel_path);
            continue;
        }
        int dst_fd = strcmp(cur.rel_path, ".") == 0
                         ? dup(root_dst_fd)
                         : openat(root_dst_fd, cur.rel_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        if (dst_fd < 0) {
            close(src_fd);
            free(cur.rel_path);
            continue;
        }

        DIR *dp = fdopendir(src_fd);
        if (!dp) {
            close(src_fd);
            close(dst_fd);
            free(cur.rel_path);
            continue;
        }

        struct dirent *ent;
        while ((ent = readdir(dp)) != nullptr) {
            if ((budget && *budget <= 0) || (deadline_ms > 0 && monotonic_ms() >= deadline_ms)) {
                break;
            }
            if (ent->d_name[0] == '.' &&
                (ent->d_name[1] == '\0' ||
                 (ent->d_name[1] == '.' && ent->d_name[2] == '\0'))) {
                continue;
            }
            /* Fast-path skip non-directories without issuing an fstatat() syscall
             * on tens of thousands of regular files and symlinks under /usr. */
            if (ent->d_type != DT_DIR && ent->d_type != DT_UNKNOWN) {
                continue;
            }
            struct stat st;
            if (fstatat(src_fd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
                continue;
            }
            if (!S_ISDIR(st.st_mode)) {
                continue;
            }

            uid_t mapped_uid = geteuid();
            bool is_mapped_user = st.st_uid == mapped_uid;
            bool has_sticky = (st.st_mode & S_ISVTX) != 0;
            mode_t mode = is_mapped_user ? (st.st_mode & 07777) | 0700 : (has_sticky ? 01777 : 0777);
            if (mkdirat(dst_fd, ent->d_name, mode) != 0 && errno != EEXIST) {
                continue;
            }

            bool need_opaque = false;
            if (!is_mapped_user && (st.st_mode & 0005) != 0005) {
                int probe_fd = openat(src_fd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
                if (probe_fd < 0 && errno == EACCES) {
                    need_opaque = true;
                } else if (probe_fd >= 0) {
                    close(probe_fd);
                }
            }
            if (is_mapped_user || has_sticky || need_opaque) {
                int child_dst = openat(dst_fd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
                if (child_dst >= 0) {
                    fchmod(child_dst, mode);
                    if (need_opaque) {
                        fsetxattr(child_dst, "user.overlay.opaque", "y", 1, 0);
                    }
                    close(child_dst);
                }
            }
            if (budget) {
                --*budget;
            }

            if (!need_opaque && cur.depth > 1 && (!budget || *budget > 0)) {
                char child_rel[4096];
                int cn = strcmp(cur.rel_path, ".") == 0
                             ? snprintf(child_rel, sizeof(child_rel), "%s", ent->d_name)
                             : snprintf(child_rel, sizeof(child_rel), "%s/%s", cur.rel_path, ent->d_name);
                if (cn > 0 && (size_t)cn < sizeof(child_rel)) {
                    if (q_tail >= q_cap) {
                        int new_cap = q_cap * 2;
                        PrepopNode *tmp = realloc(queue, (size_t)new_cap * sizeof(PrepopNode));
                        if (tmp) {
                            queue = tmp;
                            q_cap = new_cap;
                        }
                    }
                    if (q_tail < q_cap) {
                        char *dup_rel = strdup(child_rel);
                        if (dup_rel) {
                            queue[q_tail].rel_path = dup_rel;
                            queue[q_tail].depth = cur.depth - 1;
                            ++q_tail;
                        }
                    }
                }
            }
        }

        closedir(dp);
        close(dst_fd);
        free(cur.rel_path);
    }

    while (q_head < q_tail) {
        free(queue[q_head].rel_path);
        ++q_head;
    }
    free(queue);
    close(root_src_fd);
    close(root_dst_fd);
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
 * @brief Mount an OverlayFS overlay using explicit lowerdir/upperdir/workdir paths.
 */
static int mount_overlay_explicit(const char *lower, const char *upper, const char *work, const char *target) {
    char opts[28672];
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

static int mount_overlay_snapshot(const char *sandbox_root, const char *snap_dir, int idx) {
    if (!sandbox_root || !snap_dir || snap_dir[0] != '/' ||
        is_path_under(sandbox_root, snap_dir) ||
        is_path_under(snap_dir, sandbox_root)) {
        return -1;
    }

    char lower[8192];
    char upper[8192];
    char work[8192];
    int ln = snprintf(lower, sizeof(lower), "%s/lower_snap%s", sandbox_root, snap_dir);
    /* Use dedicated upper_snap/ tree so snapshot overlays mounted inside an
     * already-overlaid parent (e.g. /home/<user>/ws or /tmp/ws) never nest
     * their upperdir inside the parent overlay's upper/ tree (which causes EBUSY). */
    int un = snprintf(upper, sizeof(upper), "%s/upper_snap%s", sandbox_root, snap_dir);
    int wn = snprintf(work, sizeof(work), "%s/.work/%d_snap_%d", sandbox_root, (int)getpid(), idx);
    if (ln <= 0 || (size_t)ln >= sizeof(lower) ||
        un <= 0 || (size_t)un >= sizeof(upper) ||
        wn <= 0 || (size_t)wn >= sizeof(work)) {
        return -1;
    }

    struct stat lst;
    if (lstat(lower, &lst) != 0 || !S_ISDIR(lst.st_mode)) {
        return -1;
    }
    ovl_mkdir_p(upper);
    ovl_mkdir_p(work);
    struct stat ust, wst;
    if (lstat(upper, &ust) != 0 || !S_ISDIR(ust.st_mode) ||
        lstat(work, &wst) != 0 || !S_ISDIR(wst.st_mode)) {
        return -1;
    }

    // Ensure mountpoint exists even if the host directory was deleted after snapshot capture
    struct stat tst;
    if (lstat(snap_dir, &tst) != 0) {
        (void)ovl_mkdir_p(snap_dir);
    }

    return mount_overlay_explicit(lower, upper, work, snap_dir);
}

/**
 * @brief Mount an OverlayFS filesystem over a system directory.
 * @param sandbox_root   Path to the sandbox root directory.
 * @param real_dir       Host directory to overlay (e.g. "/usr", "/etc", "/tmp").
 * @param is_userns      true if running inside an unprivileged user namespace, false if real root.
 * @param prepop_depth   Maximum recursion depth when pre-populating upperdir in userns mode.
 * @return 0 on success, -1 on failure.
 */
static int mount_overlay_depth(const char *sandbox_root, const char *real_dir, bool is_userns, int prepop_depth) {
    if (!sandbox_root || !real_dir ||
        is_path_under(sandbox_root, real_dir) ||
        is_path_under(real_dir, sandbox_root)) {
        return -1;
    }
    int rfd = open(real_dir, O_RDONLY | O_DIRECTORY);
    if (rfd < 0) {
        return -1;
    }
    struct stat st;
    bool has_st = fstat(rfd, &st) == 0;

    char upper[8192], work[8192];
    snprintf(upper, sizeof(upper), "%s/upper%s", sandbox_root, real_dir);
    /* Use a per-process workdir so concurrent mounts or backgrounded apps
     * never unlink each other's active workdir/work dentry in the kernel. */
    snprintf(work, sizeof(work), "%s/.work/%d%s", sandbox_root, (int)getpid(), real_dir);

    bool need_prepopulate = ovl_mkdir_p(upper);
    ovl_mkdir_p(work);

    int ufd = open(upper, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (ufd >= 0 && has_st && (st.st_mode & S_ISVTX) != 0) {
        /* Preserve sticky-bit directory permissions (e.g. 01777 on /tmp) so tools
         * checking temporary directory permissions continue to work inside overlay. */
        fchmod(ufd, st.st_mode & 07777);
    }

    /* Try mounting FIRST before pre-populating upper dirs. If mount() fails
     * (e.g. /usr on WSL2 due to locked submounts), return immediately without
     * polluting upper/<dir> so child subtree overlays still pre-populate cleanly. */
    if (mount_overlay_explicit(real_dir, upper, work, real_dir) != 0) {
        if (ufd >= 0) {
            close(ufd);
        }
        close(rfd);
        if (need_prepopulate) {
            rmdir(upper);
        }
        return -1;
    }

    int rc = 0;
    /* Pre-create upper dirs ONCE per sandbox session when inside an unprivileged
     * user namespace so copy-up / file creation is never blocked on host-root
     * directories owned by unmapped UID 65534 (nobody). Unmount briefly while
     * populating upperdir (mutating upperdir while mounted is undefined in overlayfs),
     * then re-mount with a fresh workdir. */
    if (is_userns && need_prepopulate && prepop_depth > 0 && ufd >= 0) {
        umount2(real_dir, MNT_DETACH);
        int dir_budget = 8192;
        int64_t budget_ms = 2500LL;
        int eff_depth = prepop_depth;
        if (strcmp(real_dir, "/usr") == 0) {
            dir_budget = 32768;
            budget_ms = 6000LL;
            if (eff_depth > 6) {
                eff_depth = 6;
            }
        } else if (strncmp(real_dir, "/usr/", 5) == 0) {
            dir_budget = 16384;
            budget_ms = 4000LL;
            if (eff_depth > 6) {
                eff_depth = 6;
            }
        }
        int64_t deadline = monotonic_ms() + budget_ms;
        pre_populate_upper_dirs_fd(rfd, ufd, eff_depth, &dir_budget, deadline);
        rfd = -1;
        ufd = -1;
        char work2[8192];
        int wn = snprintf(work2, sizeof(work2), "%s/.work/%d_p%s", sandbox_root, (int)getpid(), real_dir);
        if (wn > 0 && (size_t)wn < sizeof(work2)) {
            ovl_mkdir_p(work2);
            rc = mount_overlay_explicit(real_dir, upper, work2, real_dir);
        } else {
            rc = mount_overlay_explicit(real_dir, upper, work, real_dir);
        }
    }

    if (ufd >= 0) {
        close(ufd);
    }
    if (rfd >= 0) {
        close(rfd);
    }
    return rc;
}

static int mount_overlay(const char *sandbox_root, const char *real_dir, bool is_userns) {
    return mount_overlay_depth(sandbox_root, real_dir, is_userns, 3);
}

static void record_mounted_root(char mounted_roots[][256], int *n_mounted, const char *path) {
    if (!mounted_roots || !n_mounted || !path || *n_mounted >= MAX_MOUNTED_ROOTS) {
        return;
    }
    snprintf(mounted_roots[*n_mounted], 256, "%s", path);
    ++(*n_mounted);
}

static bool copy_reg_file_at(int src_dirfd, const char *name, int dst_dirfd, const struct stat *st) {
    constexpr off_t MAX_STAGE_FILE_BYTES = 4LL * 1024LL * 1024LL;
    if (!st || st->st_size > MAX_STAGE_FILE_BYTES) {
        return false;
    }
    int sfd = openat(src_dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) {
        return false;
    }
    int dfd = openat(dst_dirfd, name, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                     (st->st_mode & 07777) | 0600);
    if (dfd < 0) {
        close(sfd);
        return false;
    }
    bool ok = true;
    char buf[32768];
    while (true) {
        ssize_t nr = read(sfd, buf, sizeof(buf));
        if (nr < 0) {
            if (errno == EINTR) {
                continue;
            }
            ok = false;
            break;
        }
        if (nr == 0) {
            break;
        }
        size_t off = 0;
        while (off < (size_t)nr) {
            ssize_t nw = write(dfd, buf + off, (size_t)nr - off);
            if (nw < 0) {
                if (errno == EINTR) {
                    continue;
                }
                ok = false;
                break;
            }
            off += (size_t)nw;
        }
        if (!ok) {
            break;
        }
    }
    if (ok) {
        fchmod(dfd, st->st_mode & 07777);
        struct timespec ts[2] = {st->st_atim, st->st_mtim};
        futimens(dfd, ts);
    }
    close(sfd);
    if (close(dfd) != 0) {
        ok = false;
    }
    if (!ok) {
        unlinkat(dst_dirfd, name, 0);
    }
    return ok;
}

static bool dir_has_direct_reg_files(const char *dir) {
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0) {
        return false;
    }
    DIR *dp = fdopendir(fd);
    if (!dp) {
        close(fd);
        return false;
    }
    bool found = false;
    struct dirent *ent;
    while ((ent = readdir(dp)) != nullptr) {
        if (ent->d_type == DT_REG) {
            found = true;
            break;
        }
        if (ent->d_type == DT_UNKNOWN) {
            struct stat st;
            if (fstatat(fd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode)) {
                found = true;
                break;
            }
        }
    }
    closedir(dp);
    return found;
}

/**
 * @brief Fallback for system directories like /etc that contain a locked child mount
 * (e.g. /etc/machine-id on LXC/Proxmox/Docker/systemd-nspawn) where the kernel
 * rejects `lowerdir=/etc` directly in an unprivileged user namespace.
 *
 * Stages depth-1 regular files and symlinks into a reusable per-sandbox lowerdir,
 * overlays `dir` on top so direct files (e.g. /etc/hosts, /etc/passwd) copy-up
 * into `<sandbox_root>/upper<dir>`, re-binds any unreadable files (e.g. /etc/shadow),
 * and overlays each subdirectory from the saved recursive bind mount. */
static bool mount_overlay_staged_top(const char *sandbox_root, const char *dir,
                                     bool is_userns, int prepop_depth,
                                     char mounted_roots[][256], int *n_mounted) {
    pid_t pid = getpid();
    char saved[8192];
    char lower[8192];
    char lower_tmp[8192];
    char upper[8192];
    char work[8192];
    int n1 = snprintf(saved, sizeof(saved), "%s/.work/%d_saved%s", sandbox_root, (int)pid, dir);
    int n2 = snprintf(lower, sizeof(lower), "%s/.work/lower%s", sandbox_root, dir);
    int n3 = snprintf(lower_tmp, sizeof(lower_tmp), "%s/.work/lower%s.tmp.%d", sandbox_root, dir, (int)pid);
    int n4 = snprintf(upper, sizeof(upper), "%s/upper%s", sandbox_root, dir);
    int n5 = snprintf(work, sizeof(work), "%s/.work/%d%s", sandbox_root, (int)pid, dir);
    if (n1 <= 0 || (size_t)n1 >= sizeof(saved) ||
        n2 <= 0 || (size_t)n2 >= sizeof(lower) ||
        n3 <= 0 || (size_t)n3 >= sizeof(lower_tmp) ||
        n4 <= 0 || (size_t)n4 >= sizeof(upper) ||
        n5 <= 0 || (size_t)n5 >= sizeof(work)) {
        return false;
    }

    ovl_mkdir_p(saved);
    if (mount(dir, saved, nullptr, MS_BIND | MS_REC, nullptr) != 0) {
        return false;
    }

    int sfd = open(saved, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (sfd < 0) {
        umount2(saved, MNT_DETACH);
        return false;
    }

    struct stat lower_st;
    bool need_stage = lstat(lower, &lower_st) != 0 || !S_ISDIR(lower_st.st_mode);
    int lfd = -1;
    if (need_stage) {
        ovl_mkdir_p(lower_tmp);
        lfd = open(lower_tmp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        if (lfd < 0) {
            close(sfd);
            umount2(saved, MNT_DETACH);
            return false;
        }
    } else {
        /* Keep the staged top-level lowerdir synchronized with live host
         * additions, modifications, and deletions on every command so two
         * sandbox sessions never diverge after an external host unlink/edit. */
        lfd = open(lower, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    }

    char **subdirs = nullptr;
    int n_subdirs = 0;
    int cap_subdirs = 0;
    char **bind_files = nullptr;
    int n_bind = 0;
    int cap_bind = 0;

    DIR *dp = fdopendir(sfd);
    if (!dp) {
        close(sfd);
        if (lfd >= 0) {
            close(lfd);
        }
        umount2(saved, MNT_DETACH);
        return false;
    }

    struct dirent *ent;
    while ((ent = readdir(dp)) != nullptr) {
        if (ent->d_name[0] == '.' &&
            (ent->d_name[1] == '\0' ||
             (ent->d_name[1] == '.' && ent->d_name[2] == '\0'))) {
            continue;
        }
        struct stat st;
        if (fstatat(sfd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            if (lfd >= 0) {
                mkdirat(lfd, ent->d_name, (st.st_mode & 07777) | 0755);
            }
            if (n_subdirs >= cap_subdirs) {
                int nc = cap_subdirs > 0 ? cap_subdirs * 2 : 32;
                char **tmp = realloc(subdirs, (size_t)nc * sizeof(char *));
                if (tmp) {
                    subdirs = tmp;
                    cap_subdirs = nc;
                }
            }
            if (n_subdirs < cap_subdirs) {
                char *dup_name = strdup(ent->d_name);
                if (dup_name) {
                    subdirs[n_subdirs++] = dup_name;
                }
            }
        } else if (S_ISLNK(st.st_mode)) {
            if (lfd >= 0) {
                char target[4096];
                ssize_t rl = readlinkat(sfd, ent->d_name, target, sizeof(target) - 1);
                if (rl > 0) {
                    target[rl] = '\0';
                    bool need_link = need_stage;
                    if (!need_link) {
                        char cur_tgt[4096];
                        ssize_t cl = readlinkat(lfd, ent->d_name, cur_tgt, sizeof(cur_tgt) - 1);
                        if (cl != rl || memcmp(cur_tgt, target, (size_t)rl) != 0) {
                            unlinkat(lfd, ent->d_name, 0);
                            need_link = true;
                        }
                    }
                    if (need_link && symlinkat(target, lfd, ent->d_name) != 0) {
                        /* non-fatal */
                    }
                }
            }
        } else if (S_ISREG(st.st_mode)) {
            bool staged = false;
            if (lfd >= 0) {
                bool need_copy = need_stage;
                if (!need_copy) {
                    struct stat cur_st;
                    if (fstatat(lfd, ent->d_name, &cur_st, AT_SYMLINK_NOFOLLOW) != 0 ||
                        !S_ISREG(cur_st.st_mode) ||
                        cur_st.st_size != st.st_size ||
                        cur_st.st_mtim.tv_sec != st.st_mtim.tv_sec ||
                        cur_st.st_mtim.tv_nsec != st.st_mtim.tv_nsec) {
                        unlinkat(lfd, ent->d_name, 0);
                        need_copy = true;
                    } else {
                        int test_r = openat(sfd, ent->d_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
                        if (test_r >= 0) {
                            close(test_r);
                            staged = st.st_size <= (4LL * 1024LL * 1024LL);
                        }
                    }
                }
                if (need_copy) {
                    staged = copy_reg_file_at(sfd, ent->d_name, lfd, &st);
                    if (!staged) {
                        int stub = openat(lfd, ent->d_name, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
                        if (stub >= 0) {
                            close(stub);
                        }
                    }
                }
            }
            if (!staged) {
                if (n_bind >= cap_bind) {
                    int nc = cap_bind > 0 ? cap_bind * 2 : 16;
                    char **tmp = realloc(bind_files, (size_t)nc * sizeof(char *));
                    if (tmp) {
                        bind_files = tmp;
                        cap_bind = nc;
                    }
                }
                if (n_bind < cap_bind) {
                    char *dup_name = strdup(ent->d_name);
                    if (dup_name) {
                        bind_files[n_bind++] = dup_name;
                    }
                }
            }
        }
    }

    if (!need_stage && lfd >= 0) {
        /* Prune entries from staged lowerdir that were deleted on the real host. */
        int ldup = dup(lfd);
        if (ldup >= 0) {
            DIR *ldp = fdopendir(ldup);
            if (ldp) {
                struct dirent *lent;
                while ((lent = readdir(ldp)) != nullptr) {
                    if (lent->d_name[0] == '.' &&
                        (lent->d_name[1] == '\0' ||
                         (lent->d_name[1] == '.' && lent->d_name[2] == '\0'))) {
                        continue;
                    }
                    struct stat host_st;
                    if (fstatat(sfd, lent->d_name, &host_st, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT) {
                        struct stat lst;
                        if (fstatat(lfd, lent->d_name, &lst, AT_SYMLINK_NOFOLLOW) == 0) {
                            unlinkat(lfd, lent->d_name, S_ISDIR(lst.st_mode) ? AT_REMOVEDIR : 0);
                        }
                    }
                }
                closedir(ldp);
            } else {
                close(ldup);
            }
        }
        close(lfd);
        lfd = -1;
    }

    closedir(dp);

    if (need_stage) {
        close(lfd);
        if (rename(lower_tmp, lower) != 0) {
            if (lstat(lower, &lower_st) != 0 || !S_ISDIR(lower_st.st_mode)) {
                for (int i = 0; i < n_subdirs; ++i) {
                    free(subdirs[i]);
                }
                for (int i = 0; i < n_bind; ++i) {
                    free(bind_files[i]);
                }
                free(subdirs);
                free(bind_files);
                umount2(saved, MNT_DETACH);
                return false;
            }
        }
    }

    ovl_mkdir_p(upper);
    ovl_mkdir_p(work);
    if (mount_overlay_explicit(lower, upper, work, dir) != 0) {
        for (int i = 0; i < n_subdirs; ++i) {
            free(subdirs[i]);
        }
        for (int i = 0; i < n_bind; ++i) {
            free(bind_files[i]);
        }
        free(subdirs);
        free(bind_files);
        umount2(saved, MNT_DETACH);
        return false;
    }

    record_mounted_root(mounted_roots, n_mounted, dir);

    /* Re-bind unreadable or large top-level regular files from saved host dir. */
    for (int i = 0; i < n_bind; ++i) {
        char src_f[8704];
        char dst_f[4608];
        int sn = snprintf(src_f, sizeof(src_f), "%s/%s", saved, bind_files[i]);
        int dn = snprintf(dst_f, sizeof(dst_f), "%s/%s", dir, bind_files[i]);
        if (sn > 0 && (size_t)sn < sizeof(src_f) && dn > 0 && (size_t)dn < sizeof(dst_f)) {
            mount(src_f, dst_f, nullptr, MS_BIND, nullptr);
        }
        free(bind_files[i]);
    }
    free(bind_files);

    /* Overlay each subdirectory using the saved host mount as lowerdir so all
     * nested files remain readable and copy-up into <sandbox_root>/upper<dir>/<sub>.
     * Give each subdirectory its own fair deadline/budget so huge trees (e.g.
     * node_modules, python, firmware) never starve sibling system dirs such as
     * /usr/lib/sysimage, /usr/lib/systemd, or /usr/lib/.build-id. */
    int sub_prepop = prepop_depth > 12 ? 12 : prepop_depth;
    for (int i = 0; i < n_subdirs; ++i) {
        char sub_low[8704];
        char sub_up[8704];
        char sub_wk[8704];
        char sub_tgt[4608];
        int n_l = snprintf(sub_low, sizeof(sub_low), "%s/%s", saved, subdirs[i]);
        int n_u = snprintf(sub_up, sizeof(sub_up), "%s/%s", upper, subdirs[i]);
        int n_w = snprintf(sub_wk, sizeof(sub_wk), "%s/.work/%d_sub%s/%s", sandbox_root, (int)pid, dir, subdirs[i]);
        int n_t = snprintf(sub_tgt, sizeof(sub_tgt), "%s/%s", dir, subdirs[i]);
        if (n_l > 0 && (size_t)n_l < sizeof(sub_low) &&
            n_u > 0 && (size_t)n_u < sizeof(sub_up) &&
            n_w > 0 && (size_t)n_w < sizeof(sub_wk) &&
            n_t > 0 && (size_t)n_t < sizeof(sub_tgt)) {
            bool sub_need_prepop = ovl_mkdir_p(sub_up);
            ovl_mkdir_p(sub_wk);
            if (mount_overlay_explicit(sub_low, sub_up, sub_wk, sub_tgt) != 0) {
                if (sub_need_prepop) {
                    rmdir(sub_up);
                }
                mount(sub_low, sub_tgt, nullptr, MS_BIND | MS_REC, nullptr);
            } else if (is_userns && sub_need_prepop && sub_prepop > 0) {
                umount2(sub_tgt, MNT_DETACH);
                int slfd = open(sub_low, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
                int sufd = open(sub_up, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
                if (slfd >= 0 && sufd >= 0) {
                    int sub_budget = 1024;
                    int64_t per_sub_deadline = monotonic_ms() + 250LL;
                    pre_populate_upper_dirs_fd(slfd, sufd, sub_prepop, &sub_budget, per_sub_deadline);
                } else {
                    if (slfd >= 0) {
                        close(slfd);
                    }
                    if (sufd >= 0) {
                        close(sufd);
                    }
                }
                char sub_wk2[8704];
                int n_w2 = snprintf(sub_wk2, sizeof(sub_wk2), "%s/.work/%d_sub2%s/%s",
                                    sandbox_root, (int)pid, dir, subdirs[i]);
                if (n_w2 > 0 && (size_t)n_w2 < sizeof(sub_wk2)) {
                    ovl_mkdir_p(sub_wk2);
                    if (mount_overlay_explicit(sub_low, sub_up, sub_wk2, sub_tgt) != 0) {
                        mount(sub_low, sub_tgt, nullptr, MS_BIND | MS_REC, nullptr);
                    }
                } else if (mount_overlay_explicit(sub_low, sub_up, sub_wk, sub_tgt) != 0) {
                    mount(sub_low, sub_tgt, nullptr, MS_BIND | MS_REC, nullptr);
                }
            }
        }
        free(subdirs[i]);
    }
    free(subdirs);
    return true;
}

/**
 * @brief Recursively overlay `dir` (or its writable subdirectories when `dir` contains
 * `sandbox_root` or locked submounts such as WSL2 mounts under /usr/lib).
 */
static void mount_overlay_adaptive(const char *sandbox_root, const char *dir,
                                   bool is_userns, bool strict, int prepop_depth, int split_depth,
                                   char mounted_roots[][256], int *n_mounted) {
    if (!sandbox_root || !dir || is_path_under(dir, sandbox_root)) {
        return;
    }
    // In strict mode, /var/log is masked by an empty volatile tmpfs separately.
    if (strict && strcmp(dir, "/var/log") == 0) {
        return;
    }

    bool contains_sandbox = is_path_under(sandbox_root, dir);
    if (!contains_sandbox) {
        if (mount_overlay_depth(sandbox_root, dir, is_userns, prepop_depth) == 0) {
            record_mounted_root(mounted_roots, n_mounted, dir);
            return;
        }
        /* If direct overlay failed due to a locked child mount (e.g. /etc/machine-id
         * on LXC/Docker) and this directory contains direct regular files, stage
         * the top-level files into a clean lowerdir so files like /etc/hosts stay
         * writable with copy-up into upper/. */
        if (dir_has_direct_reg_files(dir) &&
            mount_overlay_staged_top(sandbox_root, dir, is_userns, prepop_depth, mounted_roots, n_mounted)) {
            return;
        }
    }
    if (split_depth <= 0) {
        return;
    }

    int pfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (pfd < 0) {
        return;
    }

    DIR *dp = fdopendir(pfd);
    if (!dp) {
        close(pfd);
        return;
    }

    int child_prepop = contains_sandbox
                           ? prepop_depth
                           : split_depth <= 1 && prepop_depth > 8 ? 8 : prepop_depth;
    struct dirent *ent;
    while ((ent = readdir(dp)) != nullptr) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        struct stat st;
        if (fstatat(pfd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(st.st_mode)) {
            continue;
        }
        char child[4096];
        int n = snprintf(child, sizeof(child), "%s/%s", dir, ent->d_name);
        if (n > 0 && (size_t)n < sizeof(child)) {
            mount_overlay_adaptive(sandbox_root, child, is_userns, strict,
                                   child_prepop, split_depth - 1,
                                   mounted_roots, n_mounted);
        }
    }
    closedir(dp);
}

/**
 * @brief Dynamically discover and overlay real top-level system directories under "/"
 * without hardcoding distro layouts (covers both usrmerge distros and
 * non-usrmerge distros where /bin, /sbin, /lib, /lib64 are real directories).
 */
static void mount_dynamic_root_overlays(const char *sandbox_root, bool is_userns, bool strict,
                                        char mounted_roots[][256], int *n_mounted) {
    static const char *const skip_top[] = {
        "proc", "sys", "dev", "run", "tmp",
        "mnt", "media", "home", "root",
        "lost+found", "boot", "snap",
        nullptr
    };

    int rfd = open("/", O_RDONLY | O_DIRECTORY);
    if (rfd < 0) {
        return;
    }
    DIR *dp = fdopendir(rfd);
    if (!dp) {
        close(rfd);
        return;
    }
    struct dirent *ent;
    while ((ent = readdir(dp)) != nullptr) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        bool skip = false;
        for (int i = 0; skip_top[i] != nullptr; ++i) {
            if (strcmp(ent->d_name, skip_top[i]) == 0) {
                skip = true;
                break;
            }
        }
        if (skip) {
            continue;
        }
        struct stat st;
        if (fstatat(rfd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(st.st_mode)) {
            continue;
        }
        char path[4096];
        int n = snprintf(path, sizeof(path), "/%s", ent->d_name);
        if (n > 0 && (size_t)n < sizeof(path)) {
            mount_overlay_adaptive(sandbox_root, path, is_userns, strict, 12, 2, mounted_roots, n_mounted);
        }
    }
    closedir(dp);
}

/**
 * @brief Check whether a directory subtree contains any UNIX domain socket so host
 * daemon IPC directories under /run are never hidden behind OverlayFS. */
static bool dir_contains_socket_fd(int dirfd, int depth) {
    if (dirfd < 0 || depth < 0) {
        return false;
    }
    int dupfd = dup(dirfd);
    if (dupfd < 0) {
        return false;
    }
    DIR *dp = fdopendir(dupfd);
    if (!dp) {
        close(dupfd);
        return false;
    }
    bool found = false;
    struct dirent *ent;
    while ((ent = readdir(dp)) != nullptr) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        struct stat st;
        if (fstatat(dupfd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            continue;
        }
        if (S_ISSOCK(st.st_mode)) {
            found = true;
            break;
        }
        if (S_ISDIR(st.st_mode) && depth > 0) {
            int subfd = openat(dupfd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
            if (subfd >= 0) {
                if (dir_contains_socket_fd(subfd, depth - 1)) {
                    found = true;
                }
                close(subfd);
                if (found) {
                    break;
                }
            }
        }
    }
    closedir(dp);
    return found;
}

/**
 * @brief Populate a non-socket runtime subdirectory directly into the volatile `/run`
 * tmpfs so package managers can cleanly delete `/run/<pkg>`
 * without hitting `EBUSY` on a mountpoint or `EACCES` on lowerdir `0700` subdirs.
 */
static void copy_run_subdir_tree_fd(int src_fd, int dst_fd, int depth, int *budget) {
    if (src_fd < 0 || dst_fd < 0 || depth <= 0 || !budget || *budget <= 0) {
        return;
    }
    int sdup = dup(src_fd);
    if (sdup < 0) {
        return;
    }
    DIR *dp = fdopendir(sdup);
    if (!dp) {
        close(sdup);
        return;
    }
    struct dirent *ent;
    while ((ent = readdir(dp)) != nullptr && *budget > 0) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        struct stat st;
        if (fstatat(sdup, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            continue;
        }
        --(*budget);
        if (S_ISDIR(st.st_mode)) {
            mode_t mode = (st.st_mode & 07777) | 0700;
            if (mkdirat(dst_fd, ent->d_name, mode) == 0 || errno == EEXIST) {
                int c_src = openat(sdup, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
                int c_dst = openat(dst_fd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
                if (c_src >= 0 && c_dst >= 0) {
                    copy_run_subdir_tree_fd(c_src, c_dst, depth - 1, budget);
                }
                if (c_src >= 0) {
                    close(c_src);
                }
                if (c_dst >= 0) {
                    close(c_dst);
                }
            }
        } else if (S_ISLNK(st.st_mode)) {
            char tgt[4096];
            ssize_t rl = readlinkat(sdup, ent->d_name, tgt, sizeof(tgt) - 1);
            if (rl > 0) {
                tgt[rl] = '\0';
                if (symlinkat(tgt, dst_fd, ent->d_name) != 0) {
                    /* non-fatal */
                }
            }
        } else if (S_ISREG(st.st_mode) && st.st_size <= (256LL * 1024LL)) {
            size_t nlen = strlen(ent->d_name);
            bool is_pid_or_lock = (nlen > 4 && strcmp(ent->d_name + nlen - 4, ".pid") == 0) ||
                                  (nlen > 5 && strcmp(ent->d_name + nlen - 5, ".lock") == 0);
            if (!is_pid_or_lock) {
                copy_reg_file_at(sdup, ent->d_name, dst_fd, &st);
            }
        }
    }
    closedir(dp);
}

/**
 * @brief Replace /run with a writable volatile tmpfs while preserving all host IPC
 * sockets and daemon runtime directories via recursive bind-mounts, and
 * overlaying non-socket subdirectories under <sandbox_root>/.work/<pid>_run/.
 * This allows tools on any distro to create new runtime directories directly
 * under /run (e.g. /run/dnf, /run/lock) without touching host /run, breaking
 * host sockets (D-Bus, Wayland, systemd, WSLg), or polluting upper/ diffs. */
static void mount_volatile_run_overlays(const char *sandbox_root) {
    static const char *const skip_run[] = {
        "user", "systemd", "udev", "dbus",
        "wsl", "WSL", "mount", "shm", "credentials",
        "docker", "podman", "containerd",
        "X11", "wayland", "sudo",
        nullptr
    };

    pid_t pid = getpid();
    char saved_run[8192];
    int sn = snprintf(saved_run, sizeof(saved_run), "%s/.work/%d_run_saved", sandbox_root, (int)pid);
    if (sn <= 0 || (size_t)sn >= sizeof(saved_run)) {
        return;
    }
    ovl_mkdir_p(saved_run);

    bool staged_run = false;
    if (mount("/run", saved_run, nullptr, MS_BIND | MS_REC, nullptr) == 0) {
        if (mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "size=64m,mode=0755") == 0) {
            staged_run = true;
        } else {
            umount2(saved_run, MNT_DETACH);
        }
    }

    const char *scan_dir = staged_run ? saved_run : "/run";
    int rfd = open(scan_dir, O_RDONLY | O_DIRECTORY);
    if (rfd < 0) {
        return;
    }
    int new_run_fd = staged_run ? open("/run", O_RDONLY | O_DIRECTORY | O_NOFOLLOW) : -1;
    DIR *dp = fdopendir(rfd);
    if (!dp) {
        close(rfd);
        if (new_run_fd >= 0) {
            close(new_run_fd);
        }
        return;
    }

    struct dirent *ent;
    while ((ent = readdir(dp)) != nullptr) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        struct stat st;
        if (fstatat(rfd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            continue;
        }

        char src[8704];
        char target[4096];
        int src_n = snprintf(src, sizeof(src), "%s/%s", scan_dir, ent->d_name);
        int tn = snprintf(target, sizeof(target), "/run/%s", ent->d_name);
        if (src_n <= 0 || (size_t)src_n >= sizeof(src) ||
            tn <= 0 || (size_t)tn >= sizeof(target)) {
            continue;
        }

        if (staged_run && new_run_fd >= 0) {
            if (S_ISLNK(st.st_mode)) {
                char link_tgt[4096];
                ssize_t rl = readlinkat(rfd, ent->d_name, link_tgt, sizeof(link_tgt) - 1);
                if (rl > 0) {
                    link_tgt[rl] = '\0';
                    if (symlinkat(link_tgt, new_run_fd, ent->d_name) != 0) {
                        /* non-fatal */
                    }
                }
                continue;
            }
            if (!S_ISDIR(st.st_mode)) {
                if (S_ISSOCK(st.st_mode) || S_ISFIFO(st.st_mode)) {
                    int stub = openat(new_run_fd, ent->d_name, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
                    if (stub >= 0) {
                        close(stub);
                        mount(src, target, nullptr, MS_BIND, nullptr);
                    }
                } else if (S_ISREG(st.st_mode) && st.st_size <= (256LL * 1024LL)) {
                    /* Do not bind-mount host regular files (such as /run/zypp.pid
                     * or lockfiles) into volatile /run: they remain owned by
                     * unmapped host root (EACCES) and can leak host PID locks.
                     * Copy other small readable runtime files into tmpfs instead. */
                    size_t nlen = strlen(ent->d_name);
                    bool is_pid_or_lock = (nlen > 4 && strcmp(ent->d_name + nlen - 4, ".pid") == 0) ||
                                          (nlen > 5 && strcmp(ent->d_name + nlen - 5, ".lock") == 0);
                    if (!is_pid_or_lock) {
                        copy_reg_file_at(rfd, ent->d_name, new_run_fd, &st);
                    }
                }
                continue;
            }
        } else if (!S_ISDIR(st.st_mode)) {
            continue;
        }

        bool preserve_host = false;
        for (int i = 0; skip_run[i] != nullptr; ++i) {
            if (strcmp(ent->d_name, skip_run[i]) == 0) {
                preserve_host = true;
                break;
            }
        }
        if (!preserve_host) {
            int cfd = openat(rfd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
            if (cfd >= 0) {
                preserve_host = dir_contains_socket_fd(cfd, 2);
                close(cfd);
            }
        }

        if (staged_run && new_run_fd >= 0) {
            mkdirat(new_run_fd, ent->d_name, (st.st_mode & 07777) | 0755);
        }

        if (preserve_host) {
            if (staged_run) {
                mount(src, target, nullptr, MS_BIND | MS_REC, nullptr);
            }
            continue;
        }

        if (staged_run && new_run_fd >= 0) {
            /* Copy small non-socket runtime subdirs directly into the /run tmpfs
             * instead of mounting a separate overlay mountpoint per subdir, so
             * rmdir("/run/<pkg>") never fails with EBUSY/EACCES during removal. */
            int c_src = openat(rfd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
            int c_dst = openat(new_run_fd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
            if (c_src >= 0 && c_dst >= 0) {
                int run_budget = 256;
                copy_run_subdir_tree_fd(c_src, c_dst, 4, &run_budget);
            }
            if (c_src >= 0) {
                close(c_src);
            }
            if (c_dst >= 0) {
                close(c_dst);
            }
            continue;
        }

        char upper[8192], work[8192];
        int un = snprintf(upper, sizeof(upper), "%s/.work/%d_run/upper/%s", sandbox_root, (int)pid, ent->d_name);
        int wn = snprintf(work, sizeof(work), "%s/.work/%d_run/work/%s", sandbox_root, (int)pid, ent->d_name);
        if (un <= 0 || (size_t)un >= sizeof(upper) ||
            wn <= 0 || (size_t)wn >= sizeof(work)) {
            continue;
        }
        ovl_mkdir_p(upper);
        ovl_mkdir_p(work);
        if (mount_overlay_explicit(src, upper, work, target) != 0) {
            if (!staged_run && strcmp(ent->d_name, "lock") == 0) {
                mount("tmpfs", target, "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755");
            }
        }
    }
    closedir(dp);
    if (new_run_fd >= 0) {
        close(new_run_fd);
    }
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
static int mount_isolated_tmp(const char *sandbox_root, const char *virt_cwd, bool is_userns, bool strict_mode) {
    if (!sandbox_root || is_path_under(sandbox_root, "/tmp")) {
        return -1;
    }
    /* In normal mode, prefer overlaying host /tmp directly so host sockets remain
     * reachable. In strict mode, always use a clean empty lowerdir so neither
     * host /tmp files nor /tmp/.X11-unix are exposed to untrusted code. */
    if (!strict_mode && mount_overlay(sandbox_root, "/tmp", is_userns) == 0) {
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
    if (!strict_mode) {
        ovl_mkdir_p(x11_save);
        if (mount("/tmp/.X11-unix", x11_save, nullptr, MS_BIND | MS_REC, nullptr) == 0) {
            saved_x11 = true;
        } else {
            rmdir(x11_save);
        }
    }

    bool saved_cwd = false;
    char cwd_target[4096] = {0};
    if (virt_cwd && strncmp(virt_cwd, "/tmp/", 5) == 0) {
        snprintf(cwd_target, sizeof(cwd_target), "%s", virt_cwd);
        ovl_mkdir_p(cwd_lower);
        while (strncmp(cwd_target, "/tmp/", 5) == 0) {
            if (mount(cwd_target, cwd_lower, nullptr, MS_BIND | MS_REC, nullptr) == 0) {
                saved_cwd = true;
                break;
            }
            char *sl = strrchr(cwd_target, '/');
            if (!sl || sl <= cwd_target + 4) {
                cwd_target[0] = '\0';
                break;
            }
            *sl = '\0';
        }
        if (!saved_cwd) {
            rmdir(cwd_lower);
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
            // Non-fatal: X11 forwarding unavailable inside sandbox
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
                // Fallback: bind-mount saved host dir read-only? Keep empty upper_cwd
            }
        }
    }

    return 0;
}

/**
 * @brief Mount an in-memory tmpfs filesystem over a volatile path.
 * Invariant:
 *   Never mount tmpfs over `/tmp` or `/var/tmp` directly: `sandbox_root`
 *   normally resides under `/var/tmp` (or `/dev/shm`/`/tmp` as fallback), and
 *   `/tmp` is isolated via OverlayFS so host sockets (e.g. X11) stay reachable.
 *
 * @param path  Target directory (e.g. "/var/log", "/var/cache", "/run").
 * @return 0 on success, -1 on failure.
 */
static int mount_tmpfs(const char *path) {
    if (!path) {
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
    /* Ensure the sandbox mirror directory exists atomically (EEXIST ignored) */
    ovl_mkdir_p(src);
    /* Perform the bind mount */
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
static constexpr char FAKE_SUDO[] =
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
    "        [A-Za-z_]*=*) export \"$1\"; shift ;;\n"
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
    "    exec unshare -U -r -- \"${0%/*}/sudo\" -- \"$@\"\n"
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
static constexpr char FAKE_SU_RUNUSER[] =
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
    int fd = open(dest, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0755);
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

static void bind_mount_shim(const char *bin_dir, const char *name, const char *target) {
    /* Never bind-mount onto a symlink (e.g. BusyBox multi-call /bin/su -> /bin/busybox),
     * because mount(2) follows symlinks and would overwrite the shared busybox binary.
     * .sandbox_bin is already prepended to PATH so symlinks are shadowed safely. */
    struct stat st;
    if (lstat(target, &st) != 0 || !S_ISREG(st.st_mode)) {
        return;
    }
    char src[8192];
    int n = snprintf(src, sizeof(src), "%s/%s", bin_dir, name);
    if (n < 0 || (size_t)n >= sizeof(src)) {
        return;
    }
    if (mount(src, target, nullptr, MS_BIND, nullptr) == 0) {
        mount(nullptr, target, nullptr, MS_REMOUNT | MS_BIND | MS_RDONLY, nullptr);
    }
}

/**
 * @brief Install fake sudo/su/runuser wrapper scripts into <sandbox_root>/.sandbox_bin,
 * bind-mount them over /usr/bin/{sudo,su,runuser} (and /bin/su on non-usrmerge
 * distros) in the private mount namespace, and prepend .sandbox_bin to PATH.
 *
 * Bind-mounting directly onto system paths ensures shells that reorder or reset
 * PATH (such as fish's fish_user_paths or login profiles under `su $USER`) and
 * scripts calling /usr/bin/sudo directly still hit the sandbox shims without
 * touching upper/usr or host binaries.
 */
static constexpr char FAKE_SU_STRICT[] =
    "#!/bin/sh\n"
    "# sandboxshell strict-mode self-only su shim (no privilege escalation, no unshare)\n"
    "PROG=\"${0##*/}\"\n"
    "LOGIN=0\n"
    "TARGET_USER=\"\"\n"
    "SHELL_BIN=\"\"\n"
    "CMD_STR=\"\"\n"
    "HAS_CMD_STR=0\n"
    "while [ $# -gt 0 ]; do\n"
    "    case \"$1\" in\n"
    "        -|-l|--login) LOGIN=1; shift ;;\n"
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
    "CUR_UID=$(id -u)\n"
    "TARGET_UID=$(id -u \"$TARGET_USER\" 2>/dev/null)\n"
    "if [ -z \"$TARGET_UID\" ]; then\n"
    "    echo \"$PROG: user $TARGET_USER does not exist\" >&2\n"
    "    exit 1\n"
    "fi\n"
    "if [ \"$TARGET_UID\" != \"$CUR_UID\" ]; then\n"
    "    echo \"$PROG: strict mode denies switching to '$TARGET_USER' (only current user is allowed)\" >&2\n"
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
    "[ \"$HAS_CMD_STR\" -eq 1 ] && exec \"$SHELL_BIN\" -c \"$CMD_STR\"\n"
    "[ $# -gt 0 ] && exec \"$@\"\n"
    "exec \"$SHELL_BIN\"\n";

static constexpr char FAKE_SUDO_STRICT_DENY[] =
    "#!/bin/sh\n"
    "# sandboxshell strict-mode sudo guard inside subshells\n"
    "echo \"sudo: cannot elevate inside a strict subshell; exit to the [strict] prompt and run 'sudo <command>' directly\" >&2\n"
    "exit 1\n";

static constexpr char FAKE_SUDO_STRICT_EXEC[] =
    "#!/bin/sh\n"
    "# sandboxshell strict-mode offline local-install sudo shim (no unshare, sandbox-only UID 0)\n"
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
    "        [A-Za-z_]*=*) export \"$1\"; shift ;;\n"
    "        *) break ;;\n"
    "    esac\n"
    "done\n"
    "if [ -n \"$SUDO_USER_TARGET\" ] && [ \"$SUDO_USER_TARGET\" != \"root\" ]; then\n"
    "    echo \"sudo: strict mode does not allow switching to user '$SUDO_USER_TARGET'\" >&2\n"
    "    exit 1\n"
    "fi\n"
    "export USER=root\n"
    "export LOGNAME=root\n"
    "if [ \"$SHELL_MODE\" -eq 1 ] && [ $# -eq 0 ]; then\n"
    "    exec \"${SHELL:-/bin/sh}\"\n"
    "fi\n"
    "if [ $# -eq 0 ]; then\n"
    "    echo \"usage: sudo <command> [args...]\" >&2\n"
    "    exit 1\n"
    "fi\n"
    "exec \"$@\"\n";

static void install_strict_shims(const char *sandbox_root, bool allow_sudo_exec) {
    char bin_dir[8192];
    int bn = snprintf(bin_dir, sizeof(bin_dir), "%s/.sandbox_bin", sandbox_root);
    if (bn < 0 || (size_t)bn >= sizeof(bin_dir)) {
        return;
    }
    ovl_mkdir_p(bin_dir);
    write_shim_script(bin_dir, "su_strict", FAKE_SU_STRICT, sizeof(FAKE_SU_STRICT) - 1);
    const char *sudo_name = allow_sudo_exec ? "sudo_strict_exec" : "sudo_strict_deny";
    const char *sudo_body = allow_sudo_exec ? FAKE_SUDO_STRICT_EXEC : FAKE_SUDO_STRICT_DENY;
    size_t sudo_len = allow_sudo_exec ? (sizeof(FAKE_SUDO_STRICT_EXEC) - 1) : (sizeof(FAKE_SUDO_STRICT_DENY) - 1);
    write_shim_script(bin_dir, sudo_name, sudo_body, sudo_len);

    /* Bind-mount read-only onto system su/sudo paths BEFORE apply_strict_masks() hides
     * sandbox_root (/var/tmp). Do NOT expose sandbox_root in PATH. */
    bind_mount_shim(bin_dir, "su_strict", "/usr/bin/su");
    bind_mount_shim(bin_dir, sudo_name, "/usr/bin/sudo");
    int bin_fd = open("/bin", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (bin_fd >= 0) {
        close(bin_fd);
        bind_mount_shim(bin_dir, "su_strict", "/bin/su");
        bind_mount_shim(bin_dir, sudo_name, "/bin/sudo");
    }
}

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

    /* Bind-mount shims over system binaries in our private mount namespace
     * (after system overlays are active) so PATH resets under `su $USER` cannot
     * shadow them with the unmapped host setuid binaries. */
    bind_mount_shim(bin_dir, "sudo", "/usr/bin/sudo");
    bind_mount_shim(bin_dir, "su", "/usr/bin/su");
    bind_mount_shim(bin_dir, "runuser", "/usr/bin/runuser");
    /* On non-usrmerge distros where /bin is a real directory, bind /bin/su too. */
    int bin_fd = open("/bin", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (bin_fd >= 0) {
        close(bin_fd);
        bind_mount_shim(bin_dir, "su", "/bin/su");
    }

    // Prepend .sandbox_bin to PATH so every subprocess finds it first
    const char *cur_path = getenv("PATH");
    char new_path[8192];
    int pn = snprintf(new_path, sizeof(new_path), "%s:%s", bin_dir, cur_path ? cur_path : "/usr/local/bin:/usr/bin:/bin");
    if (pn > 0 && (size_t)pn < sizeof(new_path)) {
        setenv("PATH", new_path, 1 /* overwrite */);
    }
}

/**
 * @brief Synthesize writable, password-less /etc/shadow and /etc/gshadow stubs inside
 * the already-mounted /etc OverlayFS (once per sandbox session, non-strict
 * userns only). Host shadow/gshadow files are mode 0000/0640 root-only and
 * unreadable inside unprivileged user namespaces; without writable stubs,
 * package %pre/%post scriptlets running groupadd/useradd (e.g. mongodb-org,
 * postgresql, nginx) fail with "groupadd: cannot open /etc/gshadow: Permission
 * denied". Real host password hashes are NEVER read, and sandbox.c hard-excludes
 * /etc/shadow* and /etc/gshadow* from status/commit so host credentials can
 * never be modified or overwritten. */
static void synthesize_shadow_file(const char *src_db, const char *dst_path, const char *tmp_path, bool is_gshadow) {
    struct stat st;
    if (lstat(dst_path, &st) != 0 || !S_ISREG(st.st_mode)) {
        return;
    }
    if (access(dst_path, R_OK | W_OK) == 0) {
        return; // Already writable in overlay upperdir
    }
    FILE *in = fopen(src_db, "re");
    if (!in) {
        return;
    }
    unlink(tmp_path);
    int dfd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (dfd < 0) {
        fclose(in);
        return;
    }
    FILE *out = fdopen(dfd, "w");
    if (!out) {
        close(dfd);
        unlink(tmp_path);
        fclose(in);
        return;
    }
    char line[4096];
    while (fgets(line, sizeof(line), in) != nullptr) {
        char *c1 = strchr(line, ':');
        if (!c1 || c1 == line) {
            continue;
        }
        *c1 = '\0';
        if (is_gshadow) {
            // /etc/group: name:pw:gid:members -> /etc/gshadow: name:!::members
            char *c2 = strchr(c1 + 1, ':');
            char *c3 = c2 ? strchr(c2 + 1, ':') : nullptr;
            const char *members = "";
            if (c3) {
                char *mptr = c3 + 1;
                size_t mlen = strlen(mptr);
                while (mlen > 0 && (mptr[mlen - 1] == '\n' || mptr[mlen - 1] == '\r')) {
                    mptr[mlen - 1] = '\0';
                    --mlen;
                }
                members = mptr;
            }
            fprintf(out, "%s:!::%s\n", line, members);
        } else {
            // /etc/passwd: name:... -> /etc/shadow: name:!:19000:0:99999:7:::
            fprintf(out, "%s:!:19000:0:99999:7:::\n", line);
        }
    }
    bool ok = fclose(out) == 0;
    fclose(in);
    if (!ok || rename(tmp_path, dst_path) != 0) {
        unlink(tmp_path);
    }
}

static void synthesize_empty_writable(const char *dst_path, const char *tmp_path) {
    struct stat st;
    if (lstat(dst_path, &st) != 0 || !S_ISREG(st.st_mode)) {
        return;
    }
    if (access(dst_path, R_OK | W_OK) == 0) {
        return;
    }
    unlink(tmp_path);
    int dfd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (dfd < 0) {
        return;
    }
    close(dfd);
    if (rename(tmp_path, dst_path) != 0) {
        unlink(tmp_path);
    }
}

static void synthesize_virtual_shadow_stubs() {
    synthesize_shadow_file("/etc/passwd", "/etc/shadow", "/etc/.sb_shadow_stub", false);
    synthesize_shadow_file("/etc/group", "/etc/gshadow", "/etc/.sb_gshadow_stub", true);
    synthesize_empty_writable("/etc/shadow-", "/etc/.sb_shadow_bak_stub");
    synthesize_empty_writable("/etc/gshadow-", "/etc/.sb_gshadow_bak_stub");
    synthesize_empty_writable("/etc/.pwd.lock", "/etc/.sb_pwd_lock_stub");
}

/**
 * @brief Open libsandbox_preload.so on the host filesystem BEFORE unshare(CLONE_NEWNS)
 * so mount overlays or CWD bind-mounts can never hide the shared library.
 */
static int open_preload_source_fd() {
    char exe_path[4096];
    if (sb_resolve_self_exe(exe_path, sizeof(exe_path))) {
        char *slash = strrchr(exe_path, '/');
        if (slash) {
            *slash = '\0';
            static const char *const rel_candidates[] = {
                "libsandbox_preload.so",
#ifdef SANDBOX_PRELOAD_REL_LIBDIR
                SANDBOX_PRELOAD_REL_LIBDIR "/libsandbox_preload.so",
#endif
                "../libsandbox_preload.so",
                "../lib/sandboxshell/libsandbox_preload.so",
                "../lib64/sandboxshell/libsandbox_preload.so",
                "../lib/libsandbox_preload.so",
                "../lib64/libsandbox_preload.so",
                "src/sandbox/libsandbox_preload.so",
                nullptr
            };
            for (int i = 0; rel_candidates[i] != nullptr; ++i) {
                char cand[4608];
                int cn = snprintf(cand, sizeof(cand), "%s/%s", exe_path, rel_candidates[i]);
                if (cn > 0 && (size_t)cn < sizeof(cand)) {
                    int fd = open(cand, O_RDONLY | O_CLOEXEC);
                    if (fd >= 0) {
                        return fd;
                    }
                }
            }
        }
    }
    static const char *const abs_candidates[] = {
#ifdef SANDBOX_PRELOAD_INSTALL_DIR
        SANDBOX_PRELOAD_INSTALL_DIR "/libsandbox_preload.so",
#endif
        "/usr/local/lib/sandboxshell/libsandbox_preload.so",
        "/usr/local/lib64/sandboxshell/libsandbox_preload.so",
        "/usr/local/lib/libsandbox_preload.so",
        "/usr/local/lib64/libsandbox_preload.so",
        "/usr/lib/sandboxshell/libsandbox_preload.so",
        "/usr/lib64/sandboxshell/libsandbox_preload.so",
        nullptr
    };
    for (int i = 0; abs_candidates[i] != nullptr; ++i) {
        int fd = open(abs_candidates[i], O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            return fd;
        }
    }
    return -1;
}

/**
 * @brief Stage libsandbox_preload.so atomically into <sandbox_root>/.sandbox_bin/ and
 * prepend it to LD_PRELOAD. Used automatically as a distro-agnostic fallback
 * when SECCOMP_FILTER_FLAG_NEW_LISTENER returns EBUSY.
 */
static void install_preload_shim(const char *sandbox_root, int preload_src_fd) {
    if (!sandbox_root || sandbox_root[0] == '\0') {
        return;
    }
    char bin_dir[8192];
    int bn = snprintf(bin_dir, sizeof(bin_dir), "%s/.sandbox_bin", sandbox_root);
    if (bn <= 0 || (size_t)bn >= sizeof(bin_dir)) {
        return;
    }
    ovl_mkdir_p(bin_dir);

    char dst_path[8192];
    int dn = snprintf(dst_path, sizeof(dst_path), "%s/libsandbox_preload.so", bin_dir);
    if (dn <= 0 || (size_t)dn >= sizeof(dst_path)) {
        return;
    }

    int existing = open(dst_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (existing >= 0) {
        close(existing);
    } else {
        int src_fd = preload_src_fd;
        bool own_src_fd = false;
        if (src_fd < 0) {
            src_fd = open_preload_source_fd();
            own_src_fd = true;
        } else {
            lseek(src_fd, 0, SEEK_SET);
        }
        if (src_fd < 0) {
            fprintf(stderr, "sandbox: warning: libsandbox_preload.so not found; "
                            "re-run 'cmake --install' so package managers work in fallback mode\n");
            return;
        }

        int bfd = open(bin_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (bfd < 0) {
            if (own_src_fd) {
                close(src_fd);
            }
            return;
        }
        char tmp_name[128];
        snprintf(tmp_name, sizeof(tmp_name), ".preload_%d.tmp", (int)getpid());
        int dst_fd = openat(bfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0755);
        if (dst_fd < 0) {
            close(bfd);
            if (own_src_fd) {
                close(src_fd);
            }
            return;
        }

        bool ok = true;
        char buf[65536];
        while (true) {
            ssize_t nr = read(src_fd, buf, sizeof(buf));
            if (nr < 0) {
                if (errno == EINTR) {
                    continue;
                }
                ok = false;
                break;
            }
            if (nr == 0) {
                break;
            }
            size_t off = 0;
            while (off < (size_t)nr) {
                ssize_t nw = write(dst_fd, buf + off, (size_t)nr - off);
                if (nw < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    ok = false;
                    break;
                }
                off += (size_t)nw;
            }
            if (!ok) {
                break;
            }
        }
        fchmod(dst_fd, 0755);
        if (own_src_fd) {
            close(src_fd);
        }
        if (close(dst_fd) != 0) {
            ok = false;
        }
        if (ok) {
            if (renameat(bfd, tmp_name, bfd, "libsandbox_preload.so") != 0) {
                unlinkat(bfd, tmp_name, 0);
                close(bfd);
                return;
            }
        } else {
            unlinkat(bfd, tmp_name, 0);
            close(bfd);
            return;
        }
        close(bfd);
    }

    const char *cur_preload = getenv("LD_PRELOAD");
    if (cur_preload && strstr(cur_preload, dst_path) != nullptr) {
        return;
    }
    char new_preload[8704];
    int pn = 0;
    if (cur_preload && cur_preload[0] != '\0') {
        pn = snprintf(new_preload, sizeof(new_preload), "%s:%s", dst_path, cur_preload);
    } else {
        pn = snprintf(new_preload, sizeof(new_preload), "%s", dst_path);
    }
    if (pn > 0 && (size_t)pn < sizeof(new_preload)) {
        setenv("LD_PRELOAD", new_preload, 1);
    }
}

/**
 * @brief Mask an existing directory with an empty read-only tmpfs (strict mode).
 * Relies directly on mount(2) atomically rejecting non-existent/non-dir targets.
 */
static void mask_dir_ro_tmpfs(const char *path) {
    if (!path) {
        return;
    }
    if (mount("tmpfs", path, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=1m,mode=0500") == 0) {
        mount(nullptr, path, nullptr, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr);
    }
}

/**
 * @brief Mask an existing regular file with read-only /dev/null bind mount (strict mode).
 * Relies directly on mount(2) atomically rejecting missing paths or directories.
 */
static void mask_file_devnull(const char *path) {
    if (!path) {
        return;
    }
    if (mount("/dev/null", path, nullptr, MS_BIND, nullptr) == 0) {
        mount(nullptr, path, nullptr, MS_REMOUNT | MS_BIND | MS_RDONLY, nullptr);
    }
}

/**
 * @brief Scrub host GUI, D-Bus, SSH/GPG agent, and Docker environment variables.
 */
static void scrub_strict_env() {
    static const char *const vars[] = {
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "XAUTHORITY",
        "PULSE_SERVER",
        "DBUS_SESSION_BUS_ADDRESS",
        "SSH_AUTH_SOCK",
        "SSH_AGENT_PID",
        "GPG_AGENT_INFO",
        "DOCKER_HOST",
        nullptr
    };
    for (int i = 0; vars[i] != nullptr; ++i) {
        unsetenv(vars[i]);
    }
}

/**
 * @brief Stage libsandbox_preload.so into the volatile strict `/run` tmpfs
 * (read-only bind-mounted at `/run/.sb_preload.so`) so sandbox_root stays hidden
 * and `upper/` is untouched when `seccomp_unotify` falls back on WSL2.
 */
static void install_strict_preload_shim(int preload_src_fd) {
    int src_fd = preload_src_fd;
    bool own_src_fd = false;
    if (src_fd < 0) {
        src_fd = open_preload_source_fd();
        own_src_fd = true;
    } else {
        lseek(src_fd, 0, SEEK_SET);
    }
    if (src_fd < 0) {
        return;
    }

    static constexpr char DST_PATH[] = "/run/.sb_preload.so";
    unlink(DST_PATH);
    int dst_fd = open(DST_PATH, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0755);
    if (dst_fd < 0) {
        if (own_src_fd) {
            close(src_fd);
        }
        return;
    }

    bool ok = true;
    char buf[65536];
    while (true) {
        ssize_t nr = read(src_fd, buf, sizeof(buf));
        if (nr < 0) {
            if (errno == EINTR) {
                continue;
            }
            ok = false;
            break;
        }
        if (nr == 0) {
            break;
        }
        size_t off = 0;
        while (off < (size_t)nr) {
            ssize_t nw = write(dst_fd, buf + off, (size_t)nr - off);
            if (nw < 0) {
                if (errno == EINTR) {
                    continue;
                }
                ok = false;
                break;
            }
            off += (size_t)nw;
        }
        if (!ok) {
            break;
        }
    }
    fchmod(dst_fd, 0555);
    if (own_src_fd) {
        close(src_fd);
    }
    if (close(dst_fd) != 0) {
        ok = false;
    }
    if (!ok) {
        unlink(DST_PATH);
        return;
    }
    if (mount(DST_PATH, DST_PATH, nullptr, MS_BIND, nullptr) == 0) {
        mount(nullptr, DST_PATH, nullptr, MS_REMOUNT | MS_BIND | MS_RDONLY, nullptr);
    }
    setenv("LD_PRELOAD", DST_PATH, 1);
}

/**
 * @brief Hide host runtime sockets, shared memory, sandbox_root, and sensitive $HOME credentials.
 */
static void apply_strict_masks(const char *sandbox_root, const char *virt_cwd, bool preserve_virtual_shadow) {
    /* Replace /run, /dev/shm, and /mnt/wslg with isolated empty mounts directly
     * via mount(2) (no preceding stat() TOCTOU check). */
    mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "size=64m,mode=0755");
    mount("tmpfs", "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=64m,mode=1777");
    mask_dir_ro_tmpfs("/mnt/wslg");

    /* Hide /var/tmp (which normally hosts sandbox_root) once OverlayFS mounts hold
     * kernel vfsmount references to upperdir/workdir. If CWD itself is under /var/tmp,
     * mask only sandbox_root directly instead. */
    if (!is_path_under(virt_cwd, "/var/tmp")) {
        mount("tmpfs", "/var/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "size=64m,mode=1777");
    } else if (sandbox_root && sandbox_root[0] != '\0') {
        mask_dir_ro_tmpfs(sandbox_root);
    }

    // Mask sensitive system shadow files (unless replaced by password-less virtual stubs for strict-sudo)
    if (!preserve_virtual_shadow) {
        mask_file_devnull("/etc/shadow");
        mask_file_devnull("/etc/gshadow");
    }
    if (mount("/sys", "/sys", nullptr, MS_BIND | MS_REC, nullptr) == 0) {
        mount(nullptr, "/sys", nullptr, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr);
    }

    // Mask sensitive credential directories and files inside $HOME
    const char *home = getenv("HOME");
    if (home && home[0] == '/') {
        static const char *const sensitive_dirs[] = {
            ".ssh",
            ".gnupg",
            ".aws",
            ".kube",
            ".docker",
            ".config/gcloud",
            ".azure",
            ".pki",
            nullptr
        };
        for (int i = 0; sensitive_dirs[i] != nullptr; ++i) {
            char target[4096];
            int n = snprintf(target, sizeof(target), "%s/%s", home, sensitive_dirs[i]);
            if (n > 0 && (size_t)n < sizeof(target)) {
                mask_dir_ro_tmpfs(target);
            }
        }

        static const char *const sensitive_files[] = {
            ".netrc",
            ".git-credentials",
            ".npmrc",
            ".pypirc",
            nullptr
        };
        for (int i = 0; sensitive_files[i] != nullptr; ++i) {
            char target[4096];
            int n = snprintf(target, sizeof(target), "%s/%s", home, sensitive_files[i]);
            if (n > 0 && (size_t)n < sizeof(target)) {
                mask_file_devnull(target);
            }
        }
    }
}

/**
 * @brief Drop all Linux capabilities (bounding, ambient, effective, permitted,
 * inheritable) in strict mode so the untrusted child holds zero kernel privileges.
 */
static void drop_all_caps() {
#ifdef PR_CAP_AMBIENT_CLEAR_ALL
    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
#endif
#ifdef PR_CAPBSET_DROP
    for (unsigned long cap = 0; cap <= 63; ++cap) {
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0 && errno == EINVAL) {
            break;
        }
    }
#endif
#if defined(_LINUX_CAPABILITY_VERSION_3) && defined(SYS_capset)
    struct __user_cap_header_struct hdr = {
        .version = _LINUX_CAPABILITY_VERSION_3,
        .pid = 0,
    };
    struct __user_cap_data_struct data[2] = {0};
    syscall(SYS_capset, &hdr, data);
#endif
}

/**
 * @brief Install PR_SET_NO_NEW_PRIVS and a seccomp-bpf filter denying high-risk
 * kernel/escape syscalls (ptrace, bpf, io_uring, mount/fsopen, mknod, unshare, etc.).
 */
static void install_strict_seccomp() {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return;
    }

#if defined(__x86_64__)
    static constexpr uint32_t EXPECTED_ARCH = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
    static constexpr uint32_t EXPECTED_ARCH = AUDIT_ARCH_AARCH64;
#elif defined(__i386__)
    static constexpr uint32_t EXPECTED_ARCH = AUDIT_ARCH_I386;
#elif defined(__arm__)
    static constexpr uint32_t EXPECTED_ARCH = AUDIT_ARCH_ARM;
#else
    return;
#endif

    static constexpr int blocked_syscalls[] = {
#ifdef SYS_ptrace
        SYS_ptrace,
#endif
#ifdef SYS_process_vm_readv
        SYS_process_vm_readv,
#endif
#ifdef SYS_process_vm_writev
        SYS_process_vm_writev,
#endif
#ifdef SYS_bpf
        SYS_bpf,
#endif
#ifdef SYS_io_uring_setup
        SYS_io_uring_setup,
#endif
#ifdef SYS_io_uring_enter
        SYS_io_uring_enter,
#endif
#ifdef SYS_io_uring_register
        SYS_io_uring_register,
#endif
#ifdef SYS_userfaultfd
        SYS_userfaultfd,
#endif
#ifdef SYS_perf_event_open
        SYS_perf_event_open,
#endif
#ifdef SYS_kexec_load
        SYS_kexec_load,
#endif
#ifdef SYS_kexec_file_load
        SYS_kexec_file_load,
#endif
#ifdef SYS_init_module
        SYS_init_module,
#endif
#ifdef SYS_finit_module
        SYS_finit_module,
#endif
#ifdef SYS_delete_module
        SYS_delete_module,
#endif
#ifdef SYS_mount
        SYS_mount,
#endif
#ifdef SYS_umount2
        SYS_umount2,
#endif
#ifdef SYS_fsopen
        SYS_fsopen,
#endif
#ifdef SYS_fsconfig
        SYS_fsconfig,
#endif
#ifdef SYS_fsmount
        SYS_fsmount,
#endif
#ifdef SYS_move_mount
        SYS_move_mount,
#endif
#ifdef SYS_open_tree
        SYS_open_tree,
#endif
#ifdef SYS_fspick
        SYS_fspick,
#endif
#ifdef SYS_mount_setattr
        SYS_mount_setattr,
#endif
#ifdef SYS_pivot_root
        SYS_pivot_root,
#endif
#ifdef SYS_chroot
        SYS_chroot,
#endif
#ifdef SYS_unshare
        SYS_unshare,
#endif
#ifdef SYS_setns
        SYS_setns,
#endif
#ifdef SYS_mknod
        SYS_mknod,
#endif
#ifdef SYS_mknodat
        SYS_mknodat,
#endif
#ifdef SYS_iopl
        SYS_iopl,
#endif
#ifdef SYS_ioperm
        SYS_ioperm,
#endif
#ifdef SYS_open_by_handle_at
        SYS_open_by_handle_at,
#endif
#ifdef SYS_keyctl
        SYS_keyctl,
#endif
#ifdef SYS_add_key
        SYS_add_key,
#endif
#ifdef SYS_request_key
        SYS_request_key,
#endif
#ifdef SYS_quotactl
        SYS_quotactl,
#endif
#ifdef SYS_quotactl_fd
        SYS_quotactl_fd,
#endif
#ifdef SYS_syslog
        SYS_syslog,
#endif
#ifdef SYS_vhangup
        SYS_vhangup,
#endif
#ifdef SYS_sethostname
        SYS_sethostname,
#endif
#ifdef SYS_setdomainname
        SYS_setdomainname,
#endif
#ifdef SYS_reboot
        SYS_reboot,
#endif
#ifdef SYS_swapon
        SYS_swapon,
#endif
#ifdef SYS_swapoff
        SYS_swapoff,
#endif
#ifdef SYS_acct
        SYS_acct,
#endif
#ifdef SYS_settimeofday
        SYS_settimeofday,
#endif
#ifdef SYS_clock_settime
        SYS_clock_settime,
#endif
    };

    static constexpr size_t n_blocked = sizeof(blocked_syscalls) / sizeof(blocked_syscalls[0]);
    /* Header: 4 instructions (load arch, check arch, deny wrong arch, load nr)
     * Body:   2 instructions per blocked syscall (jeq + ret EPERM)
     * Tail:   1 instruction (allow) */
    struct sock_filter filter[4 + n_blocked * 2 + 1];
    size_t idx = 0;
    filter[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, arch));
    filter[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, EXPECTED_ARCH, 1, 0);
    filter[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));
    filter[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr));
    for (size_t i = 0; i < n_blocked; ++i) {
        filter[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)blocked_syscalls[i], 0, 1);
        filter[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));
    }
    filter[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    struct sock_fprog prog = {
        .len = (unsigned short)idx,
        .filter = filter,
    };
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
        // Non-fatal if kernel was compiled without CONFIG_SECCOMP_FILTER
    }
}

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
        c->can_newnet = probe_unshare(CLONE_NEWUSER | CLONE_NEWNET);
        c->can_newipc = probe_unshare(CLONE_NEWUSER | CLONE_NEWIPC);
        c->can_newpid = probe_unshare(CLONE_NEWUSER | CLONE_NEWPID);
    } else {
        c->can_newns = probe_unshare(CLONE_NEWNS);
        c->can_newuts = probe_unshare(CLONE_NEWUTS);
        c->can_newnet = probe_unshare(CLONE_NEWNET);
        c->can_newipc = probe_unshare(CLONE_NEWIPC);
        c->can_newpid = probe_unshare(CLONE_NEWPID);
    }
    if (!c->can_newns && getuid() != 0 && is_apparmor_userns_restricted()) {
        c->apparmor_userns_restricted = 1;
    }
#else
    // Linux namespaces (unshare / OverlayFS) are unavailable on non-Linux hosts.
    c->can_newuser = 0;
    c->can_newns = 0;
    c->can_newuts = 0;
    c->can_newnet = 0;
    c->can_newipc = 0;
    c->can_newpid = 0;
#endif
    c->strict_mode = 0;
    return c;
}

void Container_set_strict(Container *c, int enable) {
    if (c) {
        c->strict_mode = enable ? 1 : 0;
    }
}

void Container_set_strict_sudo(Container *c, int enable) {
    if (c) {
        c->strict_sudo = enable ? 1 : 0;
    }
}

void Container_add_allow_write(Container *c, const char *path) {
    if (!c || !path || path[0] != '/' || c->allowed_write_count >= 256) {
        return;
    }
    char *dup = strdup(path);
    if (dup) {
        c->allowed_writes[c->allowed_write_count++] = dup;
    }
}

void Container_add_snapshot_root(Container *c, const char *path) {
    if (!c || !path || path[0] != '/' || c->snapshot_root_count >= 32) {
        return;
    }
    for (int i = 0; i < c->snapshot_root_count; ++i) {
        if (strcmp(c->snapshot_roots[i], path) == 0) {
            return;
        }
    }
    char *dup = strdup(path);
    if (dup) {
        c->snapshot_roots[c->snapshot_root_count++] = dup;
    }
}

int Container_enter(Container *c) {
    if (!c) {
        return 0;
    }
    // Capture real UID/GID before unshare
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
    bool strict = c->strict_mode != 0;
    bool strict_sudo = strict && c->strict_sudo != 0;
    if (strict && !c->can_newns) {
        fprintf(stderr, "sandbox: strict mode requires mount namespace isolation (check AppArmor userns profile)\n");
        _exit(EXIT_FAILURE);
    }
    /* Never enter an unprivileged user namespace alone without mount namespace
     * capability: without CLONE_NEWNS, OverlayFS and fake su/sudo shims cannot
     * be mounted, and entering CLONE_NEWUSER alone would trap child processes
     * as unmapped nobody (65534) or break su/sudo authentication. */
    bool allow_unpriv_userns = c->can_newuser && real_uid != 0 && c->can_newns;
    if (allow_unpriv_userns) {
        flags |= CLONE_NEWUSER;
    }
    if (c->can_newns) {
        flags |= CLONE_NEWNS;
    }
    if (c->can_newuts && (real_uid == 0 || allow_unpriv_userns)) {
        flags |= CLONE_NEWUTS;
    }
    if (strict) {
        if (c->can_newnet) {
            flags |= CLONE_NEWNET;
        }
        if (c->can_newipc) {
            flags |= CLONE_NEWIPC;
        }
        if (c->can_newpid) {
            flags |= CLONE_NEWPID;
        }
    }

    if (flags == 0) {
        setenv("SANDBOXSHELL_ACTIVE", "1", 1);
        return 0;
    }

    /* Open libsandbox_preload.so BEFORE unshare(CLONE_NEWNS) so subsequent
     * mount overlays / CWD bind-mounts cannot hide it. */
    int preload_src_fd = -1;
    if ((flags & CLONE_NEWUSER) != 0 && (!strict || strict_sudo) && c->can_newns && c->sandbox_root[0] != '\0') {
        preload_src_fd = open_preload_source_fd();
    }

    if (unshare(flags) != 0) {
        if (preload_src_fd >= 0) {
            close(preload_src_fd);
        }
        setenv("SANDBOXSHELL_ACTIVE", "1", 1);
        return -1;
    }
    // Remap UID/GID in user namespace (strict mode preserves real non-root UID/GID unless strict_sudo)
    if (flags & CLONE_NEWUSER) {
        setup_id_maps(real_uid, real_gid, !strict || strict_sudo);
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
            if (strncmp(after, "/upper_snap/", 12) == 0) {
                snprintf(virt_cwd, sizeof(virt_cwd), "%s", after + 11);
            } else if (strcmp(after, "/upper_snap") == 0) {
                snprintf(virt_cwd, sizeof(virt_cwd), "/");
            } else if (strncmp(after, "/lower_snap/", 12) == 0) {
                snprintf(virt_cwd, sizeof(virt_cwd), "%s", after + 11);
            } else if (strcmp(after, "/lower_snap") == 0) {
                snprintf(virt_cwd, sizeof(virt_cwd), "/");
            } else if (strncmp(after, "/upper/", 7) == 0) {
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
    bool mount_ns_ready = false;
    if (c->can_newns && c->sandbox_root[0] != '\0') {
        // Make mounts private to prevent host mount event leakage/propagation
        if (mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) {
            perror("sandbox: mount MS_PRIVATE");
            if (strict) {
                fprintf(stderr, "sandbox: strict mode requires mount namespace isolation (check AppArmor userns profile)\n");
                _exit(EXIT_FAILURE);
            }
        } else {
            mount_ns_ready = true;
        }
    }

    if (mount_ns_ready) {

        /* Stage host bind-mounts for any --allow-write paths BEFORE overlays
         * cover /home, /tmp, /etc, or CWD, so we can re-bind them on top after. */
        bool aw_saved[256] = {false};
        bool aw_is_dir[256] = {false};
        int aw_count = (!strict && c->allowed_write_count > 0) ? c->allowed_write_count : 0;
        pid_t aw_pid = getpid();
        for (int i = 0; i < aw_count; ++i) {
            const char *aw_path = c->allowed_writes[i];
            if (!aw_path || aw_path[0] != '/') {
                continue;
            }
            struct stat aw_st;
            if (lstat(aw_path, &aw_st) != 0) {
                continue;
            }
            char saved_aw[8192];
            int sn = snprintf(saved_aw, sizeof(saved_aw), "%s/.work/%d_aw/%d",
                              c->sandbox_root, (int)aw_pid, i);
            if (sn <= 0 || (size_t)sn >= sizeof(saved_aw)) {
                continue;
            }
            if (S_ISDIR(aw_st.st_mode)) {
                ovl_mkdir_p(saved_aw);
                if (mount(aw_path, saved_aw, nullptr, MS_BIND | MS_REC, nullptr) == 0) {
                    aw_saved[i] = true;
                    aw_is_dir[i] = true;
                }
            } else if (S_ISREG(aw_st.st_mode)) {
                char saved_parent[8192];
                snprintf(saved_parent, sizeof(saved_parent), "%s/.work/%d_aw",
                         c->sandbox_root, (int)aw_pid);
                ovl_mkdir_p(saved_parent);
                int stub = open(saved_aw, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
                if (stub >= 0) {
                    close(stub);
                    if (mount(aw_path, saved_aw, nullptr, MS_BIND, nullptr) == 0) {
                        aw_saved[i] = true;
                        aw_is_dir[i] = false;
                    }
                }
            }
        }

        char mounted_roots[MAX_MOUNTED_ROOTS][256];
        int n_mounted = 0;

        // When running as root, overlay /root and /home so all user directories are sandboxed
        if (real_uid == 0) {
            if (mount_overlay(c->sandbox_root, "/root", is_userns) == 0) {
                record_mounted_root(mounted_roots, &n_mounted, "/root");
            }
            if (mount_overlay(c->sandbox_root, "/home", is_userns) == 0) {
                record_mounted_root(mounted_roots, &n_mounted, "/home");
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
            if (!home_covered && mount_overlay(c->sandbox_root, home, is_userns) == 0) {
                record_mounted_root(mounted_roots, &n_mounted, home);
            }
        }

        /* Dynamically discover and overlay all writable top-level system
         * directories (/usr, /etc, /opt, /var/<subdirs>, plus /bin, /sbin, /lib on
         * non-usrmerge distros), automatically splitting directories that
         * contain sandbox_root or locked submounts. */
        mount_dynamic_root_overlays(c->sandbox_root, is_userns, strict, mounted_roots, &n_mounted);

        if (is_userns) {
            if (strict) {
                if (strict_sudo) {
                    synthesize_virtual_shadow_stubs();
                }
                install_strict_shims(c->sandbox_root, strict_sudo);
            } else {
                synthesize_virtual_shadow_stubs();
                install_fake_sudo(c->sandbox_root);
            }
        }

        /* Isolate /tmp with OverlayFS whenever sandbox_root lives outside /tmp
         * (the default under /var/tmp). Host sockets like /tmp/.X11-unix remain
         * visible in normal mode, while strict mode uses an empty lowerdir. */
        if (mount_isolated_tmp(c->sandbox_root, virt_cwd, is_userns, strict) == 0) {
            record_mounted_root(mounted_roots, &n_mounted, "/tmp");
        }

        /* In strict mode, hide host logs behind an empty volatile tmpfs.
         * In normal mode, /var/log is overlaid by mount_dynamic_root_overlays()
         * so package managers (dnf/apt remove) can cleanly delete /var/log/<pkg>. */
        if (strict) {
            mount_tmpfs("/var/log");
        }
        if (is_userns) {
            /* Mask /sys/fs/selinux with an empty read-only tmpfs inside
             * unprivileged user namespaces (standard rootless container
             * convention). Host kernel SELinux enforcement remains active,
             * while userspace libraries (rpm-plugin-selinux, dpkg, tar) see
             * is_selinux_enabled()==0 instead of failing on setexeccon() /
             * lsetfilecon() transitions that are forbidden in userns. */
            mask_dir_ro_tmpfs("/sys/fs/selinux");
        }
        if (!strict) {
            mount_volatile_run_overlays(c->sandbox_root);
        }

        /* Mount Snapshot Isolation overlays (lowerdir=<sandbox_root>/lower_snap<dir>)
         * in ascending path-length order so nested snapshot roots stack cleanly
         * above parent overlays (/home, /tmp, etc.) while remaining below any
         * --allow-write re-binds applied later. */
        if (c->snapshot_root_count > 0) {
            int order[32];
            for (int i = 0; i < c->snapshot_root_count; ++i) {
                order[i] = i;
            }
            for (int i = 1; i < c->snapshot_root_count; ++i) {
                int key = order[i];
                size_t klen = strlen(c->snapshot_roots[key]);
                int j = i - 1;
                while (j >= 0 && strlen(c->snapshot_roots[order[j]]) > klen) {
                    order[j + 1] = order[j];
                    --j;
                }
                order[j + 1] = key;
            }
            for (int k = 0; k < c->snapshot_root_count; ++k) {
                int idx = order[k];
                const char *sdir = c->snapshot_roots[idx];
                if (mount_overlay_snapshot(c->sandbox_root, sdir, idx) == 0) {
                    record_mounted_root(mounted_roots, &n_mounted, sdir);
                }
            }
        }

        // Mount OverlayFS over CWD if not already covered by an existing mount
        if (virt_cwd[0] != '\0') {
            bool cwd_covered = is_path_under(virt_cwd, c->sandbox_root) ||
                               is_path_under(c->sandbox_root, virt_cwd);
            for (int i = 0; i < n_mounted && !cwd_covered; ++i) {
                if (is_path_under(virt_cwd, mounted_roots[i])) {
                    cwd_covered = true;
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
                while (mount_target[0] == '/' && mount_target[1] != '\0') {
                    int dfd = open(mount_target, O_RDONLY | O_DIRECTORY);
                    if (dfd >= 0) {
                        close(dfd);
                        break;
                    }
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

        if (strict) {
            apply_strict_masks(c->sandbox_root, virt_cwd, strict_sudo && is_userns);
        } else if (aw_count > 0) {
            /* Re-bind staged --allow-write host paths on top of overlays so
             * writes go directly through to the real host filesystem. */
            for (int i = 0; i < aw_count; ++i) {
                if (!aw_saved[i]) {
                    continue;
                }
                const char *aw_path = c->allowed_writes[i];
                char saved_aw[8192];
                int sn = snprintf(saved_aw, sizeof(saved_aw), "%s/.work/%d_aw/%d",
                                  c->sandbox_root, (int)aw_pid, i);
                if (sn <= 0 || (size_t)sn >= sizeof(saved_aw)) {
                    continue;
                }
                if (aw_is_dir[i]) {
                    ovl_mkdir_p(aw_path);
                    if (mount(saved_aw, aw_path, nullptr, MS_BIND | MS_REC, nullptr) != 0) {
                        /* Non-fatal: best-effort pass-through */
                    }
                } else {
                    char parent[4096];
                    snprintf(parent, sizeof(parent), "%s", aw_path);
                    char *sl = strrchr(parent, '/');
                    if (sl && sl > parent) {
                        *sl = '\0';
                        ovl_mkdir_p(parent);
                    }
                    int stub = open(aw_path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
                    if (stub >= 0) {
                        close(stub);
                    }
                    if (mount(saved_aw, aw_path, nullptr, MS_BIND, nullptr) != 0) {
                        /* Non-fatal */
                    }
                }
                umount2(saved_aw, MNT_DETACH);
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

    if (c->can_newuts && sethostname("sandbox", 7) != 0) {
        // Non-fatal if kernel restricts UTS sethostname
    }
    if (strict) {
        // Scrub host GUI / agent / Docker environment variables in strict mode
        scrub_strict_env();
        setenv("SANDBOXSHELL_STRICT", "1", 1);

        /* Enter new PID namespace as PID 1 so /proc is isolated and the kernel
         * automatically SIGKILLs every background/orphan child when PID 1 exits. */
        if ((flags & CLONE_NEWPID) != 0) {
            pid_t init_pid = fork();
            if (init_pid < 0) {
                perror("sandbox: fork pidns");
                return -1;
            }
            if (init_pid > 0) {
                int st = 0;
                while (waitpid(init_pid, &st, 0) < 0 && errno == EINTR) {
                    // retry
                }
                if (WIFEXITED(st)) {
                    _exit(WEXITSTATUS(st));
                }
                if (WIFSIGNALED(st)) {
                    _exit(128 + WTERMSIG(st));
                }
                _exit(EXIT_FAILURE);
            }
            /* Ensure PID 1 inside the strict PID namespace dies immediately if
             * the outer supervisor receives SIGINT/SIGKILL (^C / ^Z). Note that
             * getppid() is always 0 for PID 1 across PID namespace boundaries. */
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            if (c->can_newns && mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr) == 0) {
                /* Remount /proc/sys read-only so kernel tunables cannot be modified */
                if (mount("/proc/sys", "/proc/sys", nullptr, MS_BIND | MS_REC, nullptr) == 0) {
                    mount(nullptr, "/proc/sys", nullptr, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr);
                }
            }
        }

        /* When running a prompt-level `sudo <cmd>` offline install in strict mode,
         * install copy-up / ownership virtualization (unotify or volatile /run
         * LD_PRELOAD fallback) BEFORE dropping capabilities and installing the
         * strict seccomp-bpf deny filter (SECCOMP_RET_ERRNO has higher kernel
         * precedence than SECCOMP_RET_USER_NOTIF, so every blocked syscall still
         * returns EPERM). */
        if (strict_sudo && is_userns && c->can_newns && c->sandbox_root[0] != '\0') {
            if (unotify_install_supervisor() != 0) {
                install_strict_preload_shim(preload_src_fd);
            }
        }

        /* Drop all Linux capabilities and apply PR_SET_NO_NEW_PRIVS + seccomp-bpf
         * LAST (after all mounts, /proc setup, and PID-1 fork are complete). */
        drop_all_caps();
        install_strict_seccomp();
    } else {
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
            // Standard Linux Wayland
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

        /* Install distro-agnostic seccomp_unotify copy-up and ownership
         * virtualization supervisor LAST (after all overlays and shims are in
         * place) so any write-open/chown/chmod on unmapped host-root lowerdir
         * files works identically across all Linux distributions. When
         * SECCOMP_FILTER_FLAG_NEW_LISTENER returns EBUSY (e.g. WSL2 or nested
         * containers with an existing outer listener), transparently fall back
         * to our distro-agnostic LD_PRELOAD interceptor library. */
        if (is_userns && c->can_newns && c->sandbox_root[0] != '\0') {
            if (unotify_install_supervisor() != 0) {
                install_preload_shim(c->sandbox_root, preload_src_fd);
            }
        }
    }

    if (preload_src_fd >= 0) {
        close(preload_src_fd);
    }

    setenv("SANDBOXSHELL_ACTIVE", "1", 1);
    setenv("SANDBOXSHELL_ISOLATION", c->snapshot_root_count > 0 ? "snapshot" : "read-committed", 1);
    return 0;
}

void Container_destroy(Container *c) {
    if (!c) {
        return;
    }
    for (int i = 0; i < c->allowed_write_count; ++i) {
        free(c->allowed_writes[i]);
    }
    for (int i = 0; i < c->snapshot_root_count; ++i) {
        free(c->snapshot_roots[i]);
    }
    free(c);
}
