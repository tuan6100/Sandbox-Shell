#define _GNU_SOURCE

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <utime.h>

/**
 * @brief Linux statfs(2) filesystem magic constants (avoids depending on kernel-headers).
 */
static constexpr unsigned long SANDBOX_OVERLAYFS_MAGIC = 0x794c7630UL;
static constexpr unsigned long SANDBOX_TMPFS_MAGIC = 0x01021994UL;

static constexpr int OPEN_WRITE_MASK = O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND;

static _Thread_local bool g_in_hook = false;
static unsigned int g_overflow_uid = 65534U;
static bool g_overflow_uid_loaded = false;
static unsigned long g_copyup_seq = 0;
static unsigned long g_remount_count = 0;
static int g_remount_lock = 0;

typedef struct {
    dev_t old_dev;
    char mountpoint[4096];
} DetachedMountRec;

static constexpr int MAX_DETACHED_MOUNTS = 64;
static DetachedMountRec g_detached_mounts[MAX_DETACHED_MOUNTS];
static int g_detached_mount_count = 0;

static void record_detached_mount(dev_t dev, const char *mountpoint) {
    if (!mountpoint || mountpoint[0] != '/') {
        return;
    }
    for (int i = 0; i < g_detached_mount_count; ++i) {
        if (g_detached_mounts[i].old_dev == dev) {
            return;
        }
    }
    if (g_detached_mount_count < MAX_DETACHED_MOUNTS) {
        g_detached_mounts[g_detached_mount_count].old_dev = dev;
        snprintf(g_detached_mounts[g_detached_mount_count].mountpoint,
                 sizeof(g_detached_mounts[g_detached_mount_count].mountpoint),
                 "%s", mountpoint);
        ++g_detached_mount_count;
    }
}

static const char *lookup_detached_mountpoint(dev_t dev) {
    int cnt = __atomic_load_n(&g_detached_mount_count, __ATOMIC_ACQUIRE);
    for (int i = 0; i < cnt; ++i) {
        if (g_detached_mounts[i].old_dev == dev) {
            return g_detached_mounts[i].mountpoint;
        }
    }
    return nullptr;
}

static uid_t get_overflow_uid() {
    if (__atomic_load_n(&g_overflow_uid_loaded, __ATOMIC_ACQUIRE)) {
        return __atomic_load_n(&g_overflow_uid, __ATOMIC_RELAXED);
    }
    uid_t uid = 65534;
    int fd = (int)syscall(SYS_openat, AT_FDCWD, "/proc/sys/kernel/overflowuid", O_RDONLY | O_CLOEXEC, 0);
    if (fd >= 0) {
        char buf[32];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            char *end = nullptr;
            unsigned long val = strtoul(buf, &end, 10);
            if (end != buf) {
                uid = (uid_t)val;
            }
        }
    }
    __atomic_store_n(&g_overflow_uid, uid, __ATOMIC_RELAXED);
    __atomic_store_n(&g_overflow_uid_loaded, true, __ATOMIC_RELEASE);
    return uid;
}

static bool is_sandbox_virtual_fs(unsigned long f_type) {
    return f_type == SANDBOX_OVERLAYFS_MAGIC || f_type == SANDBOX_TMPFS_MAGIC;
}

static bool fd_is_virtual_fs(int fd, bool overlay_only) {
    struct statfs sfs;
    if (fstatfs(fd, &sfs) != 0) {
        char proc_fd[64];
        snprintf(proc_fd, sizeof(proc_fd), "/proc/self/fd/%d", fd);
        if (statfs(proc_fd, &sfs) != 0) {
            return false;
        }
    }
    unsigned long ft = (unsigned long)sfs.f_type;
    return overlay_only ? ft == SANDBOX_OVERLAYFS_MAGIC : is_sandbox_virtual_fs(ft);
}

static bool copy_up_reg_fd(int src_fd, const struct stat *st) {
    if (!fd_is_virtual_fs(src_fd, true)) {
        return false;
    }
    char fd_link[64];
    char real_path[4096];
    snprintf(fd_link, sizeof(fd_link), "/proc/self/fd/%d", src_fd);
    ssize_t rl = readlink(fd_link, real_path, sizeof(real_path) - 1);
    if (rl <= 0 || (size_t)rl >= sizeof(real_path)) {
        return false;
    }
    real_path[rl] = '\0';
    if (real_path[0] != '/') {
        return false;
    }
    constexpr size_t deleted_len = 10; /* " (deleted)" */
    if ((size_t)rl > deleted_len && strcmp(real_path + rl - deleted_len, " (deleted)") == 0) {
        return false;
    }

    char *slash = strrchr(real_path, '/');
    if (!slash || slash[1] == '\0') {
        return false;
    }
    const char *leaf = slash + 1;
    char parent_dir[4096];
    if (slash == real_path) {
        snprintf(parent_dir, sizeof(parent_dir), "/");
    } else {
        size_t plen = (size_t)(slash - real_path);
        if (plen >= sizeof(parent_dir)) {
            return false;
        }
        memcpy(parent_dir, real_path, plen);
        parent_dir[plen] = '\0';
    }

    int pfd = (int)syscall(SYS_openat, AT_FDCWD, parent_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (pfd < 0) {
        return false;
    }

    unsigned long seq = __atomic_fetch_add(&g_copyup_seq, 1UL, __ATOMIC_RELAXED) + 1UL;
    char tmp_name[128];
    snprintf(tmp_name, sizeof(tmp_name), ".sb_cu_%d_%lu", (int)getpid(), seq);

    int dst_fd = (int)syscall(SYS_openat, pfd, tmp_name,
                              O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (dst_fd < 0) {
        close(pfd);
        return false;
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

    if (ok) {
        syscall(SYS_fchmod, dst_fd, (unsigned int)(st->st_mode & 07777));
        struct timespec ts[2] = {st->st_atim, st->st_mtim};
        syscall(SYS_utimensat, dst_fd, nullptr, ts, 0);
    }
    if (close(dst_fd) != 0) {
        ok = false;
    }
    if (ok) {
        if (syscall(SYS_renameat, pfd, tmp_name, pfd, leaf) != 0) {
            syscall(SYS_unlinkat, pfd, tmp_name, 0);
            ok = false;
        }
    } else {
        syscall(SYS_unlinkat, pfd, tmp_name, 0);
    }
    close(pfd);
    return ok;
}

/**
 * @brief Synthesize a writable upper copy on OverlayFS when O_RDONLY fails with
 * EACCES on an overflow_uid file. Strictly limited to:
 *   1) 0-byte regular files (e.g. mode 0640 lock files like /var/lib/dpkg/lock-frontend)
 *   2) Regular log files under /var/log/ (e.g. Ubuntu's 0640 root:adm /var/log/apt/term.log),
 *      tagged with user.sandbox.append_only so commit appends instead of truncating.
 * Unreadable non-empty sensitive files (e.g. /etc/shadow) are never touched.
 */
static bool copy_up_unreadable_reg_path_fd(int path_fd, const struct stat *st) {
    if (!st || !S_ISREG(st->st_mode)) {
        return false;
    }
    if (!fd_is_virtual_fs(path_fd, true)) {
        return false;
    }
    char fd_link[64];
    char real_path[4096];
    snprintf(fd_link, sizeof(fd_link), "/proc/self/fd/%d", path_fd);
    ssize_t rl = readlink(fd_link, real_path, sizeof(real_path) - 1);
    if (rl <= 0 || (size_t)rl >= sizeof(real_path)) {
        return false;
    }
    real_path[rl] = '\0';
    if (real_path[0] != '/') {
        return false;
    }
    bool is_var_log = strncmp(real_path, "/var/log/", 9) == 0;
    if (st->st_size != 0 && !is_var_log) {
        return false;
    }
    constexpr size_t deleted_len = 10; // " (deleted)"
    if ((size_t)rl > deleted_len && strcmp(real_path + rl - deleted_len, " (deleted)") == 0) {
        return false;
    }

    char *slash = strrchr(real_path, '/');
    if (!slash || slash[1] == '\0') {
        return false;
    }
    const char *leaf = slash + 1;
    char parent_dir[4096];
    if (slash == real_path) {
        snprintf(parent_dir, sizeof(parent_dir), "/");
    } else {
        size_t plen = (size_t)(slash - real_path);
        if (plen >= sizeof(parent_dir)) {
            return false;
        }
        memcpy(parent_dir, real_path, plen);
        parent_dir[plen] = '\0';
    }

    int pfd = (int)syscall(SYS_openat, AT_FDCWD, parent_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (pfd < 0) {
        return false;
    }

    unsigned long seq = __atomic_fetch_add(&g_copyup_seq, 1UL, __ATOMIC_RELAXED) + 1UL;
    char tmp_name[128];
    snprintf(tmp_name, sizeof(tmp_name), ".sb_cu_%d_%lu", (int)getpid(), seq);

    int dst_fd = (int)syscall(SYS_openat, pfd, tmp_name,
                              O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (dst_fd < 0) {
        close(pfd);
        return false;
    }

    syscall(SYS_fchmod, dst_fd, (unsigned int)((st->st_mode & 07777) | 0600));
    if (st->st_size > 0 && is_var_log) {
        fsetxattr(dst_fd, "user.sandbox.append_only", "1", 1, 0);
    }
    struct timespec ts[2] = {st->st_atim, st->st_mtim};
    syscall(SYS_utimensat, dst_fd, nullptr, ts, 0);
    bool ok = close(dst_fd) == 0;
    if (ok) {
        if (syscall(SYS_renameat, pfd, tmp_name, pfd, leaf) != 0) {
            syscall(SYS_unlinkat, pfd, tmp_name, 0);
            ok = false;
        }
    } else {
        syscall(SYS_unlinkat, pfd, tmp_name, 0);
    }
    close(pfd);
    return ok;
}

static void maybe_copy_up_at(int dirfd, const char *path, bool follow_links,
                             bool *is_overflow_virtual_nonreg) {
    if (is_overflow_virtual_nonreg) {
        *is_overflow_virtual_nonreg = false;
    }
    if (!path || path[0] == '\0') {
        return;
    }
    int saved_errno = errno;
    uid_t ovf = get_overflow_uid();
    struct stat st;
    int at_flags = follow_links ? 0 : AT_SYMLINK_NOFOLLOW;
    if (fstatat(dirfd, path, &st, at_flags) != 0 || st.st_uid != ovf) {
        errno = saved_errno;
        return;
    }
    if (!S_ISREG(st.st_mode)) {
        if (is_overflow_virtual_nonreg) {
            int pfd = (int)syscall(SYS_openat, dirfd, path,
                                   O_PATH | O_CLOEXEC | (follow_links ? 0 : O_NOFOLLOW), 0);
            if (pfd >= 0) {
                if (fd_is_virtual_fs(pfd, false)) {
                    *is_overflow_virtual_nonreg = true;
                }
                close(pfd);
            }
        }
        errno = saved_errno;
        return;
    }

    int src_fd = (int)syscall(SYS_openat, dirfd, path,
                              O_RDONLY | O_CLOEXEC | (follow_links ? 0 : O_NOFOLLOW), 0);
    if (src_fd >= 0) {
        struct stat st2;
        if (fstat(src_fd, &st2) == 0 && S_ISREG(st2.st_mode) && st2.st_uid == ovf) {
            copy_up_reg_fd(src_fd, &st2);
        }
        close(src_fd);
    } else if (errno == EACCES) {
        int path_fd = (int)syscall(SYS_openat, dirfd, path,
                                   O_PATH | O_CLOEXEC | (follow_links ? 0 : O_NOFOLLOW), 0);
        if (path_fd >= 0) {
            struct stat st2;
            if (fstat(path_fd, &st2) == 0 && S_ISREG(st2.st_mode) && st2.st_uid == ovf) {
                copy_up_unreadable_reg_path_fd(path_fd, &st2);
            }
            close(path_fd);
        }
    }
    errno = saved_errno;
}

static bool path_is_on_virtual_fs(int dirfd, const char *path, bool follow_links) {
    if (!path || path[0] == '\0') {
        return false;
    }
    int saved_errno = errno;
    int pfd = (int)syscall(SYS_openat, dirfd, path,
                           O_PATH | O_CLOEXEC | (follow_links ? 0 : O_NOFOLLOW), 0);
    bool res = false;
    if (pfd >= 0) {
        res = fd_is_virtual_fs(pfd, false);
        close(pfd);
    }
    errno = saved_errno;
    return res;
}

static void prepare_open_write(int dirfd, const char *path, int flags) {
    if (g_in_hook || !path) {
        return;
    }
    if ((flags & OPEN_WRITE_MASK) == 0) {
        return;
    }
    if ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)) {
        return;
    }
#ifdef O_TMPFILE
    if ((flags & O_TMPFILE) == O_TMPFILE) {
        return;
    }
#endif
    g_in_hook = true;
    maybe_copy_up_at(dirfd, path, (flags & O_NOFOLLOW) == 0, nullptr);
    g_in_hook = false;
}

static bool is_path_under_dir(const char *path, const char *dir) {
    if (!path || !dir || dir[0] == '\0') {
        return false;
    }
    size_t dlen = strlen(dir);
    while (dlen > 1 && dir[dlen - 1] == '/') {
        --dlen;
    }
    if (dlen == 1 && dir[0] == '/') {
        return path[0] == '/';
    }
    if (strncmp(path, dir, dlen) != 0) {
        return false;
    }
    return path[dlen] == '\0' || path[dlen] == '/';
}

static void unescape_mountinfo(const char *src, char *dst, size_t dst_sz) {
    if (!dst || dst_sz == 0) {
        return;
    }
    size_t di = 0;
    for (size_t si = 0; src && src[si] != '\0' && di + 1 < dst_sz; ++si) {
        if (src[si] == '\\' &&
            src[si + 1] >= '0' && src[si + 1] <= '7' &&
            src[si + 2] >= '0' && src[si + 2] <= '7' &&
            src[si + 3] >= '0' && src[si + 3] <= '7') {
            int val = (src[si + 1] - '0') * 64 + (src[si + 2] - '0') * 8 + (src[si + 3] - '0');
            dst[di++] = (char)val;
            si += 3;
        } else {
            dst[di++] = src[si];
        }
    }
    dst[di] = '\0';
}

typedef struct {
    char src[4096];
    char dst[4096];
    bool read_only;
} PreloadSavedBind;

static constexpr int MAX_PRELOAD_SAVED_BINDS = 16;

typedef struct {
    char mountpoint[4096];
    char lowerdir[4096];
    char upperdir[4096];
    char workdir[4096];
    bool has_userxattr;
    bool has_child_mounts;
    PreloadSavedBind saved_binds[MAX_PRELOAD_SAVED_BINDS];
    int saved_bind_count;
} PreloadOverlayInfo;

static bool preload_resolve_child_bind_source(const char *raw_mountinfo, const char *child_majmin,
                                              const char *child_root, const char *child_mp,
                                              const char *parent_mp, char *src_out, size_t src_sz) {
    /* Only resolve sub-path bind mounts (e.g. /tmp/sandbox_XXXXXX/.sandbox_bin/sudo),
     * never standalone whole-filesystem mounts whose root is "/". */
    if (!child_root || child_root[0] != '/' || strcmp(child_root, "/") == 0) {
        return false;
    }
    struct stat mst;
    if (lstat(child_mp, &mst) != 0) {
        return false;
    }

    if (child_root[0] == '/' && !is_path_under_dir(child_root, parent_mp)) {
        struct stat sst;
        if (lstat(child_root, &sst) == 0 && sst.st_dev == mst.st_dev && sst.st_ino == mst.st_ino) {
            int n = snprintf(src_out, src_sz, "%s", child_root);
            return n > 0 && (size_t)n < src_sz;
        }
    }

    const char *line = raw_mountinfo;
    while (line && *line) {
        const char *nl = strchr(line, '\n');
        size_t llen = nl ? (size_t)(nl - line) : strlen(line);
        if (llen > 0 && llen < 16384) {
            char copy[16384];
            memcpy(copy, line, llen);
            copy[llen] = '\0';
            char *sep = strstr(copy, " - ");
            if (sep) {
                *sep = '\0';
                char *p = copy;
                char *toks[5] = {nullptr};
                for (int f = 0; f < 5; ++f) {
                    while (*p == ' ') {
                        ++p;
                    }
                    char *start = p;
                    while (*p && *p != ' ') {
                        ++p;
                    }
                    if (*p) {
                        *p++ = '\0';
                    }
                    toks[f] = start;
                }
                if (toks[2] && toks[3] && toks[4] &&
                    strcmp(toks[2], child_majmin) == 0 &&
                    strcmp(toks[3], "/") == 0) {
                    char base_mp[4096];
                    unescape_mountinfo(toks[4], base_mp, sizeof(base_mp));
                    size_t bl = strlen(base_mp);
                    while (bl > 1 && base_mp[bl - 1] == '/') {
                        --bl;
                    }
                    char cand[8192];
                    int cn = (bl == 1 && base_mp[0] == '/')
                                 ? snprintf(cand, sizeof(cand), "%s", child_root)
                                 : snprintf(cand, sizeof(cand), "%.*s%s", (int)bl, base_mp, child_root);
                    if (cn > 0 && (size_t)cn < sizeof(cand) &&
                        !is_path_under_dir(cand, parent_mp)) {
                        struct stat sst;
                        if (lstat(cand, &sst) == 0 &&
                            sst.st_dev == mst.st_dev && sst.st_ino == mst.st_ino) {
                            int n = snprintf(src_out, src_sz, "%s", cand);
                            return n > 0 && (size_t)n < src_sz;
                        }
                    }
                }
            }
        }
        if (!nl) {
            break;
        }
        line = nl + 1;
    }
    return false;
}

static void extract_ovl_opt(const char *opts, const char *key, char *out, size_t out_sz) {
    out[0] = '\0';
    size_t klen = strlen(key);
    const char *p = opts;
    while (p && *p) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len > klen && strncmp(p, key, klen) == 0) {
            size_t vlen = len - klen;
            if (vlen >= out_sz) {
                vlen = out_sz - 1;
            }
            memcpy(out, p + klen, vlen);
            out[vlen] = '\0';
            return;
        }
        if (!comma) {
            break;
        }
        p = comma + 1;
    }
}

static bool opts_contain_token(const char *opts, const char *tok) {
    size_t tlen = strlen(tok);
    const char *p = opts;
    while (p && *p) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len == tlen && strncmp(p, tok, tlen) == 0) {
            return true;
        }
        if (!comma) {
            break;
        }
        p = comma + 1;
    }
    return false;
}

static char *read_proc_mountinfo_raw() {
    int fd = (int)syscall(SYS_openat, AT_FDCWD, "/proc/self/mountinfo", O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) {
        return nullptr;
    }
    size_t cap = 32768;
    size_t len = 0;
    char *buf = malloc(cap);
    if (!buf) {
        close(fd);
        return nullptr;
    }
    while (true) {
        if (len + 4096 >= cap) {
            if (cap >= 4U * 1024U * 1024U) {
                break;
            }
            size_t ncap = cap * 2;
            char *nbuf = realloc(buf, ncap);
            if (!nbuf) {
                free(buf);
                close(fd);
                return nullptr;
            }
            buf = nbuf;
            cap = ncap;
        }
        ssize_t nr = read(fd, buf + len, cap - len - 1);
        if (nr < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            return nullptr;
        }
        if (nr == 0) {
            break;
        }
        len += (size_t)nr;
    }
    close(fd);
    buf[len] = '\0';
    return buf;
}

static bool find_overlay_mount_for_path(const char *abs_path, PreloadOverlayInfo *out) {
    if (!abs_path || abs_path[0] != '/' || !out) {
        return false;
    }
    memset(out, 0, sizeof(*out));

    char *raw = read_proc_mountinfo_raw();
    if (!raw) {
        return false;
    }

    size_t best_len = 0;
    char *line = raw;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        size_t llen = nl ? (size_t)(nl - line) : strlen(line);
        if (llen > 0 && llen < 16384) {
            char copy[16384];
            memcpy(copy, line, llen);
            copy[llen] = '\0';

            char *sep = strstr(copy, " - ");
            if (sep) {
                *sep = '\0';
                const char *post = sep + 3;
                char *p = copy;
                char *mp_tok = nullptr;
                for (int field = 0; field < 5; ++field) {
                    while (*p == ' ') {
                        ++p;
                    }
                    char *start = p;
                    while (*p && *p != ' ') {
                        ++p;
                    }
                    if (field == 4) {
                        if (*p) {
                            *p = '\0';
                        }
                        mp_tok = start;
                    }
                }
                char fstype[64] = {0};
                char source[256] = {0};
                char super_raw[8192] = {0};
                if (mp_tok && mp_tok[0] != '\0' &&
                    sscanf(post, "%63s %255s %8191s", fstype, source, super_raw) >= 3 &&
                    strcmp(fstype, "overlay") == 0) {
                    char mp[4096];
                    unescape_mountinfo(mp_tok, mp, sizeof(mp));
                    size_t mplen = strlen(mp);
                    if (mplen >= best_len && is_path_under_dir(abs_path, mp)) {
                        char super_opts[8192];
                        unescape_mountinfo(super_raw, super_opts, sizeof(super_opts));
                        char lower[4096], upper[4096], work[4096];
                        extract_ovl_opt(super_opts, "lowerdir=", lower, sizeof(lower));
                        extract_ovl_opt(super_opts, "upperdir=", upper, sizeof(upper));
                        extract_ovl_opt(super_opts, "workdir=", work, sizeof(work));
                        if (lower[0] != '\0' && upper[0] != '\0' && work[0] != '\0') {
                            best_len = mplen;
                            snprintf(out->mountpoint, sizeof(out->mountpoint), "%s", mp);
                            snprintf(out->lowerdir, sizeof(out->lowerdir), "%s", lower);
                            snprintf(out->upperdir, sizeof(out->upperdir), "%s", upper);
                            snprintf(out->workdir, sizeof(out->workdir), "%s", work);
                            out->has_userxattr = opts_contain_token(super_opts, "userxattr");
                        }
                    }
                }
            }
        }
        if (!nl) {
            break;
        }
        line = nl + 1;
    }

    if (best_len == 0) {
        free(raw);
        return false;
    }

    line = raw;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        size_t llen = nl ? (size_t)(nl - line) : strlen(line);
        if (llen > 0 && llen < 16384) {
            char copy[16384];
            memcpy(copy, line, llen);
            copy[llen] = '\0';
            char *sep = strstr(copy, " - ");
            if (sep) {
                *sep = '\0';
                const char *post = sep + 3;
                char *p = copy;
                char *toks[6] = {nullptr};
                for (int field = 0; field < 6; ++field) {
                    while (*p == ' ') {
                        ++p;
                    }
                    char *start = p;
                    while (*p && *p != ' ') {
                        ++p;
                    }
                    if (*p) {
                        *p++ = '\0';
                    }
                    toks[field] = start;
                }
                if (toks[2] && toks[3] && toks[4] && toks[4][0] != '\0') {
                    char mp[4096];
                    unescape_mountinfo(toks[4], mp, sizeof(mp));
                    if (strlen(mp) > best_len && is_path_under_dir(mp, out->mountpoint)) {
                        char fstype[64] = {0};
                        (void)sscanf(post, "%63s", fstype);
                        /* Allow tmpfs/overlay sub-path shim bind mounts (e.g. /tmp on tmpfs);
                         * standalone nested mounts have croot == "/" and are rejected above. */
                        bool kernel_pseudo_fs = strcmp(fstype, "proc") == 0 ||
                                                strcmp(fstype, "sysfs") == 0 ||
                                                strcmp(fstype, "devtmpfs") == 0 ||
                                                strcmp(fstype, "devpts") == 0 ||
                                                strcmp(fstype, "cgroup") == 0 ||
                                                strcmp(fstype, "cgroup2") == 0;
                        char croot[4096];
                        unescape_mountinfo(toks[3], croot, sizeof(croot));
                        char resolved_src[4096];
                        if (!kernel_pseudo_fs &&
                            out->saved_bind_count < MAX_PRELOAD_SAVED_BINDS &&
                            preload_resolve_child_bind_source(raw, toks[2], croot, mp,
                                                              out->mountpoint, resolved_src, sizeof(resolved_src))) {
                            PreloadSavedBind *sb = &out->saved_binds[out->saved_bind_count++];
                            snprintf(sb->src, sizeof(sb->src), "%s", resolved_src);
                            snprintf(sb->dst, sizeof(sb->dst), "%s", mp);
                            sb->read_only = toks[5] != nullptr && opts_contain_token(toks[5], "ro");
                        } else {
                            out->has_child_mounts = true;
                            break;
                        }
                    }
                }
            }
        }
        if (!nl) {
            break;
        }
        line = nl + 1;
    }

    free(raw);
    return true;
}

static bool preload_mkdir_p_0755(const char *path) {
    char tmp[8192];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) {
        return false;
    }
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)syscall(SYS_mkdirat, AT_FDCWD, tmp, 0755);
            *p = '/';
        }
    }
    if (syscall(SYS_mkdirat, AT_FDCWD, tmp, 0755) != 0 && errno != EEXIST) {
        return false;
    }
    struct stat st;
    return lstat(tmp, &st) == 0 && S_ISDIR(st.st_mode);
}

static bool promote_overlay_dir_on_demand(const char *dir_abs) {
    if (!dir_abs || dir_abs[0] != '/') {
        return false;
    }
    uid_t ovf = get_overflow_uid();
    struct stat cur_st;
    if (lstat(dir_abs, &cur_st) == 0 && S_ISDIR(cur_st.st_mode) && cur_st.st_uid != ovf) {
        return true;
    }

    while (__atomic_exchange_n(&g_remount_lock, 1, __ATOMIC_ACQUIRE) != 0) {
        /* spin briefly */
    }

    bool result = false;
    if (lstat(dir_abs, &cur_st) == 0 && S_ISDIR(cur_st.st_mode) && cur_st.st_uid != ovf) {
        result = true;
        goto unlock;
    }

    PreloadOverlayInfo *mi = calloc(1, sizeof(*mi));
    if (!mi) {
        goto unlock;
    }
    if (!find_overlay_mount_for_path(dir_abs, mi) || mi->has_child_mounts) {
        free(mi);
        goto unlock;
    }

    char new_work[4200];
    unsigned long seq = __atomic_fetch_add(&g_copyup_seq, 1UL, __ATOMIC_RELAXED) + 1UL;
    const char *work_marker = strstr(mi->workdir, "/.work/");
    if (work_marker) {
        size_t prefix_len = (size_t)(work_marker - mi->workdir);
        int wn = snprintf(new_work, sizeof(new_work), "%.*s/.work/odp_%d_%lu",
                          (int)prefix_len, mi->workdir, (int)getpid(), seq);
        if (wn <= 0 || (size_t)wn >= sizeof(new_work)) {
            free(mi);
            goto unlock;
        }
    } else {
        int wn = snprintf(new_work, sizeof(new_work), "%s_odp_%d_%lu",
                          mi->workdir, (int)getpid(), seq);
        if (wn <= 0 || (size_t)wn >= sizeof(new_work)) {
            free(mi);
            goto unlock;
        }
    }
    if (!preload_mkdir_p_0755(new_work)) {
        free(mi);
        goto unlock;
    }

    size_t mplen = strlen(mi->mountpoint);
    while (mplen > 1 && mi->mountpoint[mplen - 1] == '/') {
        --mplen;
    }
    const char *rel = dir_abs + mplen;
    while (*rel == '/') {
        ++rel;
    }

    struct stat mp_st;
    bool has_mp_st = lstat(mi->mountpoint, &mp_st) == 0;

    if (umount2(mi->mountpoint, MNT_DETACH) != 0) {
        (void)syscall(SYS_unlinkat, AT_FDCWD, new_work, AT_REMOVEDIR);
        free(mi);
        goto unlock;
    }
    if (has_mp_st) {
        record_detached_mount(mp_st.st_dev, mi->mountpoint);
    }

    bool single_lower = strchr(mi->lowerdir, ':') == nullptr;
    if (*rel != '\0') {
        char rel_copy[4096];
        snprintf(rel_copy, sizeof(rel_copy), "%s", rel);
        char cur_upper[8192];
        char cur_lower[8192];
        snprintf(cur_upper, sizeof(cur_upper), "%s", mi->upperdir);
        snprintf(cur_lower, sizeof(cur_lower), "%s", single_lower ? mi->lowerdir : "");

        char *saveptr = nullptr;
        for (char *tok = strtok_r(rel_copy, "/", &saveptr); tok != nullptr; tok = strtok_r(nullptr, "/", &saveptr)) {
            size_t ulen = strlen(cur_upper);
            size_t tlen = strlen(tok);
            if (ulen + 1 + tlen >= sizeof(cur_upper)) {
                break;
            }
            cur_upper[ulen] = '/';
            memcpy(cur_upper + ulen + 1, tok, tlen + 1);

            bool has_sticky = false;
            if (single_lower) {
                size_t llen = strlen(cur_lower);
                if (llen + 1 + tlen < sizeof(cur_lower)) {
                    cur_lower[llen] = '/';
                    memcpy(cur_lower + llen + 1, tok, tlen + 1);
                    struct stat lst;
                    if (lstat(cur_lower, &lst) == 0 && (lst.st_mode & S_ISVTX) != 0) {
                        has_sticky = true;
                    }
                }
            }

            mode_t mode = has_sticky ? 01777 : 0777;
            if (syscall(SYS_mkdirat, AT_FDCWD, cur_upper, mode) == 0) {
                int cfd = (int)syscall(SYS_openat, AT_FDCWD, cur_upper,
                                       O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
                if (cfd >= 0) {
                    (void)syscall(SYS_fchmod, cfd, (unsigned int)mode);
                    close(cfd);
                }
            }
        }
    }

    char opts[16384];
    int rc = -1;
    if (mi->has_userxattr) {
        int on = snprintf(opts, sizeof(opts), "lowerdir=%s,upperdir=%s,workdir=%s,userxattr",
                          mi->lowerdir, mi->upperdir, new_work);
        if (on > 0 && (size_t)on < sizeof(opts)) {
            rc = mount("overlay", mi->mountpoint, "overlay", 0, opts);
        }
    }
    if (rc != 0) {
        int on = snprintf(opts, sizeof(opts), "lowerdir=%s,upperdir=%s,workdir=%s",
                          mi->lowerdir, mi->upperdir, new_work);
        if (on > 0 && (size_t)on < sizeof(opts)) {
            rc = mount("overlay", mi->mountpoint, "overlay", 0, opts);
        }
    }
    if (rc != 0) {
        int on = snprintf(opts, sizeof(opts), "lowerdir=%s,upperdir=%s,workdir=%s%s",
                          mi->lowerdir, mi->upperdir, mi->workdir,
                          mi->has_userxattr ? ",userxattr" : "");
        if (on > 0 && (size_t)on < sizeof(opts)) {
            rc = mount("overlay", mi->mountpoint, "overlay", 0, opts);
        }
    }
    if (rc == 0) {
        for (int i = 0; i < mi->saved_bind_count; ++i) {
            if (mount(mi->saved_binds[i].src, mi->saved_binds[i].dst, nullptr, MS_BIND, nullptr) == 0 &&
                mi->saved_binds[i].read_only) {
                (void)mount(nullptr, mi->saved_binds[i].dst, nullptr,
                            MS_REMOUNT | MS_BIND | MS_RDONLY, nullptr);
            }
        }
        __atomic_fetch_add(&g_remount_count, 1UL, __ATOMIC_RELEASE);
        result = lstat(dir_abs, &cur_st) == 0 && S_ISDIR(cur_st.st_mode) && cur_st.st_uid != ovf;
    }
    free(mi);

unlock:
    __atomic_store_n(&g_remount_lock, 0, __ATOMIC_RELEASE);
    return result;
}

static bool split_parent_leaf_preload(const char *path, char *parent_out, size_t parent_sz,
                                      char *leaf_out, size_t leaf_sz) {
    if (!path || path[0] == '\0') {
        return false;
    }
    size_t len = strlen(path);
    while (len > 1 && path[len - 1] == '/') {
        --len;
    }
    if (len == 0 || (len == 1 && (path[0] == '/' || path[0] == '.'))) {
        return false;
    }
    const char *sl = nullptr;
    for (size_t i = len; i > 0; --i) {
        if (path[i - 1] == '/') {
            sl = path + (i - 1);
            break;
        }
    }
    if (!sl) {
        if (len >= leaf_sz || parent_sz < 2) {
            return false;
        }
        parent_out[0] = '.';
        parent_out[1] = '\0';
        memcpy(leaf_out, path, len);
        leaf_out[len] = '\0';
        return true;
    }
    size_t plen = (size_t)(sl - path);
    size_t llen = len - plen - 1;
    if (llen == 0 || llen >= leaf_sz) {
        return false;
    }
    if (plen == 0) {
        if (parent_sz < 2) {
            return false;
        }
        parent_out[0] = '/';
        parent_out[1] = '\0';
    } else {
        if (plen >= parent_sz) {
            return false;
        }
        memcpy(parent_out, path, plen);
        parent_out[plen] = '\0';
    }
    memcpy(leaf_out, sl + 1, llen);
    leaf_out[llen] = '\0';
    return true;
}

static bool inspect_parent_preload(int dirfd, const char *path,
                                   char *parent_abs_out, size_t parent_abs_sz,
                                   char *leaf_out, size_t leaf_sz,
                                   bool *parent_overflow_out, bool *base_detached_out) {
    *parent_overflow_out = false;
    *base_detached_out = false;
    parent_abs_out[0] = '\0';
    leaf_out[0] = '\0';

    char parent_rel[4096];
    if (!split_parent_leaf_preload(path, parent_rel, sizeof(parent_rel), leaf_out, leaf_sz)) {
        return false;
    }
    int pfd = (int)syscall(SYS_openat, dirfd, parent_rel, O_PATH | O_CLOEXEC, 0);
    if (pfd < 0) {
        return false;
    }
    struct stat pst;
    if (fstat(pfd, &pst) != 0 || !S_ISDIR(pst.st_mode)) {
        close(pfd);
        return false;
    }
    bool is_ovl = fd_is_virtual_fs(pfd, true);
    if (!is_ovl) {
        close(pfd);
        return false;
    }
    bool is_ovf = pst.st_uid == get_overflow_uid();
    *parent_overflow_out = is_ovf;
    if (!is_ovf && __atomic_load_n(&g_remount_count, __ATOMIC_ACQUIRE) == 0UL) {
        close(pfd);
        return false;
    }

    char fd_link[64];
    char raw_abs[4096];
    snprintf(fd_link, sizeof(fd_link), "/proc/self/fd/%d", pfd);
    ssize_t rl = readlink(fd_link, raw_abs, sizeof(raw_abs) - 1);
    close(pfd);
    if (rl <= 0 || (size_t)rl >= sizeof(raw_abs)) {
        return false;
    }
    raw_abs[rl] = '\0';
    if (raw_abs[0] != '/') {
        return false;
    }
    constexpr size_t deleted_len = 10; /* " (deleted)" */
    if ((size_t)rl > deleted_len && strcmp(raw_abs + rl - deleted_len, " (deleted)") == 0) {
        return false;
    }

    /* When pfd came from an fd opened before a MNT_DETACH remount, d_path()
     * stops at the detached mount's root (omitting the mountpoint prefix).
     * Reconstruct the full path using the recorded detached mountpoint. */
    const char *detached_mp = lookup_detached_mountpoint(pst.st_dev);
    if (detached_mp) {
        *base_detached_out = true;
        if (strcmp(raw_abs, "/") == 0) {
            snprintf(parent_abs_out, parent_abs_sz, "%s", detached_mp);
        } else if (is_path_under_dir(raw_abs, detached_mp)) {
            snprintf(parent_abs_out, parent_abs_sz, "%s", raw_abs);
        } else {
            size_t mpl = strlen(detached_mp);
            while (mpl > 1 && detached_mp[mpl - 1] == '/') {
                --mpl;
            }
            int pn = snprintf(parent_abs_out, parent_abs_sz, "%.*s%s", (int)mpl, detached_mp, raw_abs);
            if (pn <= 0 || (size_t)pn >= parent_abs_sz) {
                return false;
            }
        }
        /* Re-evaluate whether the target directory on the current mount still needs promotion. */
        struct stat cur_st;
        if (lstat(parent_abs_out, &cur_st) == 0 && S_ISDIR(cur_st.st_mode)) {
            *parent_overflow_out = cur_st.st_uid == get_overflow_uid();
        }
        return true;
    }

    int pn = snprintf(parent_abs_out, parent_abs_sz, "%s", raw_abs);
    if (pn <= 0 || (size_t)pn >= parent_abs_sz) {
        return false;
    }
    if (path[0] != '/') {
        struct stat cur_st;
        if (lstat(parent_abs_out, &cur_st) == 0 && cur_st.st_dev != pst.st_dev) {
            *base_detached_out = true;
        }
    }
    return is_ovf || *base_detached_out;
}

static int do_openat_hook(int dirfd, const char *path, int flags, mode_t mode) {
    if (!g_in_hook && path && (flags & OPEN_WRITE_MASK) != 0 &&
        __atomic_load_n(&g_remount_count, __ATOMIC_ACQUIRE) > 0UL && path[0] != '/') {
        int saved_errno = errno;
        g_in_hook = true;
        char parent_abs[4096], leaf[4096];
        bool ovf = false, det = false;
        if (inspect_parent_preload(dirfd, path, parent_abs, sizeof(parent_abs),
                                   leaf, sizeof(leaf), &ovf, &det) &&
            (ovf || det)) {
            if (ovf) {
                promote_overlay_dir_on_demand(parent_abs);
            }
            int npfd = (int)syscall(SYS_openat, AT_FDCWD, parent_abs, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
            if (npfd >= 0) {
                if ((flags & (O_CREAT | O_EXCL)) != (O_CREAT | O_EXCL)) {
                    maybe_copy_up_at(npfd, leaf, (flags & O_NOFOLLOW) == 0, nullptr);
                }
                int fd = (int)syscall(SYS_openat, npfd, leaf, flags, mode);
                int err = errno;
                close(npfd);
                g_in_hook = false;
                errno = fd < 0 ? err : saved_errno;
                return fd;
            }
        }
        g_in_hook = false;
        errno = saved_errno;
    }

    prepare_open_write(dirfd, path, flags);
    int fd = (int)syscall(SYS_openat, dirfd, path, flags, mode);
    if (fd < 0 && errno == EACCES && !g_in_hook && path && (flags & OPEN_WRITE_MASK) != 0) {
        int saved = errno;
        g_in_hook = true;
        char parent_abs[4096], leaf[4096];
        bool ovf = false, det = false;
        if (inspect_parent_preload(dirfd, path, parent_abs, sizeof(parent_abs),
                                   leaf, sizeof(leaf), &ovf, &det) &&
            (ovf || det)) {
            if (!ovf || promote_overlay_dir_on_demand(parent_abs)) {
                if (path[0] == '/') {
                    if ((flags & (O_CREAT | O_EXCL)) != (O_CREAT | O_EXCL)) {
                        maybe_copy_up_at(dirfd, path, (flags & O_NOFOLLOW) == 0, nullptr);
                    }
                    fd = (int)syscall(SYS_openat, dirfd, path, flags, mode);
                    saved = errno;
                } else {
                    int npfd = (int)syscall(SYS_openat, AT_FDCWD, parent_abs,
                                            O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
                    if (npfd >= 0) {
                        if ((flags & (O_CREAT | O_EXCL)) != (O_CREAT | O_EXCL)) {
                            maybe_copy_up_at(npfd, leaf, (flags & O_NOFOLLOW) == 0, nullptr);
                        }
                        fd = (int)syscall(SYS_openat, npfd, leaf, flags, mode);
                        saved = errno;
                        close(npfd);
                    }
                }
            }
        }
        g_in_hook = false;
        errno = saved;
    }
    return fd;
}

int open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) != 0
#ifdef O_TMPFILE
        || (flags & O_TMPFILE) == O_TMPFILE
#endif
    ) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    return do_openat_hook(AT_FDCWD, path, flags, mode);
}

int open64(const char *path, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) != 0
#ifdef O_TMPFILE
        || (flags & O_TMPFILE) == O_TMPFILE
#endif
    ) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    return do_openat_hook(AT_FDCWD, path, flags, mode);
}

int openat(int dirfd, const char *path, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) != 0
#ifdef O_TMPFILE
        || (flags & O_TMPFILE) == O_TMPFILE
#endif
    ) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    return do_openat_hook(dirfd, path, flags, mode);
}

int openat64(int dirfd, const char *path, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) != 0
#ifdef O_TMPFILE
        || (flags & O_TMPFILE) == O_TMPFILE
#endif
    ) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    return do_openat_hook(dirfd, path, flags, mode);
}

int __open_2(const char *path, int flags) {
    return do_openat_hook(AT_FDCWD, path, flags, 0);
}

int __open64_2(const char *path, int flags) {
    return do_openat_hook(AT_FDCWD, path, flags, 0);
}

int __openat_2(int dirfd, const char *path, int flags) {
    return do_openat_hook(dirfd, path, flags, 0);
}

int __openat64_2(int dirfd, const char *path, int flags) {
    return do_openat_hook(dirfd, path, flags, 0);
}

int creat(const char *path, mode_t mode) {
    return do_openat_hook(AT_FDCWD, path, O_WRONLY | O_CREAT | O_TRUNC, mode);
}

int creat64(const char *path, mode_t mode) {
    return do_openat_hook(AT_FDCWD, path, O_WRONLY | O_CREAT | O_TRUNC, mode);
}

int truncate(const char *path, off_t length) {
    prepare_open_write(AT_FDCWD, path, O_WRONLY);
    return (int)syscall(SYS_truncate, path, length);
}

#ifdef __GLIBC__
int truncate64(const char *path, off64_t length) {
    prepare_open_write(AT_FDCWD, path, O_WRONLY);
    return (int)syscall(SYS_truncate, path, length);
}
#endif

static int do_fchownat_hook(int dirfd, const char *path, uid_t owner, gid_t group, int flags) {
    bool follow = (flags & AT_SYMLINK_NOFOLLOW) == 0;
    if (!g_in_hook && path && path[0] != '\0') {
        g_in_hook = true;
        maybe_copy_up_at(dirfd, path, follow, nullptr);
        g_in_hook = false;
    }
    int rc = (int)syscall(SYS_fchownat, dirfd, path, owner, group, flags);
    if (rc != 0 && (errno == EPERM || errno == EINVAL) && !g_in_hook) {
        int saved = errno;
        g_in_hook = true;
        bool virtual_ok;
        if ((flags & AT_EMPTY_PATH) != 0 && (!path || path[0] == '\0')) {
            virtual_ok = fd_is_virtual_fs(dirfd, false);
        } else {
            virtual_ok = path_is_on_virtual_fs(dirfd, path, follow);
        }
        g_in_hook = false;
        if (virtual_ok) {
            errno = 0;
            return 0;
        }
        errno = saved;
    }
    return rc;
}

int chown(const char *path, uid_t owner, gid_t group) {
    return do_fchownat_hook(AT_FDCWD, path, owner, group, 0);
}

int lchown(const char *path, uid_t owner, gid_t group) {
    return do_fchownat_hook(AT_FDCWD, path, owner, group, AT_SYMLINK_NOFOLLOW);
}

int fchownat(int dirfd, const char *path, uid_t owner, gid_t group, int flags) {
    return do_fchownat_hook(dirfd, path, owner, group, flags);
}

int fchown(int fd, uid_t owner, gid_t group) {
    int rc = (int)syscall(SYS_fchown, fd, owner, group);
    if (rc != 0 && (errno == EPERM || errno == EINVAL) && !g_in_hook) {
        int saved = errno;
        g_in_hook = true;
        bool virtual_ok = fd_is_virtual_fs(fd, false);
        if (virtual_ok) {
            struct stat st;
            if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == get_overflow_uid()) {
                char proc_fd[64];
                snprintf(proc_fd, sizeof(proc_fd), "/proc/self/fd/%d", fd);
                int rfd = (int)syscall(SYS_openat, AT_FDCWD, proc_fd, O_RDONLY | O_CLOEXEC, 0);
                if (rfd >= 0) {
                    copy_up_reg_fd(rfd, &st);
                    close(rfd);
                }
            }
        }
        g_in_hook = false;
        if (virtual_ok) {
            errno = 0;
            return 0;
        }
        errno = saved;
    }
    return rc;
}

static int do_fchmodat_hook(int dirfd, const char *path, mode_t mode, int flags) {
    bool follow = (flags & AT_SYMLINK_NOFOLLOW) == 0;
    bool overflow_nonreg = false;
    if (!g_in_hook && path && path[0] != '\0') {
        g_in_hook = true;
        maybe_copy_up_at(dirfd, path, follow, &overflow_nonreg);
        g_in_hook = false;
    }
#ifdef SYS_fchmodat2
    int rc = (flags != 0)
                 ? (int)syscall(SYS_fchmodat2, dirfd, path, mode, flags)
                 : (int)syscall(SYS_fchmodat, dirfd, path, mode);
    if (rc != 0 && flags != 0 && errno == ENOSYS) {
        rc = (int)syscall(SYS_fchmodat, dirfd, path, mode);
    }
#else
    int rc = (int)syscall(SYS_fchmodat, dirfd, path, mode);
#endif
    if (rc != 0 && errno == EPERM && overflow_nonreg) {
        errno = 0;
        return 0;
    }
    return rc;
}

int chmod(const char *path, mode_t mode) {
    return do_fchmodat_hook(AT_FDCWD, path, mode, 0);
}

int fchmodat(int dirfd, const char *path, mode_t mode, int flags) {
    return do_fchmodat_hook(dirfd, path, mode, flags);
}

int fchmod(int fd, mode_t mode) {
    int rc = (int)syscall(SYS_fchmod, fd, mode);
    if (rc != 0 && errno == EPERM && !g_in_hook) {
        int saved = errno;
        g_in_hook = true;
        struct stat st;
        bool virt_ovf_nonreg = fstat(fd, &st) == 0 &&
                               st.st_uid == get_overflow_uid() &&
                               !S_ISREG(st.st_mode) &&
                               fd_is_virtual_fs(fd, false);
        g_in_hook = false;
        if (virt_ovf_nonreg) {
            errno = 0;
            return 0;
        }
        errno = saved;
    }
    return rc;
}

int utimensat(int dirfd, const char *path, const struct timespec times[2], int flags) {
    bool follow = (flags & AT_SYMLINK_NOFOLLOW) == 0;
    bool overflow_nonreg = false;
    if (!g_in_hook && path && path[0] != '\0') {
        g_in_hook = true;
        maybe_copy_up_at(dirfd, path, follow, &overflow_nonreg);
        g_in_hook = false;
    }
    int rc = (int)syscall(SYS_utimensat, dirfd, path, times, flags);
    if (rc != 0 && errno == EPERM && overflow_nonreg) {
        errno = 0;
        return 0;
    }
    return rc;
}

int utime(const char *path, const struct utimbuf *times) {
    if (times == nullptr) {
        return utimensat(AT_FDCWD, path, nullptr, 0);
    }
    struct timespec ts[2];
    ts[0].tv_sec = times->actime;
    ts[0].tv_nsec = 0;
    ts[1].tv_sec = times->modtime;
    ts[1].tv_nsec = 0;
    return utimensat(AT_FDCWD, path, ts, 0);
}

int utimes(const char *path, const struct timeval times[2]) {
    if (times == nullptr) {
        return utimensat(AT_FDCWD, path, nullptr, 0);
    }
    struct timespec ts[2];
    ts[0].tv_sec = times[0].tv_sec;
    ts[0].tv_nsec = times[0].tv_usec * 1000L;
    ts[1].tv_sec = times[1].tv_sec;
    ts[1].tv_nsec = times[1].tv_usec * 1000L;
    return utimensat(AT_FDCWD, path, ts, 0);
}

static bool can_copy_up_for_write_access(int dirfd, const char *path, int flags) {
    if (!path || path[0] == '\0') {
        return false;
    }
    int saved_errno = errno;
    uid_t ovf = get_overflow_uid();
    struct stat st;
    int at_flags = (flags & AT_SYMLINK_NOFOLLOW) != 0 ? AT_SYMLINK_NOFOLLOW : 0;
    if (fstatat(dirfd, path, &st, at_flags) != 0 || !S_ISREG(st.st_mode) || st.st_uid != ovf) {
        errno = saved_errno;
        return false;
    }
    int src_fd = (int)syscall(SYS_openat, dirfd, path, O_RDONLY | O_CLOEXEC, 0);
    if (src_fd < 0) {
        errno = saved_errno;
        return false;
    }
    bool ok = fd_is_virtual_fs(src_fd, true);
    close(src_fd);
    errno = saved_errno;
    return ok;
}

int faccessat(int dirfd, const char *path, int mode, int flags) {
    int rc = -1;
#ifdef SYS_faccessat2
    rc = (int)syscall(SYS_faccessat2, dirfd, path, mode, flags);
    if (rc != 0 && errno == ENOSYS) {
        rc = (int)syscall(SYS_faccessat, dirfd, path, mode);
    }
#else
    rc = (int)syscall(SYS_faccessat, dirfd, path, mode);
#endif
    if (rc != 0 && errno == EACCES && (mode & W_OK) != 0 && !g_in_hook) {
        int saved = errno;
        g_in_hook = true;
        bool ok = can_copy_up_for_write_access(dirfd, path, flags);
        g_in_hook = false;
        if (ok) {
            errno = 0;
            return 0;
        }
        errno = saved;
    }
    return rc;
}

int access(const char *path, int mode) {
    return faccessat(AT_FDCWD, path, mode, 0);
}

int linkat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, int flags) {
    if (!g_in_hook && oldpath && oldpath[0] != '\0') {
        g_in_hook = true;
        maybe_copy_up_at(olddirfd, oldpath, (flags & AT_SYMLINK_FOLLOW) != 0, nullptr);
        g_in_hook = false;
    }
    int rc = (int)syscall(SYS_linkat, olddirfd, oldpath, newdirfd, newpath, flags);
    if (rc != 0 && errno == EACCES && !g_in_hook && newpath && newpath[0] != '\0') {
        int saved = errno;
        g_in_hook = true;
        char parent_abs[4096], leaf[4096];
        bool ovf = false, det = false;
        if (inspect_parent_preload(newdirfd, newpath, parent_abs, sizeof(parent_abs),
                                   leaf, sizeof(leaf), &ovf, &det) &&
            (!ovf || promote_overlay_dir_on_demand(parent_abs))) {
            if (newpath[0] == '/') {
                rc = (int)syscall(SYS_linkat, olddirfd, oldpath, newdirfd, newpath, flags);
                saved = errno;
            } else {
                int npfd = (int)syscall(SYS_openat, AT_FDCWD, parent_abs,
                                        O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
                if (npfd >= 0) {
                    rc = (int)syscall(SYS_linkat, olddirfd, oldpath, npfd, leaf, flags);
                    saved = errno;
                    close(npfd);
                }
            }
        }
        g_in_hook = false;
        errno = saved;
    }
    return rc;
}

int link(const char *oldpath, const char *newpath) {
    return linkat(AT_FDCWD, oldpath, AT_FDCWD, newpath, 0);
}

int unlinkat(int dirfd, const char *path, int flags) {
    if (!g_in_hook && path && path[0] != '\0' && path[0] != '/' &&
        __atomic_load_n(&g_remount_count, __ATOMIC_ACQUIRE) > 0UL) {
        int saved = errno;
        g_in_hook = true;
        char parent_abs[4096], leaf[4096];
        bool ovf = false, det = false;
        if (inspect_parent_preload(dirfd, path, parent_abs, sizeof(parent_abs),
                                   leaf, sizeof(leaf), &ovf, &det) &&
            (ovf || det)) {
            if (!ovf || promote_overlay_dir_on_demand(parent_abs)) {
                int npfd = (int)syscall(SYS_openat, AT_FDCWD, parent_abs,
                                        O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
                if (npfd >= 0) {
                    int rc = (int)syscall(SYS_unlinkat, npfd, leaf, flags);
                    int err = errno;
                    close(npfd);
                    g_in_hook = false;
                    errno = rc < 0 ? err : saved;
                    return rc;
                }
            }
        }
        g_in_hook = false;
        errno = saved;
    }

    int rc = (int)syscall(SYS_unlinkat, dirfd, path, flags);
    if (rc != 0 && errno == EACCES && !g_in_hook && path && path[0] != '\0') {
        int saved = errno;
        g_in_hook = true;
        char parent_abs[4096], leaf[4096];
        bool ovf = false, det = false;
        if (inspect_parent_preload(dirfd, path, parent_abs, sizeof(parent_abs),
                                   leaf, sizeof(leaf), &ovf, &det) &&
            (ovf || det)) {
            if (!ovf || promote_overlay_dir_on_demand(parent_abs)) {
                if (path[0] == '/') {
                    rc = (int)syscall(SYS_unlinkat, dirfd, path, flags);
                    saved = errno;
                } else {
                    int npfd = (int)syscall(SYS_openat, AT_FDCWD, parent_abs,
                                            O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
                    if (npfd >= 0) {
                        rc = (int)syscall(SYS_unlinkat, npfd, leaf, flags);
                        saved = errno;
                        close(npfd);
                    }
                }
            }
        }
        g_in_hook = false;
        errno = saved;
    }
    return rc;
}

int unlink(const char *path) {
    return unlinkat(AT_FDCWD, path, 0);
}

int rmdir(const char *path) {
    return unlinkat(AT_FDCWD, path, AT_REMOVEDIR);
}

int mkdirat(int dirfd, const char *path, mode_t mode) {
    if (!g_in_hook && path && path[0] != '\0' && path[0] != '/' &&
        __atomic_load_n(&g_remount_count, __ATOMIC_ACQUIRE) > 0UL) {
        int saved = errno;
        g_in_hook = true;
        char parent_abs[4096], leaf[4096];
        bool ovf = false, det = false;
        if (inspect_parent_preload(dirfd, path, parent_abs, sizeof(parent_abs),
                                   leaf, sizeof(leaf), &ovf, &det) &&
            (ovf || det)) {
            if (!ovf || promote_overlay_dir_on_demand(parent_abs)) {
                int npfd = (int)syscall(SYS_openat, AT_FDCWD, parent_abs,
                                        O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
                if (npfd >= 0) {
                    int rc = (int)syscall(SYS_mkdirat, npfd, leaf, mode);
                    int err = errno;
                    close(npfd);
                    g_in_hook = false;
                    errno = rc < 0 ? err : saved;
                    return rc;
                }
            }
        }
        g_in_hook = false;
        errno = saved;
    }

    int rc = (int)syscall(SYS_mkdirat, dirfd, path, mode);
    if (rc != 0 && errno == EACCES && !g_in_hook && path && path[0] != '\0') {
        int saved = errno;
        g_in_hook = true;
        char parent_abs[4096], leaf[4096];
        bool ovf = false, det = false;
        if (inspect_parent_preload(dirfd, path, parent_abs, sizeof(parent_abs),
                                   leaf, sizeof(leaf), &ovf, &det) &&
            (ovf || det)) {
            if (!ovf || promote_overlay_dir_on_demand(parent_abs)) {
                if (path[0] == '/') {
                    rc = (int)syscall(SYS_mkdirat, dirfd, path, mode);
                    saved = errno;
                } else {
                    int npfd = (int)syscall(SYS_openat, AT_FDCWD, parent_abs,
                                            O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
                    if (npfd >= 0) {
                        rc = (int)syscall(SYS_mkdirat, npfd, leaf, mode);
                        saved = errno;
                        close(npfd);
                    }
                }
            }
        }
        g_in_hook = false;
        errno = saved;
    }
    return rc;
}

int mkdir(const char *path, mode_t mode) {
    return mkdirat(AT_FDCWD, path, mode);
}

int symlinkat(const char *target, int newdirfd, const char *linkpath) {
    if (!g_in_hook && linkpath && linkpath[0] != '\0' && linkpath[0] != '/' &&
        __atomic_load_n(&g_remount_count, __ATOMIC_ACQUIRE) > 0UL) {
        int saved = errno;
        g_in_hook = true;
        char parent_abs[4096], leaf[4096];
        bool ovf = false, det = false;
        if (inspect_parent_preload(newdirfd, linkpath, parent_abs, sizeof(parent_abs),
                                   leaf, sizeof(leaf), &ovf, &det) &&
            (ovf || det)) {
            if (!ovf || promote_overlay_dir_on_demand(parent_abs)) {
                int npfd = (int)syscall(SYS_openat, AT_FDCWD, parent_abs,
                                        O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
                if (npfd >= 0) {
                    int rc = (int)syscall(SYS_symlinkat, target, npfd, leaf);
                    int err = errno;
                    close(npfd);
                    g_in_hook = false;
                    errno = rc < 0 ? err : saved;
                    return rc;
                }
            }
        }
        g_in_hook = false;
        errno = saved;
    }

    int rc = (int)syscall(SYS_symlinkat, target, newdirfd, linkpath);
    if (rc != 0 && errno == EACCES && !g_in_hook && linkpath && linkpath[0] != '\0') {
        int saved = errno;
        g_in_hook = true;
        char parent_abs[4096], leaf[4096];
        bool ovf = false, det = false;
        if (inspect_parent_preload(newdirfd, linkpath, parent_abs, sizeof(parent_abs),
                                   leaf, sizeof(leaf), &ovf, &det) &&
            (ovf || det)) {
            if (!ovf || promote_overlay_dir_on_demand(parent_abs)) {
                if (linkpath[0] == '/') {
                    rc = (int)syscall(SYS_symlinkat, target, newdirfd, linkpath);
                    saved = errno;
                } else {
                    int npfd = (int)syscall(SYS_openat, AT_FDCWD, parent_abs,
                                            O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
                    if (npfd >= 0) {
                        rc = (int)syscall(SYS_symlinkat, target, npfd, leaf);
                        saved = errno;
                        close(npfd);
                    }
                }
            }
        }
        g_in_hook = false;
        errno = saved;
    }
    return rc;
}

int symlink(const char *target, const char *linkpath) {
    return symlinkat(target, AT_FDCWD, linkpath);
}

static int raw_renameat2(int olddirfd, const char *oldpath,
                         int newdirfd, const char *newpath, unsigned int flags) {
#ifdef SYS_renameat2
    if (flags != 0) {
        return (int)syscall(SYS_renameat2, olddirfd, oldpath, newdirfd, newpath, flags);
    }
#else
    (void)flags;
#endif
    return (int)syscall(SYS_renameat, olddirfd, oldpath, newdirfd, newpath);
}

int renameat2(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, unsigned int flags) {
    int rc = raw_renameat2(olddirfd, oldpath, newdirfd, newpath, flags);
    if (rc != 0 && errno == EACCES && !g_in_hook && oldpath && newpath) {
        int saved = errno;
        g_in_hook = true;
        char op[4096], ol[4096], np[4096], nl[4096];
        bool o_ovf = false, o_det = false, n_ovf = false, n_det = false;
        bool o_hit = inspect_parent_preload(olddirfd, oldpath, op, sizeof(op), ol, sizeof(ol), &o_ovf, &o_det);
        bool n_hit = inspect_parent_preload(newdirfd, newpath, np, sizeof(np), nl, sizeof(nl), &n_ovf, &n_det);
        if (o_hit || n_hit) {
            if (o_ovf) {
                promote_overlay_dir_on_demand(op);
            }
            if (n_ovf) {
                promote_overlay_dir_on_demand(np);
            }
            if (oldpath[0] == '/' && newpath[0] == '/') {
                rc = raw_renameat2(olddirfd, oldpath, newdirfd, newpath, flags);
                saved = errno;
            } else {
                int ofd = (o_hit && op[0] != '\0')
                              ? (int)syscall(SYS_openat, AT_FDCWD, op, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0)
                              : -1;
                int nfd = (n_hit && np[0] != '\0')
                              ? (int)syscall(SYS_openat, AT_FDCWD, np, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0)
                              : -1;
                rc = raw_renameat2(ofd >= 0 ? ofd : olddirfd, ofd >= 0 ? ol : oldpath,
                                   nfd >= 0 ? nfd : newdirfd, nfd >= 0 ? nl : newpath, flags);
                saved = errno;
                if (ofd >= 0) {
                    close(ofd);
                }
                if (nfd >= 0) {
                    close(nfd);
                }
            }
        }
        g_in_hook = false;
        errno = saved;
    }
    return rc;
}

int renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath) {
    return renameat2(olddirfd, oldpath, newdirfd, newpath, 0);
}

int rename(const char *oldpath, const char *newpath) {
    return renameat2(AT_FDCWD, oldpath, AT_FDCWD, newpath, 0);
}

static bool fopen_mode_is_write(const char *mode) {
    if (!mode) {
        return false;
    }
    for (const char *p = mode; *p != '\0'; ++p) {
        if (*p == 'w' || *p == 'a' || *p == '+') {
            return true;
        }
    }
    return false;
}

typedef FILE *(*fopen_fn)(const char *, const char *);
typedef FILE *(*freopen_fn)(const char *, const char *, FILE *);

FILE *fopen(const char *path, const char *mode) {
    static fopen_fn real_fopen = nullptr;
    fopen_fn fn = __atomic_load_n(&real_fopen, __ATOMIC_ACQUIRE);
    if (!fn) {
        fn = (fopen_fn)dlsym(RTLD_NEXT, "fopen");
        __atomic_store_n(&real_fopen, fn, __ATOMIC_RELEASE);
    }
    if (!fn) {
        errno = ENOSYS;
        return nullptr;
    }
    if (fopen_mode_is_write(mode)) {
        prepare_open_write(AT_FDCWD, path, O_RDWR);
    }
    return fn(path, mode);
}

FILE *fopen64(const char *path, const char *mode) {
    static fopen_fn real_fopen64 = nullptr;
    fopen_fn fn = __atomic_load_n(&real_fopen64, __ATOMIC_ACQUIRE);
    if (!fn) {
        fn = (fopen_fn)dlsym(RTLD_NEXT, "fopen64");
        if (!fn) {
            fn = (fopen_fn)dlsym(RTLD_NEXT, "fopen");
        }
        __atomic_store_n(&real_fopen64, fn, __ATOMIC_RELEASE);
    }
    if (!fn) {
        errno = ENOSYS;
        return nullptr;
    }
    if (fopen_mode_is_write(mode)) {
        prepare_open_write(AT_FDCWD, path, O_RDWR);
    }
    return fn(path, mode);
}

FILE *freopen(const char *path, const char *mode, FILE *stream) {
    static freopen_fn real_freopen = nullptr;
    freopen_fn fn = __atomic_load_n(&real_freopen, __ATOMIC_ACQUIRE);
    if (!fn) {
        fn = (freopen_fn)dlsym(RTLD_NEXT, "freopen");
        __atomic_store_n(&real_freopen, fn, __ATOMIC_RELEASE);
    }
    if (!fn) {
        errno = ENOSYS;
        return nullptr;
    }
    if (path && fopen_mode_is_write(mode)) {
        prepare_open_write(AT_FDCWD, path, O_RDWR);
    }
    return fn(path, mode, stream);
}

FILE *freopen64(const char *path, const char *mode, FILE *stream) {
    static freopen_fn real_freopen64 = nullptr;
    freopen_fn fn = __atomic_load_n(&real_freopen64, __ATOMIC_ACQUIRE);
    if (!fn) {
        fn = (freopen_fn)dlsym(RTLD_NEXT, "freopen64");
        if (!fn) {
            fn = (freopen_fn)dlsym(RTLD_NEXT, "freopen");
        }
        __atomic_store_n(&real_freopen64, fn, __ATOMIC_RELEASE);
    }
    if (!fn) {
        errno = ENOSYS;
        return nullptr;
    }
    if (path && fopen_mode_is_write(mode)) {
        prepare_open_write(AT_FDCWD, path, O_RDWR);
    }
    return fn(path, mode, stream);
}

/* Detect single-UID unprivileged user namespace (/proc/self/setgroups == "deny")
 * so privilege-dropping calls (e.g. apt dropping to _apt, man-db dropping to man)
 * can be virtualized instead of failing with EPERM/EINVAL. */
static unsigned int g_virt_ruid = 0;
static unsigned int g_virt_euid = 0;
static unsigned int g_virt_suid = 0;
static unsigned int g_virt_rgid = 0;
static unsigned int g_virt_egid = 0;
static unsigned int g_virt_sgid = 0;
static bool g_virt_uid_active = false;
static bool g_virt_gid_active = false;
static gid_t g_virt_groups[16] = {0};
static int g_virt_ngroups = 0;
static bool g_virt_groups_active = false;

static bool is_single_uid_userns() {
    static int cached = -1;
    int val = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (val >= 0) {
        return val == 1;
    }
    int res = 0;
    if ((uid_t)syscall(SYS_geteuid) == 0) {
        int fd = (int)syscall(SYS_openat, AT_FDCWD, "/proc/self/setgroups", O_RDONLY | O_CLOEXEC, 0);
        if (fd >= 0) {
            char buf[16] = {0};
            ssize_t n = read(fd, buf, sizeof(buf) - 1);
            close(fd);
            if (n >= 4 && strncmp(buf, "deny", 4) == 0) {
                res = 1;
            }
        }
    }
    __atomic_store_n(&cached, res, __ATOMIC_RELEASE);
    return res == 1;
}

static void record_virt_uids(uid_t ruid, uid_t euid, uid_t suid) {
    if (ruid != (uid_t)-1) {
        __atomic_store_n(&g_virt_ruid, ruid, __ATOMIC_RELAXED);
    }
    if (euid != (uid_t)-1) {
        __atomic_store_n(&g_virt_euid, euid, __ATOMIC_RELAXED);
    }
    if (suid != (uid_t)-1) {
        __atomic_store_n(&g_virt_suid, suid, __ATOMIC_RELAXED);
    }
    bool non_zero = __atomic_load_n(&g_virt_ruid, __ATOMIC_RELAXED) != 0U ||
                    __atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED) != 0U ||
                    __atomic_load_n(&g_virt_suid, __ATOMIC_RELAXED) != 0U;
    __atomic_store_n(&g_virt_uid_active, non_zero, __ATOMIC_RELEASE);
}

static void record_virt_gids(gid_t rgid, gid_t egid, gid_t sgid) {
    if (rgid != (gid_t)-1) {
        __atomic_store_n(&g_virt_rgid, rgid, __ATOMIC_RELAXED);
    }
    if (egid != (gid_t)-1) {
        __atomic_store_n(&g_virt_egid, egid, __ATOMIC_RELAXED);
    }
    if (sgid != (gid_t)-1) {
        __atomic_store_n(&g_virt_sgid, sgid, __ATOMIC_RELAXED);
    }
    bool non_zero = __atomic_load_n(&g_virt_rgid, __ATOMIC_RELAXED) != 0U ||
                    __atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED) != 0U ||
                    __atomic_load_n(&g_virt_sgid, __ATOMIC_RELAXED) != 0U;
    __atomic_store_n(&g_virt_gid_active, non_zero, __ATOMIC_RELEASE);
}

uid_t getuid() {
    if (__atomic_load_n(&g_virt_uid_active, __ATOMIC_ACQUIRE)) {
        return (uid_t)__atomic_load_n(&g_virt_ruid, __ATOMIC_RELAXED);
    }
    return (uid_t)syscall(SYS_getuid);
}

uid_t geteuid() {
    if (__atomic_load_n(&g_virt_uid_active, __ATOMIC_ACQUIRE)) {
        return (uid_t)__atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED);
    }
    return (uid_t)syscall(SYS_geteuid);
}

gid_t getgid() {
    if (__atomic_load_n(&g_virt_gid_active, __ATOMIC_ACQUIRE)) {
        return (gid_t)__atomic_load_n(&g_virt_rgid, __ATOMIC_RELAXED);
    }
    return (gid_t)syscall(SYS_getgid);
}

gid_t getegid() {
    if (__atomic_load_n(&g_virt_gid_active, __ATOMIC_ACQUIRE)) {
        return (gid_t)__atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED);
    }
    return (gid_t)syscall(SYS_getegid);
}

int getresuid(uid_t *ruid, uid_t *euid, uid_t *suid) {
    if (__atomic_load_n(&g_virt_uid_active, __ATOMIC_ACQUIRE)) {
        if (ruid) {
            *ruid = (uid_t)__atomic_load_n(&g_virt_ruid, __ATOMIC_RELAXED);
        }
        if (euid) {
            *euid = (uid_t)__atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED);
        }
        if (suid) {
            *suid = (uid_t)__atomic_load_n(&g_virt_suid, __ATOMIC_RELAXED);
        }
        return 0;
    }
    return (int)syscall(SYS_getresuid, ruid, euid, suid);
}

int getresgid(gid_t *rgid, gid_t *egid, gid_t *sgid) {
    if (__atomic_load_n(&g_virt_gid_active, __ATOMIC_ACQUIRE)) {
        if (rgid) {
            *rgid = __atomic_load_n(&g_virt_rgid, __ATOMIC_RELAXED);
        }
        if (egid) {
            *egid = __atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED);
        }
        if (sgid) {
            *sgid = __atomic_load_n(&g_virt_sgid, __ATOMIC_RELAXED);
        }
        return 0;
    }
    return (int)syscall(SYS_getresgid, rgid, egid, sgid);
}

int getgroups(int size, gid_t list[]) {
    if (__atomic_load_n(&g_virt_groups_active, __ATOMIC_ACQUIRE)) {
        int n = __atomic_load_n(&g_virt_ngroups, __ATOMIC_RELAXED);
        if (size == 0) {
            return n;
        }
        if (size < n) {
            errno = EINVAL;
            return -1;
        }
        for (int i = 0; i < n; ++i) {
            list[i] = g_virt_groups[i];
        }
        return n;
    }
    return (int)syscall(SYS_getgroups, size, list);
}

int setgroups(size_t size, const gid_t *list) {
    int rc = (int)syscall(SYS_setgroups, size, list);
    if (rc != 0 && (errno == EPERM || errno == EINVAL) && is_single_uid_userns()) {
        int n = (int)(size < 16U ? size : 16U);
        for (int i = 0; i < n; ++i) {
            g_virt_groups[i] = list ? list[i] : 0;
        }
        __atomic_store_n(&g_virt_ngroups, n, __ATOMIC_RELAXED);
        __atomic_store_n(&g_virt_groups_active, true, __ATOMIC_RELEASE);
        errno = 0;
        return 0;
    }
    return rc;
}

int setuid(uid_t uid) {
    int rc = (int)syscall(SYS_setuid, uid);
    if (rc == 0) {
        if (__atomic_load_n(&g_virt_uid_active, __ATOMIC_ACQUIRE)) {
            record_virt_uids(uid, uid, uid);
        }
        return 0;
    }
    if ((errno == EPERM || errno == EINVAL) && is_single_uid_userns()) {
        record_virt_uids(uid, uid, uid);
        errno = 0;
        return 0;
    }
    return rc;
}

int seteuid(uid_t euid) {
    int rc = (int)syscall(SYS_setresuid, (uid_t)-1, euid, (uid_t)-1);
    if (rc == 0) {
        if (__atomic_load_n(&g_virt_uid_active, __ATOMIC_ACQUIRE)) {
            record_virt_uids((uid_t)-1, euid, (uid_t)-1);
        }
        return 0;
    }
    if ((errno == EPERM || errno == EINVAL) && is_single_uid_userns()) {
        record_virt_uids((uid_t)-1, euid, (uid_t)-1);
        errno = 0;
        return 0;
    }
    return rc;
}

int setreuid(uid_t ruid, uid_t euid) {
    int rc = (int)syscall(SYS_setreuid, ruid, euid);
    if (rc == 0) {
        if (__atomic_load_n(&g_virt_uid_active, __ATOMIC_ACQUIRE)) {
            record_virt_uids(ruid, euid, (uid_t)-1);
        }
        return 0;
    }
    if ((errno == EPERM || errno == EINVAL) && is_single_uid_userns()) {
        record_virt_uids(ruid, euid, (uid_t)-1);
        errno = 0;
        return 0;
    }
    return rc;
}

int setresuid(uid_t ruid, uid_t euid, uid_t suid) {
    int rc = (int)syscall(SYS_setresuid, ruid, euid, suid);
    if (rc == 0) {
        if (__atomic_load_n(&g_virt_uid_active, __ATOMIC_ACQUIRE)) {
            record_virt_uids(ruid, euid, suid);
        }
        return 0;
    }
    if ((errno == EPERM || errno == EINVAL) && is_single_uid_userns()) {
        record_virt_uids(ruid, euid, suid);
        errno = 0;
        return 0;
    }
    return rc;
}

int setgid(gid_t gid) {
    int rc = (int)syscall(SYS_setgid, gid);
    if (rc == 0) {
        if (__atomic_load_n(&g_virt_gid_active, __ATOMIC_ACQUIRE)) {
            record_virt_gids(gid, gid, gid);
        }
        return 0;
    }
    if ((errno == EPERM || errno == EINVAL) && is_single_uid_userns()) {
        record_virt_gids(gid, gid, gid);
        errno = 0;
        return 0;
    }
    return rc;
}

int setegid(gid_t egid) {
    int rc = (int)syscall(SYS_setresgid, (gid_t)-1, egid, (gid_t)-1);
    if (rc == 0) {
        if (__atomic_load_n(&g_virt_gid_active, __ATOMIC_ACQUIRE)) {
            record_virt_gids((gid_t)-1, egid, (gid_t)-1);
        }
        return 0;
    }
    if ((errno == EPERM || errno == EINVAL) && is_single_uid_userns()) {
        record_virt_gids((gid_t)-1, egid, (gid_t)-1);
        errno = 0;
        return 0;
    }
    return rc;
}

int setregid(gid_t rgid, gid_t egid) {
    int rc = (int)syscall(SYS_setregid, rgid, egid);
    if (rc == 0) {
        if (__atomic_load_n(&g_virt_gid_active, __ATOMIC_ACQUIRE)) {
            record_virt_gids(rgid, egid, (gid_t)-1);
        }
        return 0;
    }
    if ((errno == EPERM || errno == EINVAL) && is_single_uid_userns()) {
        record_virt_gids(rgid, egid, (gid_t)-1);
        errno = 0;
        return 0;
    }
    return rc;
}

int setresgid(gid_t rgid, gid_t egid, gid_t sgid) {
    int rc = (int)syscall(SYS_setresgid, rgid, egid, sgid);
    if (rc == 0) {
        if (__atomic_load_n(&g_virt_gid_active, __ATOMIC_ACQUIRE)) {
            record_virt_gids(rgid, egid, sgid);
        }
        return 0;
    }
    if ((errno == EPERM || errno == EINVAL) && is_single_uid_userns()) {
        record_virt_gids(rgid, egid, sgid);
        errno = 0;
        return 0;
    }
    return rc;
}
