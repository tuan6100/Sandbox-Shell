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
    return overlay_only ? (ft == SANDBOX_OVERLAYFS_MAGIC) : is_sandbox_virtual_fs(ft);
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
        (void)syscall(SYS_fchmod, dst_fd, (unsigned int)(st->st_mode & 07777));
        struct timespec ts[2] = {st->st_atim, st->st_mtim};
        (void)syscall(SYS_utimensat, dst_fd, nullptr, ts, 0);
    }
    if (close(dst_fd) != 0) {
        ok = false;
    }
    if (ok) {
        if (syscall(SYS_renameat, pfd, tmp_name, pfd, leaf) != 0) {
            (void)syscall(SYS_unlinkat, pfd, tmp_name, 0);
            ok = false;
        }
    } else {
        (void)syscall(SYS_unlinkat, pfd, tmp_name, 0);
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

    (void)syscall(SYS_fchmod, dst_fd, (unsigned int)((st->st_mode & 07777) | 0600));
    if (st->st_size > 0 && is_var_log) {
        (void)fsetxattr(dst_fd, "user.sandbox.append_only", "1", 1, 0);
    }
    struct timespec ts[2] = {st->st_atim, st->st_mtim};
    (void)syscall(SYS_utimensat, dst_fd, nullptr, ts, 0);
    bool ok = close(dst_fd) == 0;
    if (ok) {
        if (syscall(SYS_renameat, pfd, tmp_name, pfd, leaf) != 0) {
            (void)syscall(SYS_unlinkat, pfd, tmp_name, 0);
            ok = false;
        }
    } else {
        (void)syscall(SYS_unlinkat, pfd, tmp_name, 0);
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

static int do_openat_hook(int dirfd, const char *path, int flags, mode_t mode) {
    prepare_open_write(dirfd, path, flags);
    return (int)syscall(SYS_openat, dirfd, path, flags, mode);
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
    return (int)syscall(SYS_linkat, olddirfd, oldpath, newdirfd, newpath, flags);
}

int link(const char *oldpath, const char *newpath) {
    return linkat(AT_FDCWD, oldpath, AT_FDCWD, newpath, 0);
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
        __atomic_store_n(&g_virt_ruid, (unsigned int)ruid, __ATOMIC_RELAXED);
    }
    if (euid != (uid_t)-1) {
        __atomic_store_n(&g_virt_euid, (unsigned int)euid, __ATOMIC_RELAXED);
    }
    if (suid != (uid_t)-1) {
        __atomic_store_n(&g_virt_suid, (unsigned int)suid, __ATOMIC_RELAXED);
    }
    bool non_zero = __atomic_load_n(&g_virt_ruid, __ATOMIC_RELAXED) != 0U ||
                    __atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED) != 0U ||
                    __atomic_load_n(&g_virt_suid, __ATOMIC_RELAXED) != 0U;
    __atomic_store_n(&g_virt_uid_active, non_zero, __ATOMIC_RELEASE);
}

static void record_virt_gids(gid_t rgid, gid_t egid, gid_t sgid) {
    if (rgid != (gid_t)-1) {
        __atomic_store_n(&g_virt_rgid, (unsigned int)rgid, __ATOMIC_RELAXED);
    }
    if (egid != (gid_t)-1) {
        __atomic_store_n(&g_virt_egid, (unsigned int)egid, __ATOMIC_RELAXED);
    }
    if (sgid != (gid_t)-1) {
        __atomic_store_n(&g_virt_sgid, (unsigned int)sgid, __ATOMIC_RELAXED);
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
            *rgid = (gid_t)__atomic_load_n(&g_virt_rgid, __ATOMIC_RELAXED);
        }
        if (egid) {
            *egid = (gid_t)__atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED);
        }
        if (sgid) {
            *sgid = (gid_t)__atomic_load_n(&g_virt_sgid, __ATOMIC_RELAXED);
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
