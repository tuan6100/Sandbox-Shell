#define _GNU_SOURCE

#include "unotify.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/magic.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#ifndef OVERLAYFS_SUPER_MAGIC
#define OVERLAYFS_SUPER_MAGIC 0x794c7630UL
#endif

#ifndef TMPFS_MAGIC
#define TMPFS_MAGIC 0x01021994UL
#endif

#ifndef SECCOMP_FILTER_FLAG_NEW_LISTENER
#define SECCOMP_FILTER_FLAG_NEW_LISTENER (1UL << 3)
#endif

#ifndef SECCOMP_RET_USER_NOTIF
#define SECCOMP_RET_USER_NOTIF 0x7fc00000U
#endif

#ifndef SECCOMP_USER_NOTIF_FLAG_CONTINUE
#define SECCOMP_USER_NOTIF_FLAG_CONTINUE (1UL << 0)
#endif

#ifndef SECCOMP_GET_NOTIF_SIZES
#define SECCOMP_GET_NOTIF_SIZES 3
#endif

#ifndef SECCOMP_IOCTL_NOTIF_ADDFD
struct seccomp_notif_addfd {
    __u64 id;
    __u32 flags;
    __u32 srcfd;
    __u32 newfd;
    __u32 newfd_flags;
};
#define SECCOMP_IOCTL_NOTIF_ADDFD SECCOMP_IOW(3, struct seccomp_notif_addfd)
#endif

static constexpr uint32_t OPEN_WRITE_MASK = O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND;

static uid_t g_overflow_uid = 65534;
static unsigned long g_copyup_seq = 0;
static unsigned long g_remount_count = 0;

typedef struct {
    dev_t old_dev;
    char mountpoint[4096];
} UnotifyDetachedMount;

static constexpr int MAX_DETACHED_MOUNTS = 64;
static UnotifyDetachedMount g_detached_mounts[MAX_DETACHED_MOUNTS];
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
    for (int i = 0; i < g_detached_mount_count; ++i) {
        if (g_detached_mounts[i].old_dev == dev) {
            return g_detached_mounts[i].mountpoint;
        }
    }
    return nullptr;
}

typedef struct {
    pid_t pid;
    uint32_t ruid;
    uint32_t euid;
    uint32_t suid;
    uint32_t rgid;
    uint32_t egid;
    uint32_t sgid;
    bool uid_active;
    bool gid_active;
} VirtCredSlot;

static constexpr int MAX_VIRT_CRED_SLOTS = 128;
static VirtCredSlot g_virt_creds[MAX_VIRT_CRED_SLOTS] = {0};
static int g_virt_cred_next = 0;

static VirtCredSlot *find_virt_cred(pid_t pid, bool create) {
    for (int i = 0; i < MAX_VIRT_CRED_SLOTS; ++i) {
        if (g_virt_creds[i].pid == pid) {
            return &g_virt_creds[i];
        }
    }
    if (!create) {
        return nullptr;
    }
    /* Reuse a slot belonging to a dead PID first, otherwise round-robin. */
    for (int i = 0; i < MAX_VIRT_CRED_SLOTS; ++i) {
        if (g_virt_creds[i].pid == 0 || (kill(g_virt_creds[i].pid, 0) != 0 && errno == ESRCH)) {
            memset(&g_virt_creds[i], 0, sizeof(g_virt_creds[i]));
            g_virt_creds[i].pid = pid;
            return &g_virt_creds[i];
        }
    }
    VirtCredSlot *slot = &g_virt_creds[g_virt_cred_next];
    g_virt_cred_next = (g_virt_cred_next + 1) % MAX_VIRT_CRED_SLOTS;
    memset(slot, 0, sizeof(*slot));
    slot->pid = pid;
    return slot;
}

static bool is_sandbox_virtual_fs(unsigned long f_type) {
    return f_type == OVERLAYFS_SUPER_MAGIC || f_type == TMPFS_MAGIC;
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
    return overlay_only ? ft == OVERLAYFS_SUPER_MAGIC : is_sandbox_virtual_fs(ft);
}

static uid_t read_kernel_overflow_uid() {
    int fd = open("/proc/sys/kernel/overflowuid", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return 65534;
    }
    char buf[32];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return 65534;
    }
    buf[n] = '\0';
    char *end = nullptr;
    unsigned long val = strtoul(buf, &end, 10);
    if (end == buf) {
        return 65534;
    }
    return (uid_t)val;
}

static bool notif_id_valid(int notify_fd, uint64_t id) {
    return ioctl(notify_fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &id) == 0;
}

static bool write_tracee_u32(int notify_fd, uint64_t id, pid_t pid,
                             uint64_t remote_addr, uint32_t val) {
    if (remote_addr == 0) {
        return true;
    }
    if (!notif_id_valid(notify_fd, id)) {
        return false;
    }
    struct iovec local_iov = {
        .iov_base = &val,
        .iov_len = sizeof(val),
    };
    struct iovec remote_iov = {
        .iov_base = (void *)remote_addr,
        .iov_len = sizeof(val),
    };
    ssize_t nw = process_vm_writev(pid, &local_iov, 1, &remote_iov, 1, 0);
    return nw == (ssize_t)sizeof(val);
}

static bool read_tracee_mem(int notify_fd, uint64_t id, pid_t pid,
                            uint64_t remote_addr, void *dst, size_t len) {
    if (remote_addr == 0 || len == 0) {
        return false;
    }
    struct iovec local_iov = {
        .iov_base = dst,
        .iov_len = len,
    };
    struct iovec remote_iov = {
        .iov_base = (void *)remote_addr,
        .iov_len = len,
    };
    ssize_t nr = process_vm_readv(pid, &local_iov, 1, &remote_iov, 1, 0);
    if (nr != (ssize_t)len) {
        char mem_path[64];
        snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", (int)pid);
        int mfd = open(mem_path, O_RDONLY | O_CLOEXEC);
        if (mfd < 0) {
            return false;
        }
        nr = pread(mfd, dst, len, (off_t)remote_addr);
        close(mfd);
        if (nr != (ssize_t)len) {
            return false;
        }
    }
    return notif_id_valid(notify_fd, id);
}

static bool read_tracee_string(int notify_fd, uint64_t id, pid_t pid,
                               uint64_t remote_addr, char *out, size_t max_len) {
    if (remote_addr == 0 || max_len < 2) {
        return false;
    }
    size_t total = 0;
    while (total < max_len - 1) {
        uint64_t cur_addr = remote_addr + total;
        size_t page_rem = 4096U - (cur_addr & 4095U);
        size_t want = max_len - 1 - total;
        if (want > page_rem) {
            want = page_rem;
        }
        struct iovec local_iov = {
            .iov_base = out + total,
            .iov_len = want,
        };
        struct iovec remote_iov = {
            .iov_base = (void *)cur_addr,
            .iov_len = want,
        };
        ssize_t nr = process_vm_readv(pid, &local_iov, 1, &remote_iov, 1, 0);
        if (nr <= 0) {
            char mem_path[64];
            snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", (int)pid);
            int mfd = open(mem_path, O_RDONLY | O_CLOEXEC);
            if (mfd < 0) {
                return false;
            }
            nr = pread(mfd, out + total, want, (off_t)cur_addr);
            close(mfd);
            if (nr <= 0) {
                return false;
            }
        }
        void *nul = memchr(out + total, '\0', (size_t)nr);
        if (nul != nullptr) {
            return notif_id_valid(notify_fd, id);
        }
        total += (size_t)nr;
    }
    out[max_len - 1] = '\0';
    return notif_id_valid(notify_fd, id);
}

static int open_tracee_base_dir(int notify_fd, uint64_t id, pid_t pid,
                                int dirfd, const char *path, const char **rel_out) {
    char proc_path[128];
    if (path[0] == '/') {
        snprintf(proc_path, sizeof(proc_path), "/proc/%d/root", (int)pid);
        const char *p = path;
        while (*p == '/') {
            ++p;
        }
        *rel_out = *p != '\0' ? p : ".";
    } else if (dirfd == AT_FDCWD) {
        snprintf(proc_path, sizeof(proc_path), "/proc/%d/cwd", (int)pid);
        *rel_out = path;
    } else if (dirfd >= 0) {
        snprintf(proc_path, sizeof(proc_path), "/proc/%d/fd/%d", (int)pid, dirfd);
        *rel_out = path;
    } else {
        return -1;
    }

    int fd = open(proc_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    if (!notif_id_valid(notify_fd, id)) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool copy_up_overlay_reg_fd(int src_fd, const struct stat *st) {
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

    int pfd = open(parent_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (pfd < 0) {
        return false;
    }

    char tmp_name[128];
    ++g_copyup_seq;
    snprintf(tmp_name, sizeof(tmp_name), ".sb_cu_%d_%lu", (int)getpid(), g_copyup_seq);

    mode_t mode = st->st_mode & 07777;
    int dst_fd = openat(pfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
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
        fchmod(dst_fd, mode);
        struct timespec ts[2] = {st->st_atim, st->st_mtim};
        futimens(dst_fd, ts);
    }
    if (close(dst_fd) != 0) {
        ok = false;
    }
    if (ok) {
        if (renameat(pfd, tmp_name, pfd, leaf) != 0) {
            unlinkat(pfd, tmp_name, 0);
            ok = false;
        }
    } else {
        unlinkat(pfd, tmp_name, 0);
    }
    close(pfd);
    return ok;
}

/* Synthesize a writable upper copy on OverlayFS when O_RDONLY fails with
 * EACCES on an overflow_uid file. Strictly limited to 0-byte lock files
 * (e.g. /var/lib/dpkg/lock-frontend) and root-only log files under /var/log/
 * (e.g. Ubuntu's 0640 /var/log/apt/term.log, tagged append_only for commit). */
static bool copy_up_unreadable_overlay_path_fd(int path_fd, const struct stat *st) {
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

    int pfd = open(parent_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (pfd < 0) {
        return false;
    }

    char tmp_name[128];
    ++g_copyup_seq;
    snprintf(tmp_name, sizeof(tmp_name), ".sb_cu_%d_%lu", (int)getpid(), g_copyup_seq);

    int dst_fd = openat(pfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (dst_fd < 0) {
        close(pfd);
        return false;
    }

    fchmod(dst_fd, (st->st_mode & 07777) | 0600);
    if (st->st_size > 0 && is_var_log) {
        fsetxattr(dst_fd, "user.sandbox.append_only", "1", 1, 0);
    }
    struct timespec ts[2] = {st->st_atim, st->st_mtim};
    futimens(dst_fd, ts);
    bool ok = close(dst_fd) == 0;
    if (ok) {
        if (renameat(pfd, tmp_name, pfd, leaf) != 0) {
            unlinkat(pfd, tmp_name, 0);
            ok = false;
        }
    } else {
        unlinkat(pfd, tmp_name, 0);
    }
    close(pfd);
    return ok;
}

static void maybe_copy_up_path(int base_fd, const char *rel_path, bool follow_links,
                               bool *is_overflow_virtual_nonreg) {
    if (is_overflow_virtual_nonreg) {
        *is_overflow_virtual_nonreg = false;
    }
    struct stat st;
    int at_flags = follow_links ? 0 : AT_SYMLINK_NOFOLLOW;
    if (fstatat(base_fd, rel_path, &st, at_flags) != 0) {
        return;
    }
    if (st.st_uid != g_overflow_uid) {
        return;
    }
    if (!S_ISREG(st.st_mode)) {
        if (is_overflow_virtual_nonreg) {
            int pfd = openat(base_fd, rel_path, O_PATH | O_CLOEXEC | (follow_links ? 0 : O_NOFOLLOW));
            if (pfd >= 0) {
                if (fd_is_virtual_fs(pfd, false)) {
                    *is_overflow_virtual_nonreg = true;
                }
                close(pfd);
            }
        }
        return;
    }

    int src_fd = openat(base_fd, rel_path, O_RDONLY | O_CLOEXEC | (follow_links ? 0 : O_NOFOLLOW));
    if (src_fd >= 0) {
        struct stat st2;
        if (fstat(src_fd, &st2) == 0 && S_ISREG(st2.st_mode) && st2.st_uid == g_overflow_uid) {
            copy_up_overlay_reg_fd(src_fd, &st2);
        }
        close(src_fd);
    } else if (errno == EACCES) {
        int path_fd = openat(base_fd, rel_path, O_PATH | O_CLOEXEC | (follow_links ? 0 : O_NOFOLLOW));
        if (path_fd >= 0) {
            struct stat st2;
            if (fstat(path_fd, &st2) == 0 && S_ISREG(st2.st_mode) && st2.st_uid == g_overflow_uid) {
                copy_up_unreadable_overlay_path_fd(path_fd, &st2);
            }
            close(path_fd);
        }
    }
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
} SavedChildBind;

static constexpr int MAX_SAVED_CHILD_BINDS = 16;

typedef struct {
    char mountpoint[4096];
    char lowerdir[4096];
    char upperdir[4096];
    char workdir[4096];
    bool has_userxattr;
    bool has_child_mounts;
    SavedChildBind saved_binds[MAX_SAVED_CHILD_BINDS];
    int saved_bind_count;
} OverlayMountInfo;

static bool resolve_child_bind_source(const char *raw_mountinfo, const char *child_majmin,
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

    /* Candidate 1: root path directly on '/' (standard single-root layout). */
    if (child_root[0] == '/' && !is_path_under_dir(child_root, parent_mp)) {
        struct stat sst;
        if (lstat(child_root, &sst) == 0 && sst.st_dev == mst.st_dev && sst.st_ino == mst.st_ino) {
            int n = snprintf(src_out, src_sz, "%s", child_root);
            return n > 0 && (size_t)n < src_sz;
        }
    }

    /* Candidate 2: source lives on a separate partition (e.g. /var or /var/tmp mount);
     * locate a mount with matching major:minor and root "/" to prepend its mountpoint. */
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

static char *read_mountinfo_all() {
    int fd = open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC);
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

static bool find_overlay_mount_for_path(const char *abs_path, OverlayMountInfo *out) {
    if (!abs_path || abs_path[0] != '/' || !out) {
        return false;
    }
    memset(out, 0, sizeof(*out));

    char *raw = read_mountinfo_all();
    if (!raw) {
        return false;
    }

    size_t best_len = 0;
    const char *line = raw;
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

    /* Second pass: classify mounts strictly underneath out->mountpoint.
     * Simple external bind mounts (e.g. /usr/bin/su, /usr/bin/sudo shims sourced
     * from <sandbox_root>/.sandbox_bin/) are saved and re-bound after remount;
     * any complex nested mount (overlay/tmpfs/proc/internal bind) marks has_child_mounts. */
    line = raw;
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
                        /* Kernel pseudo-filesystems are never shim bind mounts; note that
                         * tmpfs and overlay ARE allowed through because <sandbox_root>
                         * often resides on a tmpfs /tmp (Arch, Fedora, Debian, unkernel)
                         * or host overlayfs, while standalone nested tmpfs/overlay mounts
                         * have croot == "/" and are rejected by resolve_child_bind_source. */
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
                            out->saved_bind_count < MAX_SAVED_CHILD_BINDS &&
                            resolve_child_bind_source(raw, toks[2], croot, mp,
                                                      out->mountpoint, resolved_src, sizeof(resolved_src))) {
                            SavedChildBind *sb = &out->saved_binds[out->saved_bind_count++];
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

static bool mkdir_p_0755(const char *path) {
    char tmp[8192];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) {
        return false;
    }
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return false;
    }
    struct stat st;
    return lstat(tmp, &st) == 0 && S_ISDIR(st.st_mode);
}

/**
 * @brief Promote an un-populated lower-only OverlayFS directory (owned by overflowuid)
 *        into upperdir on demand, then refresh the overlay mount so deep directories
 *        beyond startup pre-population depth become natively writable/removable.
 */
static bool promote_overlay_dir_on_demand(const char *dir_abs) {
    if (!dir_abs || dir_abs[0] != '/') {
        return false;
    }
    struct stat cur_st;
    if (lstat(dir_abs, &cur_st) == 0 && S_ISDIR(cur_st.st_mode) && cur_st.st_uid != g_overflow_uid) {
        return true;
    }

    OverlayMountInfo *mi = calloc(1, sizeof(*mi));
    if (!mi) {
        return false;
    }
    if (!find_overlay_mount_for_path(dir_abs, mi) || mi->has_child_mounts) {
        free(mi);
        return false;
    }

    /* Derive a fresh empty workdir inside <sandbox_root>/.work/ so the detached
     * old overlay mount and the refreshed mount never share a workdir. */
    char new_work[4200];
    ++g_copyup_seq;
    const char *work_marker = strstr(mi->workdir, "/.work/");
    if (work_marker) {
        size_t prefix_len = (size_t)(work_marker - mi->workdir);
        int wn = snprintf(new_work, sizeof(new_work), "%.*s/.work/od_%d_%lu",
                          (int)prefix_len, mi->workdir, (int)getpid(), g_copyup_seq);
        if (wn <= 0 || (size_t)wn >= sizeof(new_work)) {
            free(mi);
            return false;
        }
    } else {
        int wn = snprintf(new_work, sizeof(new_work), "%s_od_%d_%lu",
                          mi->workdir, (int)getpid(), g_copyup_seq);
        if (wn <= 0 || (size_t)wn >= sizeof(new_work)) {
            free(mi);
            return false;
        }
    }
    if (!mkdir_p_0755(new_work)) {
        free(mi);
        return false;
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
        rmdir(new_work);
        free(mi);
        return false;
    }
    if (has_mp_st) {
        record_detached_mount(mp_st.st_dev, mi->mountpoint);
    }

    /* Create every missing ancestor directory component in upperdir while unmounted
     * (modifying upperdir while mounted is undefined in Linux OverlayFS). */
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
            if (mkdir(cur_upper, mode) == 0) {
                int cfd = open(cur_upper, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                if (cfd >= 0) {
                    fchmod(cfd, mode);
                    close(cfd);
                }
            }
        }
    }

    /* Remount the overlay on mi->mountpoint with the promoted upperdir and fresh workdir. */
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
        /* Last-resort fallback: remount with original workdir so mountpoint never stays unmounted. */
        int on = snprintf(opts, sizeof(opts), "lowerdir=%s,upperdir=%s,workdir=%s%s",
                          mi->lowerdir, mi->upperdir, mi->workdir,
                          mi->has_userxattr ? ",userxattr" : "");
        if (on > 0 && (size_t)on < sizeof(opts)) {
            rc = mount("overlay", mi->mountpoint, "overlay", 0, opts);
        }
    }
    if (rc == 0) {
        /* Restore any saved external child bind mounts (e.g. /usr/bin/{su,sudo,runuser}). */
        for (int i = 0; i < mi->saved_bind_count; ++i) {
            if (mount(mi->saved_binds[i].src, mi->saved_binds[i].dst, nullptr, MS_BIND, nullptr) == 0 &&
                mi->saved_binds[i].read_only) {
                (void)mount(nullptr, mi->saved_binds[i].dst, nullptr,
                            MS_REMOUNT | MS_BIND | MS_RDONLY, nullptr);
            }
        }
    }
    free(mi);
    if (rc != 0) {
        return false;
    }

    ++g_remount_count;
    return lstat(dir_abs, &cur_st) == 0 && S_ISDIR(cur_st.st_mode) && cur_st.st_uid != g_overflow_uid;
}

static mode_t read_tracee_umask(pid_t pid) {
    char status_path[64];
    snprintf(status_path, sizeof(status_path), "/proc/%d/status", (int)pid);
    FILE *fp = fopen(status_path, "r");
    if (!fp) {
        return 0022;
    }
    mode_t um = 0022;
    char line[256];
    while (fgets(line, sizeof(line), fp) != nullptr) {
        if (strncmp(line, "Umask:", 6) == 0) {
            unsigned int val = 0;
            if (sscanf(line + 6, "%o", &val) == 1) {
                um = (mode_t)(val & 0777U);
            }
            break;
        }
    }
    fclose(fp);
    return um;
}

static bool split_parent_leaf_rel(const char *rel, char *parent_out, size_t parent_sz,
                                  char *leaf_out, size_t leaf_sz) {
    if (!rel || rel[0] == '\0') {
        return false;
    }
    size_t len = strlen(rel);
    while (len > 1 && rel[len - 1] == '/') {
        --len;
    }
    if (len == 0 || (len == 1 && (rel[0] == '/' || rel[0] == '.'))) {
        return false;
    }
    const char *sl = nullptr;
    for (size_t i = len; i > 0; --i) {
        if (rel[i - 1] == '/') {
            sl = rel + (i - 1);
            break;
        }
    }
    if (!sl) {
        if (len >= leaf_sz || parent_sz < 2) {
            return false;
        }
        parent_out[0] = '.';
        parent_out[1] = '\0';
        memcpy(leaf_out, rel, len);
        leaf_out[len] = '\0';
        return true;
    }
    size_t plen = (size_t)(sl - rel);
    size_t llen = len - plen - 1;
    if (llen == 0 || plen >= parent_sz || llen >= leaf_sz) {
        return false;
    }
    if (plen == 0) {
        parent_out[0] = '.';
        parent_out[1] = '\0';
    } else {
        memcpy(parent_out, rel, plen);
        parent_out[plen] = '\0';
    }
    memcpy(leaf_out, sl + 1, llen);
    leaf_out[llen] = '\0';
    return true;
}

/**
 * @brief Inspect the parent directory of a tracee path for overflow_uid ownership
 *        or detached-mount staleness. Fast-paths immediately when parent is already
 *        owned by a mapped UID and no on-demand remount has occurred yet.
 */
static bool inspect_tracee_parent(int notify_fd, uint64_t id, pid_t pid,
                                  int dirfd, const char *path,
                                  char *parent_abs_out, size_t parent_abs_sz,
                                  char *leaf_out, size_t leaf_sz,
                                  bool *parent_overflow_out, bool *base_detached_out) {
    *parent_overflow_out = false;
    *base_detached_out = false;
    parent_abs_out[0] = '\0';
    leaf_out[0] = '\0';

    const char *rel = nullptr;
    int base_fd = open_tracee_base_dir(notify_fd, id, pid, dirfd, path, &rel);
    if (base_fd < 0) {
        return false;
    }
    char parent_rel[4096];
    if (!split_parent_leaf_rel(rel, parent_rel, sizeof(parent_rel), leaf_out, leaf_sz)) {
        close(base_fd);
        return false;
    }

    int pfd = openat(base_fd, parent_rel, O_PATH | O_CLOEXEC);
    close(base_fd);
    if (pfd < 0) {
        return false;
    }

    struct stat pst;
    if (fstat(pfd, &pst) != 0 || !S_ISDIR(pst.st_mode)) {
        close(pfd);
        return false;
    }

    bool is_ovl = fd_is_virtual_fs(pfd, true);
    bool is_overflow = is_ovl && pst.st_uid == g_overflow_uid;
    *parent_overflow_out = is_overflow;

    /* Fast path: parent already writable and no mount was detached in this session. */
    if (!is_overflow && g_remount_count == 0) {
        close(pfd);
        return false;
    }
    if (!is_ovl) {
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
        struct stat cur_st;
        if (lstat(parent_abs_out, &cur_st) == 0 && S_ISDIR(cur_st.st_mode)) {
            *parent_overflow_out = cur_st.st_uid == g_overflow_uid;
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
    return is_overflow || *base_detached_out;
}

static void handle_unlink_like(int notify_fd, const struct seccomp_notif *req,
                               struct seccomp_notif_resp *resp,
                               int dirfd, uint64_t path_ptr, int flags) {
    char path[4096];
    if (!read_tracee_string(notify_fd, req->id, (pid_t)req->pid, path_ptr, path, sizeof(path))) {
        return;
    }
    if (path[0] == '\0') {
        return;
    }

    char parent_abs[4096];
    char leaf[4096];
    bool parent_overflow = false;
    bool base_detached = false;
    if (!inspect_tracee_parent(notify_fd, req->id, (pid_t)req->pid, dirfd, path,
                               parent_abs, sizeof(parent_abs), leaf, sizeof(leaf),
                               &parent_overflow, &base_detached)) {
        return;
    }

    if (parent_overflow) {
        if (!promote_overlay_dir_on_demand(parent_abs)) {
            return;
        }
    }

    /* Absolute paths re-walk from '/' on CONTINUE and natively see the promoted overlay. */
    if (path[0] == '/') {
        return;
    }

    /* Relative path via pre-remount dirfd/cwd: execute directly on the current mount. */
    int new_pfd = open(parent_abs, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (new_pfd < 0) {
        return;
    }
    if (!notif_id_valid(notify_fd, req->id)) {
        close(new_pfd);
        return;
    }
    int rc = unlinkat(new_pfd, leaf, flags);
    int err = rc == 0 ? 0 : errno;
    close(new_pfd);
    resp->flags = 0;
    resp->val = 0;
    resp->error = rc == 0 ? 0 : -err;
}

static void handle_mkdir_like(int notify_fd, const struct seccomp_notif *req,
                              struct seccomp_notif_resp *resp,
                              int dirfd, uint64_t path_ptr, mode_t mode) {
    char path[4096];
    if (!read_tracee_string(notify_fd, req->id, (pid_t)req->pid, path_ptr, path, sizeof(path))) {
        return;
    }
    if (path[0] == '\0') {
        return;
    }

    char parent_abs[4096];
    char leaf[4096];
    bool parent_overflow = false;
    bool base_detached = false;
    if (!inspect_tracee_parent(notify_fd, req->id, (pid_t)req->pid, dirfd, path,
                               parent_abs, sizeof(parent_abs), leaf, sizeof(leaf),
                               &parent_overflow, &base_detached)) {
        return;
    }

    if (parent_overflow && !promote_overlay_dir_on_demand(parent_abs)) {
        return;
    }
    if (path[0] == '/') {
        return;
    }

    int new_pfd = open(parent_abs, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (new_pfd < 0) {
        return;
    }
    if (!notif_id_valid(notify_fd, req->id)) {
        close(new_pfd);
        return;
    }
    mode_t um = read_tracee_umask((pid_t)req->pid);
    int rc = mkdirat(new_pfd, leaf, (mode & 07777) & ~um);
    int err = rc == 0 ? 0 : errno;
    close(new_pfd);
    resp->flags = 0;
    resp->val = 0;
    resp->error = rc == 0 ? 0 : -err;
}

static void handle_symlink_like(int notify_fd, const struct seccomp_notif *req,
                                struct seccomp_notif_resp *resp,
                                uint64_t target_ptr, int dirfd, uint64_t linkpath_ptr) {
    char linkpath[4096];
    if (!read_tracee_string(notify_fd, req->id, (pid_t)req->pid, linkpath_ptr, linkpath, sizeof(linkpath))) {
        return;
    }
    if (linkpath[0] == '\0') {
        return;
    }

    char parent_abs[4096];
    char leaf[4096];
    bool parent_overflow = false;
    bool base_detached = false;
    if (!inspect_tracee_parent(notify_fd, req->id, (pid_t)req->pid, dirfd, linkpath,
                               parent_abs, sizeof(parent_abs), leaf, sizeof(leaf),
                               &parent_overflow, &base_detached)) {
        return;
    }

    if (parent_overflow && !promote_overlay_dir_on_demand(parent_abs)) {
        return;
    }
    if (linkpath[0] == '/') {
        return;
    }

    char target[4096];
    if (!read_tracee_string(notify_fd, req->id, (pid_t)req->pid, target_ptr, target, sizeof(target))) {
        return;
    }
    int new_pfd = open(parent_abs, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (new_pfd < 0) {
        return;
    }
    if (!notif_id_valid(notify_fd, req->id)) {
        close(new_pfd);
        return;
    }
    int rc = symlinkat(target, new_pfd, leaf);
    int err = rc == 0 ? 0 : errno;
    close(new_pfd);
    resp->flags = 0;
    resp->val = 0;
    resp->error = rc == 0 ? 0 : -err;
}

static void handle_rename_like(int notify_fd, const struct seccomp_notif *req,
                               struct seccomp_notif_resp *resp,
                               int olddirfd, uint64_t oldpath_ptr,
                               int newdirfd, uint64_t newpath_ptr, unsigned int flags) {
    char oldpath[4096];
    char newpath[4096];
    if (!read_tracee_string(notify_fd, req->id, (pid_t)req->pid, oldpath_ptr, oldpath, sizeof(oldpath)) ||
        !read_tracee_string(notify_fd, req->id, (pid_t)req->pid, newpath_ptr, newpath, sizeof(newpath))) {
        return;
    }
    if (oldpath[0] == '\0' || newpath[0] == '\0') {
        return;
    }

    char old_parent[4096], old_leaf[4096];
    char new_parent[4096], new_leaf[4096];
    bool old_ovf = false, old_det = false;
    bool new_ovf = false, new_det = false;
    bool old_hit = inspect_tracee_parent(notify_fd, req->id, (pid_t)req->pid, olddirfd, oldpath,
                                         old_parent, sizeof(old_parent), old_leaf, sizeof(old_leaf),
                                         &old_ovf, &old_det);
    bool new_hit = inspect_tracee_parent(notify_fd, req->id, (pid_t)req->pid, newdirfd, newpath,
                                         new_parent, sizeof(new_parent), new_leaf, sizeof(new_leaf),
                                         &new_ovf, &new_det);
    if (!old_hit && !new_hit) {
        return;
    }

    if (old_ovf) {
        promote_overlay_dir_on_demand(old_parent);
    }
    if (new_ovf) {
        promote_overlay_dir_on_demand(new_parent);
    }

    if (oldpath[0] == '/' && newpath[0] == '/') {
        return;
    }

    /* Resolve whichever side wasn't already resolved (if one wasn't overflow/detached) */
    int opfd = -1;
    int npfd = -1;
    if (old_parent[0] != '\0') {
        opfd = open(old_parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    } else {
        const char *orel = nullptr;
        int obase = open_tracee_base_dir(notify_fd, req->id, (pid_t)req->pid, olddirfd, oldpath, &orel);
        char oprel[4096];
        if (obase >= 0 && split_parent_leaf_rel(orel, oprel, sizeof(oprel), old_leaf, sizeof(old_leaf))) {
            opfd = openat(obase, oprel, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        }
        if (obase >= 0) {
            close(obase);
        }
    }
    if (new_parent[0] != '\0') {
        npfd = open(new_parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    } else {
        const char *nrel = nullptr;
        int nbase = open_tracee_base_dir(notify_fd, req->id, (pid_t)req->pid, newdirfd, newpath, &nrel);
        char nprel[4096];
        if (nbase >= 0 && split_parent_leaf_rel(nrel, nprel, sizeof(nprel), new_leaf, sizeof(new_leaf))) {
            npfd = openat(nbase, nprel, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        }
        if (nbase >= 0) {
            close(nbase);
        }
    }
    if (opfd < 0 || npfd < 0 || !notif_id_valid(notify_fd, req->id)) {
        if (opfd >= 0) {
            close(opfd);
        }
        if (npfd >= 0) {
            close(npfd);
        }
        return;
    }

    int rc;
#ifdef SYS_renameat2
    if (flags != 0) {
        rc = (int)syscall(SYS_renameat2, opfd, old_leaf, npfd, new_leaf, flags);
    } else {
        rc = renameat(opfd, old_leaf, npfd, new_leaf);
    }
#else
    (void)flags;
    rc = renameat(opfd, old_leaf, npfd, new_leaf);
#endif
    int err = rc == 0 ? 0 : errno;
    close(opfd);
    close(npfd);
    resp->flags = 0;
    resp->val = 0;
    resp->error = rc == 0 ? 0 : -err;
}

static void handle_open_like(int notify_fd, const struct seccomp_notif *req,
                             struct seccomp_notif_resp *resp,
                             int dirfd, uint64_t path_ptr, uint64_t flags,
                             mode_t mode, bool is_open_syscall) {
    if ((flags & OPEN_WRITE_MASK) == 0) {
        return;
    }
#ifdef O_TMPFILE
    if ((flags & (uint64_t)O_TMPFILE) == (uint64_t)O_TMPFILE) {
        return;
    }
#endif
    char path[4096];
    if (!read_tracee_string(notify_fd, req->id, (pid_t)req->pid, path_ptr, path, sizeof(path))) {
        return;
    }
    if (path[0] == '\0') {
        return;
    }

    /* On-demand parent directory promotion for deep un-populated OverlayFS paths. */
    char parent_abs[4096];
    char leaf[4096];
    bool parent_overflow = false;
    bool base_detached = false;
    bool need_dir_fix = inspect_tracee_parent(notify_fd, req->id, (pid_t)req->pid, dirfd, path,
                                              parent_abs, sizeof(parent_abs), leaf, sizeof(leaf),
                                              &parent_overflow, &base_detached);
    if (need_dir_fix) {
        if (parent_overflow) {
            (void)promote_overlay_dir_on_demand(parent_abs);
        }
        if (is_open_syscall && path[0] != '/') {
            int new_pfd = open(parent_abs, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (new_pfd >= 0 && notif_id_valid(notify_fd, req->id)) {
                bool follow = (flags & (uint64_t)O_NOFOLLOW) == 0;
                if ((flags & (uint64_t)(O_CREAT | O_EXCL)) != (uint64_t)(O_CREAT | O_EXCL)) {
                    maybe_copy_up_path(new_pfd, leaf, follow, nullptr);
                }
                mode_t um = read_tracee_umask((pid_t)req->pid);
                int open_flags = (int)(flags & ~(uint64_t)O_CLOEXEC);
                int newfd = openat(new_pfd, leaf, open_flags | O_CLOEXEC, (mode & 07777) & ~um);
                int err = newfd >= 0 ? 0 : errno;
                close(new_pfd);
                if (newfd < 0) {
                    resp->flags = 0;
                    resp->val = 0;
                    resp->error = -err;
                    return;
                }
                struct seccomp_notif_addfd addfd = {
                    .id = req->id,
                    .flags = 0,
                    .srcfd = (uint32_t)newfd,
                    .newfd = 0,
                    .newfd_flags = (flags & (uint64_t)O_CLOEXEC) != 0 ? (uint32_t)O_CLOEXEC : 0U,
                };
                int tracee_fd = ioctl(notify_fd, SECCOMP_IOCTL_NOTIF_ADDFD, &addfd);
                close(newfd);
                if (tracee_fd >= 0) {
                    resp->flags = 0;
                    resp->val = tracee_fd;
                    resp->error = 0;
                    return;
                }
            } else if (new_pfd >= 0) {
                close(new_pfd);
            }
        }
    }

    if ((flags & (uint64_t)(O_CREAT | O_EXCL)) == (uint64_t)(O_CREAT | O_EXCL)) {
        return;
    }

    const char *rel = nullptr;
    int base_fd = open_tracee_base_dir(notify_fd, req->id, (pid_t)req->pid, dirfd, path, &rel);
    if (base_fd < 0) {
        return;
    }
    bool follow = (flags & (uint64_t)O_NOFOLLOW) == 0;
    maybe_copy_up_path(base_fd, rel, follow, nullptr);
    close(base_fd);
}

static void handle_link_like(int notify_fd, const struct seccomp_notif *req,
                             struct seccomp_notif_resp *resp,
                             int olddirfd, uint64_t oldpath_ptr,
                             int newdirfd, uint64_t newpath_ptr, int flags) {
    uint64_t f = (flags & AT_SYMLINK_FOLLOW) != 0 ? (uint64_t)O_WRONLY : (uint64_t)(O_WRONLY | O_NOFOLLOW);
    handle_open_like(notify_fd, req, resp, olddirfd, oldpath_ptr, f, 0, false);

    char newpath[4096];
    if (!read_tracee_string(notify_fd, req->id, (pid_t)req->pid, newpath_ptr, newpath, sizeof(newpath)) ||
        newpath[0] == '\0') {
        return;
    }
    char new_parent[4096], new_leaf[4096];
    bool new_ovf = false, new_det = false;
    if (!inspect_tracee_parent(notify_fd, req->id, (pid_t)req->pid, newdirfd, newpath,
                               new_parent, sizeof(new_parent), new_leaf, sizeof(new_leaf),
                               &new_ovf, &new_det)) {
        return;
    }
    if (new_ovf) {
        promote_overlay_dir_on_demand(new_parent);
    }
    if (newpath[0] == '/') {
        return;
    }
    char oldpath[4096];
    if (!read_tracee_string(notify_fd, req->id, (pid_t)req->pid, oldpath_ptr, oldpath, sizeof(oldpath)) ||
        oldpath[0] == '\0') {
        return;
    }
    const char *orel = nullptr;
    int obase = open_tracee_base_dir(notify_fd, req->id, (pid_t)req->pid, olddirfd, oldpath, &orel);
    int npfd = open(new_parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (obase < 0 || npfd < 0 || !notif_id_valid(notify_fd, req->id)) {
        if (obase >= 0) {
            close(obase);
        }
        if (npfd >= 0) {
            close(npfd);
        }
        return;
    }
    int rc = linkat(obase, orel, npfd, new_leaf, flags);
    int err = rc == 0 ? 0 : errno;
    close(obase);
    close(npfd);
    resp->flags = 0;
    resp->val = 0;
    resp->error = rc == 0 ? 0 : -err;
}

static void handle_fchown_fd(int notify_fd, const struct seccomp_notif *req,
                             struct seccomp_notif_resp *resp,
                             int target_fd, uid_t uid, gid_t gid) {
    if (target_fd < 0) {
        return;
    }
    char proc_fd[128];
    snprintf(proc_fd, sizeof(proc_fd), "/proc/%d/fd/%d", (int)req->pid, target_fd);
    int pfd = open(proc_fd, O_PATH | O_CLOEXEC);
    if (pfd < 0) {
        return;
    }
    if (!notif_id_valid(notify_fd, req->id)) {
        close(pfd);
        return;
    }
    struct stat st;
    if (fstat(pfd, &st) == 0 && fd_is_virtual_fs(pfd, false)) {
        bool unmapped_owner = (uid != (uid_t)-1 && uid != 0) || (gid != (gid_t)-1 && gid != 0);
        if (st.st_uid == g_overflow_uid && S_ISREG(st.st_mode)) {
            int rfd = open(proc_fd, O_RDONLY | O_CLOEXEC);
            if (rfd >= 0) {
                copy_up_overlay_reg_fd(rfd, &st);
                close(rfd);
            }
        }
        if (unmapped_owner || st.st_uid == g_overflow_uid) {
            if (notif_id_valid(notify_fd, req->id)) {
                resp->flags = 0;
                resp->val = 0;
                resp->error = 0;
            }
        }
    }
    close(pfd);
}

static void handle_chown_path(int notify_fd, const struct seccomp_notif *req,
                              struct seccomp_notif_resp *resp,
                              int dirfd, uint64_t path_ptr, uid_t uid, gid_t gid,
                              bool follow_links, bool allow_empty_path) {
    char path[4096];
    if (!read_tracee_string(notify_fd, req->id, (pid_t)req->pid, path_ptr, path, sizeof(path))) {
        return;
    }
    if (path[0] == '\0') {
        if (allow_empty_path) {
            handle_fchown_fd(notify_fd, req, resp, dirfd, uid, gid);
        }
        return;
    }
    const char *rel = nullptr;
    int base_fd = open_tracee_base_dir(notify_fd, req->id, (pid_t)req->pid, dirfd, path, &rel);
    if (base_fd < 0) {
        return;
    }
    struct stat st;
    int at_flags = follow_links ? 0 : AT_SYMLINK_NOFOLLOW;
    if (fstatat(base_fd, rel, &st, at_flags) == 0) {
        bool unmapped_owner = (uid != (uid_t)-1 && uid != 0) || (gid != (gid_t)-1 && gid != 0);
        if (st.st_uid == g_overflow_uid && S_ISREG(st.st_mode)) {
            maybe_copy_up_path(base_fd, rel, follow_links, nullptr);
        }
        if (unmapped_owner || st.st_uid == g_overflow_uid) {
            int pfd = openat(base_fd, rel, O_PATH | O_CLOEXEC | (follow_links ? 0 : O_NOFOLLOW));
            if (pfd >= 0) {
                if (fd_is_virtual_fs(pfd, false)) {
                    if (notif_id_valid(notify_fd, req->id)) {
                        resp->flags = 0;
                        resp->val = 0;
                        resp->error = 0;
                    }
                }
                close(pfd);
            }
        }
    }
    close(base_fd);
}

static void handle_meta_path(int notify_fd, const struct seccomp_notif *req,
                             struct seccomp_notif_resp *resp,
                             int dirfd, uint64_t path_ptr, bool follow_links) {
    if (path_ptr == 0) {
        if (dirfd >= 0) {
            char proc_fd[128];
            snprintf(proc_fd, sizeof(proc_fd), "/proc/%d/fd/%d", (int)req->pid, dirfd);
            int pfd = open(proc_fd, O_PATH | O_CLOEXEC);
            if (pfd >= 0) {
                struct stat st;
                if (fstat(pfd, &st) == 0 && st.st_uid == g_overflow_uid &&
                    fd_is_virtual_fs(pfd, false)) {
                    if (!S_ISREG(st.st_mode) && notif_id_valid(notify_fd, req->id)) {
                        resp->flags = 0;
                        resp->val = 0;
                        resp->error = 0;
                    }
                }
                close(pfd);
            }
        }
        return;
    }

    char path[4096];
    if (!read_tracee_string(notify_fd, req->id, (pid_t)req->pid, path_ptr, path, sizeof(path))) {
        return;
    }
    if (path[0] == '\0') {
        return;
    }
    const char *rel = nullptr;
    int base_fd = open_tracee_base_dir(notify_fd, req->id, (pid_t)req->pid, dirfd, path, &rel);
    if (base_fd < 0) {
        return;
    }
    bool overflow_nonreg = false;
    maybe_copy_up_path(base_fd, rel, follow_links, &overflow_nonreg);
    if (overflow_nonreg && notif_id_valid(notify_fd, req->id)) {
        resp->flags = 0;
        resp->val = 0;
        resp->error = 0;
    }
    close(base_fd);
}

static void handle_access_like(int notify_fd, const struct seccomp_notif *req,
                               struct seccomp_notif_resp *resp,
                               int dirfd, uint64_t path_ptr, int mode, int at_flags) {
    if ((mode & W_OK) == 0) {
        return;
    }
    char path[4096];
    if (!read_tracee_string(notify_fd, req->id, (pid_t)req->pid, path_ptr, path, sizeof(path))) {
        return;
    }
    if (path[0] == '\0') {
        return;
    }
    const char *rel = nullptr;
    int base_fd = open_tracee_base_dir(notify_fd, req->id, (pid_t)req->pid, dirfd, path, &rel);
    if (base_fd < 0) {
        return;
    }
    bool follow = (at_flags & AT_SYMLINK_NOFOLLOW) == 0;
    struct stat st;
    if (fstatat(base_fd, rel, &st, follow ? 0 : AT_SYMLINK_NOFOLLOW) == 0 &&
        S_ISREG(st.st_mode) && st.st_uid == g_overflow_uid) {
        int src_fd = openat(base_fd, rel, O_RDONLY | O_CLOEXEC | (follow ? 0 : O_NOFOLLOW));
        if (src_fd >= 0) {
            if (fd_is_virtual_fs(src_fd, true) && notif_id_valid(notify_fd, req->id)) {
                resp->flags = 0;
                resp->val = 0;
                resp->error = 0;
            }
            close(src_fd);
        }
    }
    close(base_fd);
}

static void handle_notification(int notify_fd, const struct seccomp_notif *req,
                                struct seccomp_notif_resp *resp) {
    int nr = req->data.nr;
    const __u64 *a = req->data.args;

    switch (nr) {
    case SYS_openat:
        handle_open_like(notify_fd, req, resp, (int)a[0], a[1], a[2], (mode_t)a[3], true);
        break;
#ifdef SYS_access
    case SYS_access:
        handle_access_like(notify_fd, req, resp, AT_FDCWD, a[0], (int)a[1], 0);
        break;
#endif
    case SYS_faccessat:
        handle_access_like(notify_fd, req, resp, (int)a[0], a[1], (int)a[2], 0);
        break;
#ifdef SYS_faccessat2
    case SYS_faccessat2:
        handle_access_like(notify_fd, req, resp, (int)a[0], a[1], (int)a[2], (int)a[3]);
        break;
#endif
#ifdef SYS_open
    case SYS_open:
        handle_open_like(notify_fd, req, resp, AT_FDCWD, a[0], a[1], (mode_t)a[2], true);
        break;
#endif
#ifdef SYS_openat2
    case SYS_openat2: {
        uint64_t how_hdr[2] = {0, 0};
        if (read_tracee_mem(notify_fd, req->id, (pid_t)req->pid, a[2], how_hdr, sizeof(how_hdr))) {
            handle_open_like(notify_fd, req, resp, (int)a[0], a[1], how_hdr[0], (mode_t)how_hdr[1], true);
        }
        break;
    }
#endif
#ifdef SYS_creat
    case SYS_creat:
        handle_open_like(notify_fd, req, resp, AT_FDCWD, a[0],
                         (uint64_t)(O_WRONLY | O_CREAT | O_TRUNC), (mode_t)a[1], true);
        break;
#endif
    case SYS_truncate:
        handle_open_like(notify_fd, req, resp, AT_FDCWD, a[0], (uint64_t)O_WRONLY, 0, false);
        break;
#ifdef SYS_unlink
    case SYS_unlink:
        handle_unlink_like(notify_fd, req, resp, AT_FDCWD, a[0], 0);
        break;
#endif
    case SYS_unlinkat:
        handle_unlink_like(notify_fd, req, resp, (int)a[0], a[1], (int)a[2]);
        break;
#ifdef SYS_rmdir
    case SYS_rmdir:
        handle_unlink_like(notify_fd, req, resp, AT_FDCWD, a[0], AT_REMOVEDIR);
        break;
#endif
#ifdef SYS_mkdir
    case SYS_mkdir:
        handle_mkdir_like(notify_fd, req, resp, AT_FDCWD, a[0], (mode_t)a[1]);
        break;
#endif
    case SYS_mkdirat:
        handle_mkdir_like(notify_fd, req, resp, (int)a[0], a[1], (mode_t)a[2]);
        break;
#ifdef SYS_symlink
    case SYS_symlink:
        handle_symlink_like(notify_fd, req, resp, a[0], AT_FDCWD, a[1]);
        break;
#endif
    case SYS_symlinkat:
        handle_symlink_like(notify_fd, req, resp, a[0], (int)a[1], a[2]);
        break;
#ifdef SYS_rename
    case SYS_rename:
        handle_rename_like(notify_fd, req, resp, AT_FDCWD, a[0], AT_FDCWD, a[1], 0);
        break;
#endif
#ifdef SYS_renameat
    case SYS_renameat:
        handle_rename_like(notify_fd, req, resp, (int)a[0], a[1], (int)a[2], a[3], 0);
        break;
#endif
#ifdef SYS_renameat2
    case SYS_renameat2:
        handle_rename_like(notify_fd, req, resp, (int)a[0], a[1], (int)a[2], a[3], (unsigned int)a[4]);
        break;
#endif
#ifdef SYS_chown
    case SYS_chown:
        handle_chown_path(notify_fd, req, resp, AT_FDCWD, a[0], (uid_t)a[1], (gid_t)a[2], true, false);
        break;
#endif
#ifdef SYS_lchown
    case SYS_lchown:
        handle_chown_path(notify_fd, req, resp, AT_FDCWD, a[0], (uid_t)a[1], (gid_t)a[2], false, false);
        break;
#endif
    case SYS_fchown:
        handle_fchown_fd(notify_fd, req, resp, (int)a[0], (uid_t)a[1], (gid_t)a[2]);
        break;
    case SYS_fchownat: {
        int at_flags = (int)a[4];
        bool follow = (at_flags & AT_SYMLINK_NOFOLLOW) == 0;
        bool empty_ok = (at_flags & AT_EMPTY_PATH) != 0;
        handle_chown_path(notify_fd, req, resp, (int)a[0], a[1], (uid_t)a[2], (gid_t)a[3], follow, empty_ok);
        break;
    }
#ifdef SYS_chmod
    case SYS_chmod:
        handle_meta_path(notify_fd, req, resp, AT_FDCWD, a[0], true);
        break;
#endif
    case SYS_fchmod:
        handle_meta_path(notify_fd, req, resp, (int)a[0], 0, true);
        break;
    case SYS_fchmodat:
        handle_meta_path(notify_fd, req, resp, (int)a[0], a[1], true);
        break;
#ifdef SYS_fchmodat2
    case SYS_fchmodat2:
        handle_meta_path(notify_fd, req, resp, (int)a[0], a[1], ((int)a[3] & AT_SYMLINK_NOFOLLOW) == 0);
        break;
#endif
    case SYS_utimensat:
        handle_meta_path(notify_fd, req, resp, (int)a[0], a[1], ((int)a[3] & AT_SYMLINK_NOFOLLOW) == 0);
        break;
#ifdef SYS_utime
    case SYS_utime:
        handle_meta_path(notify_fd, req, resp, AT_FDCWD, a[0], true);
        break;
#endif
#ifdef SYS_utimes
    case SYS_utimes:
        handle_meta_path(notify_fd, req, resp, AT_FDCWD, a[0], true);
        break;
#endif
#ifdef SYS_futimesat
    case SYS_futimesat:
        handle_meta_path(notify_fd, req, resp, (int)a[0], a[1], true);
        break;
#endif
#ifdef SYS_link
    case SYS_link:
        handle_link_like(notify_fd, req, resp, AT_FDCWD, a[0], AT_FDCWD, a[1], 0);
        break;
#endif
    case SYS_linkat:
        handle_link_like(notify_fd, req, resp, (int)a[0], a[1], (int)a[2], a[3], (int)a[4]);
        break;
    case SYS_setgroups:
        resp->flags = 0;
        resp->val = 0;
        resp->error = 0;
        break;
    case SYS_setuid: {
        uint32_t u = (uint32_t)a[0];
        if (u != 0U && u != UINT32_MAX) {
            VirtCredSlot *vc = find_virt_cred((pid_t)req->pid, true);
            if (vc) {
                vc->ruid = u;
                vc->euid = u;
                vc->suid = u;
                vc->uid_active = true;
            }
            resp->flags = 0;
            resp->val = 0;
            resp->error = 0;
        } else if (u == 0U) {
            VirtCredSlot *vc = find_virt_cred((pid_t)req->pid, false);
            if (vc) {
                vc->ruid = 0U;
                vc->euid = 0U;
                vc->suid = 0U;
                vc->uid_active = false;
            }
        }
        break;
    }
    case SYS_setgid: {
        uint32_t g = (uint32_t)a[0];
        if (g != 0U && g != UINT32_MAX) {
            VirtCredSlot *vc = find_virt_cred((pid_t)req->pid, true);
            if (vc) {
                vc->rgid = g;
                vc->egid = g;
                vc->sgid = g;
                vc->gid_active = true;
            }
            resp->flags = 0;
            resp->val = 0;
            resp->error = 0;
        } else if (g == 0U) {
            VirtCredSlot *vc = find_virt_cred((pid_t)req->pid, false);
            if (vc) {
                vc->rgid = 0U;
                vc->egid = 0U;
                vc->sgid = 0U;
                vc->gid_active = false;
            }
        }
        break;
    }
    case SYS_setreuid: {
        uint32_t ru = (uint32_t)a[0];
        uint32_t eu = (uint32_t)a[1];
        bool unmapped = (ru != 0U && ru != UINT32_MAX) || (eu != 0U && eu != UINT32_MAX);
        VirtCredSlot *vc = find_virt_cred((pid_t)req->pid, unmapped);
        if (vc) {
            if (ru != UINT32_MAX) {
                vc->ruid = ru;
            }
            if (eu != UINT32_MAX) {
                vc->euid = eu;
            }
            vc->uid_active = vc->ruid != 0U || vc->euid != 0U || vc->suid != 0U;
        }
        if (unmapped) {
            resp->flags = 0;
            resp->val = 0;
            resp->error = 0;
        }
        break;
    }
    case SYS_setregid: {
        uint32_t rg = (uint32_t)a[0];
        uint32_t eg = (uint32_t)a[1];
        bool unmapped = (rg != 0U && rg != UINT32_MAX) || (eg != 0U && eg != UINT32_MAX);
        VirtCredSlot *vc = find_virt_cred((pid_t)req->pid, unmapped);
        if (vc) {
            if (rg != UINT32_MAX) {
                vc->rgid = rg;
            }
            if (eg != UINT32_MAX) {
                vc->egid = eg;
            }
            vc->gid_active = vc->rgid != 0U || vc->egid != 0U || vc->sgid != 0U;
        }
        if (unmapped) {
            resp->flags = 0;
            resp->val = 0;
            resp->error = 0;
        }
        break;
    }
    case SYS_setresuid: {
        uint32_t ru = (uint32_t)a[0];
        uint32_t eu = (uint32_t)a[1];
        uint32_t su = (uint32_t)a[2];
        bool unmapped = (ru != 0U && ru != UINT32_MAX) ||
                        (eu != 0U && eu != UINT32_MAX) ||
                        (su != 0U && su != UINT32_MAX);
        VirtCredSlot *vc = find_virt_cred((pid_t)req->pid, unmapped);
        if (vc) {
            if (ru != UINT32_MAX) {
                vc->ruid = ru;
            }
            if (eu != UINT32_MAX) {
                vc->euid = eu;
            }
            if (su != UINT32_MAX) {
                vc->suid = su;
            }
            vc->uid_active = vc->ruid != 0U || vc->euid != 0U || vc->suid != 0U;
        }
        if (unmapped) {
            resp->flags = 0;
            resp->val = 0;
            resp->error = 0;
        }
        break;
    }
    case SYS_setresgid: {
        uint32_t rg = (uint32_t)a[0];
        uint32_t eg = (uint32_t)a[1];
        uint32_t sg = (uint32_t)a[2];
        bool unmapped = (rg != 0U && rg != UINT32_MAX) ||
                        (eg != 0U && eg != UINT32_MAX) ||
                        (sg != 0U && sg != UINT32_MAX);
        VirtCredSlot *vc = find_virt_cred((pid_t)req->pid, unmapped);
        if (vc) {
            if (rg != UINT32_MAX) {
                vc->rgid = rg;
            }
            if (eg != UINT32_MAX) {
                vc->egid = eg;
            }
            if (sg != UINT32_MAX) {
                vc->sgid = sg;
            }
            vc->gid_active = vc->rgid != 0U || vc->egid != 0U || vc->sgid != 0U;
        }
        if (unmapped) {
            resp->flags = 0;
            resp->val = 0;
            resp->error = 0;
        }
        break;
    }
    case SYS_getuid: {
        VirtCredSlot *vc = find_virt_cred((pid_t)req->pid, false);
        if (vc && vc->uid_active) {
            resp->flags = 0;
            resp->val = (int64_t)vc->ruid;
            resp->error = 0;
        }
        break;
    }
    case SYS_geteuid: {
        VirtCredSlot *vc = find_virt_cred((pid_t)req->pid, false);
        if (vc && vc->uid_active) {
            resp->flags = 0;
            resp->val = (int64_t)vc->euid;
            resp->error = 0;
        }
        break;
    }
    case SYS_getgid: {
        VirtCredSlot *vc = find_virt_cred((pid_t)req->pid, false);
        if (vc && vc->gid_active) {
            resp->flags = 0;
            resp->val = (int64_t)vc->rgid;
            resp->error = 0;
        }
        break;
    }
    case SYS_getegid: {
        VirtCredSlot *vc = find_virt_cred((pid_t)req->pid, false);
        if (vc && vc->gid_active) {
            resp->flags = 0;
            resp->val = (int64_t)vc->egid;
            resp->error = 0;
        }
        break;
    }
    case SYS_getresuid: {
        VirtCredSlot *vc = find_virt_cred((pid_t)req->pid, false);
        if (vc && vc->uid_active) {
            if (write_tracee_u32(notify_fd, req->id, (pid_t)req->pid, a[0], vc->ruid) &&
                write_tracee_u32(notify_fd, req->id, (pid_t)req->pid, a[1], vc->euid) &&
                write_tracee_u32(notify_fd, req->id, (pid_t)req->pid, a[2], vc->suid)) {
                resp->flags = 0;
                resp->val = 0;
                resp->error = 0;
            }
        }
        break;
    }
    case SYS_getresgid: {
        VirtCredSlot *vc = find_virt_cred((pid_t)req->pid, false);
        if (vc && vc->gid_active) {
            if (write_tracee_u32(notify_fd, req->id, (pid_t)req->pid, a[0], vc->rgid) &&
                write_tracee_u32(notify_fd, req->id, (pid_t)req->pid, a[1], vc->egid) &&
                write_tracee_u32(notify_fd, req->id, (pid_t)req->pid, a[2], vc->sgid)) {
                resp->flags = 0;
                resp->val = 0;
                resp->error = 0;
            }
        }
        break;
    }
    default:
        break;
    }
}

static int send_fd_over_sock(int sock, int fd_to_send) {
    char dummy = 'F';
    struct iovec iov = {
        .iov_base = &dummy,
        .iov_len = 1,
    };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } u = {0};
    struct msghdr msg = {
        .msg_iov = &iov,
        .msg_iovlen = 1,
        .msg_control = u.buf,
        .msg_controllen = sizeof(u.buf),
    };
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd_to_send, sizeof(int));

    while (sendmsg(sock, &msg, 0) < 0) {
        if (errno == EINTR) {
            continue;
        }
        return -1;
    }
    return 0;
}

static int recv_fd_over_sock(int sock) {
    char dummy = 0;
    struct iovec iov = {
        .iov_base = &dummy,
        .iov_len = 1,
    };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } u = {0};
    struct msghdr msg = {
        .msg_iov = &iov,
        .msg_iovlen = 1,
        .msg_control = u.buf,
        .msg_controllen = sizeof(u.buf),
    };
    ssize_t nr;
    do {
        nr = recvmsg(sock, &msg, MSG_CMSG_CLOEXEC);
    } while (nr < 0 && errno == EINTR);
    if (nr <= 0) {
        return -1;
    }
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS ||
        cmsg->cmsg_len < CMSG_LEN(sizeof(int))) {
        return -1;
    }
    int received = -1;
    memcpy(&received, CMSG_DATA(cmsg), sizeof(int));
    return received;
}

static void run_supervisor_loop(int sock_fd, struct seccomp_notif_sizes sizes) {
    /* Detach stdio so inherited pipes/PTYs never hang waiting for EOF from
     * this background helper. */
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
        dup2(devnull, STDIN_FILENO);
        dup2(devnull, STDOUT_FILENO);
        dup2(devnull, STDERR_FILENO);
        if (devnull > STDERR_FILENO) {
            close(devnull);
        }
    }
    // Close any other inherited pipe/file descriptors except sock_fd.
    long max_fd = sysconf(_SC_OPEN_MAX);
    if (max_fd < 0 || max_fd > 4096) {
        max_fd = 1024;
    }
    for (int fd = 3; fd < (int)max_fd; ++fd) {
        if (fd != sock_fd) {
            close(fd);
        }
    }

    signal(SIGINT, SIG_IGN);
    signal(SIGQUIT, SIG_IGN);
    signal(SIGTSTP, SIG_IGN);
    signal(SIGTTIN, SIG_IGN);
    signal(SIGTTOU, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);

    int notify_fd = recv_fd_over_sock(sock_fd);
    if (notify_fd < 0) {
        close(sock_fd);
        _exit(0);
    }
    g_overflow_uid = read_kernel_overflow_uid();

    // Signal tracee that supervisor is ready to process notifications.
    char ack = 'R';
    while (write(sock_fd, &ack, 1) < 0 && errno == EINTR) {
        // retry
    }
    close(sock_fd);

    size_t req_sz = sizes.seccomp_notif > sizeof(struct seccomp_notif)
                        ? sizes.seccomp_notif
                        : sizeof(struct seccomp_notif);
    size_t resp_sz = sizes.seccomp_notif_resp > sizeof(struct seccomp_notif_resp)
                         ? sizes.seccomp_notif_resp
                         : sizeof(struct seccomp_notif_resp);

    struct seccomp_notif *req = calloc(1, req_sz);
    struct seccomp_notif_resp *resp = calloc(1, resp_sz);
    if (!req || !resp) {
        free(req);
        free(resp);
        close(notify_fd);
        _exit(0);
    }

    struct pollfd pfd = {
        .fd = notify_fd,
        .events = POLLIN,
        .revents = 0,
    };

    while (true) {
        int pr = poll(&pfd, 1, -1);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if ((pfd.revents & POLLIN) != 0) {
            memset(req, 0, req_sz);
            if (ioctl(notify_fd, SECCOMP_IOCTL_NOTIF_RECV, req) != 0) {
                if (errno == EINTR || errno == ENOENT) {
                    continue;
                }
                break;
            }
            memset(resp, 0, resp_sz);
            resp->id = req->id;
            resp->val = 0;
            resp->error = 0;
            resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            handle_notification(notify_fd, req, resp);

            while (ioctl(notify_fd, SECCOMP_IOCTL_NOTIF_SEND, resp) != 0) {
                if (errno == EINTR) {
                    continue;
                }
                // ENOENT means the tracee was killed while we handled the notif.
                break;
            }
        } else if ((pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
            // All processes sharing this seccomp listener have exited.
            break;
        }
    }

    free(req);
    free(resp);
    close(notify_fd);
    _exit(0);
}

static int install_unotify_filter() {
#if defined(__x86_64__)
    static constexpr uint32_t EXPECTED_ARCH = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
    static constexpr uint32_t EXPECTED_ARCH = AUDIT_ARCH_AARCH64;
#else
    return -1;
#endif

    static const int always_notify[] = {
#ifdef SYS_openat2
        SYS_openat2,
#endif
#ifdef SYS_creat
        SYS_creat,
#endif
        SYS_truncate,
#ifdef SYS_unlink
        SYS_unlink,
#endif
        SYS_unlinkat,
#ifdef SYS_rmdir
        SYS_rmdir,
#endif
#ifdef SYS_mkdir
        SYS_mkdir,
#endif
        SYS_mkdirat,
#ifdef SYS_symlink
        SYS_symlink,
#endif
        SYS_symlinkat,
#ifdef SYS_rename
        SYS_rename,
#endif
#ifdef SYS_renameat
        SYS_renameat,
#endif
#ifdef SYS_renameat2
        SYS_renameat2,
#endif
#ifdef SYS_chown
        SYS_chown,
#endif
#ifdef SYS_lchown
        SYS_lchown,
#endif
        SYS_fchown,
        SYS_fchownat,
#ifdef SYS_chmod
        SYS_chmod,
#endif
        SYS_fchmod,
        SYS_fchmodat,
#ifdef SYS_fchmodat2
        SYS_fchmodat2,
#endif
        SYS_utimensat,
#ifdef SYS_utime
        SYS_utime,
#endif
#ifdef SYS_utimes
        SYS_utimes,
#endif
#ifdef SYS_futimesat
        SYS_futimesat,
#endif
#ifdef SYS_link
        SYS_link,
#endif
        SYS_linkat,
        SYS_setgroups,
        SYS_setuid,
        SYS_setreuid,
        SYS_setresuid,
        SYS_setgid,
        SYS_setregid,
        SYS_setresgid,
        SYS_getuid,
        SYS_geteuid,
        SYS_getgid,
        SYS_getegid,
        SYS_getresuid,
        SYS_getresgid,
    };

    static constexpr size_t n_always = sizeof(always_notify) / sizeof(always_notify[0]);
    /* Header:   4 (arch check + load nr)
     * openat:   5
     * open:     5 (if defined)
     * access:   5 (if defined)
     * faccessat: 5
     * faccessat2: 5 (if defined)
     * always:   2 * n_always
     * tail:     1 (ret allow) */
    struct sock_filter filter[4 + 5 * 5 + n_always * 2 + 1];
    size_t idx = 0;

    filter[idx] = (struct sock_filter)BPF_STMT(
        BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, arch));
    ++idx;
    filter[idx] = (struct sock_filter)BPF_JUMP(
        BPF_JMP | BPF_JEQ | BPF_K, EXPECTED_ARCH, 1, 0);
    ++idx;
    filter[idx] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    ++idx;
    filter[idx] = (struct sock_filter)BPF_STMT(
        BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr));
    ++idx;

    /* Fast kernel-side filter for openat(dirfd, path, flags, mode):
     * only notify when write/create/trunc/append flags are set. */
    filter[idx] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_openat, 0, 4);
    ++idx;
    filter[idx] = (struct sock_filter)BPF_STMT(
        BPF_LD | BPF_W | BPF_ABS,
        (uint32_t)(offsetof(struct seccomp_data, args) + 2U * sizeof(uint64_t)));
    ++idx;
    filter[idx] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, OPEN_WRITE_MASK, 0, 1);
    ++idx;
    filter[idx] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);
    ++idx;
    filter[idx] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    ++idx;

#ifdef SYS_open
    // Fast kernel-side filter for open(path, flags, mode).
    filter[idx] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_open, 0, 4);
    ++idx;
    filter[idx] = (struct sock_filter)BPF_STMT(
        BPF_LD | BPF_W | BPF_ABS,
        (uint32_t)(offsetof(struct seccomp_data, args) + 1U * sizeof(uint64_t)));
    ++idx;
    filter[idx] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, OPEN_WRITE_MASK, 0, 1);
    ++idx;
    filter[idx] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);
    ++idx;
    filter[idx] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    ++idx;
#endif

#ifdef SYS_access
    // Fast kernel-side filter for access(path, mode): only notify on W_OK.
    filter[idx] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_access, 0, 4);
    ++idx;
    filter[idx] = (struct sock_filter)BPF_STMT(
        BPF_LD | BPF_W | BPF_ABS,
        (uint32_t)(offsetof(struct seccomp_data, args) + 1U * sizeof(uint64_t)));
    ++idx;
    filter[idx] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (uint32_t)W_OK, 0, 1);
    ++idx;
    filter[idx] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);
    ++idx;
    filter[idx] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    ++idx;
#endif

    // Fast kernel-side filter for faccessat(dirfd, path, mode): only notify on W_OK.
    filter[idx] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_faccessat, 0, 4);
    ++idx;
    filter[idx] = (struct sock_filter)BPF_STMT(
        BPF_LD | BPF_W | BPF_ABS,
        (uint32_t)(offsetof(struct seccomp_data, args) + 2U * sizeof(uint64_t)));
    ++idx;
    filter[idx] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (uint32_t)W_OK, 0, 1);
    ++idx;
    filter[idx] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);
    ++idx;
    filter[idx] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    ++idx;

#ifdef SYS_faccessat2
    // Fast kernel-side filter for faccessat2(dirfd, path, mode, flags): only notify on W_OK.
    filter[idx] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_faccessat2, 0, 4);
    ++idx;
    filter[idx] = (struct sock_filter)BPF_STMT(
        BPF_LD | BPF_W | BPF_ABS,
        (uint32_t)(offsetof(struct seccomp_data, args) + 2U * sizeof(uint64_t)));
    ++idx;
    filter[idx] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (uint32_t)W_OK, 0, 1);
    ++idx;
    filter[idx] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);
    ++idx;
    filter[idx] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    ++idx;
#endif

    for (size_t i = 0; i < n_always; ++i) {
        filter[idx] = (struct sock_filter)BPF_JUMP(
            BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)always_notify[i], 0, 1);
        ++idx;
        filter[idx] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);
        ++idx;
    }

    filter[idx] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    ++idx;

    struct sock_fprog prog = {
        .len = (unsigned short)idx,
        .filter = filter,
    };

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return -1;
    }
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                        SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
}

int unotify_install_supervisor() {
    struct seccomp_notif_sizes sizes = {0};
    if (syscall(SYS_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &sizes) != 0) {
        return -1;
    }

    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
        return -1;
    }

    /* Double-fork so the supervisor is reparented to init, never appears as a
     * child of the traced shell/command, yet shares the exact mount & user
     * namespaces and exits automatically on POLLHUP when all tracees exit. */
    pid_t mid = fork();
    if (mid < 0) {
        close(sv[0]);
        close(sv[1]);
        return -1;
    }
    if (mid == 0) {
        close(sv[0]);
        pid_t sup = fork();
        if (sup < 0) {
            close(sv[1]);
            _exit(1);
        }
        if (sup == 0) {
            run_supervisor_loop(sv[1], sizes);
        }
        close(sv[1]);
        _exit(0);
    }

    close(sv[1]);
    while (waitpid(mid, nullptr, 0) < 0 && errno == EINTR) {
        // retry
    }

    int notify_fd = install_unotify_filter();
    if (notify_fd < 0) {
        close(sv[0]);
        return -1;
    }

    if (send_fd_over_sock(sv[0], notify_fd) != 0) {
        close(notify_fd);
        close(sv[0]);
        return -1;
    }
    close(notify_fd);

    // Wait until the supervisor has received notify_fd and entered its loop.
    char ack = 0;
    ssize_t nr;
    do {
        nr = read(sv[0], &ack, 1);
    } while (nr < 0 && errno == EINTR);
    close(sv[0]);
    return nr == 1 && ack == 'R' ? 0 : -1;
}