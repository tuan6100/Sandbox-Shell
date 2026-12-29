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

static constexpr uint32_t OPEN_WRITE_MASK = O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND;

static uid_t g_overflow_uid = 65534;
static unsigned long g_copyup_seq = 0;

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
    for (;;) {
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
        (void)fsetxattr(dst_fd, "user.sandbox.append_only", "1", 1, 0);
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

static void handle_open_like(int notify_fd, const struct seccomp_notif *req,
                             int dirfd, uint64_t path_ptr, uint64_t flags) {
    if ((flags & OPEN_WRITE_MASK) == 0) {
        return;
    }
    if ((flags & (uint64_t)(O_CREAT | O_EXCL)) == (uint64_t)(O_CREAT | O_EXCL)) {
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
    const char *rel = nullptr;
    int base_fd = open_tracee_base_dir(notify_fd, req->id, (pid_t)req->pid, dirfd, path, &rel);
    if (base_fd < 0) {
        return;
    }
    bool follow = (flags & (uint64_t)O_NOFOLLOW) == 0;
    maybe_copy_up_path(base_fd, rel, follow, nullptr);
    close(base_fd);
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
        handle_open_like(notify_fd, req, (int)a[0], a[1], a[2]);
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
        handle_open_like(notify_fd, req, AT_FDCWD, a[0], a[1]);
        break;
#endif
#ifdef SYS_openat2
    case SYS_openat2: {
        uint64_t how_flags = 0;
        if (read_tracee_mem(notify_fd, req->id, (pid_t)req->pid, a[2], &how_flags, sizeof(how_flags))) {
            handle_open_like(notify_fd, req, (int)a[0], a[1], how_flags);
        }
        break;
    }
#endif
#ifdef SYS_creat
    case SYS_creat:
        handle_open_like(notify_fd, req, AT_FDCWD, a[0], (uint64_t)(O_WRONLY | O_CREAT | O_TRUNC));
        break;
#endif
    case SYS_truncate:
        handle_open_like(notify_fd, req, AT_FDCWD, a[0], (uint64_t)O_WRONLY);
        break;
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
        handle_open_like(notify_fd, req, AT_FDCWD, a[0], O_WRONLY | O_NOFOLLOW);
        break;
#endif
    case SYS_linkat: {
        uint64_t f = ((int)a[4] & AT_SYMLINK_FOLLOW) != 0 ? (uint64_t)O_WRONLY : (uint64_t)(O_WRONLY | O_NOFOLLOW);
        handle_open_like(notify_fd, req, (int)a[0], a[1], f);
        break;
    }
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