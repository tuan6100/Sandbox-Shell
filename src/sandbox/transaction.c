#define _GNU_SOURCE

#include "transaction.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <ftw.h>
#include <linux/fs.h>
#include <regex.h>

#ifndef FICLONE
#define FICLONE _IOW(0x94, 9, int)
#endif
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

static int snapshot_copy_tree_fd(int src_dirfd, int prev_dirfd, int dst_dirfd, bool skip_root_infra);

static bool path_is_equal_or_under(const char *path, const char *root) {
    if (!path || !root || root[0] == '\0') {
        return false;
    }
    if (strcmp(root, "/") == 0) {
        return path[0] == '/';
    }
    size_t rlen = strlen(root);
    return strncmp(path, root, rlen) == 0 && (path[rlen] == '\0' || path[rlen] == '/');
}

typedef struct {
    const char *sandbox_root;
    size_t max_bytes;
    size_t copied_bytes;
    bool used_reflink;
    SandboxError err;
} SnapshotCopyCtx;

static int clone_or_copy_reg_fd(int src_fd, int dst_fd, size_t file_size, SnapshotCopyCtx *ctx) {
    if (file_size == 0) {
        return 0;
    }
    if (ioctl(dst_fd, FICLONE, src_fd) == 0) {
        ctx->used_reflink = true;
        return 0;
    }
    if (ctx->max_bytes > 0 &&
        (file_size > ctx->max_bytes || ctx->copied_bytes > ctx->max_bytes - file_size)) {
        ctx->err = SANDBOX_ERROR_SNAPSHOT_LIMIT;
        return -1;
    }

    bool cfr_supported = true;
    size_t remaining = file_size;
    while (remaining > 0 && cfr_supported) {
        ssize_t n = copy_file_range(src_fd, nullptr, dst_fd, nullptr, remaining, 0);
        if (n > 0) {
            remaining -= (size_t)n;
            ctx->copied_bytes += (size_t)n;
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            cfr_supported = false;
        }
    }

    if (!cfr_supported && remaining > 0) {
        char buf[65536];
        while (true) {
            ssize_t r = read(src_fd, buf, sizeof(buf));
            if (r < 0) {
                if (errno == EINTR) {
                    continue;
                }
                ctx->err = SANDBOX_ERROR_COPY;
                return -1;
            }
            if (r == 0) {
                break;
            }
            if (ctx->max_bytes > 0 &&
                ((size_t)r > ctx->max_bytes || ctx->copied_bytes > ctx->max_bytes - (size_t)r)) {
                ctx->err = SANDBOX_ERROR_SNAPSHOT_LIMIT;
                return -1;
            }
            size_t off = 0;
            while (off < (size_t)r) {
                ssize_t w = write(dst_fd, buf + off, (size_t)r - off);
                if (w < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    ctx->err = SANDBOX_ERROR_COPY;
                    return -1;
                }
                off += (size_t)w;
            }
            ctx->copied_bytes += (size_t)r;
        }
    }
    return 0;
}

static int lower_snap_copy_tree_fd(int src_dfd, int dst_dfd, const char *cur_host_path,
                                   SnapshotCopyCtx *ctx, int depth) {
    if (depth > 64) {
        return 0;
    }
    int dup_fd = dup(src_dfd);
    if (dup_fd < 0) {
        return 0;
    }
    DIR *dp = fdopendir(dup_fd);
    if (!dp) {
        close(dup_fd);
        return 0;
    }

    int rc = 0;
    struct dirent *ent;
    while (rc == 0 && (ent = readdir(dp)) != nullptr) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }

        char child_host[4096];
        int cn = snprintf(child_host, sizeof(child_host), "%s/%s", cur_host_path, ent->d_name);
        if (cn <= 0 || (size_t)cn >= sizeof(child_host)) {
            continue;
        }
        // Never recursively snapshot sandbox_root itself
        if (path_is_equal_or_under(child_host, ctx->sandbox_root)) {
            continue;
        }

        struct stat st;
        if (fstatat(src_dfd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            continue;
        }

        if (S_ISDIR(st.st_mode)) {
            if (mkdirat(dst_dfd, ent->d_name, 0700) != 0 && errno != EEXIST) {
                ctx->err = SANDBOX_ERROR_COPY;
                rc = -1;
                break;
            }
            int child_sfd = openat(src_dfd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (child_sfd < 0) {
                // Skip unreadable subdirectories (e.g. root-only dir inside workspace)
                continue;
            }
            int child_dfd = openat(dst_dfd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (child_dfd < 0) {
                close(child_sfd);
                ctx->err = SANDBOX_ERROR_COPY;
                rc = -1;
                break;
            }
            rc = lower_snap_copy_tree_fd(child_sfd, child_dfd, child_host, ctx, depth + 1);
            mode_t dmode = (st.st_mode & 07777) | 0500;
            fchmod(child_dfd, dmode);
            struct timespec dts[2] = {st.st_atim, st.st_mtim};
            futimens(child_dfd, dts);
            close(child_dfd);
            close(child_sfd);
        } else if (S_ISLNK(st.st_mode)) {
            char target[4096];
            ssize_t rl = readlinkat(src_dfd, ent->d_name, target, sizeof(target) - 1);
            if (rl > 0) {
                target[rl] = '\0';
                unlinkat(dst_dfd, ent->d_name, 0);
                if (symlinkat(target, dst_dfd, ent->d_name) == 0) {
                    struct timespec lts[2] = {st.st_atim, st.st_mtim};
                    utimensat(dst_dfd, ent->d_name, lts, AT_SYMLINK_NOFOLLOW);
                }
            }
        } else if (S_ISREG(st.st_mode)) {
            int sfd = openat(src_dfd, ent->d_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (sfd < 0) {
                continue;
            }
            mode_t fmode = (st.st_mode & 07777) | 0400;
            int dfd = openat(dst_dfd, ent->d_name, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                             fmode | 0200);
            if (dfd < 0) {
                close(sfd);
                ctx->err = SANDBOX_ERROR_COPY;
                rc = -1;
                break;
            }
            size_t fsz = st.st_size > 0 ? (size_t)st.st_size : 0;
            if (clone_or_copy_reg_fd(sfd, dfd, fsz, ctx) != 0) {
                close(dfd);
                close(sfd);
                unlinkat(dst_dfd, ent->d_name, 0);
                rc = -1;
                break;
            }
            fchmod(dfd, fmode);
            struct timespec fts[2] = {st.st_atim, st.st_mtim};
            futimens(dfd, fts);
            close(dfd);
            close(sfd);
        }
    }

    closedir(dp);
    return rc;
}

static SandboxError capture_single_snapshot_into(const char *sandbox_root,
                                                 const char *canonical_dir,
                                                 const char *dest_base_root,
                                                 SnapshotCopyCtx *ctx) {
    struct stat st;
    if (lstat(canonical_dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return SANDBOX_ERROR_INVALID_PATH;
    }

    char dst_dir[8192];
    int dn = snprintf(dst_dir, sizeof(dst_dir), "%s%s", dest_base_root, canonical_dir);
    if (dn <= 0 || (size_t)dn >= sizeof(dst_dir)) {
        return SANDBOX_ERROR_INVALID_PATH;
    }
    if (sb_mkdir_p_local(dst_dir) != 0) {
        return SANDBOX_ERROR_COPY;
    }

    int src_dfd = open(canonical_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (src_dfd < 0) {
        return SANDBOX_ERROR_INVALID_PATH;
    }
    int dst_dfd = open(dst_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dst_dfd < 0) {
        close(src_dfd);
        return SANDBOX_ERROR_COPY;
    }

    ctx->sandbox_root = sandbox_root;
    ctx->err = SANDBOX_SUCCESS;
    int rc = lower_snap_copy_tree_fd(src_dfd, dst_dfd, canonical_dir, ctx, 0);
    if (rc == 0) {
        mode_t rmode = (st.st_mode & 07777) | 0500;
        fchmod(dst_dfd, rmode);
        struct timespec rts[2] = {st.st_atim, st.st_mtim};
        futimens(dst_dfd, rts);
    }
    close(dst_dfd);
    close(src_dfd);

    if (rc != 0) {
        sb_rm_rf_safe(dst_dir);
        return ctx->err != SANDBOX_SUCCESS ? ctx->err : SANDBOX_ERROR_COPY;
    }
    return SANDBOX_SUCCESS;
}

static TransactionIsolation *tx_isolation_ensure(Sandbox *sandbox) {
    if (!sandbox) {
        return nullptr;
    }
    if (!sandbox->tx_isolation) {
        sandbox->tx_isolation = calloc(1, sizeof(TransactionIsolation));
        if (sandbox->tx_isolation) {
            sandbox->tx_isolation->level = SB_ISOLATION_READ_COMMITTED;
        }
    }
    return sandbox->tx_isolation;
}

SbIsolationLevel Sandbox_get_isolation_level(const Sandbox *sandbox) {
    if (!sandbox || !sandbox->tx_isolation) {
        return SB_ISOLATION_READ_COMMITTED;
    }
    return sandbox->tx_isolation->level;
}

void Sandbox_set_isolation_level(Sandbox *sandbox, SbIsolationLevel level) {
    TransactionIsolation *iso = tx_isolation_ensure(sandbox);
    if (iso) {
        iso->level = level;
    }
}

SandboxError Sandbox_create_snapshot(Sandbox *sandbox, const char *dir_path, size_t max_bytes) {
    if (!sandbox || !dir_path || !dir_path[0]) {
        return SANDBOX_ERROR_INVALID_PATH;
    }
    TransactionIsolation *iso = tx_isolation_ensure(sandbox);
    if (!iso || iso->snapshot_root_count >= SB_MAX_SNAPSHOT_ROOTS) {
        return SANDBOX_ERROR_INVALID_PATH;
    }

    char norm[4096];
    if (realpath(dir_path, norm) == nullptr) {
        return SANDBOX_ERROR_INVALID_PATH;
    }
    // Refuse snapshotting "/" or any path inside sandbox_root
    if (strcmp(norm, "/") == 0 || path_is_equal_or_under(norm, sandbox->sandbox_root)) {
        return SANDBOX_ERROR_INVALID_PATH;
    }
    struct stat st;
    if (lstat(norm, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return SANDBOX_ERROR_INVALID_PATH;
    }

    // Idempotent if already covered by an existing snapshot root
    for (int i = 0; i < iso->snapshot_root_count; ++i) {
        if (path_is_equal_or_under(norm, iso->snapshot_roots[i])) {
            if (iso->level == SB_ISOLATION_READ_COMMITTED) {
                iso->level = SB_ISOLATION_REPEATABLE_READ;
            }
            return SANDBOX_SUCCESS;
        }
    }

    char lower_snap_root[4096 + 32];
    snprintf(lower_snap_root, sizeof(lower_snap_root), "%s/lower_snap", sandbox->sandbox_root);

    SnapshotCopyCtx ctx = {
        .sandbox_root = sandbox->sandbox_root,
        .max_bytes = max_bytes,
        .copied_bytes = 0,
        .used_reflink = false,
        .err = SANDBOX_SUCCESS,
    };
    SandboxError err = capture_single_snapshot_into(sandbox->sandbox_root, norm, lower_snap_root, &ctx);
    if (err != SANDBOX_SUCCESS) {
        return err;
    }

    char *dup = strdup(norm);
    if (!dup) {
        return SANDBOX_ERROR_COPY;
    }
    iso->snapshot_roots[iso->snapshot_root_count++] = dup;
    if (iso->level == SB_ISOLATION_READ_COMMITTED) {
        iso->level = SB_ISOLATION_REPEATABLE_READ;
    }
    if (ctx.used_reflink) {
        iso->snapshot_used_reflink = 1;
    }
    sb_refresh_baseline(sandbox);
    iso->snapshot_epoch_sec = sandbox->baseline_sec;
    return SANDBOX_SUCCESS;
}

bool Sandbox_path_in_snapshot(const Sandbox *sandbox, const char *real_path,
                              char *base_out, size_t base_out_sz) {
    if (!sandbox || !sandbox->tx_isolation || !real_path || real_path[0] != '/' ||
        sandbox->tx_isolation->snapshot_root_count <= 0) {
        return false;
    }
    const TransactionIsolation *iso = sandbox->tx_isolation;
    for (int i = 0; i < iso->snapshot_root_count; ++i) {
        if (path_is_equal_or_under(real_path, iso->snapshot_roots[i])) {
            if (base_out && base_out_sz > 0) {
                int n = snprintf(base_out, base_out_sz, "%s/lower_snap%s",
                                 sandbox->sandbox_root, real_path);
                if (n <= 0 || (size_t)n >= base_out_sz) {
                    base_out[0] = '\0';
                    return false;
                }
            }
            return true;
        }
    }
    return false;
}

int Sandbox_refresh_snapshots(Sandbox *sandbox, size_t max_bytes) {
    if (!sandbox) {
        return -1;
    }
    TransactionIsolation *iso = sandbox->tx_isolation;
    if (!iso || iso->snapshot_root_count <= 0) {
        return 0;
    }

    static int s_refresh_seq = 0;
    char stage_root[4096 + 64];
    snprintf(stage_root, sizeof(stage_root), "%s/.work/refresh_snap_%d_%d",
             sandbox->sandbox_root, (int)getpid(), ++s_refresh_seq);
    if (sb_mkdir_p_local(stage_root) != 0) {
        return -1;
    }

    SnapshotCopyCtx ctx = {
        .sandbox_root = sandbox->sandbox_root,
        .max_bytes = max_bytes,
        .copied_bytes = 0,
        .used_reflink = false,
        .err = SANDBOX_SUCCESS,
    };

    for (int i = 0; i < iso->snapshot_root_count; ++i) {
        SandboxError err = capture_single_snapshot_into(sandbox->sandbox_root,
                                                        iso->snapshot_roots[i],
                                                        stage_root, &ctx);
        if (err != SANDBOX_SUCCESS) {
            sb_rm_rf_safe(stage_root);
            return -1;
        }
    }

    char lower_snap[4096 + 32];
    char old_snap[4096 + 64];
    snprintf(lower_snap, sizeof(lower_snap), "%s/lower_snap", sandbox->sandbox_root);
    snprintf(old_snap, sizeof(old_snap), "%s/.work/old_snap_%d_%d",
             sandbox->sandbox_root, (int)getpid(), s_refresh_seq);

    bool had_old = false;
    struct stat st;
    if (lstat(lower_snap, &st) == 0) {
        if (rename(lower_snap, old_snap) != 0) {
            sb_rm_rf_safe(stage_root);
            return -1;
        }
        had_old = true;
    }

    if (rename(stage_root, lower_snap) != 0) {
        if (had_old) {
            rename(old_snap, lower_snap);
        }
        sb_rm_rf_safe(stage_root);
        return -1;
    }

    if (had_old) {
        sb_rm_rf_safe(old_snap);
    }

    iso->snapshot_used_reflink = ctx.used_reflink ? 1 : 0;
    sb_refresh_baseline(sandbox);
    iso->snapshot_epoch_sec = sandbox->baseline_sec;
    return 0;
}

void Sandbox_clear_snapshots(Sandbox *sandbox) {
    if (!sandbox) {
        return;
    }
    char lower_snap[4096 + 32];
    snprintf(lower_snap, sizeof(lower_snap), "%s/lower_snap", sandbox->sandbox_root);
    sb_rm_rf_safe(lower_snap);

    if (sandbox->tx_isolation) {
        TransactionIsolation *iso = sandbox->tx_isolation;
        for (int i = 0; i < iso->snapshot_root_count; ++i) {
            free(iso->snapshot_roots[i]);
            iso->snapshot_roots[i] = nullptr;
        }
        free(iso);
        sandbox->tx_isolation = nullptr;
    }
}

static void resolve_and_unlink_lock_if_idle(int lock_fd, const char *expected_prefix) {
    if (lock_fd < 0 || !expected_prefix || expected_prefix[0] == '\0') {
        return;
    }
    // Only unlink while holding LOCK_EX exclusively so zero other active
    // sessions (LOCK_SH or LOCK_EX) can still reference this inode.
    if (flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        return;
    }

    struct stat st_fd;
    if (fstat(lock_fd, &st_fd) != 0 || !S_ISREG(st_fd.st_mode)) {
        return;
    }

    size_t prefix_len = strlen(expected_prefix);
    char proc_fd[64];
    char resolved[4096];
    snprintf(proc_fd, sizeof(proc_fd), "/proc/self/fd/%d", lock_fd);
    ssize_t n = readlink(proc_fd, resolved, sizeof(resolved) - 1);
    if (n > 0) {
        resolved[n] = '\0';
        const char *base = strrchr(resolved, '/');
        base = base ? base + 1 : resolved;
        struct stat st_path;
        if (strncmp(base, expected_prefix, prefix_len) == 0 &&
            lstat(resolved, &st_path) == 0 &&
            st_fd.st_dev == st_path.st_dev && st_fd.st_ino == st_path.st_ino) {
            unlink(resolved);
            return;
        }
    }

    // Fallback when /proc is unavailable: match inode in standard lock directories
    static const char *const parents[] = {"/var/tmp", "/tmp"};
    for (size_t i = 0; i < sizeof(parents) / sizeof(parents[0]); ++i) {
        char cand[4200];
        snprintf(cand, sizeof(cand), "%s/%s%u.lock",
                 parents[i], expected_prefix, (unsigned)getuid());
        struct stat st_path;
        if (lstat(cand, &st_path) == 0 &&
            st_fd.st_dev == st_path.st_dev && st_fd.st_ino == st_path.st_ino) {
            unlink(cand);
            return;
        }
    }
}

int Sandbox_acquire_session_lock(const Sandbox *sandbox, bool exclusive, pid_t *holder_pid_out) {
    if (holder_pid_out) {
        *holder_pid_out = 0;
    }
    if (!sandbox || sandbox->sandbox_root[0] == '\0') {
        errno = EINVAL;
        return -1;
    }

    char parent[4096];
    snprintf(parent, sizeof(parent), "%s", sandbox->sandbox_root);
    char *sl = strrchr(parent, '/');
    if (sl && sl > parent) {
        *sl = '\0';
    } else {
        snprintf(parent, sizeof(parent), "/tmp");
    }

    char lock_path[4096 + 64];
    int ln = snprintf(lock_path, sizeof(lock_path), "%s/sandboxshell_session_%u.lock",
                      parent, (unsigned)getuid());
    if (ln <= 0 || (size_t)ln >= sizeof(lock_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }

    int op = (exclusive ? LOCK_EX : LOCK_SH) | LOCK_NB;
    int fd = -1;
    for (int attempt = 0; attempt < 16; ++attempt) {
        fd = open(lock_path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) {
            return -1;
        }

        struct stat st_fd;
        if (fstat(fd, &st_fd) != 0 || !S_ISREG(st_fd.st_mode) || st_fd.st_uid != getuid()) {
            close(fd);
            errno = EACCES;
            return -1;
        }

        if (flock(fd, op) != 0) {
            int saved_err = errno;
            if (holder_pid_out) {
                char pbuf[32] = {0};
                ssize_t r = pread(fd, pbuf, sizeof(pbuf) - 1, 0);
                if (r > 0) {
                    long pid_val = strtol(pbuf, nullptr, 10);
                    if (pid_val > 0) {
                        *holder_pid_out = (pid_t)pid_val;
                    }
                }
            }
            close(fd);
            errno = (saved_err == EWOULDBLOCK || saved_err == EAGAIN) ? EBUSY : saved_err;
            return -1;
        }

        // Verify the locked inode is still linked at lock_path (guards against
        // unlink-on-release races when another session exits concurrently).
        struct stat st_path;
        if (lstat(lock_path, &st_path) == 0 &&
            st_fd.st_dev == st_path.st_dev && st_fd.st_ino == st_path.st_ino) {
            break;
        }

        close(fd);
        fd = -1;
    }

    if (fd < 0) {
        errno = EBUSY;
        return -1;
    }

    if (exclusive) {
        if (ftruncate(fd, 0) == 0) {
            char pbuf[32];
            int pn = snprintf(pbuf, sizeof(pbuf), "%d\n", (int)getpid());
            if (pn > 0) {
                pwrite(fd, pbuf, (size_t)pn, 0);
            }
        }
    }
    return fd;
}

void Sandbox_release_session_lock(int lock_fd) {
    if (lock_fd < 0) {
        return;
    }
    resolve_and_unlink_lock_if_idle(lock_fd, "sandboxshell_session_");
    flock(lock_fd, LOCK_UN);
    close(lock_fd);
}


static bool mtime_is_after_baseline(const struct timespec *mt, const Sandbox *sandbox) {
    if (!mt || !sandbox || sandbox->baseline_sec <= 0) {
        return false;
    }
    if ((int64_t)mt->tv_sec != sandbox->baseline_sec) {
        return (int64_t)mt->tv_sec > sandbox->baseline_sec;
    }
    return (int64_t)mt->tv_nsec > sandbox->baseline_nsec;
}

static bool timespec_is_newer(const struct timespec *a, const struct timespec *b) {
    if (a->tv_sec != b->tv_sec) {
        return a->tv_sec > b->tv_sec;
    }
    return a->tv_nsec > b->tv_nsec;
}

static int run_argv(char *const argv[]) {
    if (!argv || !argv[0]) {
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        execvp(argv[0], argv);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

static struct {
    const Sandbox *sandbox;
    const char *sandbox_root;
    size_t root_len;
    size_t overlay_prefix_len;
    PendingList *collect_list;
} s_walk;

static void pending_push_ex(PendingList *pl, SbPendingKind kind, const char *real_path,
                            const char *src_path, const char *whiteout_path,
                            int is_symlink, int is_delete_conflict) {
    if (pl->count >= pl->capacity) {
        int nc = pl->capacity ? pl->capacity * 2 : 32;
        PendingEntry *tmp = realloc(pl->items, (size_t)nc * sizeof(PendingEntry));
        if (!tmp) {
            return;
        }
        pl->items = tmp;
        pl->capacity = nc;
    }
    PendingEntry *e = &pl->items[pl->count++];
    memset(e, 0, sizeof(*e));
    e->kind = kind;
    e->conflict_resolution = SB_CONFLICT_REPLACE;
    e->is_symlink = is_symlink;
    e->is_delete_conflict = is_delete_conflict;
    snprintf(e->real_path, sizeof(e->real_path), "%s", real_path);
    if (src_path) {
        snprintf(e->src_path, sizeof(e->src_path), "%s", src_path);
    } else {
        e->src_path[0] = '\0';
    }
    if (whiteout_path) {
        snprintf(e->whiteout_path, sizeof(e->whiteout_path), "%s", whiteout_path);
    } else {
        e->whiteout_path[0] = '\0';
    }
    if (s_walk.sandbox &&
        Sandbox_path_in_snapshot(s_walk.sandbox, real_path, e->base_path, sizeof(e->base_path))) {
        e->has_base = 1;
    } else {
        e->base_path[0] = '\0';
        e->has_base = 0;
    }

    int64_t old_sz = 0;
    int64_t new_sz = 0;
    struct stat st;
    if (lstat(real_path, &st) == 0) {
        e->host_existed = 1;
        e->host_mtime_sec = st.st_mtim.tv_sec;
        e->host_mtime_nsec = st.st_mtim.tv_nsec;
        if (S_ISREG(st.st_mode) || S_ISLNK(st.st_mode)) {
            old_sz = st.st_size;
        }
        if (S_ISREG(st.st_mode)) {
            e->host_crc = Sandbox_calc_crc(real_path);
        }
    } else if (errno == EACCES) {
        /* Path resides inside a root-only directory (e.g. /var/cache/ldconfig
         * mode 0700); mark as inaccessible so root-assisted commit does not
         * misclassify it as a concurrent host creation. */
        e->host_existed = -1;
    }
    if (kind != SB_PENDING_DELETE && !is_delete_conflict && src_path && src_path[0]) {
        if ((is_symlink ? lstat(src_path, &st) : stat(src_path, &st)) == 0 && (S_ISREG(st.st_mode) || S_ISLNK(st.st_mode))) {
            new_sz = st.st_size;
        }
    }
    e->old_size = old_sz;
    e->new_size = new_sz;
    e->size_delta = new_sz - old_sz;
}

static void pending_push(PendingList *pl, SbPendingKind kind, const char *real_path, const char *src_path, int is_symlink) {
    pending_push_ex(pl, kind, real_path, src_path, nullptr, is_symlink, 0);
}

static bool symlinks_equal(const char *path_a, const char *path_b) {
    char a[4096], b[4096];
    ssize_t na = readlink(path_a, a, sizeof(a) - 1);
    ssize_t nb = readlink(path_b, b, sizeof(b) - 1);
    return na > 0 && na == nb && memcmp(a, b, (size_t)na) == 0;
}

static bool host_diverged_from_snapshot_base(const char *real_path, const char *base_path,
                                             const struct stat *real_st, const struct stat *base_st,
                                             const Sandbox *sandbox) {
    if ((real_st->st_mode & S_IFMT) != (base_st->st_mode & S_IFMT)) {
        return true;
    }
    if (S_ISREG(real_st->st_mode)) {
        return Sandbox_calc_crc(real_path) != Sandbox_calc_crc(base_path);
    }
    if (S_ISLNK(real_st->st_mode)) {
        return !symlinks_equal(real_path, base_path);
    }
    return mtime_is_after_baseline(&real_st->st_mtim, sandbox);
}

static int overlay_walk_cb(const char *fpath, const struct stat *sb,
                           int typeflag, [[maybe_unused]] struct FTW *ftwbuf) {
    const char *real_path = fpath + s_walk.overlay_prefix_len;
    if (!real_path || real_path[0] != '/' || sb_is_protected_shadow_path(real_path)) {
        return 0;
    }
    if (typeflag != FTW_F && typeflag != FTW_SL) {
        return 0;
    }

    const char *basename_str = strrchr(fpath, '/');
    basename_str = basename_str ? basename_str + 1 : fpath;

    // Opaque directory marker
    if (strcmp(basename_str, ".wh..wh..opq") == 0) {
        return 0;
    }

    // Name-based whiteout: .wh.<filename> -> delete real entry
    if (strncmp(basename_str, ".wh.", 4) == 0) {
        char real_target[4096];
        const char *dir_end = strrchr(real_path, '/');
        if (!dir_end) {
            return 0;
        }
        size_t dir_len = (size_t)(dir_end - real_path) + 1;
        snprintf(real_target, sizeof(real_target), "%.*s%s", (int)dir_len, real_path, basename_str + 4);

        struct stat del_st;
        int lrc = lstat(real_target, &del_st);
        if (lrc != 0 && errno != EACCES) {
            return 0;
        }
        int del_conflict = 0;
        char base_path[4096];
        if (lrc == 0 && s_walk.sandbox &&
            Sandbox_path_in_snapshot(s_walk.sandbox, real_target, base_path, sizeof(base_path))) {
            struct stat base_st;
            if (lstat(base_path, &base_st) == 0) {
                del_conflict = host_diverged_from_snapshot_base(real_target, base_path, &del_st, &base_st,
                                                                s_walk.sandbox) ? 1 : 0;
            } else {
                del_conflict = 1; // Host created this entry after T0
            }
        } else if (lrc == 0 && mtime_is_after_baseline(&del_st.st_mtim, s_walk.sandbox)) {
            del_conflict = 1;
        }
        SbPendingKind del_kind = del_conflict ? SB_PENDING_CONFLICT : SB_PENDING_DELETE;
        pending_push_ex(s_walk.collect_list, del_kind, real_target, nullptr, fpath, 0, del_conflict);
        return 0;
    }

    // Device whiteout: char device (0, 0) -> delete real entry
    if (typeflag == FTW_F && S_ISCHR(sb->st_mode) && sb->st_rdev == 0) {
        struct stat del_st;
        int lrc = lstat(real_path, &del_st);
        if (lrc != 0 && errno != EACCES) {
            return 0;
        }
        int del_conflict = 0;
        char base_path[4096];
        if (lrc == 0 && s_walk.sandbox &&
            Sandbox_path_in_snapshot(s_walk.sandbox, real_path, base_path, sizeof(base_path))) {
            struct stat base_st;
            if (lstat(base_path, &base_st) == 0) {
                del_conflict = host_diverged_from_snapshot_base(real_path, base_path, &del_st, &base_st,
                                                                s_walk.sandbox) ? 1 : 0;
            } else {
                del_conflict = 1;
            }
        } else if (lrc == 0 && mtime_is_after_baseline(&del_st.st_mtim, s_walk.sandbox)) {
            del_conflict = 1;
        }
        SbPendingKind del_kind = del_conflict ? SB_PENDING_CONFLICT : SB_PENDING_DELETE;
        pending_push_ex(s_walk.collect_list, del_kind, real_path, nullptr, fpath, 0, del_conflict);
        return 0;
    }

    // Skip runtime sockets, FIFOs, and non-regular device nodes
    if (typeflag == FTW_F && !S_ISREG(sb->st_mode)) {
        return 0;
    }

    struct stat real_st;
    bool host_exists = (typeflag == FTW_SL ? lstat(real_path, &real_st) : stat(real_path, &real_st)) == 0;

    char base_path[4096];
    if (s_walk.sandbox &&
        Sandbox_path_in_snapshot(s_walk.sandbox, real_path, base_path, sizeof(base_path))) {
        struct stat base_st;
        bool base_exists = lstat(base_path, &base_st) == 0;

        if (base_exists) {
            // Check whether sandbox actually altered content relative to BASE
            bool sb_same_as_base = (typeflag == FTW_SL)
                                       ? (S_ISLNK(base_st.st_mode) && symlinks_equal(fpath, base_path))
                                       : (S_ISREG(base_st.st_mode) && Sandbox_calc_crc(fpath) == Sandbox_calc_crc(base_path));
            if (!host_exists) {
                if (sb_same_as_base) {
                    return 0; // Unmodified copy-up of a file deleted on host
                }
                // Modify/Delete conflict: host deleted the file after T0 while sandbox edited it
                pending_push(s_walk.collect_list, SB_PENDING_CONFLICT, real_path, fpath, typeflag == FTW_SL);
                return 0;
            }
            bool sb_same_as_host = (typeflag == FTW_SL)
                                       ? symlinks_equal(fpath, real_path)
                                       : (Sandbox_calc_crc(fpath) == Sandbox_calc_crc(real_path));
            if (sb_same_as_host) {
                return 0;
            }
            bool host_changed = host_diverged_from_snapshot_base(real_path, base_path, &real_st, &base_st,
                                                                 s_walk.sandbox);
            SbPendingKind kind = host_changed ? SB_PENDING_CONFLICT : SB_PENDING_MODIFY;
            pending_push(s_walk.collect_list, kind, real_path, fpath, typeflag == FTW_SL);
            return 0;
        }

        // File did NOT exist at T0 (created in sandbox)
        if (!host_exists) {
            pending_push(s_walk.collect_list, SB_PENDING_NEW, real_path, fpath, typeflag == FTW_SL);
            return 0;
        }
        bool sb_same_as_host = (typeflag == FTW_SL)
                                   ? symlinks_equal(fpath, real_path)
                                   : (Sandbox_calc_crc(fpath) == Sandbox_calc_crc(real_path));
        if (sb_same_as_host) {
            return 0;
        }
        // Add/Add conflict: both host and sandbox created different content at the same path after T0
        pending_push(s_walk.collect_list, SB_PENDING_CONFLICT, real_path, fpath, typeflag == FTW_SL);
        return 0;
    }

    int is_new = !host_exists;
    int is_conflict = 0;

    if (!is_new && typeflag == FTW_SL) {
        if (symlinks_equal(fpath, real_path)) {
            return 0;
        }
        if (mtime_is_after_baseline(&real_st.st_mtim, s_walk.sandbox)) {
            is_conflict = 1;
        }
    } else if (!is_new && typeflag != FTW_SL) {
        uint32_t upper_hash = Sandbox_calc_crc(fpath);
        uint32_t real_hash = Sandbox_calc_crc(real_path);
        if (upper_hash == real_hash) {
            return 0;
        }
        if (mtime_is_after_baseline(&real_st.st_mtim, s_walk.sandbox) ||
            timespec_is_newer(&real_st.st_mtim, &sb->st_mtim)) {
            is_conflict = 1;
        }
    }

    SbPendingKind ovl_kind = is_new ? SB_PENDING_NEW : (is_conflict ? SB_PENDING_CONFLICT : SB_PENDING_MODIFY);
    pending_push(s_walk.collect_list, ovl_kind, real_path, fpath, typeflag == FTW_SL);
    return 0;
}

static void collect_overlay_tree(const char *overlay_root) {
    struct stat st;
    if (stat(overlay_root, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return;
    }

    s_walk.overlay_prefix_len = strlen(overlay_root);
#ifdef FTW_ACTIONRETVAL
    nftw(overlay_root, overlay_walk_cb, 64, FTW_PHYS | FTW_ACTIONRETVAL);
#else
    nftw(overlay_root, overlay_walk_cb, 64, FTW_PHYS);
#endif
}

static void collect_overlay_upper(const char *sandbox_root) {
    char upper_root[4096 + 16];
    snprintf(upper_root, sizeof(upper_root), "%s/upper", sandbox_root);
    collect_overlay_tree(upper_root);

    snprintf(upper_root, sizeof(upper_root), "%s/upper_snap", sandbox_root);
    collect_overlay_tree(upper_root);
}

static int sandbox_walk_cb(const char *fpath, [[maybe_unused]] const struct stat *sb,
                           int typeflag, [[maybe_unused]] struct FTW *ftwbuf) {
    if (typeflag != FTW_F) {
        return 0;
    }

    if (strstr(fpath, "/.sandbox_meta/") ||
        strstr(fpath, "/upper/") ||
        strstr(fpath, "/upper_snap/") ||
        strstr(fpath, "/lower_snap/") ||
        strstr(fpath, "/.work/") ||
        strstr(fpath, "/.sandbox_bin/") ||
        strstr(fpath, "/.snapshots/")) {
        return 0;
    }

    const char *real_path = fpath + s_walk.root_len;
    if (!real_path || *real_path != '/') {
        return 0;
    }

    struct stat real_st;
    int real_exists = stat(real_path, &real_st) == 0;
    int is_new = !real_exists;
    int is_modified = 0;
    int is_conflict = 0;

    if (!is_new) {
        if (sb_sidecar_exists(s_walk.sandbox_root, real_path)) {
            uint32_t mirror_hash = sb_read_sidecar_crc(s_walk.sandbox_root, real_path);
            uint32_t sandbox_hash = Sandbox_calc_crc(fpath);

            is_modified = sandbox_hash != mirror_hash;
            if (is_modified) {
                uint32_t real_hash = Sandbox_calc_crc(real_path);
                is_conflict = real_hash != mirror_hash && sandbox_hash != real_hash;
            }
        } else {
            uint32_t sandbox_hash = Sandbox_calc_crc(fpath);
            uint32_t real_hash = Sandbox_calc_crc(real_path);
            if (sandbox_hash != real_hash) {
                is_modified = 1;
                is_conflict = 1;
            }
        }
    }

    if (!is_new && !is_modified) {
        return 0;
    }

    SbPendingKind pending_kind = is_new ? SB_PENDING_NEW : is_conflict ? SB_PENDING_CONFLICT : SB_PENDING_MODIFY;
    pending_push(s_walk.collect_list, pending_kind, real_path, fpath, 0);
    return 0;
}

static int deletion_walk_cb(const char *fpath, [[maybe_unused]] const struct stat *sb,
                            int typeflag, [[maybe_unused]] struct FTW *ftwbuf) {
    if (typeflag != FTW_F) {
        return 0;
    }

    size_t flen = strlen(fpath);
    if (flen < 6 || strcmp(fpath + flen - 6, ".crc32") != 0) {
        return 0;
    }

    char meta_prefix[4096 + 16];
    snprintf(meta_prefix, sizeof(meta_prefix), "%s/.sandbox_meta", s_walk.sandbox_root);
    size_t meta_len = strlen(meta_prefix);

    if (strncmp(fpath, meta_prefix, meta_len) != 0) {
        return 0;
    }

    size_t rp_len = flen - meta_len - 6;
    if (rp_len == 0 || rp_len >= 4096) {
        return 0;
    }

    char real_path[4096];
    memcpy(real_path, fpath + meta_len, rp_len);
    real_path[rp_len] = '\0';

    if (real_path[0] != '/') {
        return 0;
    }

    struct stat real_st;
    if (stat(real_path, &real_st) != 0) {
        return 0;
    }

    char sandbox_copy[8192];
    snprintf(sandbox_copy, sizeof(sandbox_copy), "%s%s", s_walk.sandbox_root, real_path);
    struct stat sb_st;
    if (stat(sandbox_copy, &sb_st) == 0) {
        return 0;
    }

    int del_conflict = 0;
    if (sb_sidecar_exists(s_walk.sandbox_root, real_path)) {
        uint32_t baseline_crc = sb_read_sidecar_crc(s_walk.sandbox_root, real_path);
        if (Sandbox_calc_crc(real_path) != baseline_crc) {
            del_conflict = 1;
        }
    } else if (mtime_is_after_baseline(&real_st.st_mtim, s_walk.sandbox)) {
        del_conflict = 1;
    }

    pending_push_ex(s_walk.collect_list,
                    del_conflict ? SB_PENDING_CONFLICT : SB_PENDING_DELETE,
                    real_path, nullptr, nullptr, 0, del_conflict);
    return 0;
}

PendingList *Sandbox_collect_pending(Sandbox *sandbox) {
    if (!sandbox) {
        return nullptr;
    }

    PendingList *pl = calloc(1, sizeof(PendingList));
    if (!pl) {
        return nullptr;
    }

    s_walk.sandbox = sandbox;
    s_walk.sandbox_root = sandbox->sandbox_root;
    s_walk.root_len = strlen(sandbox->sandbox_root);
    s_walk.collect_list = pl;

    collect_overlay_upper(sandbox->sandbox_root);
    nftw(sandbox->sandbox_root, sandbox_walk_cb, 64, FTW_PHYS);

    char meta_dir[4096 + 16];
    snprintf(meta_dir, sizeof(meta_dir), "%s/.sandbox_meta", sandbox->sandbox_root);
    struct stat mst;
    if (stat(meta_dir, &mst) == 0) {
        nftw(meta_dir, deletion_walk_cb, 64, FTW_PHYS);
    }

    s_walk.collect_list = nullptr;
    s_walk.sandbox = nullptr;
    return pl;
}

void PendingList_destroy(PendingList *pl) {
    if (!pl) {
        return;
    }
    free(pl->items);
    free(pl);
}

int PendingList_count(const PendingList *pl) {
    return pl ? pl->count : 0;
}

const PendingEntry *PendingList_get(const PendingList *pl, int i) {
    if (!pl || i < 0 || i >= pl->count) {
        return nullptr;
    }
    return &pl->items[i];
}

void PendingList_set_resolution(PendingList *pl, int i, SbConflictResolution res) {
    if (!pl || i < 0 || i >= pl->count) {
        return;
    }
    pl->items[i].conflict_resolution = res;
}

void PendingList_set_all_resolution(PendingList *pl, SbConflictResolution res) {
    if (!pl) {
        return;
    }
    for (int i = 0; i < pl->count; ++i) {
        pl->items[i].conflict_resolution = res;
    }
}

static const char *pending_basename(const char *path) {
    if (!path) {
        return "";
    }
    const char *sl = strrchr(path, '/');
    return sl ? sl + 1 : path;
}

static bool pattern_matches_str(const char *pattern, const char *text) {
    if (!pattern || pattern[0] == '\0') {
        return true;
    }
    if (!text) {
        return false;
    }
    if (strpbrk(pattern, "*?[") != nullptr) {
        return fnmatch(pattern, text, 0) == 0;
    }
    return strstr(text, pattern) != nullptr;
}

static bool unified_pattern_matches(const char *pattern, const char *real_path) {
    if (!pattern || pattern[0] == '\0') {
        return true;
    }
    if (!real_path) {
        return false;
    }

    bool negate = false;
    const char *p = pattern;
    if (*p == '!') {
        negate = true;
        ++p;
    }
    if (*p == '\0') {
        return true;
    }

    bool matched = false;
    size_t plen = strlen(p);
    bool is_slash_regex = plen >= 2 && p[0] == '/' && p[plen - 1] == '/';
    bool is_re_prefix = strncmp(p, "re:", 3) == 0;

    if (is_slash_regex || is_re_prefix) {
        char expr[256];
        if (is_slash_regex) {
            size_t elen = plen - 2;
            if (elen >= sizeof(expr)) {
                elen = sizeof(expr) - 1;
            }
            memcpy(expr, p + 1, elen);
            expr[elen] = '\0';
        } else {
            snprintf(expr, sizeof(expr), "%s", p + 3);
        }
        regex_t re;
        if (regcomp(&re, expr, REG_EXTENDED | REG_NOSUB) == 0) {
            matched = regexec(&re, real_path, 0, nullptr, 0) == 0;
            regfree(&re);
        }
    } else if (strpbrk(p, "*?[") != nullptr) {
        matched = fnmatch(p, real_path, 0) == 0 ||
                  fnmatch(p, pending_basename(real_path), 0) == 0;
    } else {
        matched = strstr(real_path, p) != nullptr;
    }

    return negate ? !matched : matched;
}

static int pending_entry_matches(const PendingEntry *entry, const PendingFilterSort *opts) {
    if (!entry) {
        return 0;
    }
    if (!opts) {
        return 1;
    }
    if (opts->status_mask != 0) {
        int bit = 1 << (int)entry->kind;
        if ((opts->status_mask & bit) == 0) {
            return 0;
        }
    }
    if (opts->path_filter && opts->path_filter[0] != '\0') {
        if (!pattern_matches_str(opts->path_filter, entry->real_path)) {
            return 0;
        }
    }
    if (opts->name_filter && opts->name_filter[0] != '\0') {
        if (!pattern_matches_str(opts->name_filter, pending_basename(entry->real_path))) {
            return 0;
        }
    }
    if (opts->pattern_filter && opts->pattern_filter[0] != '\0') {
        if (!unified_pattern_matches(opts->pattern_filter, entry->real_path)) {
            return 0;
        }
    }
    return 1;
}

static struct {
    const PendingList *pl;
    SbSortField sort_by;
    int sort_desc;
} s_sort_ctx;

static int status_sort_rank(SbPendingKind k) {
    switch (k) {
    case SB_PENDING_CONFLICT:
        return 0;
    case SB_PENDING_NEW:
        return 1;
    case SB_PENDING_MODIFY:
        return 2;
    case SB_PENDING_DELETE:
        return 3;
    default:
        return 4;
    }
}

static int compare_pending_indices(const void *pa, const void *pb) {
    int ia = *(const int *)pa;
    int ib = *(const int *)pb;
    const PendingEntry *a = &s_sort_ctx.pl->items[ia];
    const PendingEntry *b = &s_sort_ctx.pl->items[ib];

    int cmp;
    switch (s_sort_ctx.sort_by) {
    case SB_SORT_PATH:
        cmp = strcmp(a->real_path, b->real_path);
        break;
    case SB_SORT_NAME:
        cmp = strcmp(pending_basename(a->real_path), pending_basename(b->real_path));
        if (cmp == 0) {
            cmp = strcmp(a->real_path, b->real_path);
        }
        break;
    case SB_SORT_SIZE:
        if (a->size_delta < b->size_delta) {
            cmp = -1;
        } else if (a->size_delta > b->size_delta) {
            cmp = 1;
        } else {
            cmp = strcmp(a->real_path, b->real_path);
        }
        break;
    case SB_SORT_STATUS: {
        int ra = status_sort_rank(a->kind);
        int rb = status_sort_rank(b->kind);
        if (ra != rb) {
            cmp = ra - rb;
        } else {
            cmp = strcmp(a->real_path, b->real_path);
        }
        break;
    }
    case SB_SORT_NONE:
    default:
        cmp = ia - ib;
        break;
    }

    if (s_sort_ctx.sort_desc && s_sort_ctx.sort_by != SB_SORT_NONE) {
        cmp = -cmp;
    }
    return cmp;
}

int PendingList_build_view(const PendingList *pl, const PendingFilterSort *opts, int *out_indices) {
    if (!pl || !out_indices) {
        return 0;
    }
    int m = 0;
    for (int i = 0; i < pl->count; ++i) {
        if (pending_entry_matches(&pl->items[i], opts)) {
            out_indices[m] = i;
            ++m;
        }
    }
    if (opts && opts->sort_by != SB_SORT_NONE && m > 1) {
        s_sort_ctx.pl = pl;
        s_sort_ctx.sort_by = opts->sort_by;
        s_sort_ctx.sort_desc = opts->sort_desc;
        qsort(out_indices, (size_t)m, sizeof(int), compare_pending_indices);
        s_sort_ctx.pl = nullptr;
    }
    return m;
}

static void fmt_bytes_abs(int64_t bytes, char *buf, size_t sz) {
    int64_t b = bytes < 0 ? -bytes : bytes;
    if (b < 1024) {
        snprintf(buf, sz, "%lld B", (long long)b);
    } else if (b < 1024LL * 1024) {
        snprintf(buf, sz, "%.2f KB", (double)b / 1024.0);
    } else if (b < 1024LL * 1024 * 1024) {
        snprintf(buf, sz, "%.2f MB", (double)b / (1024.0 * 1024.0));
    } else {
        snprintf(buf, sz, "%.2f GB", (double)b / (1024.0 * 1024.0 * 1024.0));
    }
}

typedef struct {
    const char *ptr;
    size_t len;
} SbLine;

static SbLine *split_lines(const char *data, size_t data_len, size_t *out_count) {
    *out_count = 0;
    if (!data || data_len == 0) {
        return nullptr;
    }
    size_t cap = 64;
    size_t count = 0;
    SbLine *lines = malloc(cap * sizeof(SbLine));
    if (!lines) {
        return nullptr;
    }
    size_t i = 0;
    while (i < data_len) {
        size_t start = i;
        while (i < data_len && data[i] != '\n') {
            ++i;
        }
        size_t len = i - start;
        if (i < data_len && data[i] == '\n') {
            ++i;
        }
        if (count >= cap) {
            cap *= 2;
            SbLine *tmp = realloc(lines, cap * sizeof(SbLine));
            if (!tmp) {
                free(lines);
                return nullptr;
            }
            lines = tmp;
        }
        lines[count].ptr = data + start;
        lines[count].len = len;
        ++count;
    }
    *out_count = count;
    return lines;
}

void Sandbox_print_entry_diff(const PendingEntry *e) {
    if (!e) {
        return;
    }

    const char *status_str =
        e->kind == SB_PENDING_DELETE     ? "\033[31mDELETE\033[0m"
        : e->kind == SB_PENDING_CONFLICT ? "\033[35mCONFLICT\033[0m"
        : e->kind == SB_PENDING_MODIFY   ? "\033[33mMODIFY\033[0m"
                                         : "\033[32mNEW\033[0m";

    char old_s[32], new_s[32], delta_s[32];
    fmt_bytes_abs(e->old_size, old_s, sizeof(old_s));
    fmt_bytes_abs(e->new_size, new_s, sizeof(new_s));
    fmt_bytes_abs(e->size_delta, delta_s, sizeof(delta_s));
    const char *sign = e->size_delta < 0 ? "\033[31m-" : "\033[32m+";

    printf("\n\033[1mFile  :\033[0m %s\n", e->real_path);
    printf("\033[1mStatus:\033[0m %s   \033[1mSize:\033[0m %s -> %s (%s%s\033[0m)\n",
           status_str, old_s, new_s, sign, delta_s);

    if (e->is_symlink) {
        char old_lnk[4096], new_lnk[4096];
        if (e->kind != SB_PENDING_NEW) {
            ssize_t n = readlink(e->real_path, old_lnk, sizeof(old_lnk) - 1);
            if (n >= 0) {
                old_lnk[n] = '\0';
                printf("\033[31m- symlink -> %s\033[0m\n", old_lnk);
            }
        }
        if (e->kind != SB_PENDING_DELETE && e->src_path[0]) {
            ssize_t n = readlink(e->src_path, new_lnk, sizeof(new_lnk) - 1);
            if (n >= 0) {
                new_lnk[n] = '\0';
                printf("\033[32m+ symlink -> %s\033[0m\n", new_lnk);
            }
        }
        return;
    }

    constexpr size_t MAX_PREVIEW_LINES = 200;

    if (e->kind == SB_PENDING_NEW) {
        size_t len = 0;
        char *data = sb_read_entire_file(e->src_path, &len);
        if (!data) {
            printf("  (unable to read sandbox file)\n");
            return;
        }
        if (len == 0) {
            printf("  (empty file)\n");
            free(data);
            return;
        }
        if (memchr(data, '\0', len)) {
            printf("  [Binary file created: %s]\n", new_s);
            free(data);
            return;
        }
        size_t nlines = 0;
        SbLine *lines = split_lines(data, len, &nlines);
        size_t limit = nlines < MAX_PREVIEW_LINES ? nlines : MAX_PREVIEW_LINES;
        for (size_t i = 0; i < limit; ++i) {
            printf("\033[32m+ %4zu | %.*s\033[0m\n", i + 1, (int)lines[i].len, lines[i].ptr);
        }
        if (nlines > limit) {
            printf("\033[2m... (%zu more lines omitted)\033[0m\n", nlines - limit);
        }
        printf("\033[32m+%zu line(s) added\033[0m\n", nlines);
        free(lines);
        free(data);
        return;
    }

    if (e->kind == SB_PENDING_DELETE) {
        struct stat dst_st;
        if (lstat(e->real_path, &dst_st) == 0 && S_ISDIR(dst_st.st_mode)) {
            printf("  (deleted directory)\n");
            return;
        }
        size_t len = 0;
        char *data = sb_read_entire_file(e->real_path, &len);
        if (!data) {
            printf("  (deleted file content unavailable)\n");
            return;
        }
        if (len == 0) {
            printf("  (empty file deleted)\n");
            free(data);
            return;
        }
        if (memchr(data, '\0', len)) {
            printf("  [Binary file deleted: %s]\n", old_s);
            free(data);
            return;
        }
        size_t nlines = 0;
        SbLine *lines = split_lines(data, len, &nlines);
        size_t limit = nlines < MAX_PREVIEW_LINES ? nlines : MAX_PREVIEW_LINES;
        for (size_t i = 0; i < limit; ++i) {
            printf("\033[31m- %4zu | %.*s\033[0m\n", i + 1, (int)lines[i].len, lines[i].ptr);
        }
        if (nlines > limit) {
            printf("\033[2m... (%zu more lines omitted)\033[0m\n", nlines - limit);
        }
        printf("\033[31m-%zu line(s) removed\033[0m\n", nlines);
        free(lines);
        free(data);
        return;
    }

    // SB_PENDING_MODIFY or SB_PENDING_CONFLICT
    size_t old_len = 0, new_len = 0;
    char *old_data = sb_read_entire_file(e->real_path, &old_len);
    char *new_data = sb_read_entire_file(e->src_path, &new_len);
    if (!old_data || !new_data) {
        printf("  (unable to read files for diff)\n");
        free(old_data);
        free(new_data);
        return;
    }
    if (memchr(old_data, '\0', old_len) || memchr(new_data, '\0', new_len)) {
        printf("  [Binary file modified: %s -> %s (%s%s\033[0m)]\n", old_s, new_s, sign, delta_s);
        free(old_data);
        free(new_data);
        return;
    }

    size_t m = 0, n = 0;
    SbLine *old_lines = split_lines(old_data, old_len, &m);
    SbLine *new_lines = split_lines(new_data, new_len, &n);

    if (m * n > 2000000 || m > 2000 || n > 2000) {
        char *diff_argv[] = {"diff", "-u", "--color=always", (char *)e->real_path, (char *)e->src_path, nullptr};
        run_argv(diff_argv);
        free(old_lines);
        free(new_lines);
        free(old_data);
        free(new_data);
        return;
    }

    int *dp = calloc((m + 1) * (n + 1), sizeof(int));
    if (!dp) {
        free(old_lines);
        free(new_lines);
        free(old_data);
        free(new_data);
        return;
    }

    for (int i = (int)m - 1; i >= 0; --i) {
        for (int j = (int)n - 1; j >= 0; --j) {
            if (old_lines[i].len == new_lines[j].len &&
                memcmp(old_lines[i].ptr, new_lines[j].ptr, old_lines[i].len) == 0) {
                dp[(size_t)i * (n + 1) + (size_t)j] = 1 + dp[(size_t)(i + 1) * (n + 1) + (size_t)(j + 1)];
            } else {
                int down = dp[(size_t)(i + 1) * (n + 1) + (size_t)j];
                int right = dp[(size_t)i * (n + 1) + (size_t)(j + 1)];
                dp[(size_t)i * (n + 1) + (size_t)j] = (down > right) ? down : right;
            }
        }
    }

    typedef struct {
        char op;
        size_t old_ln;
        size_t new_ln;
        const char *ptr;
        size_t len;
    } DiffOp;

    DiffOp *ops = malloc((m + n + 1) * sizeof(DiffOp));
    if (ops) {
        size_t nops = 0;
        size_t i = 0, j = 0;
        size_t added_cnt = 0, removed_cnt = 0;
        while (i < m && j < n) {
            if (old_lines[i].len == new_lines[j].len &&
                memcmp(old_lines[i].ptr, new_lines[j].ptr, old_lines[i].len) == 0) {
                ops[nops++] = (DiffOp){' ', i + 1, j + 1, old_lines[i].ptr, old_lines[i].len};
                ++i;
                ++j;
            } else if (dp[(i + 1) * (n + 1) + j] >= dp[i * (n + 1) + (j + 1)]) {
                ops[nops++] = (DiffOp){'-', i + 1, 0, old_lines[i].ptr, old_lines[i].len};
                ++removed_cnt;
                ++i;
            } else {
                ops[nops++] = (DiffOp){'+', 0, j + 1, new_lines[j].ptr, new_lines[j].len};
                ++added_cnt;
                ++j;
            }
        }
        while (i < m) {
            ops[nops++] = (DiffOp){'-', i + 1, 0, old_lines[i].ptr, old_lines[i].len};
            ++removed_cnt;
            ++i;
        }
        while (j < n) {
            ops[nops++] = (DiffOp){'+', 0, j + 1, new_lines[j].ptr, new_lines[j].len};
            ++added_cnt;
            ++j;
        }

        int in_hunk = 0;
        for (size_t k = 0; k < nops; ++k) {
            constexpr size_t ctx = 3;
            int near_change = 0;
            size_t lo = k > ctx ? k - ctx : 0;
            size_t hi = k + ctx < nops ? k + ctx : nops > 0 ? nops - 1 : 0;
            for (size_t t = lo; t <= hi; ++t) {
                if (ops[t].op != ' ') {
                    near_change = 1;
                    break;
                }
            }
            if (!near_change) {
                in_hunk = 0;
                continue;
            }
            if (!in_hunk) {
                printf("\033[36m@@ -%zu +%zu @@\033[0m\n",
                       ops[k].old_ln ? ops[k].old_ln : 1,
                       ops[k].new_ln ? ops[k].new_ln : 1);
                in_hunk = 1;
            }
            if (ops[k].op == '-') {
                printf("\033[31m- %4zu      | %.*s\033[0m\n", ops[k].old_ln, (int)ops[k].len, ops[k].ptr);
            } else if (ops[k].op == '+') {
                printf("\033[32m+      %4zu | %.*s\033[0m\n", ops[k].new_ln, (int)ops[k].len, ops[k].ptr);
            } else {
                printf("\033[2m  %4zu %4zu | %.*s\033[0m\n", ops[k].old_ln, ops[k].new_ln, (int)ops[k].len, ops[k].ptr);
            }
        }
        printf("\033[32m+%zu line(s) added\033[0m, \033[31m-%zu line(s) removed\033[0m\n", added_cnt, removed_cnt);
        free(ops);
    }

    free(dp);
    free(old_lines);
    free(new_lines);
    free(old_data);
    free(new_data);
}

static unsigned long s_atomic_seq = 0;

typedef struct {
    FILE *fp;
    int pfd;
    char tmp_name[128];
    char leaf[4096];
    bool dst_existed;
    uid_t dst_uid;
    gid_t dst_gid;
} AtomicDest;

static int split_parent_and_leaf(const char *path, char *parent_out, size_t parent_sz,
                                 char *leaf_out, size_t leaf_sz) {
    if (!path || path[0] == '\0') {
        return -1;
    }
    const char *sl = strrchr(path, '/');
    if (!sl) {
        if (snprintf(parent_out, parent_sz, ".") >= (int)parent_sz ||
            snprintf(leaf_out, leaf_sz, "%s", path) >= (int)leaf_sz) {
            return -1;
        }
        return 0;
    }
    if (sl[1] == '\0') {
        return -1;
    }
    if (snprintf(leaf_out, leaf_sz, "%s", sl + 1) >= (int)leaf_sz) {
        return -1;
    }
    if (sl == path) {
        if (snprintf(parent_out, parent_sz, "/") >= (int)parent_sz) {
            return -1;
        }
    } else {
        size_t plen = (size_t)(sl - path);
        if (plen >= parent_sz) {
            return -1;
        }
        memcpy(parent_out, path, plen);
        parent_out[plen] = '\0';
    }
    return 0;
}

static void apply_src_mode_fd(const char *src, int dst_fd) {
    if (!src || src[0] == '\0') {
        return;
    }
    int sfd = open(src, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) {
        return;
    }
    struct stat st;
    if (fstat(sfd, &st) == 0) {
        fchmod(dst_fd, st.st_mode & 0777);
    }
    close(sfd);
}

static void apply_dest_owner_if_root(int dst_fd, int pfd, bool dst_existed, uid_t dst_uid, gid_t dst_gid) {
    if (geteuid() != 0) {
        return;
    }
    if (dst_existed) {
        if (fchown(dst_fd, dst_uid, dst_gid) != 0) {
            // Best-effort ownership preservation
        }
        return;
    }
    struct stat pst;
    if (pfd >= 0 && fstat(pfd, &pst) == 0) {
        if (fchown(dst_fd, pst.st_uid, pst.st_gid) != 0) {
            // Best-effort parent ownership inheritance
        }
    }
}

/**
 * @brief Open a unique temporary sibling file in dst's parent directory for
 * atomic temp+rename replacement without following destination symlinks.
 */
static int atomic_dest_open(const char *dst, AtomicDest *ad) {
    memset(ad, 0, sizeof(*ad));
    ad->pfd = -1;

    struct stat dst_st;
    if (lstat(dst, &dst_st) == 0) {
        if (S_ISLNK(dst_st.st_mode)) {
            errno = ELOOP;
            return -1;
        }
        ad->dst_existed = true;
        ad->dst_uid = dst_st.st_uid;
        ad->dst_gid = dst_st.st_gid;
    }

    char parent_dir[4096];
    if (split_parent_and_leaf(dst, parent_dir, sizeof(parent_dir), ad->leaf, sizeof(ad->leaf)) != 0) {
        errno = EINVAL;
        return -1;
    }

    ad->pfd = open(parent_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (ad->pfd < 0) {
        return -1;
    }

    ++s_atomic_seq;
    snprintf(ad->tmp_name, sizeof(ad->tmp_name), ".sb_commit_%d_%lu", (int)getpid(), s_atomic_seq);

    int fd = openat(ad->pfd, ad->tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        close(ad->pfd);
        ad->pfd = -1;
        return -1;
    }

    ad->fp = fdopen(fd, "wb");
    if (!ad->fp) {
        close(fd);
        unlinkat(ad->pfd, ad->tmp_name, 0);
        close(ad->pfd);
        ad->pfd = -1;
        return -1;
    }
    return 0;
}

static void atomic_dest_abort(AtomicDest *ad) {
    if (ad->fp) {
        fclose(ad->fp);
        ad->fp = nullptr;
    }
    if (ad->pfd >= 0) {
        if (ad->tmp_name[0] != '\0') {
            unlinkat(ad->pfd, ad->tmp_name, 0);
        }
        close(ad->pfd);
        ad->pfd = -1;
    }
}

static int atomic_dest_commit(AtomicDest *ad, const char *src_for_mode) {
    if (!ad->fp || ad->pfd < 0) {
        atomic_dest_abort(ad);
        return -1;
    }
    if (fflush(ad->fp) != 0 || ferror(ad->fp)) {
        atomic_dest_abort(ad);
        return -1;
    }
    apply_src_mode_fd(src_for_mode, fileno(ad->fp));
    apply_dest_owner_if_root(fileno(ad->fp), ad->pfd, ad->dst_existed, ad->dst_uid, ad->dst_gid);
    if (fclose(ad->fp) != 0) {
        ad->fp = nullptr;
        atomic_dest_abort(ad);
        return -1;
    }
    ad->fp = nullptr;

    if (renameat(ad->pfd, ad->tmp_name, ad->pfd, ad->leaf) != 0) {
        unlinkat(ad->pfd, ad->tmp_name, 0);
        close(ad->pfd);
        ad->pfd = -1;
        return -1;
    }
    close(ad->pfd);
    ad->pfd = -1;
    return 0;
}

static int atomic_replace_symlink(const char *target, const char *dst) {
    char parent_dir[4096];
    char leaf[4096];
    if (split_parent_and_leaf(dst, parent_dir, sizeof(parent_dir), leaf, sizeof(leaf)) != 0) {
        return -1;
    }
    int pfd = open(parent_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (pfd < 0) {
        return -1;
    }
    char tmp_name[128];
    ++s_atomic_seq;
    snprintf(tmp_name, sizeof(tmp_name), ".sb_sym_%d_%lu", (int)getpid(), s_atomic_seq);
    if (symlinkat(target, pfd, tmp_name) != 0) {
        close(pfd);
        return -1;
    }
    if (renameat(pfd, tmp_name, pfd, leaf) != 0) {
        unlinkat(pfd, tmp_name, 0);
        close(pfd);
        return -1;
    }
    close(pfd);
    return 0;
}

/**
 * @brief Atomic fd-based file copy (writes unique temp sibling + renameat).
 * Eliminates torn/dirty reads during commit and refuses destination symlinks.
 */
static int copy_file_native(const char *src, const char *dst) {
    struct stat dst_st;
    bool dst_existed = false;
    if (lstat(dst, &dst_st) == 0) {
        if (S_ISLNK(dst_st.st_mode)) {
            errno = ELOOP;
            perror("commit: destination is symlink");
            return -1;
        }
        dst_existed = true;
    }

    int sfd = open(src, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) {
        perror("commit: open source");
        return -1;
    }

    struct stat st;
    bool has_st = fstat(sfd, &st) == 0;
    mode_t final_mode = has_st ? (st.st_mode & 0777) : 0644;

    char parent_dir[4096];
    char leaf[4096];
    if (split_parent_and_leaf(dst, parent_dir, sizeof(parent_dir), leaf, sizeof(leaf)) != 0) {
        close(sfd);
        return -1;
    }

    int pfd = open(parent_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (pfd < 0) {
        perror("commit: open dest parent");
        close(sfd);
        return -1;
    }

    char tmp_name[128];
    ++s_atomic_seq;
    snprintf(tmp_name, sizeof(tmp_name), ".sb_commit_%d_%lu", (int)getpid(), s_atomic_seq);

    int dfd = openat(pfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (dfd < 0) {
        perror("commit: open temp dest");
        close(pfd);
        close(sfd);
        return -1;
    }

    char buf[65536];
    bool ok = true;
    while (true) {
        ssize_t n = read(sfd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("commit: read source");
            ok = false;
            break;
        }
        if (n == 0) {
            break;
        }
        size_t off = 0;
        while (off < (size_t)n) {
            ssize_t w = write(dfd, buf + off, (size_t)n - off);
            if (w < 0) {
                if (errno == EINTR) {
                    continue;
                }
                perror("commit: write dest");
                ok = false;
                break;
            }
            off += (size_t)w;
        }
        if (!ok) {
            break;
        }
    }

    if (ok) {
        fchmod(dfd, final_mode);
        apply_dest_owner_if_root(dfd, pfd, dst_existed, dst_st.st_uid, dst_st.st_gid);
    }

    close(sfd);
    if (close(dfd) != 0) {
        perror("commit: close dest");
        ok = false;
    }
    if (ok) {
        if (renameat(pfd, tmp_name, pfd, leaf) != 0) {
            perror("commit: atomic rename");
            unlinkat(pfd, tmp_name, 0);
            ok = false;
        }
    } else {
        unlinkat(pfd, tmp_name, 0);
    }
    close(pfd);
    return ok ? 0 : -1;
}

static bool sb_line_eq(const SbLine *a, const SbLine *b) {
    return a->len == b->len && (a->len == 0 || memcmp(a->ptr, b->ptr, a->len) == 0);
}

static void write_lines_range(FILE *fp, const SbLine *lines, size_t start, size_t end) {
    for (size_t k = start; k < end; ++k) {
        if (lines[k].len > 0) {
            fwrite(lines[k].ptr, 1, lines[k].len, fp);
        }
        fputc('\n', fp);
    }
}

/**
 * @brief Write LCS-merged lines from `real_data` (host) and `sb_data` (sandbox)
 * to `fp` according to `res` (TOP, END, or MARKERS).
 */
static void write_merged_lines_lcs_fp(FILE *fp,
                                      const char *sb_data, size_t src_len,
                                      const char *real_data, size_t dst_len,
                                      SbConflictResolution res) {
    bool is_binary = memchr(sb_data, '\0', src_len) != nullptr ||
                     memchr(real_data, '\0', dst_len) != nullptr;
    size_t m = 0, n = 0;
    SbLine *real_lines = is_binary ? nullptr : split_lines(real_data, dst_len, &m);
    SbLine *sb_lines = is_binary ? nullptr : split_lines(sb_data, src_len, &n);

    bool can_lcs = !is_binary && (m == 0 || real_lines != nullptr) && (n == 0 || sb_lines != nullptr) &&
                   m <= 3000 && n <= 3000 && (m * n <= 4000000);
    int *dp = can_lcs ? calloc((m + 1) * (n + 1), sizeof(int)) : nullptr;

    if (!dp) {
        // Fallback for binary or very large files
        if (res == SB_CONFLICT_TOP) {
            fwrite(sb_data, 1, src_len, fp);
            if (src_len > 0 && sb_data[src_len - 1] != '\n') {
                fputc('\n', fp);
            }
            fwrite(real_data, 1, dst_len, fp);
        } else if (res == SB_CONFLICT_END) {
            fwrite(real_data, 1, dst_len, fp);
            if (dst_len > 0 && real_data[dst_len - 1] != '\n') {
                fputc('\n', fp);
            }
            fwrite(sb_data, 1, src_len, fp);
        } else {
            fprintf(fp, "<<<<<<< REAL (HOST)\n");
            fwrite(real_data, 1, dst_len, fp);
            if (dst_len > 0 && real_data[dst_len - 1] != '\n') {
                fputc('\n', fp);
            }
            fprintf(fp, "=======\n");
            fwrite(sb_data, 1, src_len, fp);
            if (src_len > 0 && sb_data[src_len - 1] != '\n') {
                fputc('\n', fp);
            }
            fprintf(fp, ">>>>>>> SANDBOX\n");
        }
    } else {
        for (int i = (int)m - 1; i >= 0; --i) {
            for (int j = (int)n - 1; j >= 0; --j) {
                if (sb_line_eq(&real_lines[i], &sb_lines[j])) {
                    dp[(size_t)i * (n + 1) + (size_t)j] = 1 + dp[(size_t)(i + 1) * (n + 1) + (size_t)(j + 1)];
                } else {
                    int down = dp[(size_t)(i + 1) * (n + 1) + (size_t)j];
                    int right = dp[(size_t)i * (n + 1) + (size_t)(j + 1)];
                    dp[(size_t)i * (n + 1) + (size_t)j] = down >= right ? down : right;
                }
            }
        }

        size_t i = 0, j = 0;
        while (i < m || j < n) {
            if (i < m && j < n && sb_line_eq(&real_lines[i], &sb_lines[j])) {
                write_lines_range(fp, real_lines, i, i + 1);
                ++i;
                ++j;
                continue;
            }
            size_t ni = i, nj = j;
            while (ni < m || nj < n) {
                if (ni < m && nj < n && sb_line_eq(&real_lines[ni], &sb_lines[nj])) {
                    break;
                }
                if (ni < m && (nj >= n || dp[(ni + 1) * (n + 1) + nj] >= dp[ni * (n + 1) + (nj + 1)])) {
                    ++ni;
                } else if (nj < n) {
                    ++nj;
                }
            }
            size_t h_len = ni - i;
            size_t s_len = nj - j;
            if (res == SB_CONFLICT_TOP) {
                write_lines_range(fp, sb_lines, j, nj);
                write_lines_range(fp, real_lines, i, ni);
            } else if (res == SB_CONFLICT_END) {
                write_lines_range(fp, real_lines, i, ni);
                write_lines_range(fp, sb_lines, j, nj);
            } else {
                if (h_len > 0 && s_len > 0) {
                    fprintf(fp, "<<<<<<< REAL (HOST)\n");
                    write_lines_range(fp, real_lines, i, ni);
                    fprintf(fp, "=======\n");
                    write_lines_range(fp, sb_lines, j, nj);
                    fprintf(fp, ">>>>>>> SANDBOX\n");
                } else if (h_len > 0) {
                    write_lines_range(fp, real_lines, i, ni);
                } else if (s_len > 0) {
                    write_lines_range(fp, sb_lines, j, nj);
                }
            }
            i = ni;
            j = nj;
        }
    }

    free(dp);
    free(real_lines);
    free(sb_lines);
}

/**
 * @brief LCS-based line merge for SB_CONFLICT_TOP, SB_CONFLICT_END, and
 * SB_CONFLICT_MARKERS so shared/unchanged lines from both host and sandbox
 * are emitted once instead of duplicating the entire file content.
 */
static int merge_conflict_lines_lcs(const char *src, const char *dst, SbConflictResolution res) {
    size_t src_len = 0, dst_len = 0;
    char *sb_data = sb_read_entire_file(src, &src_len);
    char *real_data = sb_read_entire_file(dst, &dst_len);
    if (!sb_data || !real_data) {
        free(sb_data);
        free(real_data);
        return copy_file_native(src, dst);
    }

    AtomicDest ad;
    if (atomic_dest_open(dst, &ad) != 0) {
        free(sb_data);
        free(real_data);
        return -1;
    }

    write_merged_lines_lcs_fp(ad.fp, sb_data, src_len, real_data, dst_len, res);

    int rc = atomic_dest_commit(&ad, src);
    free(sb_data);
    free(real_data);
    return rc;
}

int Sandbox_write_conflict_markers_file(const char *sb_src, const char *host_dst, const char *out_path) {
    if (!sb_src || !host_dst || !out_path ||
        sb_src[0] == '\0' || host_dst[0] == '\0' || out_path[0] == '\0') {
        return -1;
    }
    size_t src_len = 0, dst_len = 0;
    char *sb_data = sb_read_entire_file(sb_src, &src_len);
    char *real_data = sb_read_entire_file(host_dst, &dst_len);
    if (!sb_data || !real_data) {
        free(sb_data);
        free(real_data);
        return -1;
    }

    int fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        free(sb_data);
        free(real_data);
        return -1;
    }
    FILE *fp = fdopen(fd, "wb");
    if (!fp) {
        close(fd);
        unlink(out_path);
        free(sb_data);
        free(real_data);
        return -1;
    }

    write_merged_lines_lcs_fp(fp, sb_data, src_len, real_data, dst_len, SB_CONFLICT_MARKERS);
    bool io_err = ferror(fp) != 0;
    if (fclose(fp) != 0) {
        io_err = true;
    }
    free(sb_data);
    free(real_data);
    if (io_err) {
        unlink(out_path);
        return -1;
    }
    return 0;
}

static int merge_conflict_top(const char *src, const char *dst) {
    return merge_conflict_lines_lcs(src, dst, SB_CONFLICT_TOP);
}

static int merge_conflict_end(const char *src, const char *dst) {
    return merge_conflict_lines_lcs(src, dst, SB_CONFLICT_END);
}

static int merge_conflict_markers(const char *src, const char *dst) {
    return merge_conflict_lines_lcs(src, dst, SB_CONFLICT_MARKERS);
}

/**
 * @brief Atomically append sandbox log lines onto an existing host log file
 * when the upper copy was synthesized from an unreadable root-only log file.
 */
static int commit_append_only_log(const char *src, const char *dst) {
    size_t src_len = 0, dst_len = 0;
    char *sb_data = sb_read_entire_file(src, &src_len);
    char *real_data = sb_read_entire_file(dst, &dst_len);
    if (!sb_data || !real_data) {
        free(sb_data);
        free(real_data);
        return copy_file_native(src, dst);
    }
    AtomicDest ad;
    if (atomic_dest_open(dst, &ad) != 0) {
        free(sb_data);
        free(real_data);
        return -1;
    }
    if (dst_len > 0) {
        fwrite(real_data, 1, dst_len, ad.fp);
        if (src_len > 0 && real_data[dst_len - 1] != '\n') {
            fputc('\n', ad.fp);
        }
    }
    if (src_len > 0) {
        fwrite(sb_data, 1, src_len, ad.fp);
    }
    int rc = atomic_dest_commit(&ad, src);
    free(sb_data);
    free(real_data);
    return rc;
}

typedef struct {
    const char *ptr;
    size_t len;
    bool is_word;
} SbToken;

static SbToken *tokenize_words(const char *text, size_t text_len, size_t *out_count) {
    size_t cap = 64;
    size_t count = 0;
    SbToken *tokens = malloc(cap * sizeof(SbToken));
    if (!tokens) {
        return nullptr;
    }

    size_t i = 0;
    while (i < text_len) {
        size_t start = i;
        bool is_w = !isspace((unsigned char)text[i]);
        while (i < text_len && (!isspace((unsigned char)text[i])) == is_w) {
            ++i;
        }
        if (count >= cap) {
            cap *= 2;
            SbToken *tmp = realloc(tokens, cap * sizeof(SbToken));
            if (!tmp) {
                free(tokens);
                return nullptr;
            }
            tokens = tmp;
        }
        tokens[count].ptr = text + start;
        tokens[count].len = i - start;
        tokens[count].is_word = is_w;
        ++count;
    }
    *out_count = count;
    return tokens;
}

static bool token_eq(const SbToken *a, const SbToken *b) {
    return a->len == b->len && memcmp(a->ptr, b->ptr, a->len) == 0;
}

/**
 * @brief Replace differing words from sandbox into real file
 */
static int merge_conflict_words(const char *src, const char *dst) {
    size_t src_len = 0, dst_len = 0;
    char *sb_data = sb_read_entire_file(src, &src_len);
    char *real_data = sb_read_entire_file(dst, &dst_len);
    if (!sb_data || !real_data) {
        free(sb_data);
        free(real_data);
        return copy_file_native(src, dst);
    }

    if (memchr(sb_data, '\0', src_len) || memchr(real_data, '\0', dst_len)) {
        free(sb_data);
        free(real_data);
        return copy_file_native(src, dst);
    }

    size_t r_count = 0, s_count = 0;
    SbToken *r_toks = tokenize_words(real_data, dst_len, &r_count);
    SbToken *s_toks = tokenize_words(sb_data, src_len, &s_count);
    if (!r_toks || !s_toks) {
        free(r_toks);
        free(s_toks);
        free(sb_data);
        free(real_data);
        return copy_file_native(src, dst);
    }

    if (r_count * s_count > 4000000 || r_count > 3000 || s_count > 3000) {
        free(r_toks);
        free(s_toks);
        free(sb_data);
        free(real_data);
        return copy_file_native(src, dst);
    }

    size_t M = r_count;
    size_t N = s_count;
    int *dp = calloc((M + 1) * (N + 1), sizeof(int));
    if (!dp) {
        free(r_toks);
        free(s_toks);
        free(sb_data);
        free(real_data);
        return copy_file_native(src, dst);
    }

    for (int i = (int)M - 1; i >= 0; --i) {
        for (int j = (int)N - 1; j >= 0; --j) {
            if (token_eq(&r_toks[i], &s_toks[j])) {
                dp[(size_t)i * (N + 1) + (size_t)j] = 1 + dp[(size_t)(i + 1) * (N + 1) + (size_t)(j + 1)];
            } else {
                int down = dp[(size_t)(i + 1) * (N + 1) + (size_t)j];
                int right = dp[(size_t)i * (N + 1) + (size_t)(j + 1)];
                dp[(size_t)i * (N + 1) + (size_t)j] = (down > right) ? down : right;
            }
        }
    }

    AtomicDest ad;
    if (atomic_dest_open(dst, &ad) != 0) {
        free(dp);
        free(r_toks);
        free(s_toks);
        free(sb_data);
        free(real_data);
        return -1;
    }

    size_t i = 0, j = 0;
    while (i < M && j < N) {
        if (token_eq(&r_toks[i], &s_toks[j])) {
            fwrite(r_toks[i].ptr, 1, r_toks[i].len, ad.fp);
            ++i;
            ++j;
        } else if (dp[(i + 1) * (N + 1) + j] >= dp[i * (N + 1) + (j + 1)]) {
            fwrite(s_toks[j].ptr, 1, s_toks[j].len, ad.fp);
            ++i;
            ++j;
        } else {
            fwrite(s_toks[j].ptr, 1, s_toks[j].len, ad.fp);
            ++j;
        }
    }
    while (j < N) {
        fwrite(s_toks[j].ptr, 1, s_toks[j].len, ad.fp);
        ++j;
    }

    int rc = atomic_dest_commit(&ad, src);
    free(dp);
    free(r_toks);
    free(s_toks);
    free(sb_data);
    free(real_data);
    return rc;
}

static int apply_file_commit(const char *src, const char *dst, SbConflictResolution res, int is_conflict) {
    char xval[8] = {0};
    if (getxattr(src, "user.sandbox.append_only", xval, sizeof(xval)) > 0 && xval[0] == '1') {
        struct stat dst_st;
        if (lstat(dst, &dst_st) == 0 && S_ISREG(dst_st.st_mode)) {
            return commit_append_only_log(src, dst);
        }
    }
    if (!is_conflict || res == SB_CONFLICT_REPLACE) {
        return copy_file_native(src, dst);
    }
    if (res == SB_CONFLICT_TOP) {
        return merge_conflict_top(src, dst);
    }
    if (res == SB_CONFLICT_END) {
        return merge_conflict_end(src, dst);
    }
    if (res == SB_CONFLICT_WORDS) {
        return merge_conflict_words(src, dst);
    }
    if (res == SB_CONFLICT_MARKERS) {
        return merge_conflict_markers(src, dst);
    }
    return copy_file_native(src, dst);
}

/**
 * @brief mkdir -p for real-FS parent directories during commit.
 * Checks existing directories BEFORE calling mkdir() so read-only or restricted
 * ancestor mounts never return spurious EACCES/EROFS.
 */
static int commit_mkdir_p(const char *path) {
    char tmp[4096];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    if (len > 0 && tmp[len - 1] == '/') {
        tmp[len - 1] = '\0';
    }

    uid_t parent_uid = geteuid();
    gid_t parent_gid = getegid();

    for (char *p = tmp + 1;; ++p) {
        bool at_end = *p == '\0';
        if (*p == '/' || at_end) {
            char saved = *p;
            *p = '\0';
            struct stat st;
            if (stat(tmp, &st) == 0 && S_ISDIR(st.st_mode)) {
                parent_uid = st.st_uid;
                parent_gid = st.st_gid;
            } else if (mkdir(tmp, 0755) == 0) {
                if (geteuid() == 0) {
                    int dfd = open(tmp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                    if (dfd >= 0) {
                        if (fchown(dfd, parent_uid, parent_gid) != 0) {
                            // Best-effort ownership preservation
                        }
                        close(dfd);
                    }
                }
            } else if (errno == EEXIST) {
                if (stat(tmp, &st) == 0 && S_ISDIR(st.st_mode)) {
                    parent_uid = st.st_uid;
                    parent_gid = st.st_gid;
                } else {
                    return -1;
                }
            } else {
                return -1;
            }
            *p = saved;
            if (at_end) {
                break;
            }
        }
    }
    return 0;
}

static int delete_path_safe(const char *path) {
    if (!path || path[0] == '\0' || strcmp(path, "/") == 0) {
        errno = EPERM;
        return -1;
    }
    struct stat st;
    if (lstat(path, &st) != 0) {
        return errno == ENOENT ? 0 : -1;
    }
    if (S_ISDIR(st.st_mode)) {
        return sb_rm_rf_safe(path);
    }
    return (unlink(path) == 0 || errno == ENOENT) ? 0 : -1;
}

static int copy_dir_tree_paths(const char *src_dir, const char *dst_dir, mode_t dir_mode) {
    if (!src_dir || !dst_dir) {
        return -1;
    }
    if (sb_rm_rf_safe(dst_dir) != 0) {
        return -1;
    }
    if (mkdir(dst_dir, 0700) != 0) {
        return -1;
    }
    int sfd = open(src_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) {
        sb_rm_rf_safe(dst_dir);
        return -1;
    }
    int dfd = open(dst_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        close(sfd);
        sb_rm_rf_safe(dst_dir);
        return -1;
    }
    struct stat sst;
    bool have_stat = (fstat(sfd, &sst) == 0);
    int rc = snapshot_copy_tree_fd(sfd, -1, dfd, false);
    if (rc == 0) {
        fchmod(dfd, dir_mode & 07777);
        if (have_stat) {
            struct timespec ts[2] = {sst.st_atim, sst.st_mtim};
            futimens(dfd, ts);
        }
    }
    close(dfd);
    close(sfd);
    if (rc != 0) {
        sb_rm_rf_safe(dst_dir);
    }
    return rc;
}

int Sandbox_acquire_commit_lock(const Sandbox *sandbox, int timeout_ms) {
    char lock_dir[4096];
    snprintf(lock_dir, sizeof(lock_dir), "/var/tmp");
    if (sandbox && sandbox->sandbox_root[0] == '/') {
        const char *sl = strrchr(sandbox->sandbox_root, '/');
        if (sl && sl > sandbox->sandbox_root) {
            size_t len = (size_t)(sl - sandbox->sandbox_root);
            if (len < sizeof(lock_dir)) {
                memcpy(lock_dir, sandbox->sandbox_root, len);
                lock_dir[len] = '\0';
            }
        }
    }

    char lock_path[4200];
    int ln = snprintf(lock_path, sizeof(lock_path), "%s/.sandboxshell_commit_%u.lock",
                      lock_dir, (unsigned)getuid());
    if (ln <= 0 || (size_t)ln >= sizeof(lock_path)) {
        return -1;
    }

    int waited_ms = 0;
    bool notified = false;
    while (true) {
        int fd = open(lock_path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) {
            return -1;
        }
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != getuid()) {
            close(fd);
            errno = EACCES;
            return -1;
        }
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
            struct stat st_path;
            if (lstat(lock_path, &st_path) == 0 &&
                st.st_dev == st_path.st_dev && st.st_ino == st_path.st_ino) {
                return fd;
            }
            // Holder unlinked lock_path right before we locked the old inode — retry
            close(fd);
            continue;
        }
        int saved_err = errno;
        close(fd);
        if (saved_err != EWOULDBLOCK && saved_err != EAGAIN && saved_err != EINTR) {
            errno = saved_err;
            return -1;
        }
        if (timeout_ms >= 0 && waited_ms >= timeout_ms) {
            errno = EBUSY;
            return -1;
        }
        if (!notified && waited_ms >= 200) {
            fprintf(stderr, "commit: waiting for another sandbox session to finish committing...\n");
            notified = true;
        }
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 20L * 1000L * 1000L};
        nanosleep(&ts, nullptr);
        waited_ms += 20;
    }
}

void Sandbox_release_commit_lock(int lock_fd) {
    if (lock_fd < 0) {
        return;
    }
    resolve_and_unlink_lock_if_idle(lock_fd, ".sandboxshell_commit_");
    flock(lock_fd, LOCK_UN);
    close(lock_fd);
}

typedef struct {
    char real_path[4096];
    char backup_path[4256];
    char symlink_target[4096];
    bool existed;
    bool was_symlink;
    bool was_dir;
    mode_t orig_mode;
} CommitUndoEntry;

static bool host_changed_since_collect(const PendingEntry *e) {
    if (e->host_existed < 0) {
        return false;
    }
    struct stat st;
    bool exists_now = lstat(e->real_path, &st) == 0;
    if (!e->host_existed) {
        return exists_now;
    }
    if (!exists_now) {
        return true;
    }
    if (S_ISREG(st.st_mode)) {
        if (st.st_size != e->old_size ||
            st.st_mtim.tv_sec != e->host_mtime_sec ||
            st.st_mtim.tv_nsec != e->host_mtime_nsec) {
            return Sandbox_calc_crc(e->real_path) != e->host_crc;
        }
    } else if (S_ISLNK(st.st_mode)) {
        if (st.st_mtim.tv_sec != e->host_mtime_sec ||
            st.st_mtim.tv_nsec != e->host_mtime_nsec) {
            return true;
        }
    }
    return false;
}

static int sandbox_commit_entries_locked(Sandbox *sandbox, PendingList *list,
                                         const int *selected, int n_selected,
                                         bool verify_toctou) {
    if (!sandbox || !list || n_selected < 0) {
        return SB_COMMIT_ERR_AUTH;
    }
    if (n_selected == 0) {
        return 0;
    }

    /* Phase 1: Re-validate host state inside the commit lock before touching
     * any destination file (prevents TOCTOU lost updates during password/menu wait). */
    if (verify_toctou) {
        for (int i = 0; i < n_selected; ++i) {
            const PendingEntry *e = &list->items[selected[i]];
            if (e->kind == SB_PENDING_CONFLICT && e->conflict_resolution == SB_CONFLICT_SKIP) {
                continue;
            }
            if (e->kind != SB_PENDING_CONFLICT && host_changed_since_collect(e)) {
                fprintf(stderr,
                        "commit: aborted — '%s' was modified concurrently on host.\n"
                        "        Re-run 'commit' to review the conflict before applying.\n",
                        e->real_path);
                return SB_COMMIT_ERR_CONFLICT;
            }
        }
    }

    /* Phase 2: All-or-nothing batch apply with backup/undo log. */
    char bak_dir[4200];
    snprintf(bak_dir, sizeof(bak_dir), "%s/.work/commit_bak_%d", sandbox->sandbox_root, (int)getpid());
    sb_rm_rf_safe(bak_dir);
    sb_mkdir_p_local(bak_dir);

    CommitUndoEntry *undo = calloc((size_t)n_selected, sizeof(CommitUndoEntry));
    int *applied_sel = calloc((size_t)n_selected, sizeof(int));
    if (!undo || !applied_sel) {
        free(undo);
        free(applied_sel);
        sb_rm_rf_safe(bak_dir);
        return SB_COMMIT_ERR_IO;
    }

    int n_undo = 0;
    int committed = 0;
    bool batch_ok = true;

    for (int i = 0; i < n_selected; ++i) {
        const PendingEntry *e = &list->items[selected[i]];
        if (sb_is_protected_shadow_path(e->real_path)) {
            continue;
        }
        bool is_conflict = e->kind == SB_PENDING_CONFLICT;
        SbConflictResolution res = is_conflict ? e->conflict_resolution : SB_CONFLICT_REPLACE;
        if (is_conflict && res == SB_CONFLICT_SKIP) {
            continue;
        }

        CommitUndoEntry *u = &undo[n_undo];
        snprintf(u->real_path, sizeof(u->real_path), "%s", e->real_path);

        struct stat hst;
        bool dir_already_removed = false;
        if (lstat(e->real_path, &hst) == 0) {
            u->existed = true;
            if (S_ISLNK(hst.st_mode)) {
                u->was_symlink = true;
                ssize_t rl = readlink(e->real_path, u->symlink_target, sizeof(u->symlink_target) - 1);
                if (rl < 0) {
                    batch_ok = false;
                    break;
                }
                u->symlink_target[rl] = '\0';
            } else if (S_ISDIR(hst.st_mode)) {
                u->was_dir = true;
                u->orig_mode = hst.st_mode & 07777;
                snprintf(u->backup_path, sizeof(u->backup_path), "%s/bak_%d", bak_dir, n_undo);
                if (strcmp(e->real_path, "/") == 0) {
                    fprintf(stderr, "  \xe2\x9c\x97 refusing to delete root directory '/'\n");
                    batch_ok = false;
                    break;
                }
                if (rename(e->real_path, u->backup_path) == 0) {
                    dir_already_removed = true;
                } else if (errno == EXDEV) {
                    if (copy_dir_tree_paths(e->real_path, u->backup_path, u->orig_mode) != 0) {
                        fprintf(stderr, "  \xe2\x9c\x97 failed to back up dir: %s (%s)\n", e->real_path, strerror(errno));
                        batch_ok = false;
                        break;
                    }
                    if (sb_rm_rf_safe(e->real_path) != 0) {
                        fprintf(stderr, "  \xe2\x9c\x97 failed to delete: %s (%s)\n", e->real_path, strerror(errno));
                        ++n_undo;
                        batch_ok = false;
                        break;
                    }
                    dir_already_removed = true;
                } else {
                    fprintf(stderr, "  \xe2\x9c\x97 failed to delete: %s (%s)\n", e->real_path, strerror(errno));
                    batch_ok = false;
                    break;
                }
            } else if (S_ISREG(hst.st_mode)) {
                snprintf(u->backup_path, sizeof(u->backup_path), "%s/bak_%d", bak_dir, n_undo);
                if (copy_file_native(e->real_path, u->backup_path) != 0) {
                    batch_ok = false;
                    break;
                }
            }
        }

        bool is_delete = (e->kind == SB_PENDING_DELETE) || (e->is_delete_conflict != 0);
        int op_rc = 0;
        if (is_delete) {
            if (dir_already_removed) {
                printf("  \xe2\x9c\x93 [DELETE] %s\n", e->real_path);
            } else if (delete_path_safe(e->real_path) != 0) {
                fprintf(stderr, "  \xe2\x9c\x97 failed to delete: %s (%s)\n", e->real_path, strerror(errno));
                op_rc = -1;
            } else {
                printf("  \xe2\x9c\x93 [DELETE] %s\n", e->real_path);
            }
        } else {
            char parent[4096];
            snprintf(parent, sizeof(parent), "%s", e->real_path);
            char *sl = strrchr(parent, '/');
            if (sl && sl > parent) {
                *sl = '\0';
                if (commit_mkdir_p(parent) != 0) {
                    fprintf(stderr, "  \xe2\x9c\x97 failed to create dir: %s\n", parent);
                    op_rc = -1;
                }
            }
            if (op_rc == 0 && e->is_symlink) {
                char link_target[4096];
                ssize_t n = readlink(e->src_path, link_target, sizeof(link_target) - 1);
                if (n <= 0) {
                    op_rc = -1;
                } else {
                    link_target[n] = '\0';
                    if (atomic_replace_symlink(link_target, e->real_path) != 0) {
                        fprintf(stderr, "  \xe2\x9c\x97 failed symlink: %s\n", e->real_path);
                        op_rc = -1;
                    } else {
                        printf("  \xe2\x9c\x93 [%s] %s -> %s\n",
                               e->kind == SB_PENDING_NEW ? "NEW   " : "MODIFY",
                               e->real_path, link_target);
                    }
                }
            } else if (op_rc == 0) {
                if (apply_file_commit(e->src_path, e->real_path, res, is_conflict ? 1 : 0) != 0) {
                    fprintf(stderr, "  \xe2\x9c\x97 failed: %s\n", e->real_path);
                    op_rc = -1;
                } else {
                    const char *tag;
                    if (e->kind == SB_PENDING_NEW) {
                        tag = "NEW     ";
                    } else if (!is_conflict) {
                        tag = "MODIFY  ";
                    } else if (res == SB_CONFLICT_TOP) {
                        tag = "CONFLICT: TOP    ";
                    } else if (res == SB_CONFLICT_END) {
                        tag = "CONFLICT: END    ";
                    } else if (res == SB_CONFLICT_WORDS) {
                        tag = "CONFLICT: WORDS  ";
                    } else if (res == SB_CONFLICT_MARKERS) {
                        tag = "CONFLICT: MARKERS";
                    } else {
                        tag = "CONFLICT: REPLACE";
                    }
                    printf("  \xe2\x9c\x93 [%s] %s\n", tag, e->real_path);
                }
            }
        }

        if (op_rc != 0) {
            if (dir_already_removed) {
                ++n_undo;
            }
            batch_ok = false;
            break;
        }
        applied_sel[n_undo] = selected[i];
        ++n_undo;
        ++committed;
    }

    if (!batch_ok) {
        fprintf(stderr, "commit: error occurred — rolling back %d already-applied file(s) for atomicity...\n", n_undo);
        for (int k = n_undo - 1; k >= 0; --k) {
            const CommitUndoEntry *u = &undo[k];
            if (!u->existed) {
                delete_path_safe(u->real_path);
            } else if (u->was_symlink) {
                atomic_replace_symlink(u->symlink_target, u->real_path);
            } else if (u->was_dir && u->backup_path[0] != '\0') {
                delete_path_safe(u->real_path);
                if (rename(u->backup_path, u->real_path) != 0) {
                    copy_dir_tree_paths(u->backup_path, u->real_path, u->orig_mode);
                }
            } else if (u->backup_path[0] != '\0') {
                copy_file_native(u->backup_path, u->real_path);
            }
        }
        free(undo);
        free(applied_sel);
        sb_rm_rf_safe(bak_dir);
        return SB_COMMIT_ERR_IO;
    }

    /* Phase 3: Cleanup backup dir, clean committed OverlayFS upper/whiteout entries,
     * update mirror sidecars, and advance session baseline timestamp. */
    char upper_prefix[4096 + 16];
    char upper_snap_prefix[4096 + 16];
    snprintf(upper_prefix, sizeof(upper_prefix), "%s/upper/", sandbox->sandbox_root);
    snprintf(upper_snap_prefix, sizeof(upper_snap_prefix), "%s/upper_snap/", sandbox->sandbox_root);
    size_t upper_prefix_len = strlen(upper_prefix);
    size_t upper_snap_prefix_len = strlen(upper_snap_prefix);

    for (int k = 0; k < n_undo; ++k) {
        const PendingEntry *e = &list->items[applied_sel[k]];
        bool is_delete = (e->kind == SB_PENDING_DELETE) || (e->is_delete_conflict != 0);
        bool is_upper_src = e->src_path[0] != '\0' &&
                            (strncmp(e->src_path, upper_prefix, upper_prefix_len) == 0 ||
                             strncmp(e->src_path, upper_snap_prefix, upper_snap_prefix_len) == 0);
        if (e->whiteout_path[0] != '\0') {
            unlink(e->whiteout_path);
        } else if (is_upper_src) {
            unlink(e->src_path);
        }
        if (is_delete) {
            Sandbox_remove_sidecar(sandbox, e->real_path);
        } else if (e->src_path[0] != '\0' && !is_upper_src) {
            sb_write_sidecar_crc(sandbox->sandbox_root, e->real_path, Sandbox_calc_crc(e->real_path));
        }

        /* Keep lower_snap in sync for committed entries so subsequent commands
         * in this same sandbox session read their own committed state while
         * leaving uncommitted entries frozen at T0. */
        if (e->has_base && e->base_path[0] != '\0') {
            if (is_delete) {
                sb_rm_rf_safe(e->base_path);
            } else {
                char bp_parent[4096];
                snprintf(bp_parent, sizeof(bp_parent), "%s", e->base_path);
                char *bsl = strrchr(bp_parent, '/');
                if (bsl && bsl > bp_parent) {
                    *bsl = '\0';
                    sb_mkdir_p_local(bp_parent);
                }
                struct stat hst;
                if (lstat(e->real_path, &hst) == 0) {
                    if (S_ISLNK(hst.st_mode)) {
                        char lt[4096];
                        ssize_t ln = readlink(e->real_path, lt, sizeof(lt) - 1);
                        if (ln > 0) {
                            lt[ln] = '\0';
                            atomic_replace_symlink(lt, e->base_path);
                        }
                    } else if (S_ISREG(hst.st_mode)) {
                        copy_file_native(e->real_path, e->base_path);
                    }
                }
            }
        }
    }

    sb_refresh_baseline(sandbox);
    free(undo);
    free(applied_sel);
    sb_rm_rf_safe(bak_dir);
    return committed;
}

static bool entry_needs_root_privilege(const PendingEntry *e) {
    if (!e || geteuid() == 0) {
        return false;
    }
    char anc[4096];
    snprintf(anc, sizeof(anc), "%s", e->real_path);
    char *sl = strrchr(anc, '/');
    if (sl) {
        if (sl == anc) {
            anc[1] = '\0';
        } else {
            *sl = '\0';
        }
    }
    // Walk up to the nearest existing ancestor directory
    struct stat pst;
    while (anc[0] == '/') {
        if (stat(anc, &pst) == 0 && S_ISDIR(pst.st_mode)) {
            break;
        }
        char *prev = strrchr(anc, '/');
        if (!prev) {
            break;
        }
        if (prev == anc) {
            anc[1] = '\0';
            if (stat(anc, &pst) != 0) {
                return true;
            }
            break;
        }
        *prev = '\0';
    }
    if (access(anc, W_OK | X_OK) != 0) {
        return true;
    }

    struct stat dst_st;
    if (lstat(e->real_path, &dst_st) == 0) {
        if ((pst.st_mode & S_ISVTX) != 0 &&
            dst_st.st_uid != geteuid() &&
            pst.st_uid != geteuid()) {
            return true;
        }
        if (S_ISREG(dst_st.st_mode) && access(e->real_path, R_OK) != 0) {
            return true;
        }
    }
    return false;
}

static bool batch_needs_root_privilege(const PendingList *list, const int *selected, int n_selected) {
    if (geteuid() == 0 || !list || !selected) {
        return false;
    }
    for (int i = 0; i < n_selected; ++i) {
        const PendingEntry *e = &list->items[selected[i]];
        if (e->kind == SB_PENDING_CONFLICT && e->conflict_resolution == SB_CONFLICT_SKIP) {
            continue;
        }
        if (entry_needs_root_privilege(e)) {
            return true;
        }
    }
    return false;
}

static constexpr uint32_t COMMIT_MANIFEST_MAGIC = 0x5342434DU; /* "SBCM" */
static constexpr uint32_t COMMIT_MANIFEST_VERSION = 1U;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uid_t orig_uid;
    gid_t orig_gid;
    int64_t baseline_sec;
    int64_t baseline_nsec;
    int verify_toctou;
    int count;
} CommitManifestHeader;

static bool write_all_fd(int fd, const void *buf, size_t len) {
    const char *p = buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

static bool read_all_fd(int fd, void *buf, size_t len) {
    char *p = buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

/**
 * @brief Invoke `sudo -S <self> --internal-commit-helper` ONCE for the whole batch
 * when committing paths outside user-writable directories. Password is fed
 * via an anonymous pipe (never in argv/env/files) and zero shell is used.
 */
static int sandbox_commit_via_sudo_helper(Sandbox *sandbox, PendingList *list,
                                          const int *selected, int n_selected,
                                          bool verify_toctou, const char *password) {
    char exe_path[4096];
    if (!sb_resolve_self_exe(exe_path, sizeof(exe_path))) {
        return SB_COMMIT_ERR_PERM;
    }
    struct stat exe_st;
    if (lstat(exe_path, &exe_st) != 0 ||
        !S_ISREG(exe_st.st_mode) ||
        (exe_st.st_uid != 0 && exe_st.st_uid != getuid()) ||
        (exe_st.st_mode & 0002) != 0 ||
        access(exe_path, X_OK) != 0) {
        fprintf(stderr, "commit: executable '%s' is missing or unsafe to invoke via sudo\n", exe_path);
        return SB_COMMIT_ERR_PERM;
    }

    char work_dir[4128];
    snprintf(work_dir, sizeof(work_dir), "%s/.work", sandbox->sandbox_root);
    sb_mkdir_p_local(work_dir);

    char manifest_path[4200];
    char result_path[4224];
    pid_t self_pid = getpid();
    snprintf(manifest_path, sizeof(manifest_path), "%s/commit_man_%d", work_dir, (int)self_pid);
    snprintf(result_path, sizeof(result_path), "%s.res", manifest_path);
    unlink(manifest_path);
    unlink(result_path);

    int mfd = open(manifest_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (mfd < 0) {
        return SB_COMMIT_ERR_IO;
    }
    CommitManifestHeader hdr = {
        .magic = COMMIT_MANIFEST_MAGIC,
        .version = COMMIT_MANIFEST_VERSION,
        .orig_uid = getuid(),
        .orig_gid = getgid(),
        .baseline_sec = sandbox->baseline_sec,
        .baseline_nsec = sandbox->baseline_nsec,
        .verify_toctou = verify_toctou ? 1 : 0,
        .count = n_selected,
    };
    bool ok = write_all_fd(mfd, &hdr, sizeof(hdr));
    for (int i = 0; ok && i < n_selected; ++i) {
        ok = write_all_fd(mfd, &list->items[selected[i]], sizeof(PendingEntry));
    }
    if (close(mfd) != 0) {
        ok = false;
    }
    if (!ok) {
        unlink(manifest_path);
        return SB_COMMIT_ERR_IO;
    }

    int rfd = open(result_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (rfd < 0) {
        unlink(manifest_path);
        return SB_COMMIT_ERR_IO;
    }
    close(rfd);

    int pw_pipe[2];
    if (pipe(pw_pipe) != 0) {
        unlink(manifest_path);
        unlink(result_path);
        return SB_COMMIT_ERR_IO;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pw_pipe[0]);
        close(pw_pipe[1]);
        unlink(manifest_path);
        unlink(result_path);
        return SB_COMMIT_ERR_IO;
    }
    if (pid == 0) {
        close(pw_pipe[1]);
        if (dup2(pw_pipe[0], STDIN_FILENO) < 0) {
            _exit(126);
        }
        close(pw_pipe[0]);
        char *sudo_argv[] = {
            "sudo", "-S", "-p", "",
            exe_path, "--internal-commit-helper",
            sandbox->sandbox_root, manifest_path,
            nullptr
        };
        execvp("sudo", sudo_argv);
        _exit(127);
    }

    close(pw_pipe[0]);
    void (*old_sigpipe)(int) = signal(SIGPIPE, SIG_IGN);
    if (password) {
        size_t plen = strlen(password);
        if (plen > 0) {
            write_all_fd(pw_pipe[1], password, plen);
        }
        write_all_fd(pw_pipe[1], "\n", 1);
    }
    close(pw_pipe[1]);
    signal(SIGPIPE, old_sigpipe);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        // retry
    }

    int helper_result = SB_COMMIT_ERR_PERM;
    int res_fd = open(result_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (res_fd >= 0) {
        int val = 0;
        if (read_all_fd(res_fd, &val, sizeof(val))) {
            helper_result = val;
        }
        close(res_fd);
    }

    unlink(manifest_path);
    unlink(result_path);

    if (helper_result >= 0) {
        sb_refresh_baseline(sandbox);
    }
    return helper_result;
}

int Sandbox_run_commit_helper(const char *sandbox_root, const char *manifest_path) {
    if (!sandbox_root || !manifest_path || sandbox_root[0] != '/') {
        return 1;
    }
    // Defense in depth: ensure manifest lives strictly inside <sandbox_root>/.work/
    char expected_prefix[4128];
    snprintf(expected_prefix, sizeof(expected_prefix), "%s/.work/", sandbox_root);
    if (strncmp(manifest_path, expected_prefix, strlen(expected_prefix)) != 0 ||
        strstr(manifest_path, "..") != nullptr) {
        return 1;
    }

    int mfd = open(manifest_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (mfd < 0) {
        return 1;
    }
    CommitManifestHeader hdr;
    if (!read_all_fd(mfd, &hdr, sizeof(hdr)) ||
        hdr.magic != COMMIT_MANIFEST_MAGIC ||
        hdr.version != COMMIT_MANIFEST_VERSION ||
        hdr.count < 0 || hdr.count > 1000000) {
        close(mfd);
        return 1;
    }

    PendingList list = {0};
    list.count = hdr.count;
    list.capacity = hdr.count;
    int *selected = nullptr;
    if (hdr.count > 0) {
        list.items = calloc((size_t)hdr.count, sizeof(PendingEntry));
        selected = malloc((size_t)hdr.count * sizeof(int));
        if (!list.items || !selected) {
            free(list.items);
            free(selected);
            close(mfd);
            return 1;
        }
        for (int i = 0; i < hdr.count; ++i) {
            if (!read_all_fd(mfd, &list.items[i], sizeof(PendingEntry))) {
                free(list.items);
                free(selected);
                close(mfd);
                return 1;
            }
            selected[i] = i;
        }
    }
    close(mfd);

    Sandbox sb = {0};
    snprintf(sb.sandbox_root, sizeof(sb.sandbox_root), "%s", sandbox_root);
    sb.baseline_sec = hdr.baseline_sec;
    sb.baseline_nsec = hdr.baseline_nsec;
    sb.is_active = 1;

    int res = sandbox_commit_entries_locked(&sb, &list, selected, hdr.count, hdr.verify_toctou != 0);

    // Ensure any updated sidecars under .sandbox_meta stay owned by orig_uid
    if (res > 0 && geteuid() == 0) {
        for (int i = 0; i < hdr.count; ++i) {
            char sc[8448];
            sb_sidecar_path(sandbox_root, list.items[i].real_path, sc, sizeof(sc));
            int sfd = open(sc, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (sfd >= 0) {
                if (fchown(sfd, hdr.orig_uid, hdr.orig_gid) != 0) {
                    // Best effort
                }
                close(sfd);
            }
        }
    }

    free(list.items);
    free(selected);

    char result_path[4224];
    snprintf(result_path, sizeof(result_path), "%s.res", manifest_path);
    int rfd = open(result_path, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC);
    if (rfd >= 0) {
        write_all_fd(rfd, &res, sizeof(res));
        close(rfd);
    }
    return res >= 0 ? 0 : 1;
}

void Sandbox_set_max_auth_attempts(Sandbox *sandbox, int max_attempts) {
    if (!sandbox || max_attempts < 1) {
        return;
    }
    sandbox->max_commit_auth_attempts = max_attempts;
}

int Sandbox_get_max_auth_attempts(const Sandbox *sandbox) {
    if (!sandbox || sandbox->max_commit_auth_attempts < 1) {
        return SB_DEFAULT_MAX_AUTH_ATTEMPTS;
    }
    return sandbox->max_commit_auth_attempts;
}

int Sandbox_get_auth_failures(const Sandbox *sandbox) {
    if (!sandbox || sandbox->commit_auth_failures < 0) {
        return 0;
    }
    return sandbox->commit_auth_failures;
}

int Sandbox_commit_selected(Sandbox *sandbox, const char *username, const char *password,
                            PendingList *list, const int *selected, int n_selected) {
    if (!sandbox || !username || !password || !list || !selected || n_selected <= 0) {
        return SB_COMMIT_ERR_AUTH;
    }

    if (!Sandbox_verify_password(username, password)) {
        int limit = Sandbox_get_max_auth_attempts(sandbox);
        ++sandbox->commit_auth_failures;
        if (sandbox->commit_auth_failures >= limit) {
            Sandbox_rollback_all(sandbox);
            sandbox->commit_auth_failures = 0;
            return SB_COMMIT_ERR_AUTH_ROLLBACK;
        }
        return SB_COMMIT_ERR_AUTH;
    }
    sandbox->commit_auth_failures = 0;

    for (int i = 0; i < n_selected; ++i) {
        int idx = selected[i];
        if (idx < 0 || idx >= list->count) {
            return SB_COMMIT_ERR_AUTH;
        }
    }

    int lock_fd = Sandbox_acquire_commit_lock(sandbox, 5000);
    if (lock_fd < 0) {
        return SB_COMMIT_ERR_BUSY;
    }

    int result = batch_needs_root_privilege(list, selected, n_selected)
                     ? sandbox_commit_via_sudo_helper(sandbox, list, selected, n_selected, true, password)
                     : sandbox_commit_entries_locked(sandbox, list, selected, n_selected, true);
    Sandbox_release_commit_lock(lock_fd);
    return result;
}

static bool is_valid_savepoint_name(const char *name) {
    if (!name || name[0] == '\0' || name[0] == '-') {
        return false;
    }
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return false;
    }
    size_t len = 0;
    for (const char *p = name; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == '_' || c == '-' || c == '.')) {
            return false;
        }
        ++len;
        if (len >= 64) {
            return false;
        }
    }
    if (strstr(name, "..") != nullptr) {
        return false;
    }
    return true;
}

static bool is_snapshot_skip_entry(const char *name) {
    return strcmp(name, ".") == 0 ||
           strcmp(name, "..") == 0 ||
           strcmp(name, ".snapshots") == 0 ||
           strcmp(name, "lower_snap") == 0 ||
           strcmp(name, ".work") == 0 ||
           strcmp(name, ".sandbox_bin") == 0;
}

static constexpr off_t SNAPSHOT_DEDUP_MIN_BYTES = 4096;

static void snapshot_copy_xattrs_fd(int sfd, int dfd) {
    char list_buf[4096];
    ssize_t list_len = flistxattr(sfd, list_buf, sizeof(list_buf));
    if (list_len <= 0 || (size_t)list_len > sizeof(list_buf)) {
        return;
    }
    char val_buf[4096];
    for (ssize_t off = 0; off < list_len;) {
        const char *name = list_buf + off;
        size_t nlen = strlen(name);
        off += (ssize_t)nlen + 1;
        if (strncmp(name, "user.", 5) != 0) {
            continue;
        }
        ssize_t vlen = fgetxattr(sfd, name, val_buf, sizeof(val_buf));
        if (vlen >= 0) {
            fsetxattr(dfd, name, val_buf, (size_t)vlen, 0);
        }
    }
}

static int snapshot_copy_reg_fd(int src_dirfd, int prev_dirfd, int dst_dirfd,
                                const char *name, const struct stat *st) {
    // Deduplicate large immutable files against the previous snapshot (never against live upperdir)
    if (prev_dirfd >= 0 && st->st_size >= SNAPSHOT_DEDUP_MIN_BYTES) {
        struct stat pst;
        if (fstatat(prev_dirfd, name, &pst, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISREG(pst.st_mode) &&
            pst.st_size == st->st_size &&
            (pst.st_mode & 07777) == (st->st_mode & 07777) &&
            pst.st_mtim.tv_sec == st->st_mtim.tv_sec &&
            pst.st_mtim.tv_nsec == st->st_mtim.tv_nsec &&
            pst.st_ino != st->st_ino) {
            if (linkat(prev_dirfd, name, dst_dirfd, name, 0) == 0) {
                return 0;
            }
        }
    }

    int sfd = openat(src_dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) {
        return -1;
    }

    int dfd = openat(dst_dirfd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (dfd < 0) {
        close(sfd);
        return -1;
    }

    bool ok = true;
    bool cloned = false;
#ifdef FICLONE
    if (ioctl(dfd, FICLONE, sfd) == 0) {
        cloned = true;
    }
#endif
    if (!cloned) {
        char buf[65536];
        while (true) {
            ssize_t n = read(sfd, buf, sizeof(buf));
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                ok = false;
                break;
            }
            if (n == 0) {
                break;
            }
            size_t off = 0;
            while (off < (size_t)n) {
                ssize_t w = write(dfd, buf + off, (size_t)n - off);
                if (w < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    ok = false;
                    break;
                }
                off += (size_t)w;
            }
            if (!ok) {
                break;
            }
        }
    }

    if (ok) {
        if (fchmod(dfd, st->st_mode & 07777) != 0) {
            ok = false;
        }
        snapshot_copy_xattrs_fd(sfd, dfd);
        struct timespec times[2] = {st->st_atim, st->st_mtim};
        futimens(dfd, times);
    }

    close(sfd);
    if (close(dfd) != 0) {
        ok = false;
    }
    if (!ok) {
        unlinkat(dst_dirfd, name, 0);
        return -1;
    }
    return 0;
}

static int snapshot_copy_tree_fd(int src_dirfd, int prev_dirfd, int dst_dirfd, bool skip_root_infra) {
    int dup_fd = dup(src_dirfd);
    if (dup_fd < 0) {
        return -1;
    }
    DIR *dir = fdopendir(dup_fd);
    if (!dir) {
        close(dup_fd);
        return -1;
    }

    int rc = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != nullptr) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        if (skip_root_infra && is_snapshot_skip_entry(ent->d_name)) {
            continue;
        }

        struct stat st;
        if (fstatat(src_dirfd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            continue;
        }

        if (S_ISDIR(st.st_mode)) {
            if (mkdirat(dst_dirfd, ent->d_name, 0700) != 0 && errno != EEXIST) {
                rc = -1;
                continue;
            }
            int sub_src = openat(src_dirfd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            int sub_dst = openat(dst_dirfd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            int sub_prev = (prev_dirfd >= 0)
                               ? openat(prev_dirfd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                               : -1;
            if (sub_src >= 0 && sub_dst >= 0) {
                if (snapshot_copy_tree_fd(sub_src, sub_prev, sub_dst, false) != 0) {
                    rc = -1;
                }
                snapshot_copy_xattrs_fd(sub_src, sub_dst);
                fchmod(sub_dst, st.st_mode & 07777);
                struct timespec times[2] = {st.st_atim, st.st_mtim};
                futimens(sub_dst, times);
            }
            if (sub_prev >= 0) {
                close(sub_prev);
            }
            if (sub_dst >= 0) {
                close(sub_dst);
            }
            if (sub_src >= 0) {
                close(sub_src);
            }
        } else if (S_ISLNK(st.st_mode)) {
            char target[4096];
            ssize_t len = readlinkat(src_dirfd, ent->d_name, target, sizeof(target) - 1);
            if (len >= 0) {
                target[len] = '\0';
                if (symlinkat(target, dst_dirfd, ent->d_name) != 0) {
                    rc = -1;
                }
            }
        } else if (S_ISREG(st.st_mode)) {
            if (snapshot_copy_reg_fd(src_dirfd, prev_dirfd, dst_dirfd, ent->d_name, &st) != 0) {
                rc = -1;
            }
        } else if (S_ISCHR(st.st_mode) || S_ISFIFO(st.st_mode)) {
            // OverlayFS whiteouts (0:0 char devices) or FIFOs: best-effort
            mknodat(dst_dirfd, ent->d_name, st.st_mode, st.st_rdev);
        }
    }

    closedir(dir);
    return rc;
}

static int snapshot_capture_dedup(const char *sandbox_root, const char *snap_dir, const char *prev_snap_dir) {
    if (sb_rm_rf_safe(snap_dir) != 0) {
        return -1;
    }
    if (sb_mkdir_p_local(snap_dir) != 0) {
        return -1;
    }

    int src_fd = open(sandbox_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (src_fd < 0) {
        return -1;
    }
    int dst_fd = open(snap_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dst_fd < 0) {
        close(src_fd);
        return -1;
    }
    int prev_fd = prev_snap_dir && prev_snap_dir[0] != '\0'
                      ? open(prev_snap_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
                      : -1;

    int rc = snapshot_copy_tree_fd(src_fd, prev_fd, dst_fd, true);
    if (prev_fd >= 0) {
        close(prev_fd);
    }
    close(dst_fd);
    close(src_fd);
    return rc;
}

static int snapshot_restore(const char *sandbox_root, const char *snap_dir) {
    struct stat st;
    if (stat(snap_dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return -1;
    }

    // Remove all non-infrastructure entries (and .work) from sandbox_root
    DIR *dir = opendir(sandbox_root);
    if (!dir) {
        return -1;
    }
    struct dirent *ent;
    while ((ent = readdir(dir)) != nullptr) {
        if (strcmp(ent->d_name, ".") == 0 ||
            strcmp(ent->d_name, "..") == 0 ||
            strcmp(ent->d_name, ".snapshots") == 0 ||
            strcmp(ent->d_name, ".sandbox_bin") == 0) {
            continue;
        }
        char to_remove[8192];
        int n = snprintf(to_remove, sizeof(to_remove), "%s/%s", sandbox_root, ent->d_name);
        if (n < 0 || (size_t)n >= sizeof(to_remove)) {
            continue;
        }
        sb_rm_rf_safe(to_remove);
    }
    closedir(dir);

    char work_dir[4096 + 16];
    snprintf(work_dir, sizeof(work_dir), "%s/.work", sandbox_root);
    sb_mkdir_p_local(work_dir);

    // Restore all captured entries from snap_dir back into sandbox_root (never hardlink live files to .snapshots)
    int snap_fd = open(snap_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (snap_fd < 0) {
        return -1;
    }
    int root_fd = open(sandbox_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root_fd < 0) {
        close(snap_fd);
        return -1;
    }

    int rc = snapshot_copy_tree_fd(snap_fd, -1, root_fd, false);
    close(root_fd);
    close(snap_fd);
    return rc;
}

int Sandbox_savepoint_create(Sandbox *sandbox, const char *name, char *out_id, size_t out_id_size) {
    if (!sandbox) {
        return -1;
    }

    char id_buf[64];
    if (name && name[0] != '\0') {
        if (!is_valid_savepoint_name(name)) {
            fprintf(stderr, "savepoint: invalid name '%s' (allowed: [A-Za-z0-9_.-], no '..' or leading '-')\n", name);
            return -1;
        }
        snprintf(id_buf, sizeof(id_buf), "%s", name);
    } else {
        ++sandbox->savepoint_counter;
        snprintf(id_buf, sizeof(id_buf), "%d", sandbox->savepoint_counter);
    }

    if (out_id && out_id_size > 0) {
        snprintf(out_id, out_id_size, "%s", id_buf);
    }

    char snap_dir[4096 + 128];
    snprintf(snap_dir, sizeof(snap_dir), "%s/.snapshots/sp_%s", sandbox->sandbox_root, id_buf);
    char prev_dir[4096 + 128];
    const char *prev_ptr = nullptr;
    if (sandbox->hist_counter > 0) {
        snprintf(prev_dir, sizeof(prev_dir), "%s/.snapshots/hist_%d", sandbox->sandbox_root, sandbox->hist_counter);
        prev_ptr = prev_dir;
    }
    return snapshot_capture_dedup(sandbox->sandbox_root, snap_dir, prev_ptr);
}

static constexpr int MAX_HISTORY_SNAPSHOTS = 30;

int Sandbox_checkpoint_history(Sandbox *sandbox, [[maybe_unused]] const char *cmd_str) {
    if (!sandbox) {
        return -1;
    }

    char prev_dir[4096 + 128];
    const char *prev_ptr = nullptr;
    if (sandbox->hist_counter > 0) {
        snprintf(prev_dir, sizeof(prev_dir), "%s/.snapshots/hist_%d", sandbox->sandbox_root, sandbox->hist_counter);
        prev_ptr = prev_dir;
    }

    ++sandbox->hist_counter;
    char snap_dir[4096 + 128];
    snprintf(snap_dir, sizeof(snap_dir), "%s/.snapshots/hist_%d", sandbox->sandbox_root, sandbox->hist_counter);

    int rc = snapshot_capture_dedup(sandbox->sandbox_root, snap_dir, prev_ptr);

    if (sandbox->hist_counter > MAX_HISTORY_SNAPSHOTS) {
        int old_idx = sandbox->hist_counter - MAX_HISTORY_SNAPSHOTS;
        char old_dir[4096 + 128];
        snprintf(old_dir, sizeof(old_dir), "%s/.snapshots/hist_%d", sandbox->sandbox_root, old_idx);
        sb_rm_rf_safe(old_dir);
    }

    return rc == 0 ? sandbox->hist_counter : -1;
}

int Sandbox_rollback_all(Sandbox *sandbox) {
    if (!sandbox) {
        return -1;
    }

    char snap_dir[4096 + 128];
    snprintf(snap_dir, sizeof(snap_dir), "%s/.snapshots/clean", sandbox->sandbox_root);

    int rc = snapshot_restore(sandbox->sandbox_root, snap_dir);
    if (rc == 0) {
        sandbox->commit_auth_failures = 0;
        sb_refresh_baseline(sandbox);
    }
    return rc;
}

int Sandbox_rollback_to_savepoint(Sandbox *sandbox, const char *name) {
    if (!sandbox || !name || name[0] == '\0') {
        return -1;
    }
    if (!is_valid_savepoint_name(name)) {
        return -1;
    }

    char snap_dir[4096 + 128];
    snprintf(snap_dir, sizeof(snap_dir), "%s/.snapshots/sp_%s", sandbox->sandbox_root, name);

    struct stat st;
    if (stat(snap_dir, &st) != 0) {
        if (strncmp(name, "sp_", 3) == 0 && is_valid_savepoint_name(name + 3)) {
            snprintf(snap_dir, sizeof(snap_dir), "%s/.snapshots/sp_%s", sandbox->sandbox_root, name + 3);
        } else if (strncmp(name, "sp", 2) == 0 && isdigit((unsigned char)name[2]) && is_valid_savepoint_name(name + 2)) {
            snprintf(snap_dir, sizeof(snap_dir), "%s/.snapshots/sp_%s", sandbox->sandbox_root, name + 2);
        }
        if (stat(snap_dir, &st) != 0) {
            return -1;
        }
    }

    return snapshot_restore(sandbox->sandbox_root, snap_dir);
}

int Sandbox_rollback_history(Sandbox *sandbox, int steps) {
    if (!sandbox || steps <= 0) {
        return -1;
    }
    int target_idx = sandbox->hist_counter - steps + 1;
    if (target_idx <= 0) {
        return Sandbox_rollback_all(sandbox);
    }
    char snap_dir[4096 + 128];
    snprintf(snap_dir, sizeof(snap_dir), "%s/.snapshots/hist_%d", sandbox->sandbox_root, target_idx);
    struct stat st;
    if (stat(snap_dir, &st) != 0) {
        return -1;
    }
    sandbox->hist_counter = target_idx - 1;
    return snapshot_restore(sandbox->sandbox_root, snap_dir);
}

int Sandbox_rollback_selected(Sandbox *sandbox, PendingList *list, const int *selected, int n_selected) {
    if (!sandbox || !list || !selected || n_selected <= 0) {
        return -1;
    }

    for (int i = 0; i < n_selected; ++i) {
        int idx = selected[i];
        if (idx < 0 || idx >= list->count) {
            return -1;
        }
    }

    char upper_prefix[4096 + 16];
    char upper_snap_prefix[4096 + 16];
    snprintf(upper_prefix, sizeof(upper_prefix), "%s/upper/", sandbox->sandbox_root);
    snprintf(upper_snap_prefix, sizeof(upper_snap_prefix), "%s/upper_snap/", sandbox->sandbox_root);
    size_t upper_prefix_len = strlen(upper_prefix);
    size_t upper_snap_prefix_len = strlen(upper_snap_prefix);

    int rolled_back = 0;
    for (int i = 0; i < n_selected; ++i) {
        const PendingEntry *e = &list->items[selected[i]];
        bool ok = false;
        bool is_upper_src = e->src_path[0] != '\0' &&
                            (strncmp(e->src_path, upper_prefix, upper_prefix_len) == 0 ||
                             strncmp(e->src_path, upper_snap_prefix, upper_snap_prefix_len) == 0);

        // Case 1: OverlayFS whiteout (DELETE / DELETE conflict)
        if (e->whiteout_path[0] != '\0') {
            if (unlink(e->whiteout_path) == 0 || errno == ENOENT) {
                ok = true;
            }
        }
        // Case 2: OverlayFS upperdir file or symlink (NEW / MODIFY / CONFLICT)
        else if (is_upper_src) {
            if (unlink(e->src_path) == 0 || errno == ENOENT) {
                ok = true;
            }
        }
        // Case 3: Mirror-backed entry (non-OverlayFS workspace)
        else {
            char mirror_path[8192];
            int mn = snprintf(mirror_path, sizeof(mirror_path), "%s%s", sandbox->sandbox_root, e->real_path);
            if (mn <= 0 || (size_t)mn >= sizeof(mirror_path)) {
                continue;
            }

            if (e->kind == SB_PENDING_NEW) {
                if (unlink(mirror_path) == 0 || errno == ENOENT) {
                    Sandbox_remove_sidecar(sandbox, e->real_path);
                    ok = true;
                }
            } else {
                /* Restore original baseline from .snapshots/clean if available,
                 * otherwise restore directly from the untouched host file. */
                char clean_src[8448];
                int cn = snprintf(clean_src, sizeof(clean_src), "%s/.snapshots/clean%s",
                                  sandbox->sandbox_root, e->real_path);
                const char *restore_src = e->real_path;
                struct stat st;
                if (cn > 0 && (size_t)cn < sizeof(clean_src) && lstat(clean_src, &st) == 0) {
                    restore_src = clean_src;
                } else if (lstat(e->real_path, &st) != 0) {
                    // Host file no longer exists: remove mirror copy and sidecar
                    unlink(mirror_path);
                    Sandbox_remove_sidecar(sandbox, e->real_path);
                    ok = true;
                    restore_src = nullptr;
                }

                if (restore_src != nullptr) {
                    char parent_dir[8192];
                    snprintf(parent_dir, sizeof(parent_dir), "%s", mirror_path);
                    char *sl = strrchr(parent_dir, '/');
                    if (sl && sl > parent_dir) {
                        *sl = '\0';
                        sb_mkdir_p_local(parent_dir);
                    }

                    if (S_ISLNK(st.st_mode)) {
                        char link_target[4096];
                        ssize_t rl = readlink(restore_src, link_target, sizeof(link_target) - 1);
                        if (rl > 0) {
                            link_target[rl] = '\0';
                            if (atomic_replace_symlink(link_target, mirror_path) == 0) {
                                ok = true;
                            }
                        }
                    } else if (S_ISREG(st.st_mode)) {
                        if (copy_file_native(restore_src, mirror_path) == 0) {
                            sb_write_sidecar_crc(sandbox->sandbox_root, e->real_path, Sandbox_calc_crc(mirror_path));
                            ok = true;
                        }
                    }
                }
            }
        }

        if (ok) {
            printf("  \xe2\x9c\x93 [ROLLBACK] %s\n", e->real_path);
            ++rolled_back;
        } else {
            fprintf(stderr, "  \xe2\x9c\x97 failed to rollback: %s\n", e->real_path);
        }
    }

    return rolled_back;
}
