#define _GNU_SOURCE

#include "sandbox.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <shadow.h>
#if defined(SANDBOX_HAVE_CRYPT) && SANDBOX_HAVE_CRYPT
#include <crypt.h>
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static constexpr size_t SANDBOX_MAX_READ_SIZE = 64U * 1024U * 1024U;

void sb_refresh_baseline(Sandbox *sandbox) {
    if (!sandbox) {
        return;
    }
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        sandbox->baseline_sec = ts.tv_sec;
        sandbox->baseline_nsec = ts.tv_nsec;
    }
}

int sb_mkdir_p_local(const char *path) {
    if (!path || !path[0]) {
        return -1;
    }
    char tmp[8192];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        return -1;
    }
    size_t len = (size_t)n;
    while (len > 1 && tmp[len - 1] == '/') {
        tmp[--len] = '\0';
    }
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                return -1;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return -1;
    }
    return 0;
}

/**
 * @brief Recursively remove contents of an already-opened directory fd using *at()
 * syscalls only — never follows symlinks and handles mode-0000 OverlayFS workdirs.
 */
static int rm_rf_dir_fd(int dirfd) {
    DIR *dp = fdopendir(dirfd);
    if (!dp) {
        close(dirfd);
        return -1;
    }

    int rc = 0;
    struct dirent *ent;
    while ((ent = readdir(dp)) != nullptr) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        struct stat st;
        if (fstatat(dirfd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno != ENOENT) {
                rc = -1;
            }
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            int subfd = openat(dirfd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
            if (subfd < 0 && errno == EACCES) {
                /* OverlayFS creates workdirs with mode 0000 (d---------).
                 * Restore owner rwx on the directory relative to dirfd, then open. */
                if (fchmodat(dirfd, ent->d_name, (st.st_mode & 0777) | 0700, 0) != 0) {
                    // Best-effort mode restore before recursive removal
                }
                subfd = openat(dirfd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
            }
            if (subfd >= 0) {
                struct stat sub_st;
                if (fstat(subfd, &sub_st) == 0 && (sub_st.st_mode & 0700) != 0700) {
                    fchmod(subfd, (sub_st.st_mode & 0777) | 0700);
                }
                if (rm_rf_dir_fd(subfd) != 0) {
                    rc = -1;
                }
            }
            if (unlinkat(dirfd, ent->d_name, AT_REMOVEDIR) != 0 && errno != ENOENT) {
                rc = -1;
            }
        } else {
            if (unlinkat(dirfd, ent->d_name, 0) != 0 && errno != ENOENT) {
                rc = -1;
            }
        }
    }

    closedir(dp);
    return rc;
}

/**
 * @brief Safely remove a directory tree without following symlinks or invoking a shell.
 * Uses fd-relative *at() operations so no path-based TOCTOU window exists.
 */
int sb_rm_rf_safe(const char *path) {
    if (!path || !path[0] || strcmp(path, "/") == 0) {
        return -1;
    }

    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0) {
        if (errno == ENOENT) {
            return 0;
        }
        if (errno == ENOTDIR || errno == ELOOP) {
            return unlink(path) == 0 || errno == ENOENT ? 0 : -1;
        }
        if (errno == EACCES) {
            struct stat st;
            if (lstat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
                chmod(path, (st.st_mode & 0777) | 0700);
                fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
            }
        }
        if (fd < 0) {
            return rmdir(path) == 0 || errno == ENOENT ? 0 : -1;
        }
    }

    struct stat st;
    if (fstat(fd, &st) == 0 && (st.st_mode & 0700) != 0700) {
        fchmod(fd, (st.st_mode & 0777) | 0700);
    }

    int rc = rm_rf_dir_fd(fd);
    if (rmdir(path) != 0 && errno != ENOENT) {
        rc = -1;
    }
    return rc;
}

char *sb_read_entire_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        return nullptr;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return nullptr;
    }
    long sz = ftell(f);
    if (sz < 0 || (unsigned long)sz > SANDBOX_MAX_READ_SIZE) {
        fclose(f);
        return nullptr;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return nullptr;
    }
    char *buf = malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        return nullptr;
    }
    size_t n = fread(buf, 1, (size_t)sz, f);
    buf[n] = '\0';
    fclose(f);
    if (out_len) {
        *out_len = n;
    }
    return buf;
}

/**
 * @brief Lexically normalize an absolute path (collapsing //, ., ..) and resolve symlinks on
 * its longest existing prefix.
 * @return 0 on success, -1 on error.
 */
static int canonicalize_path_safe(const char *path, char *out, size_t out_sz) {
    if (!path || !path[0] || !out || out_sz < 2) {
        return -1;
    }
    char abs_buf[4096];
    if (path[0] == '/') {
        int n = snprintf(abs_buf, sizeof(abs_buf), "%s", path);
        if (n < 0 || (size_t)n >= sizeof(abs_buf)) {
            return -1;
        }
    } else {
        char cwd[4096];
        if (getcwd(cwd, sizeof(cwd)) == nullptr) {
            return -1;
        }
        int n = snprintf(abs_buf, sizeof(abs_buf), "%s/%s", cwd, path);
        if (n < 0 || (size_t)n >= sizeof(abs_buf)) {
            return -1;
        }
    }

    // Lexical normalization
    const char *segs[512];
    size_t seg_lens[512];
    size_t nsegs = 0;
    const char *p = abs_buf;
    while (*p) {
        while (*p == '/') {
            ++p;
        }
        if (*p == '\0') {
            break;
        }
        const char *start = p;
        while (*p && *p != '/') {
            ++p;
        }
        size_t slen = (size_t)(p - start);
        if (slen == 1 && start[0] == '.') {
            continue;
        }
        if (slen == 2 && start[0] == '.' && start[1] == '.') {
            if (nsegs > 0) {
                --nsegs;
            }
            continue;
        }
        if (nsegs >= 512) {
            return -1;
        }
        segs[nsegs] = start;
        seg_lens[nsegs] = slen;
        ++nsegs;
    }

    char lex[4096];
    size_t pos = 0;
    if (nsegs == 0) {
        lex[0] = '/';
        lex[1] = '\0';
        pos = 1;
    } else {
        for (size_t i = 0; i < nsegs; ++i) {
            if (pos + 1 + seg_lens[i] >= sizeof(lex)) {
                return -1;
            }
            lex[pos++] = '/';
            memcpy(lex + pos, segs[i], seg_lens[i]);
            pos += seg_lens[i];
        }
        lex[pos] = '\0';
    }

    // Resolve symlinks on the longest existing prefix
    char probe[4096];
    memcpy(probe, lex, pos + 1);
    char resolved[4096];
    size_t cut = pos;
    while (true) {
        if (realpath(probe, resolved) != nullptr) {
            const char *suffix = lex + cut;
            int n;
            if (suffix[0] == '\0') {
                n = snprintf(out, out_sz, "%s", resolved);
            } else if (strcmp(resolved, "/") == 0) {
                n = snprintf(out, out_sz, "%s", suffix);
            } else {
                n = snprintf(out, out_sz, "%s%s", resolved, suffix);
            }
            if (n < 0 || (size_t)n >= out_sz) {
                return -1;
            }
            return 0;
        }
        if (cut <= 1) {
            break;
        }
        while (cut > 0 && probe[cut - 1] != '/') {
            --cut;
        }
        if (cut > 1) {
            --cut;
            probe[cut] = '\0';
        } else {
            probe[1] = '\0';
            cut = 1;
        }
    }

    if (pos >= out_sz) {
        return -1;
    }
    memcpy(out, lex, pos + 1);
    return 0;
}

static bool consttime_streq(const char *a, const char *b) {
    if (!a || !b) {
        return false;
    }
    size_t la = strlen(a);
    size_t lb = strlen(b);
    size_t max_len = la > lb ? la : lb;
    unsigned char diff = (unsigned char)(la != lb);
    for (size_t i = 0; i < max_len; ++i) {
        unsigned char ca = i < la ? (unsigned char)a[i] : 0;
        unsigned char cb = i < lb ? (unsigned char)b[i] : 0;
        diff |= (unsigned char)(ca ^ cb);
    }
    return diff == 0;
}

static uint32_t crc32_byte(uint32_t crc, unsigned char byte) {
    crc ^= byte;
    for (int i = 0; i < 8; ++i) {
        crc = (crc >> 1) ^ (0xEDB88320U & -(crc & 1U));
    }
    return crc;
}

uint32_t Sandbox_calc_crc(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        return 0;
    }
    uint32_t crc = 0xFFFFFFFFU;
    unsigned char buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        for (size_t i = 0; i < n; ++i) {
            crc = crc32_byte(crc, buf[i]);
        }
    }
    fclose(f);
    return crc ^ 0xFFFFFFFFU;
}

/**
 * @brief Build the sidecar path for a real_path inside sandbox_root.
 */
void sb_sidecar_path(const char *sandbox_root, const char *real_path, char *out, const size_t out_size) {
    snprintf(out, out_size, "%s/.sandbox_meta%s.crc32", sandbox_root, real_path);
}

/**
 * @brief Create all directories along the sidecar path and write the CRC-32.
 */
void sb_write_sidecar_crc(const char *sandbox_root, const char *real_path, uint32_t crc) {
    char sc[8448];
    sb_sidecar_path(sandbox_root, real_path, sc, sizeof(sc));

    char dir[8448];
    snprintf(dir, sizeof(dir), "%s", sc);
    char *sl = strrchr(dir, '/');
    if (sl) {
        *sl = '\0';
        sb_mkdir_p_local(dir);
    }

    FILE *f = fopen(sc, "w");
    if (!f) {
        return;
    }
    fprintf(f, "%08x\n", crc);
    fclose(f);
}

/**
 * @brief Read the stored CRC-32 from the sidecar.
 * @return 0 both if the sidecar does not exist AND if the stored value is 0
 * (empty file). Use sb_sidecar_exists() to distinguish these cases.
 */
uint32_t sb_read_sidecar_crc(const char *sandbox_root, const char *real_path) {
    char sc[8448];
    sb_sidecar_path(sandbox_root, real_path, sc, sizeof(sc));
    FILE *f = fopen(sc, "r");
    if (!f) {
        return 0;
    }
    uint32_t crc = 0;
    if (fscanf(f, "%x", &crc) != 1) {
        crc = 0;
    }
    fclose(f);
    return crc;
}

/**
 * @return true if a sidecar file exists for real_path, false otherwise.
 */
bool sb_sidecar_exists(const char *sandbox_root, const char *real_path) {
    char sc[8448];
    sb_sidecar_path(sandbox_root, real_path, sc, sizeof(sc));
    return access(sc, F_OK) == 0;
}

bool sb_is_protected_shadow_path(const char *real_path) {
    return real_path != nullptr && (
        strcmp(real_path, "/etc/shadow") == 0 ||
        strcmp(real_path, "/etc/gshadow") == 0 ||
        strcmp(real_path, "/etc/shadow-") == 0 ||
        strcmp(real_path, "/etc/gshadow-") == 0 ||
        strcmp(real_path, "/etc/.pwd.lock") == 0
    );
}

static bool is_valid_overlay_upper_fs(const char *dir) {
    struct statfs sfs;
    if (statfs(dir, &sfs) != 0) {
        return false;
    }
    /* Linux OverlayFS rejects upperdirs backed by overlayfs, 9p, or erofs
     * (common when rootfs itself is overlayfs, e.g. Docker, Podman, Live-ISO, unkernel). */
    constexpr unsigned long OVL_MAGIC = 0x794c7630UL;
    constexpr unsigned long V9FS_MAGIC = 0x01021997UL;
    constexpr unsigned long EROFS_MAGIC = 0xe0f5e1e2UL;
    unsigned long ft = (unsigned long)sfs.f_type;
    if (ft == OVL_MAGIC || ft == V9FS_MAGIC || ft == EROFS_MAGIC) {
        return false;
    }
    return true;
}

Sandbox *Sandbox_create() {
    Sandbox *sandbox = calloc(1, sizeof(Sandbox));
    if (!sandbox) {
        perror("malloc");
        return nullptr;
    }

    static const char *const base_dirs[] = {"/var/tmp", "/dev/shm", "/tmp"};
    bool created = false;
    for (int pass = 0; pass < 2 && !created; ++pass) {
        for (size_t i = 0; i < sizeof(base_dirs) / sizeof(base_dirs[0]); ++i) {
            const char *base = base_dirs[i];
            char resolved[4096];
            if (i < 2 && realpath(base, resolved) != nullptr) {
                if (strcmp(resolved, "/tmp") == 0 || strncmp(resolved, "/tmp/", 5) == 0) {
                    continue;
                }
                base = resolved;
            }
            if (pass == 0 && !is_valid_overlay_upper_fs(base)) {
                continue;
            }
            int rn = snprintf(sandbox->sandbox_root, sizeof(sandbox->sandbox_root), "%s/sandbox_XXXXXX", base);
            if (rn < 0 || (size_t)rn >= sizeof(sandbox->sandbox_root)) {
                continue;
            }
            // mkdtemp(3) atomically creates the directory with mode 0700.
            if (mkdtemp(sandbox->sandbox_root) != nullptr) {
                created = true;
                break;
            }
        }
    }

    if (!created) {
        perror("mkdtemp");
        free(sandbox);
        return nullptr;
    }

    sandbox->allowed_write_count = 0;
    sandbox->tx_isolation = nullptr;
    sandbox->is_active = 1;
    sandbox->sandbox_pid = -1;
    sandbox->savepoint_counter = 0;
    sandbox->hist_counter = 0;
    sandbox->max_commit_auth_attempts = 0;
    sandbox->commit_auth_failures = 0;
    sb_refresh_baseline(sandbox);

    for (int i = 0; i < 256; ++i) {
        sandbox->allowed_writes[i] = nullptr;
    }

    // Ensure initial clean snapshot directory exists
    char clean_dir[4096 + 32];
    snprintf(clean_dir, sizeof(clean_dir), "%s/.snapshots/clean", sandbox->sandbox_root);
    sb_mkdir_p_local(clean_dir);
    return sandbox;
}

SandboxError Sandbox_allow_write(Sandbox *sandbox, const char *path) {
    if (!sandbox || !path || !path[0]) {
        return SANDBOX_ERROR_INVALID_PATH;
    }
    if (sandbox->allowed_write_count >= 256) {
        return SANDBOX_ERROR_INVALID_PATH;
    }

    char norm[4096];
    if (canonicalize_path_safe(path, norm, sizeof(norm)) != 0) {
        return SANDBOX_ERROR_INVALID_PATH;
    }

    char *dup = strdup(norm);
    if (!dup) {
        perror("strdup");
        return SANDBOX_ERROR_INVALID_PATH;
    }

    sandbox->allowed_writes[sandbox->allowed_write_count++] = dup;
    return SANDBOX_SUCCESS;
}

const char *Sandbox_get_root(Sandbox *sandbox) {
    return sandbox ? sandbox->sandbox_root : nullptr;
}

extern void Sandbox_clear_snapshots(Sandbox *sandbox);

SandboxError Sandbox_destroy(Sandbox *sandbox) {
    if (!sandbox) {
        return SANDBOX_SUCCESS;
    }
    Sandbox_clear_snapshots(sandbox);
    int rm_rc = sb_rm_rf_safe(sandbox->sandbox_root);
    for (int i = 0; i < sandbox->allowed_write_count; ++i) {
        free(sandbox->allowed_writes[i]);
    }
    free(sandbox);
    return rm_rc == 0 ? SANDBOX_SUCCESS : SANDBOX_ERROR_CLEANUP;
}

const char *Sandbox_strerror(SandboxError error) {
    switch (error) {
    case SANDBOX_SUCCESS:
        return "Success";
    case SANDBOX_ERROR_CREATE:
        return "Failed to create sandbox";
    case SANDBOX_ERROR_COPY:
        return "Failed to copy files into sandbox";
    case SANDBOX_ERROR_CHROOT:
        return "Failed to chroot into sandbox (requires root)";
    case SANDBOX_ERROR_EXECUTE:
        return "Failed to execute command in sandbox";
    case SANDBOX_ERROR_CLEANUP:
        return "Failed to cleanup sandbox";
    case SANDBOX_ERROR_INVALID_PATH:
        return "Invalid path specified";
    case SANDBOX_ERROR_SNAPSHOT_LIMIT:
        return "Snapshot exceeded configured maximum copy size";
    default:
        return "Unknown error";
    }
}

/**
 * @brief Try to authenticate username + password via the unix_chkpwd(8) helper.
 * @return 1 = correct, 0 = wrong, -1 = helper not available/runnable
 */
static int verify_via_chkpwd(const char *username, const char *password) {
    static const char *const candidates[] = {
        "/usr/bin/unix_chkpwd",
        "/sbin/unix_chkpwd",
        "/usr/sbin/unix_chkpwd",
        "/run/wrappers/bin/unix_chkpwd",
        nullptr
    };

    const char *chkpwd = nullptr;
    for (int i = 0; candidates[i]; ++i) {
        if (access(candidates[i], X_OK) == 0) {
            chkpwd = candidates[i];
            break;
        }
    }
    if (!chkpwd) {
        return -1;
    }

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(sv[0]);
        close(sv[1]);
        return -1;
    }

    if (pid == 0) {
        close(sv[1]);
        if (dup2(sv[0], STDIN_FILENO) < 0) {
            _exit(EXIT_FAILURE);
        }
        close(sv[0]);

        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }

        execl(chkpwd, chkpwd, username, "nullok", (char *)nullptr);
        _exit(EXIT_FAILURE);
    }

    close(sv[0]);
    const char *pw_str = password ? password : "";
    const size_t total = strlen(pw_str) + 1; // include NUL terminator per unix_chkpwd protocol
    size_t off = 0;
    while (off < total) {
        ssize_t nw = send(sv[1], pw_str + off, total - off, MSG_NOSIGNAL);
        if (nw < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        off += (size_t)nw;
    }
    shutdown(sv[1], SHUT_WR);
    close(sv[1]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 1 : 0;
}

static bool is_shadow_no_password(const char *pwdp) {
    if (!pwdp || pwdp[0] == '\0') {
        return true;
    }
    return strcmp(pwdp, "!") == 0 ||
           strcmp(pwdp, "!!") == 0 ||
           strcmp(pwdp, "*") == 0 ||
           strcmp(pwdp, "!*") == 0;
}

/**
 * @brief Query `passwd -S <username>` for the current user's own account
 *        to detect NP (no password) or L/LK (locked with no password) when
 *        /etc/shadow is not directly readable.
 * @return 1 = no password/locked, 0 = password set, -1 = unavailable/error
 */
static int probe_passwd_status_no_password(const char *username) {
    static const char *const candidates[] = {
        "/usr/bin/passwd",
        "/bin/passwd",
        nullptr
    };

    const char *passwd_bin = nullptr;
    for (int i = 0; candidates[i]; ++i) {
        if (access(candidates[i], X_OK) == 0) {
            passwd_bin = candidates[i];
            break;
        }
    }
    if (!passwd_bin) {
        return -1;
    }

    int pfd[2];
    if (pipe(pfd) != 0) {
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }

    if (pid == 0) {
        close(pfd[0]);
        if (dup2(pfd[1], STDOUT_FILENO) < 0) {
            _exit(126);
        }
        close(pfd[1]);

        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }

        setenv("LC_ALL", "C", 1);
        execl(passwd_bin, passwd_bin, "-S", username, (char *)nullptr);
        _exit(127);
    }

    close(pfd[1]);
    char buf[512];
    size_t total = 0;
    while (total < sizeof(buf) - 1) {
        ssize_t n = read(pfd[0], buf + total, sizeof(buf) - 1 - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    buf[total] = '\0';
    close(pfd[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return -1;
    }

    // Format: "<username> <STATUS> ..." where STATUS is P/PS (password), NP (no password), L/LK (locked)
    char user_tok[128] = {0};
    char status_tok[32] = {0};
    if (sscanf(buf, "%127s %31s", user_tok, status_tok) != 2 || strcmp(user_tok, username) != 0) {
        return -1;
    }
    if (strcmp(status_tok, "NP") == 0 || strcmp(status_tok, "L") == 0 || strcmp(status_tok, "LK") == 0) {
        return 1;
    }
    if (strcmp(status_tok, "P") == 0 || strcmp(status_tok, "PS") == 0) {
        return 0;
    }
    return -1;
}

int Sandbox_user_has_no_password(const char *username) {
    if (!username || username[0] == '\0') {
        return 0;
    }
    struct passwd *pw = getpwnam(username);
    if (!pw) {
        return 0;
    }
    if (pw->pw_passwd && pw->pw_passwd[0] == '\0') {
        return 1;
    }
    struct spwd *sp = getspnam(username);
    if (sp) {
        return is_shadow_no_password(sp->sp_pwdp) ? 1 : 0;
    }
    // Unprivileged fallback 1: probe `passwd -S` for the caller's own account (detects P/PS vs NP/L/LK
    // without triggering an unnecessary failed unix_chkpwd probe on accounts that have a password)
    if (pw->pw_uid == getuid()) {
        int ps = probe_passwd_status_no_password(username);
        if (ps >= 0) {
            return ps;
        }
    }
    // Unprivileged fallback 2: unix_chkpwd with nullok succeeds iff sp_pwdp is ""
    if (verify_via_chkpwd(username, "") == 1) {
        return 1;
    }
    return 0;
}

/**
 * @return 1 if username + password authenticate successfully, 0 otherwise.
 *
 * Authentication order:
 *   0. Empty password on a passwordless/unset account (NP / L / LK / empty shadow)
 *   1. getspnam(3) + crypt(3) — direct shadow read (Linux); needs shadow group or root
 *   2. unix_chkpwd(8)         — setuid-root helper; works for all users
 *   3. /etc/passwd hash       — rare on modern systems (usually "x" or "*")
 *   4. DENY                   — never allow through; print fix instructions
 */
int Sandbox_verify_password(const char *username, const char *password) {
    if (!username || !password) {
        return 0;
    }
    if (password[0] == '\0') {
        return Sandbox_user_has_no_password(username) ? 1 : 0;
    }
    if (Sandbox_user_has_no_password(username)) {
        fprintf(stderr, "commit: incorrect password\n");
        return 0;
    }

#if defined(__linux__) && defined(SANDBOX_HAVE_CRYPT) && SANDBOX_HAVE_CRYPT
    // 1. /etc/shadow via getspnam
    struct spwd *sp = getspnam(username);
    if (sp && sp->sp_pwdp && strlen(sp->sp_pwdp) > 2) {
        const char *encrypted = crypt(password, sp->sp_pwdp);
        if (!encrypted) {
            perror("crypt");
            return 0;
        }
        if (consttime_streq(encrypted, sp->sp_pwdp)) {
            return 1;
        }
        fprintf(stderr, "commit: incorrect password\n");
        return 0;
    }
#endif

    // 2. unix_chkpwd setuid helper
    int r = verify_via_chkpwd(username, password);
    if (r >= 0) {
        if (r == 0) {
            fprintf(stderr, "commit: incorrect password\n");
        }
        return r;
    }

#if defined(SANDBOX_HAVE_CRYPT) && SANDBOX_HAVE_CRYPT
    // 3. /etc/passwd hash (fallback for non-shadow systems)
    struct passwd *pw = getpwnam(username);
    if (pw && pw->pw_passwd &&
        strcmp(pw->pw_passwd, "x") != 0 &&
        strcmp(pw->pw_passwd, "*") != 0 &&
        strlen(pw->pw_passwd) > 2) {
        const char *encrypted = crypt(password, pw->pw_passwd);
        if (!encrypted) {
            return 0;
        }
        if (consttime_streq(encrypted, pw->pw_passwd)) {
            return 1;
        }
        fprintf(stderr, "commit: incorrect password\n");
        return 0;
    }
#endif

    // 4. All methods exhausted — deny
    fprintf(stderr,
            "commit: cannot verify OS password. Please fix one of the following:\n"
            "  a) Join the shadow group (recommended):\n"
            "       sudo usermod -aG shadow $USER   then log out and back in\n"
            "  b) Install PAM development headers then rebuild:\n"
            "       sudo apt install libpam0g-dev\n");
    return 0;
}

void Sandbox_write_mirror_hash(Sandbox *sandbox, const char *real_path) {
    if (!sandbox || !real_path) {
        return;
    }
    uint32_t crc = Sandbox_calc_crc(real_path);
    sb_write_sidecar_crc(sandbox->sandbox_root, real_path, crc);
}

int Sandbox_has_sidecar(Sandbox *sandbox, const char *real_path) {
    if (!sandbox || !real_path) {
        return 0;
    }
    return sb_sidecar_exists(sandbox->sandbox_root, real_path);
}

uint32_t Sandbox_read_sidecar_crc(Sandbox *sandbox, const char *real_path) {
    if (!sandbox || !real_path) {
        return 0;
    }
    return sb_read_sidecar_crc(sandbox->sandbox_root, real_path);
}

void Sandbox_remove_sidecar(Sandbox *sandbox, const char *real_path) {
    if (!sandbox || !real_path) {
        return;
    }
    char sc[8448];
    sb_sidecar_path(sandbox->sandbox_root, real_path, sc, sizeof(sc));
    unlink(sc);
}

bool sb_resolve_self_exe(char *out, size_t out_size) {
    if (!out || out_size < 2) {
        return false;
    }
    ssize_t rl = readlink("/proc/self/exe", out, out_size - 1);
    if (rl <= 0 || (size_t)rl >= out_size) {
        out[0] = '\0';
        return false;
    }
    out[rl] = '\0';

    constexpr size_t deleted_len = 10; // strlen(" (deleted)")
    if ((size_t)rl > deleted_len && strcmp(out + rl - deleted_len, " (deleted)") == 0) {
        out[rl - deleted_len] = '\0';
    }
    return out[0] == '/';
}
