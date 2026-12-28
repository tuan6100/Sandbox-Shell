#define _GNU_SOURCE

#include "sandbox.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <ftw.h>
#include <libgen.h>
#include <linux/fs.h>
#include <pwd.h>
#include <shadow.h>
#if defined(SANDBOX_HAVE_CRYPT) && SANDBOX_HAVE_CRYPT
#include <crypt.h>
#endif
#include <sys/vfs.h>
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

static constexpr size_t SANDBOX_MAX_READ_SIZE = 64U * 1024U * 1024U;
static unsigned long s_atomic_seq = 0;

static void sandbox_refresh_baseline(Sandbox *sandbox) {
    if (!sandbox) {
        return;
    }
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        sandbox->baseline_sec = ts.tv_sec;
        sandbox->baseline_nsec = ts.tv_nsec;
    }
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

/**
 * @brief Execute external utility directly via fork/execvp without invoking a shell.
 */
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

static int mkdir_p_local(const char *path) {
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
 * syscalls only — never follows symlinks and handles mode-0000 OverlayFS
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

/** @brief Safely remove a directory tree without following symlinks or invoking a shell.
 * Uses fd-relative *at() operations so no path-based TOCTOU window exists.
 */
static int rm_rf_safe(const char *path) {
    if (!path || !path[0] || strcmp(path, "/") == 0) {
        return -1;
    }

    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0) {
        if (errno == ENOENT) {
            return 0;
        }
        if (errno == ENOTDIR || errno == ELOOP) {
            return (unlink(path) == 0 || errno == ENOENT) ? 0 : -1;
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
    while(true) {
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

[[maybe_unused]] static bool consttime_streq(const char *a, const char *b) {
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

static uint32_t crc32_file(const char *path) {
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
static void sidecar_path(const char *sandbox_root, const char *real_path, char *out, const size_t out_size) {
    snprintf(out, out_size, "%s/.sandbox_meta%s.crc32", sandbox_root, real_path);
}

/**
 * @brief Create all directories along the sidecar path and write the CRC-32.
 */
static void write_sidecar_crc(const char *sandbox_root, const char *real_path, uint32_t crc) {
    char sc[8448];
    sidecar_path(sandbox_root, real_path, sc, sizeof(sc));

    // mkdir -p for the sidecar directory
    char dir[8448];
    snprintf(dir, sizeof(dir), "%s", sc);
    char *sl = strrchr(dir, '/');
    if (sl) {
        *sl = '\0';
        mkdir_p_local(dir);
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
 * (empty file). Use sidecar_exists() to distinguish these cases.
 */
static uint32_t read_sidecar_crc(const char *sandbox_root, const char *real_path) {
    char sc[8448];
    sidecar_path(sandbox_root, real_path, sc, sizeof(sc));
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
 * @return 1 if a sidecar file exists for real_path, 0 otherwise.
 * Use this to distinguish "no sidecar" from "sidecar with CRC=0" (empty file).
 */
static bool sidecar_exists(const char *sandbox_root, const char *real_path) {
    char sc[8448];
    sidecar_path(sandbox_root, real_path, sc, sizeof(sc));
    return access(sc, F_OK) == 0;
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
    sandbox->is_active = 1;
    sandbox->sandbox_pid = -1;
    sandbox->savepoint_counter = 0;
    sandbox->hist_counter = 0;
    sandbox_refresh_baseline(sandbox);

    for (int i = 0; i < 256; ++i) {
        sandbox->allowed_writes[i] = nullptr;
    }

    // Ensure initial clean snapshot directory exists
    char clean_dir[4096 + 32];
    snprintf(clean_dir, sizeof(clean_dir), "%s/.snapshots/clean", sandbox->sandbox_root);
    mkdir_p_local(clean_dir);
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

SandboxError Sandbox_copy_file(Sandbox *sandbox, const char *real_path, const char *sandbox_path) {
    if (!sandbox || !real_path || !sandbox_path) {
        return SANDBOX_ERROR_INVALID_PATH;
    }

    char full_sandbox_path[4096];
    int n = snprintf(full_sandbox_path, sizeof(full_sandbox_path), "%s%s", sandbox->sandbox_root, sandbox_path);
    if (n < 0 || (size_t)n >= sizeof(full_sandbox_path)) {
        return SANDBOX_ERROR_INVALID_PATH;
    }

    struct stat stat_buf;
    if (stat(real_path, &stat_buf) != 0) {
        return SANDBOX_ERROR_INVALID_PATH;
    }

    char dir_path[4096];
    snprintf(dir_path, sizeof(dir_path), "%s", full_sandbox_path);
    char *last_slash = strrchr(dir_path, '/');
    if (last_slash) {
        *last_slash = '\0';
        mkdir_p_local(dir_path);
    }

    if (S_ISDIR(stat_buf.st_mode)) {
        char *argv[] = {"cp", "-r", (char *)real_path, full_sandbox_path, nullptr};
        return run_argv(argv) == 0 ? SANDBOX_SUCCESS : SANDBOX_ERROR_COPY;
    }
    char *argv[] = {"cp", (char *)real_path, full_sandbox_path, nullptr};
    return run_argv(argv) == 0 ? SANDBOX_SUCCESS : SANDBOX_ERROR_COPY;
}

SandboxError Sandbox_execute(Sandbox *sandbox, char *const *argv) {
    if (!sandbox || !argv || !argv[0]) {
        return SANDBOX_ERROR_INVALID_PATH;
    }

    pid_t pid = fork();
    if (pid == -1) {
        perror("fork");
        return SANDBOX_ERROR_CREATE;
    }

    if (pid == 0) {
        if (chdir(sandbox->sandbox_root) != 0) {
            perror("chdir");
            _exit(EXIT_FAILURE);
        }
        execvp(argv[0], argv);
        perror("execvp");
        _exit(EXIT_FAILURE);
    }

    int status = 0;
    sandbox->sandbox_pid = pid;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            sandbox->sandbox_pid = -1;
            return SANDBOX_ERROR_EXECUTE;
        }
    }
    sandbox->sandbox_pid = -1;
    return WIFEXITED(status) ? SANDBOX_SUCCESS : SANDBOX_ERROR_EXECUTE;
}

const char *Sandbox_get_root(Sandbox *sandbox) {
    return sandbox ? sandbox->sandbox_root : nullptr;
}

int Sandbox_can_write(Sandbox *sandbox, const char *path) {
    if (!sandbox || !path || !path[0]) {
        return 0;
    }
    char norm[4096];
    if (canonicalize_path_safe(path, norm, sizeof(norm)) != 0) {
        return 0;
    }
    for (int i = 0; i < sandbox->allowed_write_count; ++i) {
        const char *allowed = sandbox->allowed_writes[i];
        if (!allowed) {
            continue;
        }
        if (strcmp(allowed, "/") == 0) {
            return 1;
        }
        size_t alen = strlen(allowed);
        if (strncmp(norm, allowed, alen) == 0 && (norm[alen] == '\0' || norm[alen] == '/')) {
            return 1;
        }
    }
    return 0;
}

SandboxError Sandbox_destroy(Sandbox *sandbox) {
    if (!sandbox) {
        return SANDBOX_SUCCESS;
    }
    int rm_rc = rm_rf_safe(sandbox->sandbox_root);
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
    default:
        return "Unknown error";
    }
}

/* Walk sandbox tree and commit changes to real filesystem. */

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
        close(pfd[1]);
        if (dup2(pfd[0], STDIN_FILENO) < 0) {
            _exit(EXIT_FAILURE);
        }
        close(pfd[0]);

        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }

        execl(chkpwd, chkpwd, username, "nullok", (char *)nullptr);
        _exit(EXIT_FAILURE);
    }

    close(pfd[0]);
    size_t len = strlen(password);
    ssize_t wr = write(pfd[1], password, len + 1);
    (void)wr;
    close(pfd[1]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 1 : 0;
}

/**
 * @return 1 if username + password authenticate successfully, 0 otherwise.
 *
 * Authentication order:
 *   1. getspnam(3) + crypt(3) — direct shadow read (Linux); needs shadow group or root
 *   2. unix_chkpwd(8)         — setuid-root helper; works for all users
 *   3. /etc/passwd hash       — rare on modern systems (usually "x" or "*")
 *   4. DENY                   — never allow through; print fix instructions
 */
static int sandbox_verify_password(const char *username, const char *password) {
    if (!username || !password) {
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
 *        atomic temp+rename replacement without following destination symlinks.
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
 *        Eliminates torn/dirty reads during commit and refuses destination symlinks.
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

static char *read_entire_file(const char *path, size_t *out_len) {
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
 * @brief Write to top: prepend sandbox file content to real file atomically
 */
static int merge_conflict_top(const char *src, const char *dst) {
    size_t src_len = 0, dst_len = 0;
    char *sb_data = read_entire_file(src, &src_len);
    char *real_data = read_entire_file(dst, &dst_len);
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
    fwrite(sb_data, 1, src_len, ad.fp);
    if (src_len > 0 && sb_data[src_len - 1] != '\n') {
        fputc('\n', ad.fp);
    }
    fwrite(real_data, 1, dst_len, ad.fp);
    int rc = atomic_dest_commit(&ad, src);
    free(sb_data);
    free(real_data);
    return rc;
}

/**
 * @brief Write to end: append sandbox file content to real file atomically
 */
static int merge_conflict_end(const char *src, const char *dst) {
    size_t src_len = 0, dst_len = 0;
    char *sb_data = read_entire_file(src, &src_len);
    char *real_data = read_entire_file(dst, &dst_len);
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
    fwrite(real_data, 1, dst_len, ad.fp);
    if (dst_len > 0 && real_data[dst_len - 1] != '\n') {
        fputc('\n', ad.fp);
    }
    fwrite(sb_data, 1, src_len, ad.fp);
    int rc = atomic_dest_commit(&ad, src);
    free(sb_data);
    free(real_data);
    return rc;
}

static int merge_conflict_markers(const char *src, const char *dst) {
    size_t src_len = 0, dst_len = 0;
    char *sb_data = read_entire_file(src, &src_len);
    char *real_data = read_entire_file(dst, &dst_len);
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
    fprintf(ad.fp, "<<<<<<< REAL (HOST)\n");
    fwrite(real_data, 1, dst_len, ad.fp);
    if (dst_len > 0 && real_data[dst_len - 1] != '\n') {
        fputc('\n', ad.fp);
    }
    fprintf(ad.fp, "=======\n");
    fwrite(sb_data, 1, src_len, ad.fp);
    if (src_len > 0 && sb_data[src_len - 1] != '\n') {
        fputc('\n', ad.fp);
    }
    fprintf(ad.fp, ">>>>>>> SANDBOX\n");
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

/* Replace differing words from sandbox into real file */
static int merge_conflict_words(const char *src, const char *dst) {
    size_t src_len = 0, dst_len = 0;
    char *sb_data = read_entire_file(src, &src_len);
    char *real_data = read_entire_file(dst, &dst_len);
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

int Sandbox_apply_conflict_merge(const char *src, const char *dst, SbConflictResolution res) {
    if (!src || !dst) {
        return -1;
    }
    return apply_file_commit(src, dst, res, 1);
}

/*
 * nftw walk state
 */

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
            e->host_crc = crc32_file(real_path);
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

static struct {
    const Sandbox *sandbox;
    const char *sandbox_root;
    size_t root_len;
    int committed;
    int errors;
    int print_only; // 1 = list pending changes only, do not copy
    int collect_mode; // 1 = collect into collect_list, don't print/copy
    PendingList *collect_list;
    PendingList *active_list; // active list containing conflict_resolution per file
    /* Optional path filter for selective commit:
     * nullptr -> commit all   non-null -> commit only paths in the list */
    const char **filter_paths;
    int filter_count;
} s_walk;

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

    for (char *p = tmp + 1; ; ++p) {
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

static SbConflictResolution get_conflict_res(const char *real_path) {
    if (s_walk.active_list) {
        for (int i = 0; i < s_walk.active_list->count; ++i) {
            if (strcmp(s_walk.active_list->items[i].real_path, real_path) == 0) {
                return s_walk.active_list->items[i].conflict_resolution;
            }
        }
    }
    return SB_CONFLICT_REPLACE;
}

static bool walk_filter_pass(const char *real_path) {
    if (!s_walk.filter_paths) {
        return true;
    }
    for (int i = 0; i < s_walk.filter_count; ++i) {
        if (strcmp(s_walk.filter_paths[i], real_path) == 0) {
            return true;
        }
    }
    return false;
}

/**
 * Commit overlay upper-layer writes and whiteouts to real filesystem.
 */
static size_t s_overlay_prefix_len;

static bool is_protected_shadow_path(const char *real_path) {
    return real_path != nullptr && (
        strcmp(real_path, "/etc/shadow") == 0 ||
        strcmp(real_path, "/etc/gshadow") == 0 ||
        strcmp(real_path, "/etc/shadow-") == 0 ||
        strcmp(real_path, "/etc/gshadow-") == 0 ||
        strcmp(real_path, "/etc/.pwd.lock") == 0
    );
}

static int overlay_walk_cb(const char *fpath, const struct stat *sb, int typeflag, [[maybe_unused]] struct FTW *ftwbuf) {

    // Recover real filesystem path
    const char *real_path = fpath + s_overlay_prefix_len;
    if (!real_path || real_path[0] != '/' || is_protected_shadow_path(real_path)) {
        return 0;
    }

    if (typeflag == FTW_D || typeflag == FTW_DP) {
        return 0;
    }

    if (typeflag != FTW_F && typeflag != FTW_SL) {
        return 0;
    }

    // Whiteout detection
    const char *basename_str = strrchr(fpath, '/');
    basename_str = basename_str ? basename_str + 1 : fpath;

    // Opaque directory marker
    if (strcmp(basename_str, ".wh..wh..opq") == 0) {
        return 0;
    }

    // Name-based whiteout: .wh.<filename> -> delete real file
    if (strncmp(basename_str, ".wh.", 4) == 0) {
        char real_target[4096];
        const char *dir_end = strrchr(real_path, '/');
        if (!dir_end) {
            return 0;
        }
        size_t dir_len = (size_t)(dir_end - real_path) + 1;
        snprintf(real_target, sizeof(real_target), "%.*s%s", (int)dir_len, real_path, basename_str + 4);

        struct stat del_st;
        if (lstat(real_target, &del_st) != 0) {
            return 0;
        }
        int del_conflict = mtime_is_after_baseline(&del_st.st_mtim, s_walk.sandbox) ? 1 : 0;
        SbPendingKind del_kind = del_conflict ? SB_PENDING_CONFLICT : SB_PENDING_DELETE;

        if (s_walk.collect_mode) {
            pending_push_ex(s_walk.collect_list, del_kind, real_target, nullptr, fpath, 0, del_conflict);
            return 0;
        }
        if (!walk_filter_pass(real_target)) {
            return 0;
        }
        if (s_walk.print_only) {
            printf("  [%s] %s\n", del_conflict ? "CONFLICT" : "DELETE  ", real_target);
            return 0;
        }
        if (remove(real_target) == 0 || errno == ENOENT) {
            unlink(fpath);
            printf("  \xe2\x9c\x93 [DELETE] %s\n", real_target);
            ++s_walk.committed;
        } else {
            fprintf(stderr, "  \xe2\x9c\x97 failed to delete: %s\n", real_target);
            ++s_walk.errors;
        }
        return 0;
    }

    // Device whiteout: char device (0, 0) -> delete real file
    if (typeflag == FTW_F && S_ISCHR(sb->st_mode) && sb->st_rdev == 0) {
        struct stat del_st;
        if (lstat(real_path, &del_st) != 0) {
            return 0;
        }
        int del_conflict = mtime_is_after_baseline(&del_st.st_mtim, s_walk.sandbox) ? 1 : 0;
        SbPendingKind del_kind = del_conflict ? SB_PENDING_CONFLICT : SB_PENDING_DELETE;

        if (s_walk.collect_mode) {
            pending_push_ex(s_walk.collect_list, del_kind, real_path, nullptr, fpath, 0, del_conflict);
            return 0;
        }
        if (!walk_filter_pass(real_path)) {
            return 0;
        }
        if (s_walk.print_only) {
            printf("  [%s] %s\n", del_conflict ? "CONFLICT" : "DELETE  ", real_path);
            return 0;
        }
        if (remove(real_path) == 0 || errno == ENOENT) {
            unlink(fpath);
            printf("  \xe2\x9c\x93 [DELETE] %s\n", real_path);
            ++s_walk.committed;
        } else {
            fprintf(stderr, "  \xe2\x9c\x97 failed to delete: %s\n", real_path);
            ++s_walk.errors;
        }
        return 0;
    }

    // Skip runtime sockets, FIFOs, and non-regular device nodes
    if (typeflag == FTW_F && !S_ISREG(sb->st_mode)) {
        return 0;
    }

    // Regular file or symlink: copy to real FS
    struct stat real_st;
    int is_new = (typeflag == FTW_SL ? lstat(real_path, &real_st) : stat(real_path, &real_st)) != 0;
    int is_conflict = 0;

    if (!is_new && typeflag == FTW_SL) {
        char up_lnk[4096], rl_lnk[4096];
        ssize_t un = readlink(fpath, up_lnk, sizeof(up_lnk) - 1);
        ssize_t rn = readlink(real_path, rl_lnk, sizeof(rl_lnk) - 1);
        if (un > 0 && un == rn && memcmp(up_lnk, rl_lnk, (size_t)un) == 0) {
            return 0;
        }
        if (mtime_is_after_baseline(&real_st.st_mtim, s_walk.sandbox)) {
            is_conflict = 1;
        }
    } else if (!is_new && typeflag != FTW_SL) {
        uint32_t upper_hash = crc32_file(fpath);
        uint32_t real_hash = crc32_file(real_path);
        if (upper_hash == real_hash) {
            return 0;
        }
        if (mtime_is_after_baseline(&real_st.st_mtim, s_walk.sandbox) ||
            timespec_is_newer(&real_st.st_mtim, &sb->st_mtim)) {
            is_conflict = 1;
        }
    }

    SbPendingKind ovl_kind = is_new ? SB_PENDING_NEW : (is_conflict ? SB_PENDING_CONFLICT : SB_PENDING_MODIFY);

    if (s_walk.collect_mode) {
        pending_push(s_walk.collect_list, ovl_kind, real_path, fpath, typeflag == FTW_SL);
        return 0;
    }

    if (!walk_filter_pass(real_path)) {
        return 0;
    }

    if (s_walk.print_only) {
        printf("  [%s] %s\n", is_new ? "NEW     " : is_conflict ? "CONFLICT" : "MODIFY  ", real_path);
        return 0;
    }

    // Ensure parent directory exists
    char parent[4096];
    snprintf(parent, sizeof(parent), "%s", real_path);
    char *sl = strrchr(parent, '/');
    if (sl && sl > parent) {
        *sl = '\0';
        commit_mkdir_p(parent);
    }

    if (typeflag == FTW_SL) {
        char link_target[4096];
        ssize_t n = readlink(fpath, link_target, sizeof(link_target) - 1);
        if (n > 0) {
            link_target[n] = '\0';
            remove(real_path);
            if (symlink(link_target, real_path) == 0) {
                printf("  \xe2\x9c\x93 [%s] %s -> %s\n", is_new ? "NEW   " : "MODIFY", real_path, link_target);
                ++s_walk.committed;
            } else {
                fprintf(stderr, "  \xe2\x9c\x97 failed symlink: %s\n", real_path);
                ++s_walk.errors;
            }
        }
        return 0;
    }

    SbConflictResolution res = SB_CONFLICT_REPLACE;
    if (is_conflict) {
        res = get_conflict_res(real_path);
        if (res == SB_CONFLICT_SKIP) {
            return 0;
        }
    }

    if (apply_file_commit(fpath, real_path, res, is_conflict) == 0) {
        const char *tag;
        if (is_new) {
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

        printf("  \xe2\x9c\x93 [%s] %s\n", tag, real_path);
        ++s_walk.committed;
    } else {
        fprintf(stderr, "  \xe2\x9c\x97 failed: %s\n", real_path);
        ++s_walk.errors;
    }
    return 0;
}

/**
 * Walk all overlay upper directories inside sandbox_root and apply their
 * contents to the real filesystem.
 */
static void commit_overlay_upper(const char *sandbox_root, int print_only) {
    char upper_root[4096 + 8];
    snprintf(upper_root, sizeof(upper_root), "%s/upper", sandbox_root);

    struct stat st;
    if (stat(upper_root, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return;
    }

    s_overlay_prefix_len = strlen(upper_root);
    s_walk.print_only = print_only;

#ifdef FTW_ACTIONRETVAL
    nftw(upper_root, overlay_walk_cb, 64, FTW_PHYS | FTW_ACTIONRETVAL);
#else
    nftw(upper_root, overlay_walk_cb, 64, FTW_PHYS);
#endif
}

static int sandbox_walk_cb(const char *fpath, [[maybe_unused]] const struct stat *sb, int typeflag, [[maybe_unused]] struct FTW *ftwbuf) {
    if (typeflag != FTW_F) {
        return 0;
    }

    if (strstr(fpath, "/.sandbox_meta/")) {
        return 0;
    }
    if (strstr(fpath, "/upper/")) {
        return 0;
    }
    if (strstr(fpath, "/.work/")) {
        return 0;
    }
    if (strstr(fpath, "/.sandbox_bin/")) {
        return 0;
    }
    if (strstr(fpath, "/.snapshots/")) {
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
        if (sidecar_exists(s_walk.sandbox_root, real_path)) {
            uint32_t mirror_hash = read_sidecar_crc(s_walk.sandbox_root, real_path);
            uint32_t sandbox_hash = crc32_file(fpath);

            is_modified = sandbox_hash != mirror_hash;
            if (is_modified) {
                uint32_t real_hash = crc32_file(real_path);
                is_conflict = real_hash != mirror_hash && sandbox_hash != real_hash;
            }
        } else {
            uint32_t sandbox_hash = crc32_file(fpath);
            uint32_t real_hash = crc32_file(real_path);
            if (sandbox_hash != real_hash) {
                is_modified = 1;
                is_conflict = 1;
            } else {
                is_modified = 0;
            }
        }
    }

    if (!is_new && !is_modified) {
        return 0;
    }

    SbPendingKind pending_kind = is_new ? SB_PENDING_NEW : is_conflict ? SB_PENDING_CONFLICT : SB_PENDING_MODIFY;

    if (s_walk.collect_mode) {
        pending_push(s_walk.collect_list, pending_kind, real_path, fpath, 0);
        return 0;
    }

    if (!walk_filter_pass(real_path)) {
        return 0;
    }

    if (s_walk.print_only) {
        printf("  [%s] %s\n", is_new ? "NEW     " : is_conflict ? "CONFLICT" : "MODIFY  ", real_path);
        return 0;
    }

    if (is_conflict) {
        fprintf(stderr,
                "  ! conflict: '%s' was also modified by another committer.\n"
                "    Overwriting with sandbox version (last-writer-wins).\n",
                real_path);
    }

    char parent[4096];
    snprintf(parent, sizeof(parent), "%s", real_path);
    char *slash = strrchr(parent, '/');
    if (slash && slash > parent) {
        *slash = '\0';
        commit_mkdir_p(parent);
    }

    SbConflictResolution res = SB_CONFLICT_REPLACE;
    if (is_conflict) {
        res = get_conflict_res(real_path);
        if (res == SB_CONFLICT_SKIP) {
            return 0;
        }
    }

    if (apply_file_commit(fpath, real_path, res, is_conflict) == 0) {
        const char *tag;
        if (is_new) {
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
        printf("  \xe2\x9c\x93 [%s] %s\n", tag, real_path);
        ++s_walk.committed;
        write_sidecar_crc(s_walk.sandbox_root, real_path, crc32_file(real_path));
    } else {
        fprintf(stderr, "  \xe2\x9c\x97 failed: %s\n", real_path);
        ++s_walk.errors;
    }
    return 0;
}

static int deletion_walk_cb(const char *fpath, [[maybe_unused]] const struct stat *sb, int typeflag, [[maybe_unused]] struct FTW *ftwbuf) {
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
    if (sidecar_exists(s_walk.sandbox_root, real_path)) {
        uint32_t baseline_crc = read_sidecar_crc(s_walk.sandbox_root, real_path);
        if (crc32_file(real_path) != baseline_crc) {
            del_conflict = 1;
        }
    } else if (mtime_is_after_baseline(&real_st.st_mtim, s_walk.sandbox)) {
        del_conflict = 1;
    }

    if (s_walk.collect_mode) {
        pending_push_ex(s_walk.collect_list,
                        del_conflict ? SB_PENDING_CONFLICT : SB_PENDING_DELETE,
                        real_path, nullptr, nullptr, 0, del_conflict);
        return 0;
    }

    if (!walk_filter_pass(real_path)) {
        return 0;
    }

    if (s_walk.print_only) {
        printf("  [%s] %s\n", del_conflict ? "CONFLICT" : "DELETE  ", real_path);
        return 0;
    }

    if (remove(real_path) == 0) {
        printf("  \xe2\x9c\x93 [DELETE] %s\n", real_path);
        ++s_walk.committed;
    } else {
        fprintf(stderr, "  \xe2\x9c\x97 failed to delete: %s\n", real_path);
        ++s_walk.errors;
    }
    return 0;
}

void Sandbox_print_pending(Sandbox *sandbox) {
    if (!sandbox) {
        return;
    }
    s_walk.sandbox = sandbox;
    s_walk.sandbox_root = sandbox->sandbox_root;
    s_walk.root_len = strlen(sandbox->sandbox_root);
    s_walk.print_only = 1;
    s_walk.collect_mode = 0;
    s_walk.collect_list = nullptr;
    s_walk.filter_paths = nullptr;
    s_walk.filter_count = 0;

    commit_overlay_upper(sandbox->sandbox_root, 1);
    nftw(sandbox->sandbox_root, sandbox_walk_cb, 64, FTW_PHYS);
    char meta_dir[4096 + 16];
    snprintf(meta_dir, sizeof(meta_dir), "%s/.sandbox_meta", sandbox->sandbox_root);
    struct stat mst;
    if (stat(meta_dir, &mst) == 0) {
        nftw(meta_dir, deletion_walk_cb, 64, FTW_PHYS);
    }
    s_walk.print_only = 0;
    s_walk.sandbox = nullptr;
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

    int waited_ms = 0;
    bool notified = false;
    while(true) {
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
            return fd;
        }
        if (errno != EWOULDBLOCK && errno != EAGAIN && errno != EINTR) {
            close(fd);
            return -1;
        }
        if (timeout_ms >= 0 && waited_ms >= timeout_ms) {
            close(fd);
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
    if (lock_fd >= 0) {
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
    }
}

typedef struct {
    char real_path[4096];
    char backup_path[4256];
    char symlink_target[4096];
    bool existed;
    bool was_symlink;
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
            return crc32_file(e->real_path) != e->host_crc;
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
    rm_rf_safe(bak_dir);
    mkdir_p_local(bak_dir);

    CommitUndoEntry *undo = calloc((size_t)n_selected, sizeof(CommitUndoEntry));
    int *applied_sel = calloc((size_t)n_selected, sizeof(int));
    if (!undo || !applied_sel) {
        free(undo);
        free(applied_sel);
        rm_rf_safe(bak_dir);
        return SB_COMMIT_ERR_IO;
    }

    int n_undo = 0;
    int committed = 0;
    bool batch_ok = true;

    for (int i = 0; i < n_selected; ++i) {
        const PendingEntry *e = &list->items[selected[i]];
        if (is_protected_shadow_path(e->real_path)) {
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
            if (unlink(e->real_path) != 0 && errno != ENOENT) {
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
                unlink(u->real_path);
            } else if (u->was_symlink) {
                atomic_replace_symlink(u->symlink_target, u->real_path);
            } else if (u->backup_path[0] != '\0') {
                copy_file_native(u->backup_path, u->real_path);
            }
        }
        free(undo);
        free(applied_sel);
        rm_rf_safe(bak_dir);
        return SB_COMMIT_ERR_IO;
    }

    /* Phase 3: Cleanup backup dir, clean committed OverlayFS upper/whiteout entries,
     * update mirror sidecars, and advance session baseline timestamp. */
    char upper_prefix[4096 + 16];
    snprintf(upper_prefix, sizeof(upper_prefix), "%s/upper/", sandbox->sandbox_root);
    size_t upper_prefix_len = strlen(upper_prefix);

    for (int k = 0; k < n_undo; ++k) {
        const PendingEntry *e = &list->items[applied_sel[k]];
        bool is_delete = (e->kind == SB_PENDING_DELETE) || (e->is_delete_conflict != 0);
        if (e->whiteout_path[0] != '\0') {
            unlink(e->whiteout_path);
        } else if (e->src_path[0] != '\0' && strncmp(e->src_path, upper_prefix, upper_prefix_len) == 0) {
            unlink(e->src_path);
        }
        if (is_delete) {
            Sandbox_remove_sidecar(sandbox, e->real_path);
        } else if (e->src_path[0] != '\0' && strncmp(e->src_path, upper_prefix, upper_prefix_len) != 0) {
            write_sidecar_crc(sandbox->sandbox_root, e->real_path, crc32_file(e->real_path));
        }
    }

    sandbox_refresh_baseline(sandbox);
    free(undo);
    free(applied_sel);
    rm_rf_safe(bak_dir);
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
    /* Walk up to the nearest existing ancestor directory */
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
 * via an anonymous pipe (never in argv/env/files) and zero shell is used. */
static int sandbox_commit_via_sudo_helper(Sandbox *sandbox, PendingList *list,
                                          const int *selected, int n_selected,
                                          bool verify_toctou, const char *password) {
    char exe_path[4096];
    ssize_t rl = readlink("/proc/self/exe", exe_path, sizeof(exe_path) - 1);
    if (rl <= 0 || (size_t)rl >= sizeof(exe_path)) {
        return SB_COMMIT_ERR_PERM;
    }
    exe_path[rl] = '\0';

    char work_dir[4128];
    snprintf(work_dir, sizeof(work_dir), "%s/.work", sandbox->sandbox_root);
    mkdir_p_local(work_dir);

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
    if (password && password[0] != '\0') {
        size_t plen = strlen(password);
        (void)write_all_fd(pw_pipe[1], password, plen);
        (void)write_all_fd(pw_pipe[1], "\n", 1);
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
        sandbox_refresh_baseline(sandbox);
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

    /* Ensure any updated sidecars under .sandbox_meta stay owned by orig_uid */
    if (res > 0 && geteuid() == 0) {
        for (int i = 0; i < hdr.count; ++i) {
            char sc[8448];
            sidecar_path(sandbox_root, list.items[i].real_path, sc, sizeof(sc));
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
        (void)write_all_fd(rfd, &res, sizeof(res));
        close(rfd);
    }
    return res >= 0 ? 0 : 1;
}

int Sandbox_commit(Sandbox *sandbox, const char *username, const char *password) {
    if (!sandbox || !username || !password) {
        return SB_COMMIT_ERR_AUTH;
    }

    if (!sandbox_verify_password(username, password)) {
        return SB_COMMIT_ERR_AUTH;
    }

    int lock_fd = Sandbox_acquire_commit_lock(sandbox, 5000);
    if (lock_fd < 0) {
        return SB_COMMIT_ERR_BUSY;
    }

    PendingList *pl = Sandbox_collect_pending(sandbox);
    if (!pl) {
        Sandbox_release_commit_lock(lock_fd);
        return SB_COMMIT_ERR_IO;
    }

    int n = PendingList_count(pl);
    if (n == 0) {
        PendingList_destroy(pl);
        Sandbox_release_commit_lock(lock_fd);
        return 0;
    }

    int *all_idx = calloc((size_t)n, sizeof(int));
    if (!all_idx) {
        PendingList_destroy(pl);
        Sandbox_release_commit_lock(lock_fd);
        return SB_COMMIT_ERR_IO;
    }
    for (int i = 0; i < n; ++i) {
        all_idx[i] = i;
    }

    int result = batch_needs_root_privilege(pl, all_idx, n)
                     ? sandbox_commit_via_sudo_helper(sandbox, pl, all_idx, n, false, password)
                     : sandbox_commit_entries_locked(sandbox, pl, all_idx, n, false);
    free(all_idx);
    PendingList_destroy(pl);
    Sandbox_release_commit_lock(lock_fd);
    return result;
}

int Sandbox_verify_password(const char *username, const char *password) {
    if (!username || !password) {
        return 0;
    }
    return sandbox_verify_password(username, password);
}

void Sandbox_write_mirror_hash(Sandbox *sandbox, const char *real_path) {
    if (!sandbox || !real_path) {
        return;
    }
    uint32_t crc = crc32_file(real_path);
    write_sidecar_crc(sandbox->sandbox_root, real_path, crc);
}

int Sandbox_has_sidecar(Sandbox *sandbox, const char *real_path) {
    if (!sandbox || !real_path) {
        return 0;
    }
    return sidecar_exists(sandbox->sandbox_root, real_path);
}

uint32_t Sandbox_read_sidecar_crc(Sandbox *sandbox, const char *real_path) {
    if (!sandbox || !real_path) {
        return 0;
    }
    return read_sidecar_crc(sandbox->sandbox_root, real_path);
}

uint32_t Sandbox_calc_crc(const char *path) {
    return crc32_file(path);
}

void Sandbox_remove_sidecar(Sandbox *sandbox, const char *real_path) {
    if (!sandbox || !real_path) {
        return;
    }
    char sc[8448];
    sidecar_path(sandbox->sandbox_root, real_path, sc, sizeof(sc));
    unlink(sc);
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
    s_walk.collect_mode = 1;
    s_walk.collect_list = pl;
    s_walk.print_only = 0;
    s_walk.filter_paths = nullptr;
    s_walk.filter_count = 0;

    commit_overlay_upper(sandbox->sandbox_root, 0);
    nftw(sandbox->sandbox_root, sandbox_walk_cb, 64, FTW_PHYS);

    char meta_dir[4096 + 16];
    snprintf(meta_dir, sizeof(meta_dir), "%s/.sandbox_meta", sandbox->sandbox_root);
    struct stat mst;
    if (stat(meta_dir, &mst) == 0) {
        nftw(meta_dir, deletion_walk_cb, 64, FTW_PHYS);
    }

    s_walk.collect_mode = 0;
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

int PendingList_entry_matches(const PendingEntry *entry, const PendingFilterSort *opts) {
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
        if (PendingList_entry_matches(&pl->items[i], opts)) {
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

void PendingList_filter_and_sort(PendingList *pl, const PendingFilterSort *opts) {
    if (!pl || pl->count <= 0 || !opts) {
        return;
    }
    int *order = malloc((size_t)pl->count * sizeof(int));
    if (!order) {
        return;
    }
    int m = PendingList_build_view(pl, opts, order);
    if (m == 0) {
        pl->count = 0;
        free(order);
        return;
    }
    PendingEntry *reordered = malloc((size_t)m * sizeof(PendingEntry));
    if (!reordered) {
        free(order);
        return;
    }
    for (int i = 0; i < m; ++i) {
        reordered[i] = pl->items[order[i]];
    }
    memcpy(pl->items, reordered, (size_t)m * sizeof(PendingEntry));
    pl->count = m;
    free(reordered);
    free(order);
}

int64_t PendingList_total_size_delta(const PendingList *pl, int64_t *out_added, int64_t *out_removed) {
    int64_t net = 0;
    int64_t added = 0;
    int64_t removed = 0;

    if (pl) {
        for (int i = 0; i < pl->count; ++i) {
            int64_t d = pl->items[i].size_delta;
            net += d;
            if (d > 0) {
                added += d;
            } else if (d < 0) {
                removed += -d;
            }
        }
    }

    if (out_added) {
        *out_added = added;
    }
    if (out_removed) {
        *out_removed = removed;
    }
    return net;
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
        char *data = read_entire_file(e->src_path, &len);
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
        size_t len = 0;
        char *data = read_entire_file(e->real_path, &len);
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
    char *old_data = read_entire_file(e->real_path, &old_len);
    char *new_data = read_entire_file(e->src_path, &new_len);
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

int Sandbox_commit_selected(Sandbox *sandbox, const char *username, const char *password, PendingList *list, const int *selected, int n_selected) {
    if (!sandbox || !username || !password || !list || !selected || n_selected <= 0) {
        return SB_COMMIT_ERR_AUTH;
    }

    if (!sandbox_verify_password(username, password)) {
        return SB_COMMIT_ERR_AUTH;
    }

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

/*
 * Snapshot & Rollback Subsystem
 */

static bool is_snapshot_skip_entry(const char *name) {
    return strcmp(name, ".") == 0 ||
           strcmp(name, "..") == 0 ||
           strcmp(name, ".snapshots") == 0 ||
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
            (void)fsetxattr(dfd, name, val_buf, (size_t)vlen, 0);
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
        (void)futimens(dfd, times);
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
                (void)fchmod(sub_dst, st.st_mode & 07777);
                struct timespec times[2] = {st.st_atim, st.st_mtim};
                (void)futimens(sub_dst, times);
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
            (void)mknodat(dst_dirfd, ent->d_name, st.st_mode, st.st_rdev);
        }
    }

    closedir(dir);
    return rc;
}

static int snapshot_capture_dedup(const char *sandbox_root, const char *snap_dir, const char *prev_snap_dir) {
    if (rm_rf_safe(snap_dir) != 0) {
        return -1;
    }
    if (mkdir_p_local(snap_dir) != 0) {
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
    int prev_fd = (prev_snap_dir && prev_snap_dir[0] != '\0')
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
        rm_rf_safe(to_remove);
    }
    closedir(dir);

    char work_dir[4096 + 16];
    snprintf(work_dir, sizeof(work_dir), "%s/.work", sandbox_root);
    mkdir_p_local(work_dir);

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
        rm_rf_safe(old_dir);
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
        sandbox_refresh_baseline(sandbox);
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
    snprintf(upper_prefix, sizeof(upper_prefix), "%s/upper/", sandbox->sandbox_root);
    size_t upper_prefix_len = strlen(upper_prefix);

    int rolled_back = 0;
    for (int i = 0; i < n_selected; ++i) {
        const PendingEntry *e = &list->items[selected[i]];
        bool ok = false;

        // Case 1: OverlayFS whiteout (DELETE / DELETE conflict)
        if (e->whiteout_path[0] != '\0') {
            if (unlink(e->whiteout_path) == 0 || errno == ENOENT) {
                ok = true;
            }
        }
        // Case 2: OverlayFS upperdir file or symlink (NEW / MODIFY / CONFLICT)
        else if (e->src_path[0] != '\0' && strncmp(e->src_path, upper_prefix, upper_prefix_len) == 0) {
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
                        mkdir_p_local(parent_dir);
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
                            write_sidecar_crc(sandbox->sandbox_root, e->real_path, crc32_file(mirror_path));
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

