#define _GNU_SOURCE
#include "sandbox.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <dirent.h>
#include <ftw.h>
#include <errno.h>
#include <libgen.h>
#include <utime.h>
/* For password verification */
#include <fcntl.h>
#include <pwd.h>
#include <shadow.h>
#include <crypt.h>
#include <stdint.h> /* uint32_t — used by CRC-32 helpers */

/* CRC-32 sidecar helpers for tracking mirrored file changes */

/* Polynomial: 0xEDB88320 (reflected IEEE 802.3) */
static uint32_t crc32_byte(uint32_t crc, unsigned char byte) {
    crc ^= byte;
    for (int i = 0; i < 8; i++)
        crc = (crc >> 1) ^ (0xEDB88320U & -(crc & 1U));
    return crc;
}

/**
 * Compute CRC-32 of the named file.
 * Returns 0 on error or empty file (indistinguishable — acceptable for our use).
 */
static uint32_t crc32_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    uint32_t crc = 0xFFFFFFFFU;
    unsigned char buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
        for (size_t i = 0; i < n; i++)
            crc = crc32_byte(crc, buf[i]);
    fclose(f);
    return crc ^ 0xFFFFFFFFU;
}

/**
 * Build the sidecar path for a real_path inside sandbox_root.
 *   real_path   = /mnt/d/WORK/foo.txt
 *   sidecar     = <sandbox_root>/.sandbox_meta/mnt/d/WORK/foo.txt.crc32
 *
 * Writes into out (caller-allocated, size >= out_size).
 */
static void sidecar_path(const char *sandbox_root, const char *real_path, char *out, size_t out_size) {
    snprintf(out, out_size, "%s/.sandbox_meta%s.crc32", sandbox_root, real_path);
}

/**
 * Create all directories along the sidecar path and write the CRC-32.
 */
static void write_sidecar_crc(const char *sandbox_root, const char *real_path, uint32_t crc) {
    char sc[8448];
    sidecar_path(sandbox_root, real_path, sc, sizeof(sc));

    /* mkdir -p for the sidecar directory */
    char dir[8448];
    snprintf(dir, sizeof(dir), "%s", sc);
    char *sl = strrchr(dir, '/');
    if (sl) {
        *sl = '\0';
        /* Simple recursive mkdir */
        for (char *p = dir + 1; *p; p++) {
            if (*p == '/') {
                *p = '\0';
                mkdir(dir, 0755);
                *p = '/';
            }
        }
        mkdir(dir, 0755);
    }

    FILE *f = fopen(sc, "w");
    if (!f) return;
    fprintf(f, "%08x\n", crc);
    fclose(f);
}

/**
 * Read the stored CRC-32 from the sidecar.
 * Returns 0 both if the sidecar does not exist AND if the stored value is 0
 * (empty file).  Use sidecar_exists() to distinguish these cases.
 */
static uint32_t read_sidecar_crc(const char *sandbox_root, const char *real_path) {
    char sc[8448];
    sidecar_path(sandbox_root, real_path, sc, sizeof(sc));
    FILE *f = fopen(sc, "r");
    if (!f) return 0;
    uint32_t crc = 0;
    fscanf(f, "%x", &crc);
    fclose(f);
    return crc;
}

/**
 * Return 1 if a sidecar file exists for real_path, 0 otherwise.
 * Use this to distinguish "no sidecar" from "sidecar with CRC=0" (empty file).
 */
static int sidecar_exists(const char *sandbox_root, const char *real_path) {
    char sc[8448];
    sidecar_path(sandbox_root, real_path, sc, sizeof(sc));
    return (access(sc, F_OK) == 0);
}

static int remove_tree(const char *path, const struct stat *st, int typeflag, struct FTW *ftwbuf) {
    (void)st;
    (void)typeflag;
    (void)ftwbuf;
    if (remove(path) == -1) perror("remove");
    return 0;
}

Sandbox *Sandbox_create(void) {
    Sandbox *sandbox = malloc(sizeof(Sandbox));
    if (!sandbox) {
        perror("malloc");
        return NULL;
    }

    snprintf(sandbox->sandbox_root, sizeof(sandbox->sandbox_root), "/tmp/sandbox_XXXXXX");

    if (mkdtemp(sandbox->sandbox_root) == NULL) {
        perror("mkdtemp");
        free(sandbox);
        return NULL;
    }

    sandbox->allowed_write_count = 0;
    sandbox->is_active = 1;
    sandbox->sandbox_pid = -1;

    for (int i = 0; i < 256; i++)
        sandbox->allowed_writes[i] = NULL;

    return sandbox;
}

SandboxError Sandbox_allow_write(Sandbox *sandbox, const char *path) {
    if (!sandbox || !path) return SANDBOX_ERROR_INVALID_PATH;
    if (sandbox->allowed_write_count >= 256) return SANDBOX_ERROR_INVALID_PATH;

    sandbox->allowed_writes[sandbox->allowed_write_count] = malloc(strlen(path) + 1);
    if (!sandbox->allowed_writes[sandbox->allowed_write_count]) {
        perror("malloc");
        return SANDBOX_ERROR_INVALID_PATH;
    }

    strcpy(sandbox->allowed_writes[sandbox->allowed_write_count], path);
    sandbox->allowed_write_count++;
    return SANDBOX_SUCCESS;
}

SandboxError Sandbox_copy_file(Sandbox *sandbox, const char *real_path, const char *sandbox_path) {
    if (!sandbox || !real_path || !sandbox_path) return SANDBOX_ERROR_INVALID_PATH;

    char full_sandbox_path[4096];
    snprintf(full_sandbox_path, sizeof(full_sandbox_path), "%s%s", sandbox->sandbox_root, sandbox_path);

    struct stat stat_buf;
    if (stat(real_path, &stat_buf) != 0) return SANDBOX_ERROR_INVALID_PATH;

    char dir_path[4096];
    strcpy(dir_path, full_sandbox_path);
    char *last_slash = strrchr(dir_path, '/');
    if (last_slash) {
        *last_slash = '\0';
        mkdir(dir_path, 0755);
    }

    char cmd[8192];
    if (S_ISDIR(stat_buf.st_mode))
        snprintf(cmd, sizeof(cmd), "cp -r '%s' '%s'", real_path, full_sandbox_path);
    else
        snprintf(cmd, sizeof(cmd), "cp '%s' '%s'", real_path, full_sandbox_path);

    return (system(cmd) == 0) ? SANDBOX_SUCCESS : SANDBOX_ERROR_COPY;
}

SandboxError Sandbox_execute(Sandbox *sandbox, char *const *argv) {
    if (!sandbox || !argv || !argv[0]) return SANDBOX_ERROR_INVALID_PATH;

    pid_t pid = fork();
    if (pid == -1) {
        perror("fork");
        return SANDBOX_ERROR_CREATE;
    }

    if (pid == 0) {
        if (chdir(sandbox->sandbox_root) != 0) {
            perror("chdir");
            exit(EXIT_FAILURE);
        }
        execvp(argv[0], argv);
        perror("execvp");
        exit(EXIT_FAILURE);
    }

    int status;
    sandbox->sandbox_pid = pid;
    waitpid(pid, &status, 0);
    sandbox->sandbox_pid = -1;

    return WIFEXITED(status) ? SANDBOX_SUCCESS : SANDBOX_ERROR_EXECUTE;
}

const char *Sandbox_get_root(Sandbox *sandbox) {
    return sandbox ? sandbox->sandbox_root : NULL;
}

int Sandbox_can_write(Sandbox *sandbox, const char *path) {
    if (!sandbox || !path) return 0;
    for (int i = 0; i < sandbox->allowed_write_count; i++) {
        if (strncmp(path, sandbox->allowed_writes[i], strlen(sandbox->allowed_writes[i])) == 0)
            return 1;
    }
    return 0;
}

SandboxError Sandbox_destroy(Sandbox *sandbox) {
    if (!sandbox) return SANDBOX_SUCCESS;

    if (nftw(sandbox->sandbox_root, remove_tree, 64, FTW_DEPTH | FTW_PHYS) == -1)
        perror("nftw");

    for (int i = 0; i < sandbox->allowed_write_count; i++)
        free(sandbox->allowed_writes[i]);

    free(sandbox);
    return SANDBOX_SUCCESS;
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
 * Try to authenticate username + password via the unix_chkpwd(8) helper.
 *
 * unix_chkpwd is a setuid-root binary (-rwsr-xr-x) installed by libpam-runtime.
 * Because it runs as root it can read /etc/shadow without the calling process
 * needing to be in the shadow group.
 *
 * Protocol:
 *   argv: unix_chkpwd <username> nullok
 *   stdin: NUL-terminated password string
 *   exit 0 -> correct, non-zero -> wrong
 *
 * Returns: 1 = correct, 0 = wrong, -1 = helper not available/runnable
 */
static int verify_via_chkpwd(const char *username, const char *password) {
    static const char *candidates[] = {
        "/usr/bin/unix_chkpwd",
        "/sbin/unix_chkpwd",
        "/usr/sbin/unix_chkpwd",
        NULL
    };

    const char *chkpwd = NULL;
    for (int i = 0; candidates[i]; i++) {
        if (access(candidates[i], X_OK) == 0) {
            chkpwd = candidates[i];
            break;
        }
    }
    if (!chkpwd) return -1; /* helper not found */

    int pfd[2];
    if (pipe(pfd) != 0) return -1;

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }

    if (pid == 0) {
        /* Child — become unix_chkpwd */
        close(pfd[1]);
        if (dup2(pfd[0], STDIN_FILENO) < 0) exit(EXIT_FAILURE);
        close(pfd[0]);

        /* Silence the helper's own messages */
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }

        execl(chkpwd, chkpwd, username, "nullok", (char *)NULL);
        exit(EXIT_FAILURE);
    }

    /* Parent — write NUL-terminated password then close */
    close(pfd[0]);
    size_t len = strlen(password);
    write(pfd[1], password, len + 1); /* +1 to send the NUL terminator */
    close(pfd[1]);

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 1 : 0;
}

/**
 * Returns 1 if username + password authenticate successfully, 0 otherwise.
 *
 * Authentication order:
 *   1. getspnam(3) + crypt(3) — direct shadow read; needs shadow group or root
 *   2. unix_chkpwd(8)         — setuid-root helper; works for all users
 *   3. /etc/passwd hash       — rare on modern systems (usually "x")
 *   4. DENY                   — never allow through; print fix instructions
 */
static int sandbox_verify_password(const char *username, const char *password) {
    /* /etc/shadow via getspnam */
    struct spwd *sp = getspnam(username);
    if (sp && sp->sp_pwdp && strlen(sp->sp_pwdp) > 2) {
        const char *encrypted = crypt(password, sp->sp_pwdp);
        if (!encrypted) {
            perror("crypt");
            return 0;
        }
        if (strcmp(encrypted, sp->sp_pwdp) == 0) return 1;
        fprintf(stderr, "commit: incorrect password\n");
        return 0;
    }

    /* 2. unix_chkpwd setuid helper */
    int r = verify_via_chkpwd(username, password);
    if (r >= 0) {
        if (r == 0) fprintf(stderr, "commit: incorrect password\n");
        return r;
    }

    /* /etc/passwd hash (fallback for non-shadow systems) */
    struct passwd *pw = getpwnam(username);
    if (pw && pw->pw_passwd &&
        strcmp(pw->pw_passwd, "x") != 0 &&
        strlen(pw->pw_passwd) > 2) {
        const char *encrypted = crypt(password, pw->pw_passwd);
        if (!encrypted) return 0;
        if (strcmp(encrypted, pw->pw_passwd) == 0) return 1;
        fprintf(stderr, "commit: incorrect password\n");
        return 0;
    }

    /* All methods exhausted — deny */
    fprintf(stderr,
            "commit: cannot verify OS password. Please fix one of the following:\n"
            "  a) Join the shadow group (recommended):\n"
            "       sudo usermod -aG shadow $USER   then log out and back in\n"
            "  b) Install PAM development headers then rebuild:\n"
            "       sudo apt install libpam0g-dev\n");
    return 0; /* DENY — never silently allow unverified commits */
}

/* C-native file copy */
static int copy_file_native(const char *src, const char *dst) {
    FILE *fsrc = fopen(src, "rb");
    if (!fsrc) {
        perror("commit: open source");
        return -1;
    }

    FILE *fdst = fopen(dst, "wb");
    if (!fdst) {
        perror("commit: open dest");
        fclose(fsrc);
        return -1;
    }

    char buf[65536];
    size_t n;
    int ok = 1;
    while ((n = fread(buf, 1, sizeof(buf), fsrc)) > 0)
        if (fwrite(buf, 1, n, fdst) != n) {
            ok = 0;
            break;
        }
    if (ferror(fsrc)) ok = 0;

    fclose(fsrc);
    fclose(fdst);

    if (ok) {
        struct stat st;
        if (stat(src, &st) == 0) chmod(dst, st.st_mode & 0777);
    }
    return ok ? 0 : -1;
}

/* mkdir -p for real-FS parent directories during commit */
static int commit_mkdir_p(const char *path) {
    char tmp[4096];
    strncpy(tmp, path, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';
    size_t len = strlen(tmp);
    if (len > 0 && tmp[len - 1] == '/') tmp[len - 1] = '\0';

    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

/* nftw walk state */

/* PendingList body — forward-declared as opaque in sandbox.h */
struct PendingList {
    PendingEntry *items;
    int count;
    int capacity;
};

static void pending_push(PendingList *pl, SbPendingKind kind, const char *real_path, const char *src_path, int is_symlink) {
    if (pl->count >= pl->capacity) {
        int nc = pl->capacity ? pl->capacity * 2 : 32;
        PendingEntry *tmp = realloc(pl->items, (size_t)nc * sizeof(PendingEntry));
        if (!tmp) return;
        pl->items = tmp;
        pl->capacity = nc;
    }
    PendingEntry *e = &pl->items[pl->count++];
    e->kind = kind;
    e->is_symlink = is_symlink;
    strncpy(e->real_path, real_path, sizeof(e->real_path) - 1);
    e->real_path[sizeof(e->real_path) - 1] = '\0';
    if (src_path) {
        strncpy(e->src_path, src_path, sizeof(e->src_path) - 1);
        e->src_path[sizeof(e->src_path) - 1] = '\0';
    } else {
        e->src_path[0] = '\0';
    }
}

static struct {
    const char *sandbox_root;
    size_t root_len;
    int committed;
    int errors;
    int print_only;   /* 1 = list pending changes only, do not copy */
    int deleted;      /* count of files deleted from real FS on commit */
    int collect_mode; /* 1 = collect into collect_list, don't print/copy */
    PendingList *collect_list;
    /* Optional path filter for selective commit:
     *   NULL → commit all   non-NULL → commit only paths in the list */
    const char **filter_paths;
    int filter_count;
} s_walk;

/* Returns 1 if real_path passes the active filter (or no filter is set). */
static int walk_filter_pass(const char *real_path) {
    if (!s_walk.filter_paths) return 1;
    for (int i = 0; i < s_walk.filter_count; i++)
        if (strcmp(s_walk.filter_paths[i], real_path) == 0) return 1;
    return 0;
}

/* Commit overlay upper-layer writes and whiteouts to real filesystem. */

/* Width of the prefix we strip to recover the real path:
 *   fpath  =  {sandbox_root}/upper{real_path}
 *   prefix =  {sandbox_root}/upper            (length = root_len + 6)
 */
static size_t s_overlay_prefix_len;

static int overlay_walk_cb(const char *fpath, const struct stat *sb, int typeflag, struct FTW *ftwbuf) {
    (void)ftwbuf;

    /* Recover real filesystem path */
    const char *real_path = fpath + s_overlay_prefix_len;
    if (!real_path || real_path[0] != '/') return 0;

    /* Directories: ensure the real counterpart exists */
    if (typeflag == FTW_D || typeflag == FTW_DP) {
        /* Skip root of the upper tree itself */
        if (real_path[0] == '/' && real_path[1] == '\0') return 0;
        if (!s_walk.print_only)
            commit_mkdir_p(real_path);
        return 0;
    }

    if (typeflag != FTW_F && typeflag != FTW_SL) return 0;

    /* Whiteout detection */
    const char *basename = strrchr(fpath, '/');
    basename = basename ? basename + 1 : fpath;

    /* Opaque directory marker — handled by directory creation above */
    if (strcmp(basename, ".wh..wh..opq") == 0) return 0;

    /* Name-based whiteout: .wh.<filename> → delete real file */
    if (strncmp(basename, ".wh.", 4) == 0) {
        /* real target path: same dir, strip ".wh." prefix from filename */
        char real_target[4096];
        const char *dir_end = strrchr(real_path, '/');
        if (!dir_end) return 0;
        size_t dir_len = (size_t)(dir_end - real_path) + 1;
        snprintf(real_target, sizeof(real_target), "%.*s%s", (int)dir_len, real_path, basename + 4);

        if (s_walk.collect_mode) {
            const char *dir_end = strrchr(real_path, '/');
            if (dir_end) {
                char real_target[4096];
                size_t dir_len = (size_t)(dir_end - real_path) + 1;
                snprintf(real_target, sizeof(real_target), "%.*s%s", (int)dir_len, real_path, basename + 4);
                pending_push(s_walk.collect_list, SB_PENDING_DELETE, real_target, NULL, 0);
            }
            return 0;
        }
        if (!walk_filter_pass(real_path)) return 0;
        if (s_walk.print_only) {
            printf("  [DELETE] %s\n", real_target);
            return 0;
        }
        if (remove(real_target) == 0 || errno == ENOENT) {
            printf("  \xe2\x9c\x93 [DELETE] %s\n", real_target);
            s_walk.committed++;
        } else {
            fprintf(stderr, "  \xe2\x9c\x97 failed to delete: %s\n", real_target);
            s_walk.errors++;
        }
        return 0;
    }

    /* Device whiteout: char device (0, 0) → delete real file */
    if (typeflag == FTW_F && S_ISCHR(sb->st_mode) && sb->st_rdev == 0) {
        if (s_walk.collect_mode) {
            pending_push(s_walk.collect_list, SB_PENDING_DELETE, real_path, NULL, 0);
            return 0;
        }
        if (!walk_filter_pass(real_path)) return 0;
        if (s_walk.print_only) {
            printf("  [DELETE] %s\n", real_path);
            return 0;
        }
        if (remove(real_path) == 0 || errno == ENOENT) {
            printf("  \xe2\x9c\x93 [DELETE] %s\n", real_path);
            s_walk.committed++;
        } else {
            fprintf(stderr, "  \xe2\x9c\x97 failed to delete: %s\n", real_path);
            s_walk.errors++;
        }
        return 0;
    }

    /* Regular file or symlink: copy to real FS */
    struct stat real_st;
    int is_new = (stat(real_path, &real_st) != 0);

    if (s_walk.collect_mode) {
        pending_push(s_walk.collect_list, is_new ? SB_PENDING_NEW : SB_PENDING_MODIFY, real_path, fpath, typeflag == FTW_SL);
        return 0;
    }

    if (!walk_filter_pass(real_path)) return 0;

    if (s_walk.print_only) {
        printf("  [%s] %s\n", is_new ? "NEW   " : "MODIFY", real_path);
        return 0;
    }

    /* Ensure parent directory exists */
    char parent[4096];
    strncpy(parent, real_path, sizeof(parent) - 1);
    parent[sizeof(parent) - 1] = '\0';
    char *sl = strrchr(parent, '/');
    if (sl && sl > parent) {
        *sl = '\0';
        commit_mkdir_p(parent);
    }

    if (typeflag == FTW_SL) {
        /* Recreate symlink */
        char link_target[4096];
        ssize_t n = readlink(fpath, link_target, sizeof(link_target) - 1);
        if (n > 0) {
            link_target[n] = '\0';
            remove(real_path); /* remove any existing file/link */
            if (symlink(link_target, real_path) == 0) {
                printf("  \xe2\x9c\x93 [%s] %s -> %s\n", is_new ? "NEW   " : "MODIFY", real_path, link_target);
                s_walk.committed++;
            } else {
                fprintf(stderr, "  \xe2\x9c\x97 failed symlink: %s\n", real_path);
                s_walk.errors++;
            }
        }
        return 0;
    }

    if (copy_file_native(fpath, real_path) == 0) {
        printf("  \xe2\x9c\x93 [%s] %s\n", is_new ? "NEW   " : "MODIFY", real_path);
        s_walk.committed++;
    } else {
        fprintf(stderr, "  \xe2\x9c\x97 failed: %s\n", real_path);
        s_walk.errors++;
    }
    return 0;
}

/**
 * Walk all overlay upper directories inside sandbox_root and apply their
 * contents to the real filesystem.  Called as Phase 0 of Sandbox_commit()
 * and Sandbox_print_pending().
 */
static void commit_overlay_upper(const char *sandbox_root, int print_only) {
    char upper_root[4096 + 8];
    snprintf(upper_root, sizeof(upper_root), "%s/upper", sandbox_root);

    struct stat st;
    if (stat(upper_root, &st) != 0 || !S_ISDIR(st.st_mode)) return;

    /* Prefix length to strip from fpath to get real_path */
    s_overlay_prefix_len = strlen(upper_root);
    s_walk.print_only = print_only;

    nftw(upper_root, overlay_walk_cb, 64, FTW_PHYS | FTW_ACTIONRETVAL);
}

static int sandbox_walk_cb(const char *fpath, const struct stat *sb, int typeflag, struct FTW *ftwbuf) {
    (void)ftwbuf;
    if (typeflag != FTW_F) return 0; /* directories are handled implicitly */

    /* Skip internal sandbox infrastructure directories.
     *   .sandbox_meta/ — CRC-32 sidecar files  (change detection)
     *   upper/         — overlayfs upper dirs   (committed via Phase 0)
     *   .work/         — overlayfs scratch dirs (kernel internal state)
     *   .sandbox_bin/  — fake sudo wrapper      (injected into child PATH) */
    if (strstr(fpath, "/.sandbox_meta/")) return 0;
    if (strstr(fpath, "/upper/")) return 0;
    if (strstr(fpath, "/.work/")) return 0;
    if (strstr(fpath, "/.sandbox_bin/")) return 0;

    /* Real path = sandbox path with sandbox_root prefix stripped.
     * e.g. /tmp/sandbox.../mnt/d/WORK/.../test.txt  ->  /mnt/d/WORK/.../test.txt */
    const char *real_path = fpath + s_walk.root_len;
    if (!real_path || *real_path != '/') return 0;

    /*
     * Change detection (content-hash based, with mtime fallback)
     * mirror_hash: CRC-32 of the real file at the time we mirrored it.
     * Stored in the sidecar written by populate_sandbox_mirror.
     * sandbox_hash: CRC-32 of the current sandbox copy.
     * real_hash:    CRC-32 of the current real file.
     * Commit if the sandbox copy differs from what we mirrored  (user changed it).
     * Warn  if the real file also changed since we mirrored it  (conflict).
     */
    struct stat real_st;
    int real_exists = (stat(real_path, &real_st) == 0);
    int is_new = !real_exists;

    int is_modified = 0;
    int is_conflict = 0;

    if (!is_new) {
        /*
         * Detection strategy:
         * sidecar present → hash-based (content-aware, timing-independent)
         * sidecar absent  → mtime fallback (file created inside sandbox,
         * never mirrored from real FS, no baseline hash)
         * IMPORTANT: CRC-32 of an empty file is 0, which is the same value
         * returned by read_sidecar_crc when NO sidecar exists.  We therefore
         * check sidecar_exists() FIRST to avoid treating an empty-file
         * baseline as "no sidecar".
         */
        if (sidecar_exists(s_walk.sandbox_root, real_path)) {
            /* Hash-based detection — works for empty files and any content */
            uint32_t mirror_hash = read_sidecar_crc(s_walk.sandbox_root, real_path);
            uint32_t sandbox_hash = crc32_file(fpath);

            is_modified = (sandbox_hash != mirror_hash);
            if (is_modified) {
                uint32_t real_hash = crc32_file(real_path);
                is_conflict = (real_hash != mirror_hash);
            }
        } else {
            /* Mtime fallback: file was created inside the sandbox (no mirror
             * baseline).  Use nanosecond precision to reduce same-second
             * false negatives. */
            int newer_sec = sb->st_mtim.tv_sec > real_st.st_mtim.tv_sec;
            int same_sec = sb->st_mtim.tv_sec == real_st.st_mtim.tv_sec;
            int newer_nsec = sb->st_mtim.tv_nsec > real_st.st_mtim.tv_nsec;
            is_modified = newer_sec || (same_sec && newer_nsec);
        }
    }

    if (!is_new && !is_modified) return 0; /* unchanged — skip */

    if (s_walk.collect_mode) {
        pending_push(s_walk.collect_list, is_new ? SB_PENDING_NEW : SB_PENDING_MODIFY, real_path, fpath, 0);
        return 0;
    }

    if (!walk_filter_pass(real_path)) return 0;

    if (s_walk.print_only) {
        printf("  [%s] %s\n", is_new ? "NEW   " : "MODIFY", real_path);
        return 0;
    }

    /* Warn about concurrent modification */
    if (is_conflict) {
        fprintf(stderr,
                "  ! conflict: '%s' was also modified by another committer.\n"
                "    Overwriting with sandbox version (last-writer-wins).\n",
                real_path);
    }

    /* Ensure parent directory exists in real FS */
    char parent[4096];
    strncpy(parent, real_path, sizeof(parent) - 1);
    parent[sizeof(parent) - 1] = '\0';
    char *slash = strrchr(parent, '/');
    if (slash && slash > parent) {
        *slash = '\0';
        commit_mkdir_p(parent);
    }

    if (copy_file_native(fpath, real_path) == 0) {
        printf("  \xe2\x9c\x93 [%s] %s\n", is_new ? "NEW   " : "MODIFY", real_path);
        s_walk.committed++;
    } else {
        fprintf(stderr, "  \xe2\x9c\x97 failed: %s\n", real_path);
        s_walk.errors++;
    }
    return 0;
}

/**
 * Walk the .sandbox_meta directory and detect files that were deleted inside
 * the sandbox (sidecar exists, but the sandbox mirror file does not).
 *
 * For each deleted file:
 *   - print_only=1: print  "  [DELETE] <real_path>"
 *   - print_only=0: remove the real file and increment s_walk.committed
 *
 * Sidecar path format:  <sandbox_root>/.sandbox_meta<real_path>.crc32
 * e.g.:  /tmp/sandbox_XXX/.sandbox_meta/mnt/d/WORK/foo.txt.crc32
 *           → sandbox mirror:  /tmp/sandbox_XXX/mnt/d/WORK/foo.txt
 *           → real path:       /mnt/d/WORK/foo.txt
 */
static int deletion_walk_cb(const char *fpath, const struct stat *sb, int typeflag, struct FTW *ftwbuf) {
    (void)sb;
    (void)ftwbuf;
    if (typeflag != FTW_F) return 0;

    /* Only process .crc32 sidecar files */
    size_t flen = strlen(fpath);
    if (flen < 6 || strcmp(fpath + flen - 6, ".crc32") != 0) return 0;

    /* Derive real_path:
     *   fpath        = <sandbox_root>/.sandbox_meta<real_path>.crc32
     *   meta_prefix  = <sandbox_root>/.sandbox_meta
     *   real_path    = fpath[strlen(meta_prefix) .. flen-6]  (strip .crc32)
     */
    char meta_prefix[4096 + 16];
    snprintf(meta_prefix, sizeof(meta_prefix), "%s/.sandbox_meta", s_walk.sandbox_root);
    size_t meta_len = strlen(meta_prefix);

    if (strncmp(fpath, meta_prefix, meta_len) != 0) return 0;

    /* real_path starts at fpath + meta_len, ends before .crc32 */
    size_t rp_len = flen - meta_len - 6; /* subtract ".crc32" */
    if (rp_len == 0 || rp_len >= 4096) return 0;

    char real_path[4096];
    strncpy(real_path, fpath + meta_len, rp_len);
    real_path[rp_len] = '\0';

    /* Only consider paths that look absolute */
    if (real_path[0] != '/') return 0;

    /* Does the real file still exist? (if not, nothing to delete) */
    struct stat real_st;
    if (stat(real_path, &real_st) != 0) return 0;

    /* Does the sandbox mirror copy still exist? */
    char sandbox_copy[8192];
    snprintf(sandbox_copy, sizeof(sandbox_copy), "%s%s", s_walk.sandbox_root, real_path);
    struct stat sb_st;
    if (stat(sandbox_copy, &sb_st) == 0) return 0; /* still exists — not deleted */

    /* Sandbox copy is gone but real file exists → user deleted it in sandbox */
    if (s_walk.collect_mode) {
        pending_push(s_walk.collect_list, SB_PENDING_DELETE, real_path, NULL, 0);
        return 0;
    }

    if (!walk_filter_pass(real_path)) return 0;

    if (s_walk.print_only) {
        printf("  [DELETE] %s\n", real_path);
        return 0;
    }

    if (remove(real_path) == 0) {
        printf("  \xe2\x9c\x93 [DELETE] %s\n", real_path);
        s_walk.committed++;
    } else {
        fprintf(stderr, "  \xe2\x9c\x97 failed to delete: %s\n", real_path);
        s_walk.errors++;
    }
    return 0;
}

void Sandbox_print_pending(Sandbox *sandbox) {
    if (!sandbox) return;
    s_walk.sandbox_root = sandbox->sandbox_root;
    s_walk.root_len = strlen(sandbox->sandbox_root);
    s_walk.print_only = 1;
    s_walk.collect_mode = 0;
    s_walk.collect_list = NULL;
    s_walk.filter_paths = NULL;
    s_walk.filter_count = 0;

    /* Phase 0: overlay upper dirs (system packages, HOME changes) */
    commit_overlay_upper(sandbox->sandbox_root, 1);

    /* Phase 1: CWD mirror (DrvFS / Windows paths) */
    nftw(sandbox->sandbox_root, sandbox_walk_cb, 64, FTW_PHYS);
    /* Phase 2: deletions via sidecar walk */
    char meta_dir[4096 + 16];
    snprintf(meta_dir, sizeof(meta_dir), "%s/.sandbox_meta", sandbox->sandbox_root);
    struct stat mst;
    if (stat(meta_dir, &mst) == 0)
        nftw(meta_dir, deletion_walk_cb, 64, FTW_PHYS);
    s_walk.print_only = 0;
}

int Sandbox_commit(Sandbox *sandbox, const char *username, const char *password) {
    if (!sandbox || !username || !password) return -1;

    if (!sandbox_verify_password(username, password)) return -1;

    s_walk.sandbox_root = sandbox->sandbox_root;
    s_walk.root_len = strlen(sandbox->sandbox_root);
    s_walk.committed = 0;
    s_walk.deleted = 0;
    s_walk.errors = 0;
    s_walk.print_only = 0;

    /* Phase 0: apply overlay upper dirs (system packages, HOME, /usr, …) */
    commit_overlay_upper(sandbox->sandbox_root, 0);

    /* Phase 1: commit new/modified files from CWD mirror (DrvFS paths) */
    if (nftw(sandbox->sandbox_root, sandbox_walk_cb, 64, FTW_PHYS) != 0) {
        perror("nftw");
        return -1;
    }

    /* Phase 2: commit deletions */
    char meta_dir[4096 + 16];
    snprintf(meta_dir, sizeof(meta_dir), "%s/.sandbox_meta", sandbox->sandbox_root);
    struct stat mst;
    if (stat(meta_dir, &mst) == 0)
        nftw(meta_dir, deletion_walk_cb, 64, FTW_PHYS);

    return s_walk.committed;
}

void Sandbox_write_mirror_hash(Sandbox *sandbox, const char *real_path) {
    if (!sandbox || !real_path) return;
    uint32_t crc = crc32_file(real_path);
    write_sidecar_crc(sandbox->sandbox_root, real_path, crc);
}

/*
 * Sandbox_collect_pending
 * Collect all pending changes (new/modified/deleted files) into a heap-
 * allocated PendingList.  The caller owns the list and must free it with
 * PendingList_destroy().
 */
PendingList *Sandbox_collect_pending(Sandbox *sandbox) {
    if (!sandbox) return NULL;

    PendingList *pl = calloc(1, sizeof(PendingList));
    if (!pl) return NULL;

    s_walk.sandbox_root = sandbox->sandbox_root;
    s_walk.root_len = strlen(sandbox->sandbox_root);
    s_walk.collect_mode = 1;
    s_walk.collect_list = pl;
    s_walk.print_only = 0;
    s_walk.filter_paths = NULL;
    s_walk.filter_count = 0;

    /* Phase 0: overlay upper dirs */
    commit_overlay_upper(sandbox->sandbox_root, 0);

    /* Phase 1: CWD mirror */
    nftw(sandbox->sandbox_root, sandbox_walk_cb, 64, FTW_PHYS);

    /* Phase 2: deletions */
    char meta_dir[4096 + 16];
    snprintf(meta_dir, sizeof(meta_dir), "%s/.sandbox_meta", sandbox->sandbox_root);
    struct stat mst;
    if (stat(meta_dir, &mst) == 0)
        nftw(meta_dir, deletion_walk_cb, 64, FTW_PHYS);

    s_walk.collect_mode = 0;
    s_walk.collect_list = NULL;
    return pl;
}

void PendingList_destroy(PendingList *pl) {
    if (!pl) return;
    free(pl->items);
    free(pl);
}

int PendingList_count(const PendingList *pl) {
    return pl ? pl->count : 0;
}

const PendingEntry *PendingList_get(const PendingList *pl, int i) {
    if (!pl || i < 0 || i >= pl->count) return NULL;
    return &pl->items[i];
}

/*
 * Sandbox_commit_selected
 * Authenticate, then commit only the entries whose indices appear in
 * `selected[]` (0-based into `list->items`).
 * Returns the number of files committed, or -1 on auth failure.
 */
int Sandbox_commit_selected(Sandbox *sandbox, const char *username, const char *password, PendingList *list, const int *selected, int n_selected) {
    if (!sandbox || !username || !password || !list || !selected || n_selected <= 0)
        return -1;

    if (!sandbox_verify_password(username, password)) return -1;

    /* Build the filter: array of real_path pointers from selected entries.
     * We borrow the pointers from list->items (no extra allocation needed). */
    const char **filter = malloc((size_t)n_selected * sizeof(char *));
    if (!filter) return -1;

    for (int i = 0; i < n_selected; i++) {
        int idx = selected[i];
        if (idx < 0 || idx >= list->count) {
            free(filter);
            return -1;
        }
        filter[i] = list->items[idx].real_path;
    }

    s_walk.sandbox_root = sandbox->sandbox_root;
    s_walk.root_len = strlen(sandbox->sandbox_root);
    s_walk.committed = 0;
    s_walk.deleted = 0;
    s_walk.errors = 0;
    s_walk.print_only = 0;
    s_walk.collect_mode = 0;
    s_walk.filter_paths = filter;
    s_walk.filter_count = n_selected;

    /* Phase 0: overlay upper dirs */
    commit_overlay_upper(sandbox->sandbox_root, 0);

    /* Phase 1: CWD mirror */
    nftw(sandbox->sandbox_root, sandbox_walk_cb, 64, FTW_PHYS);

    /* Phase 2: deletions */
    char meta_dir[4096 + 16];
    snprintf(meta_dir, sizeof(meta_dir), "%s/.sandbox_meta", sandbox->sandbox_root);
    struct stat mst;
    if (stat(meta_dir, &mst) == 0)
        nftw(meta_dir, deletion_walk_cb, 64, FTW_PHYS);

    s_walk.filter_paths = NULL;
    s_walk.filter_count = 0;
    free(filter);

    return s_walk.committed;
}
