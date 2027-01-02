/*
 * Originally based on kerang (https://github.com/secona/kerang),
 * licensed under the Apache License, Version 2.0.
 * Modified by Tuan Anh Ho (2026) for SandboxShell.
 */

#define _GNU_SOURCE

#include "tokenizer.h"
#include "parser.h"
#include "cli_args.h"
#include "sandbox.h"
#include "transaction.h"
#include "container.h"
#include "autocomplete.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <locale.h> 
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h> 
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>

/** Global active filesystem sandbox instance */
static Sandbox *g_sandbox = nullptr;

/** Global prefix-trie autocomplete engine populated from $PATH & shell history */
static Autocomplete *g_autocomplete = nullptr;

/** Global Linux unprivileged user/mount/UTS namespace container handle */
static Container *g_container = nullptr;

/** Cached user authentication password for auto-commit sessions */
static char g_auto_commit_password[256] = {0};

/** Flag indicating whether --auto-commit (-ac) mode is active */
static bool g_auto_commit_enabled = false;

/** Flag indicating whether --strict (-st) hardened mode is active */
static bool g_strict_mode = false;

/* Copy src into dst[0..dst_sz-1], always NUL-terminated without truncation warnings. */
static void copy_str_trunc(char *dst, size_t dst_sz, const char *src) {
    if (!dst || dst_sz == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strnlen(src, dst_sz - 1);
    if (n > 0) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

/* Securely wipe sensitive memory in a way the compiler cannot optimize away. */
static void secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0) {
        return;
    }
#ifdef __linux__
    explicit_bzero(ptr, len);
#else
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
#endif
}

/**
 * @brief Safe replacement for obsolete getpass(3) using termios ECHO suppression.
 */
static int read_password_prompt(const char *prompt, char *out, size_t out_sz) {
    if (!out || out_sz < 2) {
        return -1;
    }
    out[0] = '\0';
    if (prompt) {
        fprintf(stderr, "%s", prompt);
        fflush(stderr);
    }

    struct termios saved_tc;
    int has_tc = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &saved_tc) == 0;
    if (has_tc) {
        struct termios noecho = saved_tc;
        noecho.c_lflag |= ICANON;
        noecho.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(STDIN_FILENO, TCSANOW, &noecho);
    }

    char *res = fgets(out, (int)out_sz, stdin);
    if (has_tc) {
        tcsetattr(STDIN_FILENO, TCSANOW, &saved_tc);
        fprintf(stderr, "\n");
        fflush(stderr);
    }
    if (!res) {
        secure_zero(out, out_sz);
        return -1;
    }
    out[strcspn(out, "\r\n")] = '\0';
    return 0;
}

static void populate_sandbox_mirror();

/**
 * @brief Flag set to 1 when the parent shell has cd'd into a path that exists
 * solely within the sandbox mirror (e.g. following git clone in sandbox).
 */
static bool g_in_sandbox_dir = false;
static size_t g_snapshot_max_bytes = (size_t)CLI_DEFAULT_SNAPSHOT_MAX_MB * 1024U * 1024U;
static int g_session_lock_fd = -1;
static bool g_exclusive_session = false;

/* Persistent Shell Command History */
static constexpr int HISTORY_SIZE = 500;
#define HISTORY_FILE ".sandboxshell_history"

/**
 * @struct History
 * @brief Circular ring buffer holding interactive command history.
 */
typedef struct {
    char *entries[HISTORY_SIZE]; // Circular buffer of heap strings
    int head; // Index of next insertion slot
    int count; // Total valid historical entries
    int session_added; // New entries added this session
    bool loading; // true while loading from file
} History;

static History g_history = {
    .entries = {nullptr}, 
    .head = 0, .count = 0, 
    .session_added = 0, 
    .loading = 0
};

/**
 * @brief Build the path to the history file.
 */
static const char *history_file_path() {
    static char path[4096];
    if (path[0]) {
        return path;
    }
    const char *home = getenv("HOME");
    if (!home) {
        home = "/tmp";
    }
    snprintf(path, sizeof(path), "%s/" HISTORY_FILE, home);
    return path;
}

static void history_push(const char *line) {
    if (!line || *line == '\0') {
        return;
    }
    // Skip blank-only lines
    const char *p = line;
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    if (*p == '\0') {
        return;
    }
    // Skip consecutive duplicate of the most recent entry
    if (g_history.count > 0) {
        int prev = (g_history.head - 1 + HISTORY_SIZE) % HISTORY_SIZE;
        if (g_history.entries[prev] && strcmp(g_history.entries[prev], line) == 0) {
            return;
        }
    }
    int slot = g_history.head;
    free(g_history.entries[slot]);
    g_history.entries[slot] = strdup(line);
    g_history.head = (slot + 1) % HISTORY_SIZE;
    if (g_history.count < HISTORY_SIZE) {
        ++g_history.count;
    }
    if (!g_history.loading && g_history.session_added < HISTORY_SIZE) {
        ++g_history.session_added;
    }
}

/**
 * @return the entry at position @p idx relative to the most recent
 * (0 = most recent, 1 = one before that, ...).
 * @return nullptr if idx is out of range.
 */
static const char *history_get(const int idx) {
    if (idx < 0 || idx >= g_history.count) {
        return nullptr;
    }
    int slot = ((g_history.head - 1 - idx) % HISTORY_SIZE + HISTORY_SIZE) % HISTORY_SIZE;
    return g_history.entries[slot];
}

static void history_free() {
    for (int i = 0; i < HISTORY_SIZE; ++i) {
        free(g_history.entries[i]);
        g_history.entries[i] = nullptr;
    }
}

/**
 * @brief Load ~/.sandboxshell_history into the in-memory ring.
 * Lines are stored oldest-first in the file; we push them in that order
 * so the ring ends up with the newest entry at (head-1).
 */
static void history_load() {
    FILE *f = fopen(history_file_path(), "r");
    if (!f) {
        return;
    }

    // Read all lines; store temporarily so we can push oldest-first 
    char **lines = nullptr;
    int nlines = 0, cap = 0;
    char line[4096];
    while (fgets(line, sizeof(line), f)) {
        // Strip newline
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) {
            line[--l] = '\0';
        }
        if (l == 0) {
            continue;
        }

        if (nlines >= cap) {
            int nc = cap ? cap * 2 : 256;
            char **tmp = realloc(lines, (size_t)nc * sizeof(char *));
            if (!tmp) {
                break;
            }
            lines = tmp;
            cap = nc;
        }
        lines[nlines++] = strdup(line);
    }
    fclose(f);

    // If the file has more lines than HISTORY_SIZE, only load the newest
    g_history.loading = true;
    int start = nlines > HISTORY_SIZE ? nlines - HISTORY_SIZE : 0;
    for (int i = start; i < nlines; ++i) {
        history_push(lines[i]);
    }
    g_history.loading = false;
    g_history.session_added = 0;
    for (int i = 0; i < nlines; ++i) {
        free(lines[i]);
    }
    free(lines);
}

/**
 * @brief Append commands added in this session to ~/.sandboxshell_history.
 * We append (not rewrite) so concurrent sessions don't collide.
 * Consecutive duplicates are skipped.
 */
static void history_save() {
    int new_count = g_history.session_added;
    if (new_count <= 0) {
        return;
    }

    FILE *f = fopen(history_file_path(), "a");
    if (!f) {
        return;
    }

    // new entries are at positions [0 .. new_count-1] newest-first in history_get()
    for (int i = new_count - 1; i >= 0; --i) {
        const char *e = history_get(i);
        if (e) {
            fprintf(f, "%s\n", e);
        }
    }
    fclose(f);
}

/**
 * @brief Seed the autocomplete trie with commands extracted from the system
 * shell histories (zsh, bash, fish).  These are NOT pushed into the
 * up-arrow ring; they only make Tab-completion smarter.
 */
static void history_load_system(Autocomplete *ac) {
    if (!ac) {
        return;
    }

    const char *home = getenv("HOME");
    if (!home) {
        return;
    }

    // Candidate history files
    char paths[6][4096];
    snprintf(paths[0], sizeof(paths[0]), "%s/.bash_history", home);
    snprintf(paths[1], sizeof(paths[1]), "%s/.zsh_history", home);
    snprintf(paths[2], sizeof(paths[2]), "%s/.local/share/fish/fish_history", home);
    snprintf(paths[3], sizeof(paths[3]), "%s/.config/fish/fish_history", home);
    snprintf(paths[4], sizeof(paths[4]), "%s/.history", home);
    snprintf(paths[5], sizeof(paths[5]), "%s/.sh_history", home);

    for (int fi = 0; fi < 6; ++fi) {
        FILE *f = fopen(paths[fi], "r");
        if (!f) {
            continue;
        }

        char line[4096];
        while (fgets(line, sizeof(line), f)) {
            // Strip newline
            size_t l = strlen(line);
            while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) {
                line[--l] = '\0';
            }
            if (l == 0) {
                continue;
            }

            // zsh extended history format: ": <timestamp>:<elapsed>;<cmd>"
            char *cmd = line;
            if (line[0] == ':' && line[1] == ' ') {
                char *sc = strchr(line, ';');
                if (sc) {
                    cmd = sc + 1;
                }
            }
            // fish history format: "- cmd: <cmd>"
            if (strncmp(line, "- cmd: ", 7) == 0) {
                cmd = line + 7;
            }

            // Extract only the first token (the command name)
            char tok[256];
            if (sscanf(cmd, "%255s", tok) == 1 && tok[0] != '\0') {
                // Skip obviously non-command lines (paths, comments, etc.)
                if (tok[0] == '#' || tok[0] == '/') {
                    continue;
                }
                Autocomplete_add(ac, tok);
            }
        }
        fclose(f);
    }
}

static int mkdir_p(const char *path) {
    char tmp[4096];
    strncpy(tmp, path, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';

    size_t len = strlen(tmp);
    if (len > 0 && tmp[len - 1] == '/') {
        tmp[len - 1] = '\0';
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
 * @brief Populate the sandbox mirror for the current real CWD.
 *
 * Strategy (copy-on-cd):
 *  - For every entry in the real CWD:
 *      directory  -> create an empty stub in the mirror (no recursion)
 *      regular file -> copy into mirror, preserving mtime (no-clobber)
 *      symlink    -> recreate symlink in mirror (no-clobber)
 *  - Called at startup and after every successful cd.
 *
 * Because file mtimes are preserved, Sandbox_commit() can later detect
 * which files were actually modified inside the sandbox session.
 *
 * Storage impact: only the regular files in the visited directory are
 * copied; subdirectory contents are NOT pre-populated until the user cds
 * into them.
 * @return 1 if `path` resides on a filesystem that Linux OverlayFS cannot
 * reliably use as a lowerdir (WSL DrvFS/9P, FUSE, SMB/CIFS, NFS, FAT/exFAT,
 * NTFS), so SandboxShell should pre-populate a mirror copy for bind-mounting.
 * @return 0 for native Linux filesystems (ext4, btrfs, xfs, tmpfs, etc.)
 * where OverlayFS works natively without copying files.
 */
static bool is_overlay_incompatible_fs([[maybe_unused]] const char *path) {
#ifdef __linux__
    struct statfs sfs;
    if (statfs(path, &sfs) != 0) {
        return false;
    }
    uint32_t fstype = (uint32_t)sfs.f_type;
    switch (fstype) {
        case 0x01021997U: // V9FS_MAGIC (WSL2 DrvFS / 9P)
        case 0x53464846U: // WSL1 DrvFS
        case 0x65735546U: // FUSE_SUPER_MAGIC
        case 0xFF534D42U: // CIFS_MAGIC_NUMBER
        case 0xFE534D42U: // SMB2_MAGIC_NUMBER
        case 0x00006969U: // NFS_SUPER_MAGIC
        case 0x00004D44U: // MSDOS_SUPER_MAGIC (FAT/vfat)
        case 0x2011BAB0U: // EXFAT_SUPER_MAGIC
        case 0x5346544EU: // NTFS_SB_MAGIC
        case 0x7366746EU: // NTFS3_SUPER_MAGIC
            return true;
        default:
            return false;
    }
#else
    /* Non-Linux hosts lack OverlayFS; always populate mirror copies. */
    return true;
#endif
}

/**
 * @brief Copy a regular file into mirror_fd/name using fd-based I/O, fchmod, and
 * futimens (eliminating path-based TOCTOU windows). Returns true on success.
 */
static bool copy_file_to_mirror_fd(const char *src, int mirror_fd, const char *name, const struct stat *st) {
    int sfd = open(src, O_RDONLY | O_NOFOLLOW);
    if (sfd < 0) {
        return false;
    }
    int dfd = openat(mirror_fd, name, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, st->st_mode & 0777);
    if (dfd < 0) {
        close(sfd);
        return false;
    }

    char buf[65536];
    bool ok = true;
    while(true) {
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

    if (ok) {
        fchmod(dfd, st->st_mode & 0777);
#ifdef __APPLE__
        struct timespec ts[2] = {st->st_atimespec, st->st_mtimespec};
#else
        struct timespec ts[2] = {
            {st->st_atim.tv_sec, st->st_atim.tv_nsec},
            {st->st_mtim.tv_sec, st->st_mtim.tv_nsec}
        };
#endif
        futimens(dfd, ts);
    }

    close(sfd);
    if (close(dfd) != 0) {
        ok = false;
    }
    if (!ok) {
        unlinkat(mirror_fd, name, 0);
    }
    return ok;
}

static void populate_sandbox_mirror() {
    if (!g_sandbox) {
        return;
    }

    char real_cwd[4096];
    if (getcwd(real_cwd, sizeof(real_cwd)) == nullptr) {
        return;
    }

    /* When g_in_sandbox_dir is set the process CWD is already inside the
     * sandbox mirror (e.g. /var/tmp/sandbox_xxx/mnt/d/.../myrepo).  Just ensure
     * the mirror directory exists; there's nothing to copy from the real FS
     * because this directory doesn't exist on the real FS yet. */
    if (g_in_sandbox_dir) {
        return;
    }

    /* Directories covered by Snapshot Isolation are overlaid directly from
     * <sandbox_root>/lower_snap (a native OverlayFS-compatible filesystem),
     * and must never pull live host edits into the mirror mid-session. */
    if (Sandbox_path_in_snapshot(g_sandbox, real_cwd, nullptr, 0)) {
        return;
    }

    /* For native Linux filesystems (ext4, btrfs, xfs, tmpfs, ...), overlayfs
     * provides isolation natively — the child sees the real files through the
     * overlayfs lowerdir and writes land in the upper layer. No file copying
     * is needed; just create directory stubs in the mirror.
     *
     * Only overlay-incompatible filesystems (detected via statfs(2): WSL DrvFS,
     * FUSE, CIFS/SMB, NFS, FAT/exFAT, NTFS) require copying files into the
     * sandbox mirror so bind-mount fallback can isolate them.
     */
    bool needs_mirror_copy = is_overlay_incompatible_fs(real_cwd);

    // Ensure mirror directory exists and open an fd to it for *at() operations
    char mirror[8192];
    snprintf(mirror, sizeof(mirror), "%s%s", Sandbox_get_root(g_sandbox), real_cwd);
    mkdir_p(mirror);

    int mirror_fd = open(mirror, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (mirror_fd < 0) {
        return;
    }

    int real_fd = open(real_cwd, O_RDONLY | O_DIRECTORY);
    if (real_fd < 0) {
        close(mirror_fd);
        return;
    }
    DIR *dp = fdopendir(real_fd);
    if (!dp) {
        close(real_fd);
        close(mirror_fd);
        return;
    }

    if (!needs_mirror_copy) {
        /* Native filesystem: overlayfs handles isolation; no file copying needed.
         * Create directory stubs for subdirs so 'ls' works from the mirror,
         * but skip copying file contents (which caused 45s cd on /usr/bin). */
        struct dirent *ent;
        while ((ent = readdir(dp)) != nullptr) {
            if (ent->d_name[0] == '.' &&
                (ent->d_name[1] == '\0' ||
                 (ent->d_name[1] == '.' && ent->d_name[2] == '\0'))) {
                continue;
            }
            /* Only create directory stubs, skip file copying entirely */
            if (ent->d_type == DT_DIR || ent->d_type == DT_UNKNOWN) {
                struct stat st;
                if (fstatat(real_fd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(st.st_mode)) {
                    mkdirat(mirror_fd, ent->d_name, st.st_mode & 0755);
                }
            }
        }
        closedir(dp);
        close(mirror_fd);
        return;
    }

    struct dirent *ent;
    while ((ent = readdir(dp)) != nullptr) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }

        char src[8448], dst[8448]; /* 8192 (mirror) + NAME_MAX(255) + 2 */
        snprintf(src, sizeof(src), "%s/%s", real_cwd, ent->d_name);
        snprintf(dst, sizeof(dst), "%s/%s", mirror, ent->d_name);

        struct stat st;
        if (fstatat(real_fd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            continue;
        }

        if (S_ISDIR(st.st_mode)) {
            /* Directory: create an empty stub atomically (EEXIST is a no-op) */
            mkdirat(mirror_fd, ent->d_name, st.st_mode & 0755);

        } else if (S_ISLNK(st.st_mode)) {
            /* Symlink: recreate in sandbox atomically (EEXIST is no-clobber) */
            char target[4096];
            ssize_t n = readlinkat(real_fd, ent->d_name, target, sizeof(target) - 1);
            if (n > 0) {
                target[n] = '\0';
                if (symlinkat(target, mirror_fd, ent->d_name) == 0) {
                    sb_write_sidecar_crc(Sandbox_get_root(g_sandbox), src,
                                         Sandbox_calc_crc(dst));
                }
            }

        } else if (S_ISREG(st.st_mode)) {
            struct stat dst_st;
            if (fstatat(mirror_fd, ent->d_name, &dst_st, AT_SYMLINK_NOFOLLOW) == 0) {
                /* File already in sandbox mirror: check if it was modified in sandbox */
                if (Sandbox_has_sidecar(g_sandbox, src)) {
                    uint32_t mirror_crc = Sandbox_read_sidecar_crc(g_sandbox, src);
                    uint32_t sb_crc = Sandbox_calc_crc(dst);
                    if (sb_crc == mirror_crc) {
                        /* Sandbox copy is unmodified. Check if real file changed externally. */
                        uint32_t real_crc = Sandbox_calc_crc(src);
                        if (real_crc != mirror_crc) {
                            /* Real file updated (committed by another session) — update mirror */
                            if (copy_file_to_mirror_fd(src, mirror_fd, ent->d_name, &st)) {
                                Sandbox_write_mirror_hash(g_sandbox, src);
                            }
                        }
                    }
                }
                /* If sandbox copy was modified by user or has no sidecar, leave it untouched */
                continue;
            }

            /* New file on real FS: copy content and record baseline hash */
            if (copy_file_to_mirror_fd(src, mirror_fd, ent->d_name, &st)) {
                Sandbox_write_mirror_hash(g_sandbox, src);
            }
        }
    }
    close(mirror_fd);
    closedir(dp);

    /* Remove files from mirror that were deleted on the real filesystem (if untouched) */
    DIR *mdp = opendir(mirror);
    if (mdp) {
        struct dirent *ment;
        while ((ment = readdir(mdp)) != nullptr) {
            if (strcmp(ment->d_name, ".") == 0 || strcmp(ment->d_name, "..") == 0) {
                continue;
            }
            char src_path[8448], dst_path[8448];
            snprintf(src_path, sizeof(src_path), "%s/%s", real_cwd, ment->d_name);
            snprintf(dst_path, sizeof(dst_path), "%s/%s", mirror, ment->d_name);
            struct stat src_st, dst_st;
            if (lstat(src_path, &src_st) != 0 && errno == ENOENT) {
                if (lstat(dst_path, &dst_st) == 0 && (S_ISREG(dst_st.st_mode) || S_ISLNK(dst_st.st_mode))) {
                    if (Sandbox_has_sidecar(g_sandbox, src_path)) {
                        uint32_t mirror_crc = Sandbox_read_sidecar_crc(g_sandbox, src_path);
                        uint32_t sb_crc = Sandbox_calc_crc(dst_path);
                        if (sb_crc == mirror_crc) {
                            unlink(dst_path);
                            Sandbox_remove_sidecar(g_sandbox, src_path);
                        }
                    }
                } else if (lstat(dst_path, &dst_st) == 0 && S_ISDIR(dst_st.st_mode)) {
                    /* Remove unmodified empty mirror directory stub if deleted on host */
                    rmdir(dst_path);
                }
            }
        }
        closedir(mdp);
    }
}

/**
 * @brief Recover virtual (real-FS) path from a process CWD that may be inside
 * <sandbox_root>/upper<virt> or <sandbox_root><virt>.
 */
static const char *sandbox_virtual_path(const char *cwd) {
    if (!cwd || !g_sandbox) {
        return cwd;
    }
    const char *root = Sandbox_get_root(g_sandbox);
    size_t rlen = strlen(root);
    if (rlen > 0 && strncmp(cwd, root, rlen) == 0) {
        const char *after = cwd + rlen;
        if (strncmp(after, "/upper_snap/", 12) == 0) {
            return after + 11;
        }
        if (strcmp(after, "/upper_snap") == 0) {
            return "/";
        }
        if (strncmp(after, "/lower_snap/", 12) == 0) {
            return after + 11;
        }
        if (strcmp(after, "/lower_snap") == 0) {
            return "/";
        }
        if (strncmp(after, "/upper/", 7) == 0) {
            return after + 6;
        }
        if (strcmp(after, "/upper") == 0) {
            return "/";
        }
        if (after[0] == '/') {
            return after;
        }
        if (after[0] == '\0') {
            return "/";
        }
    }
    return cwd;
}

/**
 * @brief Format shell prompt string using current working directory
 */
static char *get_prompt() {
    static char prompt[5200];
    char username[512];
    char hostname[512];
    char cwd[4096];

    struct passwd *pw = getpwuid(getuid());
    if (pw) {
        strncpy(username, pw->pw_name, sizeof(username) - 1);
        username[sizeof(username) - 1] = '\0';
    } else {
        strncpy(username, "<unknown>", sizeof(username) - 1);
        username[sizeof(username) - 1] = '\0';
    }

    if (gethostname(hostname, sizeof(hostname)) != 0) {
        strncpy(hostname, "localhost", sizeof(hostname) - 1);
        hostname[sizeof(hostname) - 1] = '\0';
    }
    hostname[sizeof(hostname) - 1] = '\0';

    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        strncpy(cwd, "?", sizeof(cwd) - 1);
        cwd[sizeof(cwd) - 1] = '\0';
    } else if (g_in_sandbox_dir && g_sandbox) {
        const char *virt = sandbox_virtual_path(cwd);
        memmove(cwd, virt, strlen(virt) + 1);
    }

    if (g_strict_mode) {
        snprintf(prompt, sizeof(prompt), "[strict %s@%s %s]> ", username, hostname, cwd);
    } else if (g_auto_commit_enabled) {
        snprintf(prompt, sizeof(prompt), "[ac %s@%s %s]> ", username, hostname, cwd);
    } else {
        snprintf(prompt, sizeof(prompt), "[%s@%s %s]> ", username, hostname, cwd);
    }
    return prompt;
}

static volatile sig_atomic_t g_terminate_sig = 0;
static volatile sig_atomic_t g_fg_pgid = 0;

static void handle_term_signal(int sig) {
    g_terminate_sig = sig;
}

static void handle_sigint([[maybe_unused]] int sig) {
    pid_t pgid = (pid_t)g_fg_pgid;
    if (pgid > 0) {
        kill(-pgid, SIGINT);
    } else {
        static constexpr char nl = '\n';
        [[maybe_unused]] ssize_t ignored = write(STDOUT_FILENO, &nl, 1);
    }
}

/* Interactive line editor supporting cursor navigation, history, and completion */
static constexpr int RL_BUF_SIZE = 4096;
static constexpr int RL_UNDO_DEPTH = 64;
static constexpr int RL_KILL_SIZE = 4096;

static void write_stdout_best_effort(const void *buf, size_t len) {
    if (write(STDOUT_FILENO, buf, len) < 0) {
        // Best-effort terminal UI output
    }
}

static void rl_cursor_fwd(int n) {
    if (n <= 0) {
        return;
    }
    char seq[16];
    int slen = snprintf(seq, sizeof(seq), "\x1b[%dC", n);
    if (slen > 0) {
        size_t wlen = (size_t)slen < sizeof(seq) ? (size_t)slen : sizeof(seq) - 1;
        write_stdout_best_effort(seq, wlen);
    }
}

static void rl_cursor_back(int n) {
    if (n <= 0) {
        return;
    }
    char seq[16];
    int slen = snprintf(seq, sizeof(seq), "\x1b[%dD", n);
    if (slen > 0) {
        size_t wlen = (size_t)slen < sizeof(seq) ? (size_t)slen : sizeof(seq) - 1;
        write_stdout_best_effort(seq, wlen);
    }
}

static int utf8_charlen(unsigned char c) {
    if ((c & 0x80) == 0) {
        return 1;
    }
    if ((c & 0xE0) == 0xC0) {
        return 2;
    }
    if ((c & 0xF0) == 0xE0) {
        return 3;
    }
    if ((c & 0xF8) == 0xF0) {
        return 4;
    }
    return 1;
}

static int utf8_prev_char(const char *buf, int cur) {
    if (cur <= 0) {
        return 0;
    }
    --cur;
    while (cur > 0 && ((unsigned char)buf[cur] & 0xC0) == 0x80) {
        --cur;
    }
    return cur;
}

static int utf8_next_char(const char *buf, int len, int cur) {
    if (cur >= len) {
        return len;
    }
    int clen = utf8_charlen((unsigned char)buf[cur]);
    if (cur + clen > len) {
        return len;
    }
    return cur + clen;
}

static int utf8_char_width(const char *s, int len, int *out_bytes) {
    if (len <= 0) {
        if (out_bytes) {
            *out_bytes = 0;
        }
        return 0;
    }
    wchar_t wc;
    mbstate_t mbs = {0};
    size_t n = mbrtowc(&wc, s, (size_t)len, &mbs);
    if (n == (size_t)-1 || n == (size_t)-2 || n == 0) {
        if (out_bytes) {
            *out_bytes = 1;
        }
        return 1;
    }
    if (out_bytes) {
        *out_bytes = (int)n;
    }
    int w = wcwidth(wc);
    if (w < 0) {
        return 0;
    }
    return w;
}

static int utf8_str_width(const char *s, int byte_len) {
    if (!s || byte_len <= 0) {
        return 0;
    }
    int width = 0;
    int i = 0;
    while (i < byte_len && s[i] != '\0') {
        int bytes = 1;
        int w = utf8_char_width(s + i, byte_len - i, &bytes);
        width += w;
        if (bytes <= 0) {
            bytes = 1;
        }
        i += bytes;
    }
    return width;
}

/* Repaint buf[cur..len-1], blank extra cells (post-delete), move back. */
static void rl_repaint_tail(const char *buf, int len, int cur) {
    if (len > cur) {
        write_stdout_best_effort(buf + cur, (size_t)(len - cur));
    }
    write_stdout_best_effort("  ", 2);
    int cols = utf8_str_width(buf + cur, len - cur) + 2;
    rl_cursor_back(cols);
}

// Redraw entire prompt + buffer in place; leave cursor at `cur`.
static void rl_repaint_full(const char *prompt, const char *buf, int len, int cur) {
    printf("\r%s%.*s\x1b[K", prompt, len, buf); /* \x1b[K = erase to EOL */
    if (len > cur) {
        int cols = utf8_str_width(buf + cur, len - cur);
        rl_cursor_back(cols);
    }
    fflush(stdout);
}

static bool rl_read_timed(unsigned char *out, int ms) {
    struct timeval tv = {0, (ms * 1000L)};
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(STDIN_FILENO, &fds);
    if (select(STDIN_FILENO + 1, &fds, nullptr, nullptr, &tv) > 0) {
        return read(STDIN_FILENO, out, 1) == 1;
    }
    return false;
}

static int rl_word_fwd(const char *buf, int len, int cur) {
    while (cur < len && !isspace((unsigned char)buf[cur])) {
        ++cur;
    }
    while (cur < len && isspace((unsigned char)buf[cur])) {
        ++cur;
    }
    return cur;
}
static int rl_word_back(const char *buf, int cur) {
    while (cur > 0 && isspace((unsigned char)buf[cur - 1])) {
        --cur;
    }
    while (cur > 0 && !isspace((unsigned char)buf[cur - 1])) {
        --cur;
    }
    return cur;
}

typedef struct {
    char buf[RL_BUF_SIZE];
    int cur;
} RLSnap;
static RLSnap rl_undo[RL_UNDO_DEPTH], rl_redo_s[RL_UNDO_DEPTH];
static int rl_undo_top = 0, rl_redo_top = 0;

/**
 * @brief Push current state as an undo snapshot; clears redo stack.
 */
static void rl_push_snap(const char *buf, int cur) {
    if (rl_undo_top >= RL_UNDO_DEPTH) {
        memmove(rl_undo, rl_undo + 1, (size_t)(RL_UNDO_DEPTH - 1) * sizeof(RLSnap));
        rl_undo_top = RL_UNDO_DEPTH - 1;
    }
    copy_str_trunc(rl_undo[rl_undo_top].buf, sizeof(rl_undo[rl_undo_top].buf), buf);
    rl_undo[rl_undo_top].cur = cur;
    ++rl_undo_top;
    rl_redo_top = 0; // new edit clears redo
}
static bool rl_undo_step(char *buf, int *len, int *cur) {
    if (!rl_undo_top) {
        return false;
    }
    if (rl_redo_top < RL_UNDO_DEPTH) {
        copy_str_trunc(rl_redo_s[rl_redo_top].buf, sizeof(rl_redo_s[rl_redo_top].buf), buf);
        rl_redo_s[rl_redo_top].cur = *cur;
        ++rl_redo_top;
    }
    --rl_undo_top;
    copy_str_trunc(buf, RL_BUF_SIZE, rl_undo[rl_undo_top].buf);
    *cur = rl_undo[rl_undo_top].cur;
    *len = (int)strlen(buf);
    return true;
}
static bool rl_redo_step(char *buf, int *len, int *cur) {
    if (!rl_redo_top) {
        return false;
    }
    if (rl_undo_top < RL_UNDO_DEPTH) {
        copy_str_trunc(rl_undo[rl_undo_top].buf, sizeof(rl_undo[rl_undo_top].buf), buf);
        rl_undo[rl_undo_top].cur = *cur;
        ++rl_undo_top;
    }
    --rl_redo_top;
    copy_str_trunc(buf, RL_BUF_SIZE, rl_redo_s[rl_redo_top].buf);
    *cur = rl_redo_s[rl_redo_top].cur;
    *len = (int)strlen(buf);
    return true;
}

static char rl_kill[RL_KILL_SIZE];
static void rl_kill_save(const char *s, int n) {
    int nc = n < RL_KILL_SIZE - 1 ? n : RL_KILL_SIZE - 1;
    if (nc > 0) {
        memcpy(rl_kill, s, (size_t)nc);
        rl_kill[nc] = '\0';
    }
}

typedef enum {
    KEY_NONE = 0,
    KEY_UP,
    KEY_DOWN,
    KEY_LEFT,
    KEY_RIGHT,
    KEY_HOME,
    KEY_END,
    KEY_DEL,
    KEY_PGUP,
    KEY_PGDN,
    KEY_CTRL_LEFT,
    KEY_CTRL_RIGHT,
    KEY_ALT_LEFT,
    KEY_ALT_RIGHT,
    KEY_ALT_D,
    KEY_ALT_BACKSPACE,
    KEY_BARE_ESC
} RLKey;

static RLKey rl_parse_escape() {
    unsigned char b;
    if (!rl_read_timed(&b, 50)) {
        return KEY_BARE_ESC;
    }

    // ESC O <x>  — xterm SS3
    if (b == 'O') {
        if (!rl_read_timed(&b, 50)) {
            return KEY_BARE_ESC;
        }
        switch (b) {
        case 'A':
            return KEY_UP;
        case 'B':
            return KEY_DOWN;
        case 'C':
            return KEY_RIGHT;
        case 'D':
            return KEY_LEFT;
        case 'H':
            return KEY_HOME;
        case 'F':
            return KEY_END;
        default:
            return KEY_BARE_ESC;
        }
    }

    // ESC [ ...  — CSI
    if (b == '[') {
        char param[16] = {0};
        int pi = 0;
        unsigned char fin = 0;
        while (pi < 15) {
            if (!rl_read_timed(&b, 50)) {
                break;
            }
            if (b >= 0x40 && b <= 0x7E) {
                fin = b;
                break;
            }
            param[pi++] = (char)b;
        }
        if (!fin) {
            return KEY_BARE_ESC;
        }

        // ESC [ <letter> — no parameters
        if (!pi) {
            switch (fin) {
            case 'A':
                return KEY_UP;
            case 'B':
                return KEY_DOWN;
            case 'C':
                return KEY_RIGHT;
            case 'D':
                return KEY_LEFT;
            case 'H':
                return KEY_HOME;
            case 'F':
                return KEY_END;
            case 'Z':
                return KEY_BARE_ESC; // Shift+Tab — ignore
            }
        }

        // ESC [ <n> ~
        if (fin == '~') {
            int n = parser_parse_int_safe(param, -1);
            switch (n) {
            case 1:
            case 7:
                return KEY_HOME;
            case 3:
                return KEY_DEL;
            case 4:
            case 8:
                return KEY_END;
            case 5:
                return KEY_PGUP;
            case 6:
                return KEY_PGDN;
            }
        }

        // ESC [ 1 ; <mod> <letter>  — modified keys
        if (fin == 'C' || fin == 'D' || fin == 'A' || fin == 'B') {
            char *sc = strchr(param, ';');
            if (sc) {
                int mod = parser_parse_int_safe(sc + 1, -1);
                // mod: 2=Shift 3=Alt 5=Ctrl 6=Shift+Ctrl 7=Alt+Ctrl
                if (mod == 5 || mod == 6 || mod == 7) {
                    if (fin == 'C') {
                        return KEY_CTRL_RIGHT;
                    }
                    if (fin == 'D') {
                        return KEY_CTRL_LEFT;
                    }
                } else if (mod == 3) {
                    if (fin == 'C') {
                        return KEY_ALT_RIGHT;
                    }
                    if (fin == 'D') {
                        return KEY_ALT_LEFT;
                    }
                }
            }
        }
        return KEY_BARE_ESC;
    }

    // ESC <letter>  — Alt/Meta sequences
    switch (b) {
    case 'b':
    case 'B':
        return KEY_ALT_LEFT;
    case 'f':
    case 'F':
        return KEY_ALT_RIGHT;
    case 'd':
    case 'D':
        return KEY_ALT_D;
    case 127:
    case '\b':
        return KEY_ALT_BACKSPACE;
    }
    return KEY_BARE_ESC;
}

static char *readline_with_completion(const char *prompt) {
    static char buf[RL_BUF_SIZE];
    int len = 0;
    int cur = 0;
    int tab_cnt = 0;
    int hist_idx = -1;
    char saved_line[RL_BUF_SIZE] = {0}; // partial line saved before Up

    // Undo state tracking: batch consecutive same-type edits
    typedef enum {
        EDIT_NONE,
        EDIT_INSERT,
        EDIT_DELETE,
        EDIT_KILL
    } EditType;
    EditType last_edit = EDIT_NONE;

    // Reset undo/redo stacks for each new command
    rl_undo_top = 0;
    rl_redo_top = 0;

    buf[0] = '\0';

    struct termios old_term, raw;
    int have_term = (tcgetattr(STDIN_FILENO, &old_term) == 0);

    if (!have_term) {
        // Non-interactive (pipe / script)
        printf("%s", prompt);
        fflush(stdout);
        if (fgets(buf, sizeof(buf), stdin) == nullptr) {
            return nullptr;
        }
        buf[strcspn(buf, "\n")] = '\0';
        return buf;
    }

    raw = old_term;
    raw.c_lflag &= ~(tcflag_t)(ICANON | ECHO);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    /* Use TCSADRAIN (not TCSAFLUSH) and enter raw mode BEFORE printing the
     * prompt so buffered user/PTY type-ahead is never discarded. */
    tcsetattr(STDIN_FILENO, TCSADRAIN, &raw);

    printf("%s", prompt);
    fflush(stdout);

/* Snapshot before a destructive edit — batch by edit type so consecutive
 * inserts of the same type are one undo step (word-level granularity). */
#define SNAP_IF_NEW(et)             \
    do {                            \
        if (last_edit != (et)) {    \
            rl_push_snap(buf, cur); \
            last_edit = (et);       \
        }                           \
    } while (0)
// Always snapshot (kills, pastes, history)
#define SNAP()                  \
    do {                        \
        rl_push_snap(buf, cur); \
        last_edit = EDIT_KILL;  \
    } while (0)
// Word-boundary insert: force a snapshot at space so each word is one step
#define SNAP_INSERT(ch)                                \
    do {                                               \
        if (last_edit != EDIT_INSERT || (ch) == ' ') { \
            rl_push_snap(buf, cur);                    \
        }                                              \
        last_edit = EDIT_INSERT;                       \
    } while (0)

    while (true) {
        unsigned char c;
        ssize_t nr = read(STDIN_FILENO, &c, 1);

        // SIGINT / termination signal
        if (nr < 0 && errno == EINTR) {
            if (g_terminate_sig != 0) {
                tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_term);
                return nullptr;
            }
            write_stdout_best_effort("^C\n", 3);
            len = cur = 0;
            buf[0] = '\0';
            tab_cnt = 0;
            hist_idx = -1;
            rl_undo_top = 0;
            rl_redo_top = 0;
            last_edit = EDIT_NONE;
            printf("%s", prompt);
            fflush(stdout);
            continue;
        }
        if (nr <= 0) { // true EOF
            tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_term);
            if (len > 0) {
                buf[len] = '\0';
                printf("\n");
                fflush(stdout);
                return buf;
            }
            printf("\n");
            fflush(stdout);
            return nullptr;
        }

        // Enter
        if (c == '\n' || c == '\r') {
            buf[len] = '\0';
            printf("\n");
            fflush(stdout);
            break;
        }

        // Escape sequences
        if (c == '\x1b') {
            tab_cnt = 0;
            RLKey key = rl_parse_escape();
            switch (key) {

            case KEY_UP: { // older history
                int nidx = hist_idx + 1;
                const char *entry = history_get(nidx);
                if (entry) {
                    if (hist_idx == -1) {
                        copy_str_trunc(saved_line, sizeof(saved_line), buf);
                    }
                    hist_idx = nidx;
                    copy_str_trunc(buf, RL_BUF_SIZE, entry);
                    len = cur = (int)strlen(buf);
                    rl_repaint_full(prompt, buf, len, cur);
                }
                break;
            }
            case KEY_DOWN: { // newer history
                if (hist_idx < 0) {
                    break;
                }
                --hist_idx;
                const char *src = hist_idx < 0 ? saved_line : history_get(hist_idx);
                strncpy(buf, src ? src : "", RL_BUF_SIZE - 1);
                buf[RL_BUF_SIZE - 1] = '\0';
                len = cur = (int)strlen(buf);
                rl_repaint_full(prompt, buf, len, cur);
                break;
            }
            case KEY_LEFT:
                if (cur > 0) {
                    int prev = utf8_prev_char(buf, cur);
                    int cols = utf8_str_width(buf + prev, cur - prev);
                    cur = prev;
                    rl_cursor_back(cols);
                }
                break;
            case KEY_RIGHT:
                if (cur < len) {
                    int next = utf8_next_char(buf, len, cur);
                    int cols = utf8_str_width(buf + cur, next - cur);
                    cur = next;
                    rl_cursor_fwd(cols);
                }
                break;
            case KEY_CTRL_LEFT:
            case KEY_ALT_LEFT: {
                int nc = rl_word_back(buf, cur);
                int cols = utf8_str_width(buf + nc, cur - nc);
                rl_cursor_back(cols);
                cur = nc;
                break;
            }
            case KEY_CTRL_RIGHT:
            case KEY_ALT_RIGHT: {
                int nc = rl_word_fwd(buf, len, cur);
                int cols = utf8_str_width(buf + cur, nc - cur);
                rl_cursor_fwd(cols);
                cur = nc;
                break;
            }
            case KEY_HOME: {
                int cols = utf8_str_width(buf, cur);
                rl_cursor_back(cols);
                cur = 0;
                break;
            }
            case KEY_END: {
                int cols = utf8_str_width(buf + cur, len - cur);
                rl_cursor_fwd(cols);
                cur = len;
                break;
            }
            case KEY_DEL: // Delete — forward delete
                if (cur < len) {
                    int next = utf8_next_char(buf, len, cur);
                    int clen = next - cur;
                    SNAP_IF_NEW(EDIT_DELETE);
                    memmove(buf + cur, buf + next, (size_t)(len - next));
                    len -= clen;
                    buf[len] = '\0';
                    rl_repaint_tail(buf, len, cur);
                }
                break;
            case KEY_PGUP:
            case KEY_PGDN:
                break;
            case KEY_ALT_D: { //kill word forward
                int nc = rl_word_fwd(buf, len, cur);
                if (nc > cur) {
                    SNAP();
                    rl_kill_save(buf + cur, nc - cur);
                    memmove(buf + cur, buf + nc, (size_t)(len - nc));
                    len -= (nc - cur);
                    buf[len] = '\0';
                    rl_repaint_tail(buf, len, cur);
                }
                break;
            }
            case KEY_ALT_BACKSPACE: { // kill word backward
                int nc = rl_word_back(buf, cur);
                if (nc < cur) {
                    int cols = utf8_str_width(buf + nc, cur - nc);
                    SNAP();
                    rl_kill_save(buf + nc, cur - nc);
                    memmove(buf + nc, buf + cur, (size_t)(len - cur));
                    len -= (cur - nc);
                    buf[len] = '\0';
                    rl_cursor_back(cols);
                    cur = nc;
                    rl_repaint_tail(buf, len, cur);
                }
                break;
            }
            default:
                break;
            }
            last_edit = EDIT_NONE;
            continue;
        }

        // Control characters

        // Ctrl+D: EOF on empty line; delete-forward otherwise
        if (c == 4) {
            if (len == 0) {
                tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_term);
                printf("\n");
                fflush(stdout);
                return nullptr;
            }
            if (cur < len) {
                int next = utf8_next_char(buf, len, cur);
                int clen = next - cur;
                SNAP_IF_NEW(EDIT_DELETE);
                memmove(buf + cur, buf + next, (size_t)(len - next));
                len -= clen;
                buf[len] = '\0';
                rl_repaint_tail(buf, len, cur);
            }
            tab_cnt = 0;
            continue;
        }

        // Ctrl+C: cancel line
        if (c == 3) {
            write_stdout_best_effort("^C\n", 3);
            len = cur = 0;
            buf[0] = '\0';
            tab_cnt = 0;
            hist_idx = -1;
            rl_undo_top = 0;
            rl_redo_top = 0;
            last_edit = EDIT_NONE;
            printf("%s", prompt);
            fflush(stdout);
            continue;
        }

        // Ctrl+Z: ignore at idle prompt (like bash/zsh/fish) instead of inserting raw 0x1A
        if (c == 26) {
            tab_cnt = 0;
            continue;
        }

        // Backspace / Ctrl+H
        if (c == 127 || c == 8) {
            if (cur > 0) {
                int prev = utf8_prev_char(buf, cur);
                int clen = cur - prev;
                int cols = utf8_str_width(buf + prev, clen);
                SNAP_IF_NEW(EDIT_DELETE);
                memmove(buf + prev, buf + cur, (size_t)(len - cur));
                cur = prev;
                len -= clen;
                buf[len] = '\0';
                rl_cursor_back(cols);
                rl_repaint_tail(buf, len, cur);
            }
            tab_cnt = 0;
            continue;
        }

        // Ctrl+A — BOL
        if (c == 1) {
            int cols = utf8_str_width(buf, cur);
            rl_cursor_back(cols);
            cur = 0;
            tab_cnt = 0;
            continue;
        }
        // Ctrl+B — char back
        if (c == 2) {
            if (cur > 0) {
                int prev = utf8_prev_char(buf, cur);
                int cols = utf8_str_width(buf + prev, cur - prev);
                cur = prev;
                rl_cursor_back(cols);
            }
            tab_cnt = 0;
            continue;
        }
        // Ctrl+E — EOL
        if (c == 5) {
            int cols = utf8_str_width(buf + cur, len - cur);
            rl_cursor_fwd(cols);
            cur = len;
            tab_cnt = 0;
            continue;
        }
        // Ctrl+F — char forward
        if (c == 6) {
            if (cur < len) {
                int next = utf8_next_char(buf, len, cur);
                int cols = utf8_str_width(buf + cur, next - cur);
                cur = next;
                rl_cursor_fwd(cols);
            }
            tab_cnt = 0;
            continue;
        }

        // Ctrl+K — kill to end of line
        if (c == 11) {
            if (cur < len) {
                SNAP();
                rl_kill_save(buf + cur, len - cur);
                len = cur;
                buf[len] = '\0';
                write_stdout_best_effort("\x1b[K", 3);
            }
            tab_cnt = 0;
            continue;
        }

        // Ctrl+L — clear screen, redraw
        if (c == 12) {
            write_stdout_best_effort("\x1b[H\x1b[2J", 7); // cursor home + clear
            printf("%s%.*s", prompt, len, buf);
            if (len > cur) {
                int cols = utf8_str_width(buf + cur, len - cur);
                rl_cursor_back(cols);
            }
            fflush(stdout);
            tab_cnt = 0;
            continue;
        }

        // Ctrl+N — next history
        if (c == 14) {
            if (hist_idx >= 0) {
                hist_idx--;
                const char *src = hist_idx < 0 ? saved_line
                                                 : history_get(hist_idx);
                strncpy(buf, src ? src : "", RL_BUF_SIZE - 1);
                buf[RL_BUF_SIZE - 1] = '\0';
                len = cur = (int)strlen(buf);
                rl_repaint_full(prompt, buf, len, cur);
            }
            tab_cnt = 0;
            continue;
        }

        // Ctrl+P — previous history
        if (c == 16) {
            int nidx = hist_idx + 1;
            const char *entry = history_get(nidx);
            if (entry) {
                if (hist_idx == -1) {
                    copy_str_trunc(saved_line, sizeof(saved_line), buf);
                }
                hist_idx = nidx;
                copy_str_trunc(buf, RL_BUF_SIZE, entry);
                len = cur = (int)strlen(buf);
                rl_repaint_full(prompt, buf, len, cur);
            }
            tab_cnt = 0;
            continue;
        }

        // Ctrl+U — kill to beginning of line
        if (c == 21) {
            if (cur > 0) {
                int cols = utf8_str_width(buf, cur);
                SNAP();
                rl_kill_save(buf, cur);
                memmove(buf, buf + cur, (size_t)(len - cur));
                len -= cur;
                buf[len] = '\0';
                rl_cursor_back(cols);
                cur = 0;
                rl_repaint_tail(buf, len, cur);
            }
            tab_cnt = 0;
            continue;
        }

        // Ctrl+W — kill word to the left
        if (c == 23) {
            int nc = rl_word_back(buf, cur);
            if (nc < cur) {
                int cols = utf8_str_width(buf + nc, cur - nc);
                SNAP();
                rl_kill_save(buf + nc, cur - nc);
                memmove(buf + nc, buf + cur, (size_t)(len - cur));
                len -= (cur - nc);
                buf[len] = '\0';
                rl_cursor_back(cols);
                cur = nc;
                rl_repaint_tail(buf, len, cur);
            }
            tab_cnt = 0;
            continue;
        }

        // Ctrl+Y — yank (paste kill ring)
        if (c == 25) {
            int kl = (int)strlen(rl_kill);
            if (kl > 0 && len + kl < RL_BUF_SIZE - 1) {
                SNAP();
                memmove(buf + cur + kl, buf + cur, (size_t)(len - cur));
                memcpy(buf + cur, rl_kill, (size_t)kl);
                len += kl;
                buf[len] = '\0';
                write_stdout_best_effort(buf + cur, (size_t)(len - cur));
                int back_cols = utf8_str_width(buf + cur + kl, len - cur - kl);
                rl_cursor_back(back_cols);
                cur += kl;
            }
            tab_cnt = 0;
            continue;
        }

        // Ctrl+Z — undo
        if (c == 26) {
            if (rl_undo_step(buf, &len, &cur)) {
                rl_repaint_full(prompt, buf, len, cur);
            }
            last_edit = EDIT_NONE;
            tab_cnt = 0;
            continue;
        }

        // Ctrl+G — redo
        if (c == 7) {
            if (rl_redo_step(buf, &len, &cur)) {
                rl_repaint_full(prompt, buf, len, cur);
            }
            last_edit = EDIT_NONE;
            tab_cnt = 0;
            continue;
        }

        // Tab completion: path completion or command/history completion
        if (c == '\t') {
            buf[cur] = '\0';

            int ws = cur;
            while (ws > 0 && buf[ws - 1] != ' ') {
                --ws;
            }
            const char *prefix = buf + ws;
            int is_first_word = ws == 0;
            char saved_ch = buf[cur];

            // Path completion
            int is_path = strchr(prefix, '/') != nullptr || prefix[0] == '~' || (prefix[0] == '.' && prefix[1] == '/');

            if (is_path) {
                // Expand leading ~ to $HOME
                char expanded[RL_BUF_SIZE];
                const char *pfx = prefix;
                if (pfx[0] == '~') {
                    const char *home = getenv("HOME");
                    if (home) {
                        snprintf(expanded, sizeof(expanded), "%s%s", home, pfx + 1);
                        pfx = expanded;
                    }
                }

                // Split into dir + basename
                char dir_part[RL_BUF_SIZE] = ".";
                char base_part[RL_BUF_SIZE] = "";
                const char *slash = strrchr(pfx, '/');
                if (slash) {
                    size_t dl = (size_t)(slash - pfx);
                    if (dl == 0) {
                        dl = 1; // root "/"
                    }
                    if (dl >= sizeof(dir_part)) {
                        dl = sizeof(dir_part) - 1;
                    }
                    memcpy(dir_part, pfx, dl);
                    dir_part[dl] = '\0';
                    copy_str_trunc(base_part, sizeof(base_part), slash + 1);
                } else {
                    copy_str_trunc(base_part, sizeof(base_part), pfx);
                }

                // Collect matching directory entries
                char **matches = nullptr;
                int nmatch = 0;
                size_t blen = strlen(base_part);
                DIR *dp = opendir(dir_part);
                if (dp) {
                    int mcap = 0;
                    struct dirent *ent;
                    while ((ent = readdir(dp)) != nullptr) {
                        if (ent->d_name[0] == '.' && base_part[0] != '.') {
                            continue; // hide dot-files unless asked
                        }
                        if (strncmp(ent->d_name, base_part, blen) != 0) {
                            continue;
                        }
                        // Build the full candidate (as typed, not expanded)
                        char cand[RL_BUF_SIZE];
                        if (slash) {
                            // Reconstruct using the original (non-expanded) dir
                            const char *orig_slash = strrchr(prefix, '/');
                            if (orig_slash) {
                                size_t orig_dl = (size_t)(orig_slash - prefix);
                                if (orig_dl == 0) {
                                    orig_dl = 1;
                                }
                                snprintf(cand, sizeof(cand), "%.*s/%s", (int)orig_dl, prefix, ent->d_name);
                            } else {
                                snprintf(cand, sizeof(cand), "%s/%s", prefix, ent->d_name);
                            }
                        } else {
                            strncpy(cand, ent->d_name, RL_BUF_SIZE - 1);
                            cand[RL_BUF_SIZE - 1] = '\0';
                        }
                        // Append '/' for directories
                        char full[RL_BUF_SIZE + 260];
                        snprintf(full, sizeof(full), "%s/%s", dir_part, ent->d_name);
                        struct stat st;
                        if (stat(full, &st) == 0 && S_ISDIR(st.st_mode)) {
                            size_t cl = strlen(cand);
                            if (cl + 1 < RL_BUF_SIZE - 1) {
                                cand[cl] = '/';
                                cand[cl + 1] = '\0';
                            }
                        }
                        if (nmatch >= mcap) {
                            int nc = mcap ? mcap * 2 : 16;
                            char **t = realloc(matches, (size_t)nc * sizeof(char *));
                            if (!t) {
                                break;
                            }
                            matches = t;
                            mcap = nc;
                        }
                        matches[nmatch++] = strdup(cand);
                    }
                    closedir(dp);
                }

                buf[cur] = saved_ch;

                if (nmatch == 0) {
                    // No matches — just ring the bell
                    write_stdout_best_effort("\a", 1);
                    tab_cnt = 0;
                    continue;
                }

                if (nmatch == 1 || tab_cnt == 0) {
                    // Compute LCP of all matches
                    int lcp = (int)strlen(matches[0]);
                    for (int i = 1; i < nmatch && lcp > 0; ++i) {
                        int j = 0;
                        while (j < lcp && matches[i][j] == matches[0][j]) {
                            ++j;
                        }
                        lcp = j;
                    }
                    char *best_path = strndup(matches[0], (size_t)lcp);

                    if (best_path && strcmp(best_path, prefix) != 0) {
                        // Insert the LCP
                        SNAP();
                        int bl = (int)strlen(best_path);
                        int suffix = len - cur;
                        int new_len = ws + bl + suffix;
                        if (new_len < RL_BUF_SIZE - 1) {
                            memmove(buf + ws + bl, buf + cur, (size_t)suffix);
                            memcpy(buf + ws, best_path, (size_t)bl);
                            len = new_len;
                            buf[len] = '\0';
                            int nc2 = ws + bl;
                            int back_cols1 = utf8_str_width(buf + ws, cur - ws);
                            rl_cursor_back(back_cols1);
                            write_stdout_best_effort(buf + ws, (size_t)(len - ws));
                            int back_cols2 = utf8_str_width(buf + nc2, len - nc2);
                            rl_cursor_back(back_cols2);
                            cur = nc2;
                        }
                        tab_cnt = nmatch > 1 ? 1 : 0;
                    } else {
                        // Already at LCP — bump counter for listing
                        ++tab_cnt;
                    }
                    free(best_path);
                } else {
                    // Second Tab — list candidates in columns
                    const char *cols_env = getenv("COLUMNS");
                    int term_w = cols_env ? parser_parse_int_safe(cols_env, 80) : 80;
                    if (term_w <= 0) {
                        term_w = 80;
                    }

                    // Find the longest match for column width
                    int max_w = 0;
                    for (int i = 0; i < nmatch; ++i) {
                        int l = utf8_str_width(matches[i], (int)strlen(matches[i]));
                        if (l > max_w) {
                            max_w = l;
                        }
                    }
                    int col_w = max_w + 2;
                    int ncols = term_w / col_w;
                    if (ncols < 1) {
                        ncols = 1;
                    }

                    printf("\n");
                    for (int i = 0; i < nmatch; ++i) {
                        printf("  %-*s", col_w - 2, matches[i]);
                        if ((i + 1) % ncols == 0 || i == nmatch - 1) {
                            printf("\n");
                        }
                    }
                    printf("%s%.*s", prompt, len, buf);
                    if (len > cur) {
                        rl_cursor_back(utf8_str_width(buf + cur, len - cur));
                    }
                    fflush(stdout);
                    tab_cnt = 0;
                }

                for (int i = 0; i < nmatch; ++i) {
                    free(matches[i]);
                }
                free(matches);
                continue;
            } // end TIER 1

            // Command and history completion
            {
                /* Build a combined candidate set:
                 *   - History ring matches (most-recent first)
                 *   - Trie matches (de-duplicated against history set)     */
                char **cands = nullptr;
                int ncands = 0, ccap = 0;

                // Helper to append (owns the string)
#define PUSH_CAND(s)                                                  \
    do {                                                              \
        char *_val = (s);                                             \
        if (!_val) {                                                  \
            break;                                                    \
        }                                                             \
        if (ncands >= ccap) {                                         \
            int _nc = ccap ? ccap * 2 : 32;                           \
            char **_t = realloc(cands, (size_t)_nc * sizeof(char *)); \
            if (_t) {                                                 \
                cands = _t;                                           \
                ccap = _nc;                                           \
            }                                                         \
        }                                                             \
        if (ncands < ccap) {                                          \
            cands[ncands++] = _val;                                   \
        } else {                                                      \
            free(_val);                                               \
        }                                                             \
    } while (0)

                size_t pfxlen = strlen(prefix);

                // Deduplicate helper: O(n) linear scan is fine for ≤500
#define ALREADY_HAVE(s) ({                                         \
    int _found = 0;                                                \
    for (int _i = 0; _i < ncands && !_found; ++_i) {               \
        if (strcmp(cands[_i], (s)) == 0) {                         \
            _found = 1;                                            \
        }                                                          \
    }                                                              \
    _found; })

                // Context-aware completion for `sbx <subcommand> [options]`
                char before_word[RL_BUF_SIZE];
                size_t bw_len = (size_t)ws < sizeof(before_word) - 1 ? (size_t)ws : sizeof(before_word) - 1;
                memcpy(before_word, buf, bw_len);
                before_word[bw_len] = '\0';

                const char *sb_cands[32];
                int sb_n = Autocomplete_complete_sb_command(before_word, prefix, sb_cands, 32);
                if (sb_n >= 0) {
                    for (int si = 0; si < sb_n; ++si) {
                        if (!ALREADY_HAVE(sb_cands[si])) {
                            PUSH_CAND(strdup(sb_cands[si]));
                        }
                    }
                } else {
                    // history ring scan
                    for (int hi = 0; hi < g_history.count; ++hi) {
                        const char *hcmd = history_get(hi);
                        if (!hcmd) {
                            continue;
                        }

                        if (is_first_word) {
                            // Extract first token
                            char tok[256];
                            if (sscanf(hcmd, "%255s", tok) != 1) {
                                continue;
                            }
                            if (strncmp(tok, prefix, pfxlen) != 0) {
                                continue;
                            }
                            if (!ALREADY_HAVE(tok)) {
                                PUSH_CAND(strdup(tok));
                            }
                        } else {
                            /* Look at the argument in the same position as cursor
                             * Simple heuristic: match ANY token in the cmd line */
                            char line_copy[RL_BUF_SIZE];
                            strncpy(line_copy, hcmd, RL_BUF_SIZE - 1);
                            line_copy[RL_BUF_SIZE - 1] = '\0';
                            char *sp = nullptr;
                            char *tok = strtok_r(line_copy, " \t", &sp);
                            tok = strtok_r(nullptr, " \t", &sp); // skip cmd
                            while (tok) {
                                if (strncmp(tok, prefix, pfxlen) == 0 && !ALREADY_HAVE(tok)) {
                                    PUSH_CAND(strdup(tok));
                                }
                                tok = strtok_r(nullptr, " \t", &sp);
                            }
                        }
                    }

                    if (g_autocomplete) {
                        int tcount = 0;
                        char **tresults = Autocomplete_query(
                            g_autocomplete,
                            prefix,
                            &tcount
                        );
                        for (int ti = 0; ti < tcount; ++ti) {
                            if (!ALREADY_HAVE(tresults[ti])) {
                                PUSH_CAND(strdup(tresults[ti]));
                            }
                        }
                        Autocomplete_free_results(tresults, tcount);
                    }
                }

#undef PUSH_CAND
#undef ALREADY_HAVE

                buf[cur] = saved_ch;
                if (ncands == 0) {
                    write_stdout_best_effort("\a", 1); // bell — no match
                    tab_cnt = 0;
                    continue;
                }

                // Compute LCP across all candidates
                int lcp = (int)strlen(cands[0]);
                for (int i = 1; i < ncands && lcp > 0; ++i) {
                    int j = 0;
                    while (j < lcp && cands[i][j] == cands[0][j]) {
                        ++j;
                    }
                    lcp = j;
                }
                char *best = strndup(cands[0], (size_t)lcp);

                if (best && strcmp(best, prefix) != 0) {
                    SNAP();
                    int bl = (int)strlen(best);
                    int suffix = len - cur;
                    int new_len = ws + bl + suffix;
                    if (new_len < RL_BUF_SIZE - 1) {
                        memmove(buf + ws + bl, buf + cur, (size_t)suffix);
                        memcpy(buf + ws, best, (size_t)bl);
                        len = new_len;
                        buf[len] = '\0';
                        int new_cur = ws + bl;
                        int back_cols1 = utf8_str_width(buf + ws, cur - ws);
                        rl_cursor_back(back_cols1);
                        write_stdout_best_effort(buf + ws, (size_t)(len - ws));
                        int back_cols2 = utf8_str_width(buf + new_cur, len - new_cur);
                        rl_cursor_back(back_cols2);
                        cur = new_cur;
                    }
                    tab_cnt = ncands > 1 ? 1 : 0;
                } else {
                    // Already at LCP or single exact match
                    ++tab_cnt;
                    if (tab_cnt >= 2) {
                        // List candidates in columns
                        const char *cols_env = getenv("COLUMNS");
                        int term_w = cols_env ? parser_parse_int_safe(cols_env, 80) : 80;
                        if (term_w <= 0) {
                            term_w = 80;
                        }
                        int max_w = 0;
                        for (int i = 0; i < ncands; ++i) {
                            int l = utf8_str_width(cands[i], (int)strlen(cands[i]));
                            if (l > max_w) {
                                max_w = l;
                            }
                        }
                        int col_w = max_w + 2;
                        int ncols = term_w / col_w;
                        if (ncols < 1) {
                            ncols = 1;
                        }

                        printf("\n");
                        for (int i = 0; i < ncands; ++i) {
                            printf("  %-*s", col_w - 2, cands[i]);
                            if ((i + 1) % ncols == 0 || i == ncands - 1) {
                                printf("\n");
                            }
                        }
                        printf("%s%.*s", prompt, len, buf);
                        if (len > cur) {
                            rl_cursor_back(utf8_str_width(buf + cur, len - cur));
                        }
                        fflush(stdout);
                        tab_cnt = 0;
                    }
                }
                free(best);
                for (int i = 0; i < ncands; ++i) {
                    free(cands[i]);
                }
                free(cands);
                continue;
            } // end TIER 2/3
        } // end Tab

        // Printable character or multibyte UTF-8 sequence — insert
        int char_len = 1;
        char mb_char[8];
        mb_char[0] = (char)c;
        int is_valid_char = 0;

        if (c >= 0x80) {
            char_len = utf8_charlen(c);
            int ok = 1;
            for (int i = 1; i < char_len; ++i) {
                unsigned char b;
                if (rl_read_timed(&b, 50)) {
                    mb_char[i] = (char)b;
                } else {
                    ok = 0;
                    char_len = i;
                    break;
                }
            }
            mb_char[char_len] = '\0';
            if (ok) {
                is_valid_char = 1;
            }
        } else if (isprint(c)) {
            mb_char[1] = '\0';
            is_valid_char = 1;
        }

        if (is_valid_char && len + char_len < RL_BUF_SIZE - 1) {
            SNAP_INSERT(c);
            if (cur < len) {
                memmove(buf + cur + char_len, buf + cur, (size_t)(len - cur));
            }
            memcpy(buf + cur, mb_char, (size_t)char_len);
            len += char_len;
            buf[len] = '\0';
            write_stdout_best_effort(buf + cur, (size_t)(len - cur));
            int back_cols = utf8_str_width(buf + cur + char_len, len - cur - char_len);
            rl_cursor_back(back_cols);
            cur += char_len;
            tab_cnt = 0;
            hist_idx = -1;
        }
    }

#undef SNAP_IF_NEW
#undef SNAP
#undef SNAP_INSERT
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_term);
    return buf;
}

/*
 * Built-in: commit staged changes with interactive file selection and authentication
 */

static void format_size_bytes(int64_t b, char *buf, size_t sz) {
    if (b < 0) {
        b = -b;
    }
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

static void print_pending_table_view(PendingList *pl, const int *view_idx, int view_n,
                                     const int *sel, const PendingViewState *vs) {
    int total = PendingList_count(pl);
    int nsel = 0;
    int64_t added = 0;
    int64_t removed = 0;
    int64_t net = 0;

    if (cli_view_state_is_active(vs)) {
        printf("\n  \033[36mView:\033[0m");
        if (vs->path_filter[0] != '\0') {
            printf(" path=\"%s\"", vs->path_filter);
        }
        if (vs->name_filter[0] != '\0') {
            printf(" name=\"%s\"", vs->name_filter);
        }
        if (vs->pattern_filter[0] != '\0') {
            printf(" pattern=\"%s\"", vs->pattern_filter);
        }
        if (vs->status_mask != 0) {
            char sm[64];
            cli_format_status_mask(vs->status_mask, sm, sizeof(sm));
            printf(" status=%s", sm);
        }
        if (vs->sort_by != SB_SORT_NONE) {
            printf(" sort=%s(%s)", cli_sort_field_name(vs->sort_by), vs->sort_desc ? "desc" : "asc");
        }
        printf("  [%d/%d shown]", view_n, total);
    }

    printf("\n  %-4s  %-8s  %-12s  %s\n", "#", "Status", "Size (+/-)", "File");
    printf("  %-4s  %-8s  %-12s  %s\n", "----", "--------", "------------", "------------------------------------------------------------");

    if (view_n == 0) {
        printf("  \033[2m(no files match current filter — use 'fc' to clear filters)\033[0m\n");
    }

    for (int k = 0; k < view_n; ++k) {
        int idx = view_idx ? view_idx[k] : k;
        const PendingEntry *e = PendingList_get(pl, idx);
        if (!e) {
            continue;
        }
        const char *kind =
            e->kind == SB_PENDING_NEW      ? "\033[32mNEW     \033[0m"
            : e->kind == SB_PENDING_MODIFY ? "\033[33mMODIFY  \033[0m"
            : e->kind == SB_PENDING_DELETE ? "\033[31mDELETE  \033[0m"
                                           : "\033[35mCONFLICT\033[0m";
        bool selected = !sel || sel[idx] != 0;
        const char *chk = selected ? "\033[32m✓\033[0m" : " ";

        if (!sel) {
            ++nsel;
            net += e->size_delta;
            if (e->size_delta > 0) {
                added += e->size_delta;
            } else if (e->size_delta < 0) {
                removed += -e->size_delta;
            }
        }

        char sz_raw[24], sz_col[48];
        format_size_bytes(e->size_delta, sz_raw, sizeof(sz_raw));
        if (e->size_delta > 0) {
            char signed_sz[28];
            snprintf(signed_sz, sizeof(signed_sz), "+%s", sz_raw);
            snprintf(sz_col, sizeof(sz_col), "\033[32m%-12s\033[0m", signed_sz);
        } else if (e->size_delta < 0) {
            char signed_sz[28];
            snprintf(signed_sz, sizeof(signed_sz), "-%s", sz_raw);
            snprintf(sz_col, sizeof(sz_col), "\033[31m%-12s\033[0m", signed_sz);
        } else {
            snprintf(sz_col, sizeof(sz_col), "\033[2m%-12s\033[0m", "0 B");
        }

        printf("  [%s] %-2d  %s  %s  %s\n", chk, k + 1, kind, sz_col, e->real_path);
    }

    if (sel) {
        for (int i = 0; i < total; ++i) {
            if (sel[i]) {
                const PendingEntry *e = PendingList_get(pl, i);
                if (!e) {
                    continue;
                }
                ++nsel;
                net += e->size_delta;
                if (e->size_delta > 0) {
                    added += e->size_delta;
                } else if (e->size_delta < 0) {
                    removed += -e->size_delta;
                }
            }
        }
    }

    char add_s[24], rem_s[24], net_s[24];
    format_size_bytes(added, add_s, sizeof(add_s));
    format_size_bytes(removed, rem_s, sizeof(rem_s));
    format_size_bytes(net, net_s, sizeof(net_s));

    const char *label = sel ? "selected" : "shown";
    printf("  ----  --------  ------------  ------------------------------------------------------------\n");
    if (net > 0) {
        printf("  Disk size change (%d/%d %s): \033[32m+%s\033[0m  (\033[32m+%s\033[0m increased, \033[31m-%s\033[0m decreased)\n\n",
               nsel, total, label, net_s, add_s, rem_s);
    } else if (net < 0) {
        printf("  Disk size change (%d/%d %s): \033[31m-%s\033[0m  (\033[32m+%s\033[0m increased, \033[31m-%s\033[0m decreased)\n\n",
               nsel, total, label, net_s, add_s, rem_s);
    } else {
        printf("  Disk size change (%d/%d %s): \033[2m0 B\033[0m  (\033[32m+%s\033[0m increased, \033[31m-%s\033[0m decreased)\n\n",
               nsel, total, label, add_s, rem_s);
    }
}

/**
 * @brief Match and display content diff for one or more entries in a PendingList view by index, range, or path.
 */
static bool find_and_print_pending_diff_view(PendingList *pl, const int *view_idx, int view_n, const char *query) {
    if (!pl || !query || view_n <= 0) {
        return false;
    }

    while (*query == ' ' || *query == '\t') {
        ++query;
    }
    if (*query == '\0') {
        return false;
    }

    if (strcmp(query, "*") == 0 || strcmp(query, "a") == 0 || strcmp(query, "all") == 0) {
        for (int k = 0; k < view_n; ++k) {
            int idx = view_idx ? view_idx[k] : k;
            Sandbox_print_entry_diff(PendingList_get(pl, idx));
        }
        return true;
    }

    // Check if query is a single number or range (e.g. "2" or "1-3") in current view
    int a = 0, b = 0;
    char tail = '\0';
    if (sscanf(query, "%d-%d %c", &a, &b, &tail) == 2) {
        if (a >= 1 && b <= view_n && a <= b) {
            for (int k = a - 1; k < b; ++k) {
                int idx = view_idx ? view_idx[k] : k;
                Sandbox_print_entry_diff(PendingList_get(pl, idx));
            }
            return true;
        }
        return false;
    }
    if (sscanf(query, "%d %c", &a, &tail) == 1) {
        if (a >= 1 && a <= view_n) {
            int idx = view_idx ? view_idx[a - 1] : (a - 1);
            Sandbox_print_entry_diff(PendingList_get(pl, idx));
            return true;
        }
        return false;
    }

    // Match by exact path, relative path from CWD, basename, or substring within current view
    char cwd[4096] = {0};
    const char *virt_cwd = nullptr;
    if (getcwd(cwd, sizeof(cwd)) != nullptr) {
        virt_cwd = (g_in_sandbox_dir && g_sandbox) ? sandbox_virtual_path(cwd) : cwd;
    }
    char full_query[8192] = {0};
    if (query[0] != '/' && virt_cwd) {
        snprintf(full_query, sizeof(full_query), "%s/%s", virt_cwd, query);
    }

    bool matched = false;
    for (int k = 0; k < view_n; ++k) {
        int idx = view_idx ? view_idx[k] : k;
        const PendingEntry *e = PendingList_get(pl, idx);
        if (!e) {
            continue;
        }
        const char *base = strrchr(e->real_path, '/');
        base = base ? base + 1 : e->real_path;
        if (strcmp(e->real_path, query) == 0 ||
            (full_query[0] && strcmp(e->real_path, full_query) == 0) ||
            strcmp(base, query) == 0 ||
            strstr(e->real_path, query) != nullptr) {
            Sandbox_print_entry_diff(e);
            matched = true;
        }
    }
    return matched;
}

/**
 * @brief Raw-mode interactive line reader for sub-prompts (status/inspect, commit).
 * Properly handles arrow keys, Home/End, Delete/Backspace, UTF-8, Ctrl+U/K/W,
 * and local Up/Down history without leaking raw escape codes like ^[[A^[[D.
 * @return true if a line was read into `out`, false on EOF/Ctrl+C. */
static bool read_interactive_line(const char *prompt, char *out, size_t out_sz,
                                  char (*hist)[256], int hist_count) {
    if (!out || out_sz < 2) {
        return false;
    }
    out[0] = '\0';

    struct termios old_term;
    if (!isatty(STDIN_FILENO) || tcgetattr(STDIN_FILENO, &old_term) != 0) {
        printf("%s", prompt);
        fflush(stdout);
        if (!fgets(out, (int)out_sz, stdin)) {
            return false;
        }
        out[strcspn(out, "\r\n")] = '\0';
        return true;
    }

    struct termios raw = old_term;
    raw.c_lflag &= ~(tcflag_t)(ICANON | ECHO);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    tcsetattr(STDIN_FILENO, TCSADRAIN, &raw);

    printf("%s", prompt);
    fflush(stdout);

    int max_len = (int)out_sz - 1;
    int len = 0;
    int cur = 0;
    int hist_idx = -1;
    char saved_line[256] = {0};

    while(true) {
        unsigned char c = 0;
        ssize_t nr = read(STDIN_FILENO, &c, 1);
        if (nr < 0 && errno == EINTR) {
            write_stdout_best_effort("^C\n", 3);
            tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_term);
            return false;
        }
        if (nr <= 0) {
            printf("\n");
            fflush(stdout);
            tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_term);
            return false;
        }

        if (c == '\n' || c == '\r') {
            out[len] = '\0';
            printf("\n");
            fflush(stdout);
            tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_term);
            return true;
        }
        if (c == 3) { /* Ctrl+C */
            write_stdout_best_effort("^C\n", 3);
            tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_term);
            return false;
        }
        if (c == 4) { /* Ctrl+D */
            if (len == 0) {
                printf("\n");
                fflush(stdout);
                tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_term);
                return false;
            }
            if (cur < len) {
                int next = utf8_next_char(out, len, cur);
                memmove(out + cur, out + next, (size_t)(len - next));
                len -= (next - cur);
                out[len] = '\0';
                rl_repaint_full(prompt, out, len, cur);
            }
            continue;
        }
        if (c == 1) { /* Ctrl+A -> Home */
            if (cur > 0) {
                rl_cursor_back(utf8_str_width(out, cur));
                cur = 0;
            }
            continue;
        }
        if (c == 5) { /* Ctrl+E -> End */
            if (cur < len) {
                rl_cursor_fwd(utf8_str_width(out + cur, len - cur));
                cur = len;
            }
            continue;
        }
        if (c == 21) { /* Ctrl+U -> kill to start */
            if (cur > 0) {
                memmove(out, out + cur, (size_t)(len - cur));
                len -= cur;
                cur = 0;
                out[len] = '\0';
                rl_repaint_full(prompt, out, len, cur);
            }
            continue;
        }
        if (c == 11) { /* Ctrl+K -> kill to end */
            if (cur < len) {
                len = cur;
                out[len] = '\0';
                rl_repaint_full(prompt, out, len, cur);
            }
            continue;
        }
        if (c == 23) { /* Ctrl+W -> delete previous word */
            if (cur > 0) {
                int wb = rl_word_back(out, cur);
                memmove(out + wb, out + cur, (size_t)(len - cur));
                len -= (cur - wb);
                cur = wb;
                out[len] = '\0';
                rl_repaint_full(prompt, out, len, cur);
            }
            continue;
        }
        if (c == 127 || c == 8) { /* Backspace */
            if (cur > 0) {
                int prev = utf8_prev_char(out, cur);
                memmove(out + prev, out + cur, (size_t)(len - cur));
                len -= cur - prev;
                cur = prev;
                out[len] = '\0';
                rl_repaint_full(prompt, out, len, cur);
            }
            continue;
        }
        if (c == '\x1b') {
            RLKey key = rl_parse_escape();
            switch (key) {
            case KEY_LEFT:
                if (cur > 0) {
                    int prev = utf8_prev_char(out, cur);
                    int cols = utf8_str_width(out + prev, cur - prev);
                    cur = prev;
                    rl_cursor_back(cols);
                }
                break;
            case KEY_RIGHT:
                if (cur < len) {
                    int next = utf8_next_char(out, len, cur);
                    int cols = utf8_str_width(out + cur, next - cur);
                    cur = next;
                    rl_cursor_fwd(cols);
                }
                break;
            case KEY_CTRL_LEFT:
            case KEY_ALT_LEFT: {
                int nc = rl_word_back(out, cur);
                rl_cursor_back(utf8_str_width(out + nc, cur - nc));
                cur = nc;
                break;
            }
            case KEY_CTRL_RIGHT:
            case KEY_ALT_RIGHT: {
                int nc = rl_word_fwd(out, len, cur);
                rl_cursor_fwd(utf8_str_width(out + cur, nc - cur));
                cur = nc;
                break;
            }
            case KEY_HOME:
                if (cur > 0) {
                    rl_cursor_back(utf8_str_width(out, cur));
                    cur = 0;
                }
                break;
            case KEY_END:
                if (cur < len) {
                    rl_cursor_fwd(utf8_str_width(out + cur, len - cur));
                    cur = len;
                }
                break;
            case KEY_DEL:
                if (cur < len) {
                    int next = utf8_next_char(out, len, cur);
                    memmove(out + cur, out + next, (size_t)(len - next));
                    len -= (next - cur);
                    out[len] = '\0';
                    rl_repaint_full(prompt, out, len, cur);
                }
                break;
            case KEY_ALT_BACKSPACE:
                if (cur > 0) {
                    int wb = rl_word_back(out, cur);
                    memmove(out + wb, out + cur, (size_t)(len - cur));
                    len -= (cur - wb);
                    cur = wb;
                    out[len] = '\0';
                    rl_repaint_full(prompt, out, len, cur);
                }
                break;
            case KEY_UP:
                if (hist && hist_count > 0 && hist_idx + 1 < hist_count) {
                    if (hist_idx == -1) {
                        strncpy(saved_line, out, sizeof(saved_line) - 1);
                        saved_line[sizeof(saved_line) - 1] = '\0';
                    }
                    ++hist_idx;
                    const char *entry = hist[hist_count - 1 - hist_idx];
                    strncpy(out, entry, (size_t)max_len);
                    out[max_len] = '\0';
                    len = cur = (int)strlen(out);
                    rl_repaint_full(prompt, out, len, cur);
                }
                break;
            case KEY_DOWN:
                if (hist_idx >= 0) {
                    --hist_idx;
                    const char *src = (hist_idx < 0) ? saved_line : hist[hist_count - 1 - hist_idx];
                    strncpy(out, src ? src : "", (size_t)max_len);
                    out[max_len] = '\0';
                    len = cur = (int)strlen(out);
                    rl_repaint_full(prompt, out, len, cur);
                }
                break;
            default:
                // Consume KEY_PGUP, KEY_PGDN, KEY_BARE_ESC silently
                break;
            }
            continue;
        }

        // Printable ASCII or UTF-8 multibyte character
        int char_len = 1;
        char mb_char[8];
        mb_char[0] = (char)c;
        int is_valid_char = 0;
        if (c >= 0x80) {
            char_len = utf8_charlen(c);
            int ok = 1;
            for (int i = 1; i < char_len; ++i) {
                unsigned char b = 0;
                if (rl_read_timed(&b, 50)) {
                    mb_char[i] = (char)b;
                } else {
                    ok = 0;
                    char_len = i;
                    break;
                }
            }
            mb_char[char_len] = '\0';
            if (ok) {
                is_valid_char = 1;
            }
        } else if (isprint(c)) {
            mb_char[1] = '\0';
            is_valid_char = 1;
        }

        if (is_valid_char && len + char_len <= max_len) {
            if (cur < len) {
                memmove(out + cur + char_len, out + cur, (size_t)(len - cur));
            }
            memcpy(out + cur, mb_char, (size_t)char_len);
            len += char_len;
            cur += char_len;
            out[len] = '\0';
            hist_idx = -1;
            rl_repaint_full(prompt, out, len, cur);
        }
    }
}

/**
 * @brief Measure visible column width of a line containing ANSI CSI escape sequences.
 */
static int ansi_line_visible_width(const char *s, size_t len) {
    int col = 0;
    size_t i = 0;
    while (i < len) {
        if (s[i] == '\x1b' && i + 1 < len && s[i + 1] == '[') {
            i += 2;
            while (i < len && !((unsigned char)s[i] >= 0x40 && (unsigned char)s[i] <= 0x7E)) {
                ++i;
            }
            if (i < len) {
                ++i;
            }
            continue;
        }
        if (s[i] == '\t') {
            col += 4 - (col % 4);
            ++i;
            continue;
        }
        int bytes = 1;
        int w = utf8_char_width(s + i, (int)(len - i), &bytes);
        if (bytes <= 0) {
            bytes = 1;
        }
        col += w;
        i += (size_t)bytes;
    }
    return col;
}

/**
 * @brief Render horizontal slice [hscroll, hscroll + max_cols) of an ANSI-colored line.
 */
static void render_ansi_slice(const char *s, size_t len, int hscroll, int max_cols) {
    int col = 0;
    int end_col = hscroll + max_cols;
    size_t i = 0;
    while (i < len) {
        if (s[i] == '\x1b' && i + 1 < len && s[i + 1] == '[') {
            size_t start = i;
            i += 2;
            while (i < len && !((unsigned char)s[i] >= 0x40 && (unsigned char)s[i] <= 0x7E)) {
                ++i;
            }
            if (i < len) {
                ++i;
            }
            fwrite(s + start, 1, i - start, stdout);
            continue;
        }
        if (s[i] == '\t') {
            int step = 4 - (col % 4);
            for (int k = 0; k < step; ++k) {
                if (col >= hscroll && col < end_col) {
                    fputc(' ', stdout);
                }
                ++col;
            }
            ++i;
            continue;
        }
        int bytes = 1;
        int w = utf8_char_width(s + i, (int)(len - i), &bytes);
        if (bytes <= 0) {
            bytes = 1;
        }
        if (col + w <= hscroll) {
            col += w;
        } else if (col >= end_col) {
            break;
        } else if (col >= hscroll && col + w <= end_col) {
            fwrite(s + i, 1, (size_t)bytes, stdout);
            col += w;
        } else {
            for (int k = 0; k < w; ++k) {
                if (col >= hscroll && col < end_col) {
                    fputc(' ', stdout);
                }
                ++col;
            }
        }
        i += (size_t)bytes;
    }
    fputs("\033[0m", stdout);
}

typedef struct {
    const char *ptr;
    size_t len;
} PagerLine;

/**
 * @brief Display diff text in a built-in interactive scrollable pager when output
 * exceeds the terminal viewport. Supports Up/Down/Left/Right, PgUp/PgDn,
 * Home/End, j/k/h/l/g/G, and q/Esc to return.
 */
static void display_text_with_pager(const char *buf, size_t len) {
    if (!buf || len == 0) {
        return;
    }
    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
        fwrite(buf, 1, len, stdout);
        fflush(stdout);
        return;
    }

    struct winsize ws = {0};
    int rows = 24;
    int cols = 80;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0) {
        if (ws.ws_row > 0) {
            rows = ws.ws_row;
        }
        if (ws.ws_col > 0) {
            cols = ws.ws_col;
        }
    }

    // Split buffer into lines
    size_t cap = 64;
    size_t nlines = 0;
    PagerLine *lines = malloc(cap * sizeof(PagerLine));
    if (!lines) {
        fwrite(buf, 1, len, stdout);
        fflush(stdout);
        return;
    }
    int max_width = 0;
    size_t start = 0;
    for (size_t i = 0; i <= len; ++i) {
        if (i == len || buf[i] == '\n') {
            if (i == len && start == len) {
                break;
            }
            size_t llen = i - start;
            if (llen > 0 && buf[start + llen - 1] == '\r') {
                --llen;
            }
            if (nlines >= cap) {
                size_t new_cap = cap * 2;
                PagerLine *tmp = realloc(lines, new_cap * sizeof(PagerLine));
                if (!tmp) {
                    break;
                }
                lines = tmp;
                cap = new_cap;
            }
            lines[nlines].ptr = buf + start;
            lines[nlines].len = llen;
            int w = ansi_line_visible_width(lines[nlines].ptr, llen);
            if (w > max_width) {
                max_width = w;
            }
            ++nlines;
            start = i + 1;
        }
    }

    int view_rows = (rows > 2) ? (rows - 1) : 1;
    if ((int)nlines <= view_rows && max_width <= cols * 2) {
        fwrite(buf, 1, len, stdout);
        fflush(stdout);
        free(lines);
        return;
    }

    struct termios old_term;
    if (tcgetattr(STDIN_FILENO, &old_term) != 0) {
        fwrite(buf, 1, len, stdout);
        fflush(stdout);
        free(lines);
        return;
    }

    struct termios raw = old_term;
    raw.c_lflag &= ~(tcflag_t)(ICANON | ECHO);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    tcsetattr(STDIN_FILENO, TCSADRAIN, &raw);

    // Switch to alternate screen buffer and hide cursor
    fputs("\x1b[?1049h\x1b[?25l", stdout);
    fflush(stdout);

    int top = 0;
    int hscroll = 0;

    while(true) {
        if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0) {
            if (ws.ws_row > 0) {
                rows = ws.ws_row;
            }
            if (ws.ws_col > 0) {
                cols = ws.ws_col;
            }
        }
        view_rows = (rows > 2) ? (rows - 1) : 1;
        int max_top = ((int)nlines > view_rows) ? ((int)nlines - view_rows) : 0;
        int max_hscroll = (max_width > cols) ? (max_width - cols) : 0;
        if (top < 0) {
            top = 0;
        }
        if (top > max_top) {
            top = max_top;
        }
        if (hscroll < 0) {
            hscroll = 0;
        }
        if (hscroll > max_hscroll) {
            hscroll = max_hscroll;
        }

        fputs("\x1b[H", stdout);
        for (int r = 0; r < view_rows; ++r) {
            fputs("\x1b[2K", stdout);
            int idx = top + r;
            if (idx < (int)nlines) {
                render_ansi_slice(lines[idx].ptr, lines[idx].len, hscroll, cols);
            } else {
                fputs("\x1b[2m~\x1b[0m", stdout);
            }
            fputs("\r\n", stdout);
        }

        int shown_end = top + view_rows;
        if (shown_end > (int)nlines) {
            shown_end = (int)nlines;
        }
        char status[256];
        snprintf(status, sizeof(status),
                 " Lines %d-%d/%zu (col +%d) | Up/Down/Left/Right: scroll  PgUp/PgDn: page  g/G: top/end  q: return ",
                 (nlines > 0) ? (top + 1) : 0, shown_end, nlines, hscroll);
        int slen = (int)strlen(status);
        if (slen > cols) {
            slen = cols;
        }
        fprintf(stdout, "\x1b[2K\x1b[7m%.*s\x1b[0m", slen, status);
        fflush(stdout);

        unsigned char c = 0;
        ssize_t nr = read(STDIN_FILENO, &c, 1);
        if (nr <= 0 || c == 3 || c == 4 || c == 'q' || c == 'Q') {
            break;
        }

        int page_step = (view_rows > 1) ? (view_rows - 1) : 1;
        if (c == '\x1b') {
            RLKey key = rl_parse_escape();
            switch (key) {
            case KEY_UP:
                --top;
                break;
            case KEY_DOWN:
                ++top;
                break;
            case KEY_LEFT:
                hscroll -= 4;
                break;
            case KEY_RIGHT:
                hscroll += 4;
                break;
            case KEY_PGUP:
                top -= page_step;
                break;
            case KEY_PGDN:
                top += page_step;
                break;
            case KEY_HOME:
                top = 0;
                hscroll = 0;
                break;
            case KEY_END:
                top = max_top;
                break;
            case KEY_BARE_ESC:
                goto pager_done;
            default:
                break;
            }
            continue;
        }

        switch (c) {
        case 'k':
        case 'K':
            --top;
            break;
        case 'j':
        case 'J':
        case '\n':
        case '\r':
            ++top;
            break;
        case 'h':
        case 'H':
            hscroll -= 4;
            break;
        case 'l':
        case 'L':
            hscroll += 4;
            break;
        case ' ':
        case 'f':
        case 'F':
            top += page_step;
            break;
        case 'b':
        case 'B':
            top -= page_step;
            break;
        case 'g':
            top = 0;
            hscroll = 0;
            break;
        case 'G':
            top = max_top;
            break;
        case '0':
            hscroll = 0;
            break;
        default:
            break;
        }
    }

pager_done:
    fputs("\x1b[?25h\x1b[?1049l", stdout);
    fflush(stdout);
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_term);
    free(lines);
}

/**
 * @brief Capture diff output into memory and display with scrollable pager on TTY.
 */
static bool show_pending_diff_paged_view(PendingList *pl, const int *view_idx, int view_n, const char *query) {
    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
        return find_and_print_pending_diff_view(pl, view_idx, view_n, query);
    }

    fflush(stdout);
    int pfd[2];
    if (pipe(pfd) != 0) {
        return find_and_print_pending_diff_view(pl, view_idx, view_n, query);
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return find_and_print_pending_diff_view(pl, view_idx, view_n, query);
    }
    if (pid == 0) {
        close(pfd[0]);
        if (dup2(pfd[1], STDOUT_FILENO) < 0) {
            _exit(2);
        }
        close(pfd[1]);
        bool ok = find_and_print_pending_diff_view(pl, view_idx, view_n, query);
        fflush(stdout);
        _exit(ok ? 0 : 1);
    }

    close(pfd[1]);
    constexpr size_t MAX_CAPTURE = 4U * 1024U * 1024U;
    size_t cap = 8192;
    size_t used = 0;
    char *buf = malloc(cap);
    char chunk[4096];
    while(true) {
        ssize_t n = read(pfd[0], chunk, sizeof(chunk));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        if (buf && used < MAX_CAPTURE) {
            size_t to_copy = (size_t)n;
            if (used + to_copy > MAX_CAPTURE) {
                to_copy = MAX_CAPTURE - used;
            }
            if (used + to_copy + 1 > cap) {
                size_t new_cap = cap * 2;
                while (new_cap < used + to_copy + 1) {
                    new_cap *= 2;
                }
                char *tmp = realloc(buf, new_cap);
                if (tmp) {
                    buf = tmp;
                    cap = new_cap;
                } else {
                    to_copy = 0;
                }
            }
            if (to_copy > 0) {
                memcpy(buf + used, chunk, to_copy);
                used += to_copy;
            }
        }
    }
    close(pfd[0]);

    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {
        // retry
    }
    bool matched = WIFEXITED(st) && WEXITSTATUS(st) == 0;
    if (matched && buf && used > 0) {
        buf[used] = '\0';
        display_text_with_pager(buf, used);
    }
    free(buf);
    return matched;
}

static void print_no_matching_pending(const char *cmd, const PendingViewState *vs) {
    fprintf(stderr, "%s: no pending file matching", cmd);
    if (vs) {
        if (vs->name_filter[0] != '\0') {
            fprintf(stderr, " --name '%s'", vs->name_filter);
        }
        if (vs->path_filter[0] != '\0') {
            fprintf(stderr, " --path '%s'", vs->path_filter);
        }
        if (vs->pattern_filter[0] != '\0') {
            fprintf(stderr, " --pattern '%s'", vs->pattern_filter);
        }
        if (vs->status_mask != 0) {
            char sm[64];
            cli_format_status_mask(vs->status_mask, sm, sizeof(sm));
            fprintf(stderr, " --status '%s'", sm);
        }
    }
    fprintf(stderr, ".\n");
}

static void print_pending_changes_view(PendingList *pl, const int *view_idx, int view_n, const PendingViewState *vs) {
    int n = PendingList_count(pl);
    printf("Pending sandbox changes (%d file%s):\n", n, n == 1 ? "" : "s");
    print_pending_table_view(pl, view_idx, view_n, nullptr, vs);
}

static void print_interactive_status_help() {
    printf("  \033[2mInspect    : 1-N / <path> = diff\033[0m\n");
    printf("  \033[2mFilter/Sort: fp <path> | fn <name> | fg <glob|/regex/|!pat> | fs <status> | fc = clear | s <key> [asc|desc]\033[0m\n");
    printf("  \033[2mActions    : 0 = list | q / <Enter> = quit\033[0m\n");
}

static void builtin_list_changes(const char *arg, int allow_interactive) {
    if (!g_sandbox) {
        fprintf(stderr, "status: sandbox not active\n");
        return;
    }

    PendingViewState vs;
    char remainder[512] = {0};
    if (!cli_parse_pending_opts(arg, &vs, remainder, sizeof(remainder), false)) {
        return;
    }

    populate_sandbox_mirror();
    PendingList *pl = Sandbox_collect_pending(g_sandbox);
    int n = PendingList_count(pl);
    if (n == 0) {
        printf("Nothing staged (sandbox is clean).\n");
        PendingList_destroy(pl);
        return;
    }

    int *view_idx = malloc((size_t)n * sizeof(int));
    if (!view_idx) {
        PendingList_destroy(pl);
        return;
    }
    PendingFilterSort opts;
    cli_view_state_to_opts(&vs, &opts);
    int view_n = PendingList_build_view(pl, &opts, view_idx);

    if (view_n == 0 && cli_view_state_is_filtered(&vs)) {
        print_no_matching_pending("status", &vs);
        free(view_idx);
        PendingList_destroy(pl);
        return;
    }

    if (remainder[0] != '\0') {
        if (!show_pending_diff_paged_view(pl, view_idx, view_n, remainder)) {
            printf("  ! No pending file matching '%s' (use 1-%d or file path)\n", remainder, view_n);
        }
        free(view_idx);
        PendingList_destroy(pl);
        return;
    }

    print_pending_changes_view(pl, view_idx, view_n, &vs);

    if (allow_interactive && isatty(STDIN_FILENO)) {
        print_interactive_status_help();

        char inspect_hist[32][256];
        int inspect_hist_cnt = 0;
        char line[512];
        while (true) {
            char prompt_buf[96];
            if (view_n < n) {
                snprintf(prompt_buf, sizeof(prompt_buf), "  [%d/%d shown] > ", view_n, n);
            } else {
                snprintf(prompt_buf, sizeof(prompt_buf), "  [%d file%s] > ", n, n == 1 ? "" : "s");
            }
            if (!read_interactive_line(prompt_buf, line, sizeof(line), inspect_hist, inspect_hist_cnt)) {
                break;
            }
            char *p = line;
            while (*p == ' ' || *p == '\t') {
                ++p;
            }
            size_t plen = strlen(p);
            while (plen > 0 && (p[plen - 1] == ' ' || p[plen - 1] == '\t')) {
                p[--plen] = '\0';
            }
            if (*p == '\0' || strcmp(p, "q") == 0 || strcmp(p, "quit") == 0) {
                break;
            }

            if (inspect_hist_cnt == 0 || strcmp(inspect_hist[inspect_hist_cnt - 1], p) != 0) {
                if (inspect_hist_cnt >= 32) {
                    memmove(inspect_hist, inspect_hist + 1, 31 * sizeof(inspect_hist[0]));
                    inspect_hist_cnt = 31;
                }
                copy_str_trunc(inspect_hist[inspect_hist_cnt], sizeof(inspect_hist[0]), p);
                ++inspect_hist_cnt;
            }

            int fs_rc = cli_handle_interactive_filter_sort(p, &vs);
            if (fs_rc != CLI_FS_NONE) {
                if (fs_rc > 0) {
                    cli_view_state_to_opts(&vs, &opts);
                    view_n = PendingList_build_view(pl, &opts, view_idx);
                    print_pending_changes_view(pl, view_idx, view_n, &vs);
                    print_interactive_status_help();
                }
                continue;
            }

            if (strcmp(p, "0") == 0 || strcmp(p, "l") == 0 || strcmp(p, "list") == 0) {
                print_pending_changes_view(pl, view_idx, view_n, &vs);
                print_interactive_status_help();
                continue;
            }
            if (view_n == 0) {
                printf("  ! No files match current filter (use 'fc' to clear filters or 'q' to quit)\n");
                continue;
            }
            if (!show_pending_diff_paged_view(pl, view_idx, view_n, p)) {
                printf("  ! Invalid selection '%s' (enter 1-%d, file name, fp/fn/fg/fs/fc, s <key>, 0 = list, or q)\n", p, view_n);
            }
        }
    } else {
        printf("Tip: run 'sbx status --path <expr> --name <expr> --pattern <glob|/re/> --sort <path|name|size|status>' or 'sbx status <1-%d|file>'.\n\n", view_n);
    }

    free(view_idx);
    PendingList_destroy(pl);
}

static char *read_preview(const char *path, size_t max_len) {
    if (!path || !*path) {
        return nullptr;
    }
    FILE *f = fopen(path, "r");
    if (!f) {
        return nullptr;
    }
    char *buf = malloc(max_len + 8);
    if (!buf) {
        fclose(f);
        return nullptr;
    }
    size_t n = 0;
    int c;
    while (n < max_len && (c = fgetc(f)) != EOF) {
        if (c == '\n' || c == '\r') {
            buf[n++] = ' ';
            break;
        }
        if ((unsigned char)c < 32 && c != '\t') {
            c = '.';
        }
        buf[n++] = (char)c;
    }

    buf[n] = '\0';
    if (fgetc(f) != EOF) {
        strcat(buf, "...");
    }
    fclose(f);
    return buf;
}

static bool editor_command_exists(const char *cmd) {
    if (!cmd || cmd[0] == '\0') {
        return false;
    }
    if (strchr(cmd, '/') != nullptr) {
        return access(cmd, X_OK) == 0;
    }
    const char *path_env = getenv("PATH");
    if (!path_env) {
        path_env = "/usr/local/bin:/usr/bin:/bin";
    }
    const char *p = path_env;
    while (*p) {
        const char *colon = strchr(p, ':');
        size_t dir_len = colon ? (size_t)(colon - p) : strlen(p);
        char cand[4096];
        if (dir_len == 0) {
            snprintf(cand, sizeof(cand), "./%s", cmd);
        } else if (dir_len + 1 + strlen(cmd) + 1 <= sizeof(cand)) {
            memcpy(cand, p, dir_len);
            cand[dir_len] = '/';
            strcpy(cand + dir_len + 1, cmd);
            if (access(cand, X_OK) == 0) {
                return true;
            }
        }
        if (!colon) {
            break;
        }
        p = colon + 1;
    }
    return false;
}

static bool resolve_preferred_editor(const char *override_spec, char *out, size_t out_sz) {
    if (!out || out_sz < 2) {
        return false;
    }
    const char *candidates[6];
    int n_cand = 0;
    if (override_spec && override_spec[0] != '\0') {
        candidates[n_cand++] = override_spec;
    } else {
        const char *vis = getenv("VISUAL");
        const char *ed = getenv("EDITOR");
        if (vis && vis[0] != '\0') {
            candidates[n_cand++] = vis;
        }
        if (ed && ed[0] != '\0') {
            candidates[n_cand++] = ed;
        }
        // Git-style fallback order: vim -> nano -> vi
        candidates[n_cand++] = "vim";
        candidates[n_cand++] = "nano";
        candidates[n_cand++] = "vi";
    }

    for (int i = 0; i < n_cand; ++i) {
        const char *cur = candidates[i];
        char bin[256];
        if (!parser_next_token(&cur, bin, sizeof(bin))) {
            continue;
        }
        if (editor_command_exists(bin)) {
            copy_str_trunc(out, out_sz, candidates[i]);
            return true;
        }
    }
    return false;
}

static int launch_editor_on_file(const char *editor_spec, const char *filepath) {
    if (!editor_spec || !filepath || editor_spec[0] == '\0' || filepath[0] == '\0') {
        return -1;
    }

    char arg_bufs[16][256];
    char *argv[18];
    int argc = 0;
    const char *cur = editor_spec;
    while (argc < 16 && parser_next_token(&cur, arg_bufs[argc], sizeof(arg_bufs[argc]))) {
        argv[argc] = arg_bufs[argc];
        ++argc;
    }
    if (argc == 0) {
        return -1;
    }
    argv[argc++] = (char *)filepath;
    argv[argc] = nullptr;

    struct termios saved_t;
    bool has_t = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &saved_t) == 0;
    if (has_t) {
        struct termios cooked = saved_t;
        cooked.c_lflag |= ICANON | ECHO | ISIG;
        tcsetattr(STDIN_FILENO, TCSANOW, &cooked);
    }
    fflush(stdout);
    fflush(stderr);

    void (*old_sigint)(int) = signal(SIGINT, SIG_IGN);
    void (*old_sigtstp)(int) = signal(SIGTSTP, SIG_IGN);

    pid_t pid = fork();
    if (pid < 0) {
        signal(SIGINT, old_sigint);
        signal(SIGTSTP, old_sigtstp);
        if (has_t) {
            tcsetattr(STDIN_FILENO, TCSANOW, &saved_t);
        }
        return -1;
    }
    if (pid == 0) {
        signal(SIGINT, SIG_DFL);
        signal(SIGTSTP, SIG_DFL);
        execvp(argv[0], argv);
        _exit(127);
    }

    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {
        // retry
    }

    signal(SIGINT, old_sigint);
    signal(SIGTSTP, old_sigtstp);
    if (has_t) {
        tcsetattr(STDIN_FILENO, TCSANOW, &saved_t);
    }

    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

static bool file_has_conflict_markers(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) {
        return false;
    }
    char line[1024];
    bool found = false;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "<<<<<<< REAL (HOST)", 19) == 0 ||
            strncmp(line, ">>>>>>> SANDBOX", 15) == 0 ||
            strcmp(line, "=======\n") == 0 ||
            strcmp(line, "=======\r\n") == 0) {
            found = true;
            break;
        }
    }
    fclose(f);
    return found;
}

static bool copy_file_overwrite_sandbox(const char *src_path, const char *dst_path) {
    struct stat dst_st;
    mode_t mode = 0644;
    if (lstat(dst_path, &dst_st) == 0) {
        if (S_ISLNK(dst_st.st_mode)) {
            return false;
        }
        mode = dst_st.st_mode & 07777;
    }

    int in_fd = open(src_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (in_fd < 0) {
        return false;
    }

    char stage_path[4096 + 64];
    int sn = snprintf(stage_path, sizeof(stage_path), "%s.sb_ed_%d.tmp", dst_path, (int)getpid());
    if (sn <= 0 || (size_t)sn >= sizeof(stage_path)) {
        close(in_fd);
        return false;
    }

    int out_fd = open(stage_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
    if (out_fd < 0) {
        close(in_fd);
        return false;
    }

    char buf[8192];
    bool ok = true;
    while (ok) {
        ssize_t r = read(in_fd, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            ok = false;
            break;
        }
        if (r == 0) {
            break;
        }
        size_t written = 0;
        while (written < (size_t)r) {
            ssize_t w = write(out_fd, buf + written, (size_t)r - written);
            if (w < 0) {
                if (errno == EINTR) {
                    continue;
                }
                ok = false;
                break;
            }
            written += (size_t)w;
        }
    }

    if (ok && fchmod(out_fd, mode) != 0) {
        // Non-fatal on filesystems without chmod support
    }
    close(in_fd);
    if (close(out_fd) != 0) {
        ok = false;
    }
    if (!ok || rename(stage_path, dst_path) != 0) {
        unlink(stage_path);
        return false;
    }
    return true;
}

static bool prompt_cooked_line(const char *prompt, char *buf, size_t buf_sz) {
    struct termios saved;
    bool has_tc = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &saved) == 0;
    if (has_tc) {
        struct termios cooked = saved;
        cooked.c_lflag |= ICANON | ECHO;
        tcsetattr(STDIN_FILENO, TCSANOW, &cooked);
    }
    printf("%s", prompt);
    fflush(stdout);
    bool ok = fgets(buf, (int)buf_sz, stdin) != nullptr;
    if (has_tc) {
        tcsetattr(STDIN_FILENO, TCSANOW, &saved);
    }
    if (ok) {
        buf[strcspn(buf, "\r\n")] = '\0';
    }
    return ok;
}

/**
 * @brief Edit a staged sandbox file (or conflict-merged copy) in an external editor.
 * Writes strictly inside the sandbox staging tree — never modifies the real host file.
 */
static bool edit_pending_entry_in_editor(PendingEntry *e, const char *override_editor) {
    if (!e || !g_sandbox) {
        return false;
    }
    if (g_strict_mode) {
        printf("  ! Editing in host editor is disabled in --strict mode (untrusted content).\n");
        return false;
    }
    if (e->is_symlink || e->is_delete_conflict || e->kind == SB_PENDING_DELETE || e->src_path[0] == '\0') {
        printf("  ! Cannot open editor for deletion or symlink entry: %s\n", e->real_path);
        return false;
    }
    if (!isatty(STDIN_FILENO)) {
        printf("  ! Interactive terminal (TTY) required to launch an editor.\n");
        return false;
    }

    char editor[256] = {0};
    if (!resolve_preferred_editor(override_editor, editor, sizeof(editor))) {
        if (override_editor && override_editor[0] != '\0') {
            printf("  ! Editor '%s' not found in PATH.\n", override_editor);
        } else {
            printf("  ! No editor found ($VISUAL, $EDITOR, vim, nano, vi unavailable).\n");
        }
        return false;
    }

    if (e->kind != SB_PENDING_CONFLICT) {
        if (launch_editor_on_file(editor, e->src_path) != 0) {
            printf("  ! Editor exited with non-zero status; staged file left unchanged or partially saved.\n");
            return false;
        }
        struct stat st;
        if (stat(e->src_path, &st) == 0 && S_ISREG(st.st_mode)) {
            e->new_size = st.st_size;
            e->size_delta = e->new_size - e->old_size;
        }
        printf("  ✓ Updated staged file in sandbox: %s\n", e->real_path);
        return true;
    }

    char work_dir[4096 + 16];
    snprintf(work_dir, sizeof(work_dir), "%s/.work", g_sandbox->sandbox_root);
    sb_mkdir_p_local(work_dir);

    static int s_edit_seq = 0;
    char tmp_path[4096 + 64];
    snprintf(tmp_path, sizeof(tmp_path), "%s/.work/merge_%d_%d.tmp",
             g_sandbox->sandbox_root, (int)getpid(), ++s_edit_seq);

    if (Sandbox_write_conflict_markers_file(e->src_path, e->real_path, tmp_path) != 0) {
        printf("  ! Failed to prepare conflict merge file for editing.\n");
        return false;
    }

    bool accepted = false;
    while (true) {
        int rc = launch_editor_on_file(editor, tmp_path);
        if (rc != 0) {
            char ans[32] = {0};
            if (!prompt_cooked_line("  ! Editor exited with an error. [r] Re-open / [c] Cancel (default: c): ",
                                    ans, sizeof(ans))) {
                break;
            }
            if (ans[0] == 'r' || ans[0] == 'R') {
                continue;
            }
            break;
        }

        if (file_has_conflict_markers(tmp_path)) {
            char ans[32] = {0};
            if (!prompt_cooked_line("  ! Conflict markers (<<<<<<< / ======= / >>>>>>>) still remain.\n"
                                    "    [r] Re-open editor / [a] Accept anyway / [c] Cancel (default: r): ",
                                    ans, sizeof(ans))) {
                break;
            }
            if (ans[0] == '\0' || ans[0] == 'r' || ans[0] == 'R') {
                continue;
            }
            if (ans[0] == 'a' || ans[0] == 'A') {
                accepted = true;
                break;
            }
            break;
        }

        accepted = true;
        break;
    }

    bool updated = false;
    if (accepted) {
        if (copy_file_overwrite_sandbox(tmp_path, e->src_path)) {
            struct stat st;
            if (stat(e->src_path, &st) == 0 && S_ISREG(st.st_mode)) {
                e->new_size = st.st_size;
                e->size_delta = e->new_size - e->old_size;
            }
            printf("  ✓ Resolved conflict in sandbox staging: %s\n", e->real_path);
            updated = true;
        } else {
            printf("  ! Failed to save merged result back into sandbox staging.\n");
        }
    }

    unlink(tmp_path);
    return updated;
}

static int find_single_pending_view_index(const PendingList *pl, const int *view_idx, int view_n, const char *query) {
    if (!pl || !query || view_n <= 0) {
        return -1;
    }
    while (*query == ' ' || *query == '\t') {
        ++query;
    }
    if (*query == '\0') {
        return -1;
    }
    int a = 0;
    char tail = '\0';
    if (sscanf(query, "%d %c", &a, &tail) == 1) {
        if (a >= 1 && a <= view_n) {
            return view_idx ? view_idx[a - 1] : (a - 1);
        }
        return -1;
    }
    for (int k = 0; k < view_n; ++k) {
        int idx = view_idx ? view_idx[k] : k;
        const PendingEntry *e = PendingList_get(pl, idx);
        if (!e) {
            continue;
        }
        const char *base = strrchr(e->real_path, '/');
        base = base ? base + 1 : e->real_path;
        if (strcmp(e->real_path, query) == 0 || strcmp(base, query) == 0) {
            return idx;
        }
    }
    return -1;
}

static void print_interactive_select_help(const char *action_verb, bool allow_edit) {
    if (allow_edit) {
        printf("  \033[2mSelect (%s): 1 3 / 2-4 = pick | +N/-N = toggle | * = all | n/n! = clear | v <#> = diff | e <#> [ed] = edit\033[0m\n",
               action_verb);
    } else {
        printf("  \033[2mSelect (%s): 1 3 / 2-4 = pick | +N/-N = toggle | * = select all | n/n! = clear shown/all | v <#> = diff\033[0m\n",
               action_verb);
    }
    printf("  \033[2mFilter/Sort: fp <path> | fn <name> | fg <glob|/regex/|!pat> | fs <status> | fc = clear | s <key> [asc|desc]\033[0m\n");
    printf("  \033[2mActions    : 0 = list | d / <Enter> = proceed | q = cancel\033[0m\n");
}

/**
 * @brief Shared interactive file selector for `commit` and `rollback -i/--select`.
 * Filtering immediately selects the matching entries; `*` selects all staged files
 * without clearing active filters; compact usage instructions stay visible after refreshes.
 */
static bool interactive_select_pending(PendingList *pl, int *sel,
                                       const char *action_verb,
                                       bool select_all_empty_enter,
                                       PendingViewState *vs,
                                       int *manually_resolved) {
    int n = PendingList_count(pl);
    int *view_idx = malloc((size_t)n * sizeof(int));
    if (!view_idx) {
        return false;
    }

    bool allow_edit = manually_resolved != nullptr;
    PendingFilterSort opts;
    cli_view_state_to_opts(vs, &opts);
    int view_n = PendingList_build_view(pl, &opts, view_idx);

    print_interactive_select_help(action_verb, allow_edit);

    char hist[32][256];
    int hist_cnt = 0;
    char line[256];
    char prompt_buf[96];
    int done = 0;
    while (!done) {
        int nsel = 0;
        for (int i = 0; i < n; ++i) {
            nsel += sel[i];
        }
        if (view_n < n) {
            snprintf(prompt_buf, sizeof(prompt_buf), "  [%d/%d selected | %d shown] > ", nsel, n, view_n);
        } else {
            snprintf(prompt_buf, sizeof(prompt_buf), "  [%d/%d selected] > ", nsel, n);
        }

        if (!read_interactive_line(prompt_buf, line, sizeof(line), hist, hist_cnt)) {
            free(view_idx);
            return false;
        }
        char *p = line;
        while (*p == ' ' || *p == '\t') {
            ++p;
        }
        size_t plen = strlen(p);
        while (plen > 0 && (p[plen - 1] == ' ' || p[plen - 1] == '\t')) {
            p[--plen] = '\0';
        }

        if (*p == '\0') {
            if (nsel > 0) {
                done = 1;
                break;
            }
            if (select_all_empty_enter && view_n > 0) {
                for (int k = 0; k < view_n; ++k) {
                    sel[view_idx[k]] = 1;
                }
                print_pending_table_view(pl, view_idx, view_n, sel, vs);
                print_interactive_select_help(action_verb, allow_edit);
            } else if (view_n == 0) {
                printf("  ! No files match current filter (use 'fc' to clear filters, '*' for all, or 'q' to cancel)\n");
            } else {
                printf("  ! No files selected (enter 1-%d, a-b, '*' for all, or 'q' to cancel)\n", view_n);
            }
            continue;
        }
        if (hist_cnt == 0 || strcmp(hist[hist_cnt - 1], p) != 0) {
            if (hist_cnt >= 32) {
                memmove(hist, hist + 1, 31 * sizeof(hist[0]));
                hist_cnt = 31;
            }
            copy_str_trunc(hist[hist_cnt], sizeof(hist[0]), p);
            ++hist_cnt;
        }
        if (strcmp(p, "q") == 0 || strcmp(p, "quit") == 0) {
            free(view_idx);
            return false;
        }
        if (strcmp(p, "d") == 0 || strcmp(p, "done") == 0) {
            done = 1;
            break;
        }

        int fs_rc = cli_handle_interactive_filter_sort(p, vs);
        if (fs_rc != CLI_FS_NONE) {
            if (fs_rc > 0) {
                cli_view_state_to_opts(vs, &opts);
                view_n = PendingList_build_view(pl, &opts, view_idx);
                if (fs_rc == CLI_FS_FILTERED) {
                    /* Immediately select the filtered subset so pressing Enter commits it. */
                    memset(sel, 0, (size_t)n * sizeof(int));
                    for (int k = 0; k < view_n; ++k) {
                        sel[view_idx[k]] = 1;
                    }
                }
                print_pending_table_view(pl, view_idx, view_n, sel, vs);
                print_interactive_select_help(action_verb, allow_edit);
            }
            continue;
        }

        if (strcmp(p, "0") == 0 || strcmp(p, "l") == 0 || strcmp(p, "list") == 0) {
            print_pending_table_view(pl, view_idx, view_n, sel, vs);
            print_interactive_select_help(action_verb, allow_edit);
            continue;
        }
        if ((strncmp(p, "v ", 2) == 0) || (strncmp(p, "view ", 5) == 0) ||
            (strncmp(p, "show ", 5) == 0) || (strncmp(p, "diff ", 5) == 0)) {
            const char *q = strchr(p, ' ') + 1;
            if (!show_pending_diff_paged_view(pl, view_idx, view_n, q)) {
                printf("  ! invalid file '%s' (use v 1-%d or file name)\n", q, view_n);
            }
            continue;
        }
        if (allow_edit && (strncmp(p, "e ", 2) == 0 || strncmp(p, "edit ", 5) == 0)) {
            const char *cur = strchr(p, ' ') + 1;
            char target_tok[256] = {0};
            char editor_tok[128] = {0};
            if (!parser_next_token(&cur, target_tok, sizeof(target_tok))) {
                printf("  ! Usage: e <1-%d|file> [vim|nano]\n", view_n);
                continue;
            }
            parser_next_token(&cur, editor_tok, sizeof(editor_tok));
            int idx = find_single_pending_view_index(pl, view_idx, view_n, target_tok);
            if (idx < 0) {
                printf("  ! invalid file '%s' (use e 1-%d or exact file name)\n", target_tok, view_n);
                continue;
            }
            if (edit_pending_entry_in_editor(&pl->items[idx], editor_tok)) {
                if (pl->items[idx].kind == SB_PENDING_CONFLICT) {
                    PendingList_set_resolution(pl, idx, SB_CONFLICT_REPLACE);
                    manually_resolved[idx] = 1;
                }
                print_pending_table_view(pl, view_idx, view_n, sel, vs);
                print_interactive_select_help(action_verb, allow_edit);
            }
            continue;
        }
        if (strcmp(p, "*") == 0 || strcmp(p, "a") == 0) {
            /* Select all staged files directly without clearing the active filter. */
            for (int i = 0; i < n; ++i) {
                sel[i] = 1;
            }
            print_pending_table_view(pl, view_idx, view_n, sel, vs);
            print_interactive_select_help(action_verb, allow_edit);
            continue;
        }
        if (strcmp(p, "n!") == 0) {
            memset(sel, 0, (size_t)n * sizeof(int));
            print_pending_table_view(pl, view_idx, view_n, sel, vs);
            print_interactive_select_help(action_verb, allow_edit);
            continue;
        }
        if (strcmp(p, "n") == 0) {
            for (int k = 0; k < view_n; ++k) {
                sel[view_idx[k]] = 0;
            }
            print_pending_table_view(pl, view_idx, view_n, sel, vs);
            int hidden_sel = 0;
            for (int i = 0; i < n; ++i) {
                hidden_sel += sel[i];
            }
            if (hidden_sel > 0) {
                printf("  Note: %d file(s) remain selected outside current filter (use 'n!' to clear all or 'fc' to show all).\n", hidden_sel);
            }
            print_interactive_select_help(action_verb, allow_edit);
            continue;
        }

        if (view_n == 0) {
            printf("  ! No files match current filter (use 'fc' to clear filters or '*' to select all)\n");
            continue;
        }

        /* Direct selections ("2-4", "1 3") select exactly the specified view entries;
         * +/- prefixed tokens modify the existing selection incrementally. */
        char line_copy[256];
        snprintf(line_copy, sizeof(line_copy), "%s", p);
        bool has_direct = false;
        bool has_valid = false;
        char *sp = nullptr;
        char *tok = strtok_r(line_copy, " \t,", &sp);
        while (tok) {
            int mode = 0;
            if (parser_parse_selection_token(tok, nullptr, view_n, &mode)) {
                has_valid = true;
                if (mode == 0) {
                    has_direct = true;
                }
            }
            tok = strtok_r(nullptr, " \t,", &sp);
        }

        int *tmp_view_sel = calloc((size_t)view_n, sizeof(int));
        int *tmp_sel = malloc((size_t)n * sizeof(int));
        if (!tmp_view_sel || !tmp_sel) {
            free(tmp_view_sel);
            free(tmp_sel);
            continue;
        }
        if (has_direct) {
            memset(tmp_sel, 0, (size_t)n * sizeof(int));
        } else {
            memcpy(tmp_sel, sel, (size_t)n * sizeof(int));
            for (int k = 0; k < view_n; ++k) {
                tmp_view_sel[k] = sel[view_idx[k]];
            }
        }

        int any = 0;
        sp = nullptr;
        tok = strtok_r(p, " \t,", &sp);
        while (tok) {
            if (!parser_parse_selection_token(tok, tmp_view_sel, view_n, nullptr)) {
                printf("  ! invalid: '%s' (use 1-%d, a-b, +a-b, -a-b, fp/fn/fg/fs/fc, *, or s <key>)\n", tok, view_n);
            } else {
                any = 1;
            }
            tok = strtok_r(nullptr, " \t,", &sp);
        }
        if (any && has_valid) {
            for (int k = 0; k < view_n; ++k) {
                tmp_sel[view_idx[k]] = tmp_view_sel[k];
            }
            memcpy(sel, tmp_sel, (size_t)n * sizeof(int));
            print_pending_table_view(pl, view_idx, view_n, sel, vs);
            print_interactive_select_help(action_verb, allow_edit);
        }
        free(tmp_view_sel);
        free(tmp_sel);
    }

    free(view_idx);
    int nsel = 0;
    for (int i = 0; i < n; ++i) {
        nsel += sel[i];
    }
    return nsel > 0;
}

static void builtin_commit(const char *arg) {
    if (!g_sandbox) {
        fprintf(stderr, "commit: sandbox not active\n");
        return;
    }

    PendingViewState vs;
    char remainder[512] = {0};
    if (!cli_parse_pending_opts(arg, &vs, remainder, sizeof(remainder), true)) {
        return;
    }

    struct passwd *pw = getpwuid(getuid());
    if (!pw) {
        fprintf(stderr, "commit: cannot determine current user\n");
        return;
    }

    populate_sandbox_mirror();

    // Collect all pending changes
    PendingList *pl = Sandbox_collect_pending(g_sandbox);
    int n = PendingList_count(pl);

    if (n == 0) {
        PendingList_destroy(pl);
        printf("Nothing to commit (sandbox is clean).\n");
        return;
    }

    int *view_idx = malloc((size_t)n * sizeof(int));
    int *sel = calloc((size_t)n, sizeof(int));
    int *manually_resolved = calloc((size_t)n, sizeof(int));
    if (!view_idx || !sel || !manually_resolved) {
        free(view_idx);
        free(sel);
        free(manually_resolved);
        PendingList_destroy(pl);
        return;
    }

    PendingFilterSort opts;
    cli_view_state_to_opts(&vs, &opts);
    int view_n = PendingList_build_view(pl, &opts, view_idx);

    if (cli_view_state_is_filtered(&vs)) {
        for (int k = 0; k < view_n; ++k) {
            sel[view_idx[k]] = 1;
        }
    } else {
        for (int i = 0; i < n; ++i) {
            sel[i] = 1;
        }
    }

    if (view_n == 0 && cli_view_state_is_filtered(&vs)) {
        print_no_matching_pending("commit", &vs);
        free(view_idx);
        free(sel);
        free(manually_resolved);
        PendingList_destroy(pl);
        return;
    }

    int num_conflicts = 0;
    for (int i = 0; i < n; ++i) {
        const PendingEntry *e = PendingList_get(pl, i);
        if (e && e->kind == SB_PENDING_CONFLICT) {
            ++num_conflicts;
        }
    }

    printf("Changes staged in sandbox (%d file%s):\n", n, n == 1 ? "" : "s");
    print_pending_table_view(pl, view_idx, view_n, sel, &vs);
    free(view_idx);

    if (g_strict_mode) {
        printf("  \033[31;1m! WARNING: Strict/untrusted mode is active — review every file carefully before committing to host!\033[0m\n\n");
    }
    if (num_conflicts > 0) {
        printf("  \033[33m! Warning: %d conflict(s) detected with changes committed by another session.\033[0m\n\n", num_conflicts);
    }

    if (!g_auto_commit_enabled && n > 1) {
        if (!interactive_select_pending(pl, sel, "commit", true, &vs, manually_resolved)) {
            printf("Commit cancelled.\n");
            free(sel);
            free(manually_resolved);
            PendingList_destroy(pl);
            return;
        }
        int nsel = 0;
        for (int i = 0; i < n; ++i) {
            nsel += sel[i];
        }
        printf("About to commit %d/%d file(s).\n", nsel, n);
    }

    // Conflict resolution handling (from remaining non-filter/sort CLI args)
    int global_res = -1;
    if (remainder[0] != '\0') {
        const char *rem = remainder;
        while (isspace((unsigned char)*rem)) {
            ++rem;
        }
        if (strcmp(rem, "--top") == 0 || strcmp(rem, "-t") == 0 || strcmp(rem, "top") == 0) {
            global_res = SB_CONFLICT_TOP;
        } else if (strcmp(rem, "--end") == 0 || strcmp(rem, "-e") == 0 || strcmp(rem, "end") == 0) {
            global_res = SB_CONFLICT_END;
        } else if (strcmp(rem, "--words") == 0 || strcmp(rem, "-w") == 0 || strcmp(rem, "words") == 0) {
            global_res = SB_CONFLICT_WORDS;
        } else if (strcmp(rem, "--replace") == 0 || strcmp(rem, "-r") == 0 || strcmp(rem, "replace") == 0) {
            global_res = SB_CONFLICT_REPLACE;
        } else if (strcmp(rem, "--markers") == 0 || strcmp(rem, "-m") == 0 || strcmp(rem, "markers") == 0) {
            global_res = SB_CONFLICT_MARKERS;
        }
    }

    int selected_conflicts = 0;
    for (int i = 0; i < n; ++i) {
        if (sel[i] && !manually_resolved[i]) {
            const PendingEntry *e = PendingList_get(pl, i);
            if (e && e->kind == SB_PENDING_CONFLICT) {
                ++selected_conflicts;
            }
        }
    }

    if (global_res != -1) {
        for (int i = 0; i < n; ++i) {
            if (!manually_resolved[i]) {
                PendingList_set_resolution(pl, i, (SbConflictResolution)global_res);
            }
        }
    } else if (g_auto_commit_enabled && selected_conflicts > 0) {
        fprintf(stderr,
                "commit: %d conflict(s) detected while auto-commit is enabled.\n"
                "        Re-run with --replace/--markers/--top/--end/--words, or run 'sbx auto-commit off' to resolve interactively.\n",
                selected_conflicts);
        free(sel);
        free(manually_resolved);
        PendingList_destroy(pl);
        return;
    } else if (selected_conflicts > 0) {
        int apply_all_res = -1;
        for (int i = 0; i < n; ++i) {
            if (!sel[i] || manually_resolved[i]) {
                continue;
            }
            const PendingEntry *e = PendingList_get(pl, i);
            if (e && e->kind == SB_PENDING_CONFLICT) {
                if (apply_all_res != -1) {
                    PendingList_set_resolution(pl, i, (SbConflictResolution)apply_all_res);
                    continue;
                }

                printf("\n\033[33m  [!] Conflict in: %s\033[0m\n", e->real_path);
                char *real_s = read_preview(e->real_path, 40);
                char *sb_s = read_preview(e->src_path, 40);
                if (real_s) {
                    printf("      Real FS content : \"%s\"\n", real_s);
                }
                if (sb_s) {
                    printf("      Sandbox content : \"%s\"\n", sb_s);
                }
                free(real_s);
                free(sb_s);

                printf("  Choose conflict resolution:\n");
                printf("    [1] Write to top (prepend sandbox content)\n");
                printf("    [2] Write to end (append sandbox content)\n");
                printf("    [3] Replace distinguish words (merge differing words)\n");
                printf("    [4] Replace entire file (overwrite)\n");
                printf("    [5] Distinguish with conflict markers (<<<<<<< / >>>>>>>)\n");
                printf("    [6] Edit manually in editor ($VISUAL / $EDITOR / vim / nano)\n");
                printf("    [7] Skip this file\n");
                printf("  Selection [1-7, add '!' for all remaining] (default: 4): ");
                fflush(stdout);

                struct termios saved_c;
                int has_tc_c = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &saved_c) == 0;
                if (has_tc_c) {
                    struct termios cooked_c = saved_c;
                    cooked_c.c_lflag |= ICANON | ECHO;
                    tcsetattr(STDIN_FILENO, TCSANOW, &cooked_c);
                }

                char resp[64] = {0};
                if (!fgets(resp, sizeof(resp), stdin)) {
                    if (has_tc_c) {
                        tcsetattr(STDIN_FILENO, TCSANOW, &saved_c);
                    }
                    break;
                }
                if (has_tc_c) {
                    tcsetattr(STDIN_FILENO, TCSANOW, &saved_c);
                }

                resp[strcspn(resp, "\r\n")] = '\0';
                char *p = resp;
                while (*p == ' ' || *p == '\t') {
                    ++p;
                }

                // Manual edit option: "6", "edit", "edit vim", "edit nano", "vim", "nano", "vi"
                bool want_edit = false;
                char ed_override[128] = {0};
                if (strcmp(p, "6") == 0 || strncmp(p, "6 ", 2) == 0) {
                    want_edit = true;
                    const char *cur = p + 1;
                    parser_next_token(&cur, ed_override, sizeof(ed_override));
                } else if (strcmp(p, "edit") == 0 || strncmp(p, "edit ", 5) == 0) {
                    want_edit = true;
                    const char *cur = p + 4;
                    parser_next_token(&cur, ed_override, sizeof(ed_override));
                } else if (strcmp(p, "vim") == 0 || strcmp(p, "nano") == 0 || strcmp(p, "vi") == 0) {
                    want_edit = true;
                    copy_str_trunc(ed_override, sizeof(ed_override), p);
                }

                if (want_edit) {
                    if (edit_pending_entry_in_editor(&pl->items[i], ed_override)) {
                        PendingList_set_resolution(pl, i, SB_CONFLICT_REPLACE);
                        manually_resolved[i] = 1;
                    } else {
                        --i; // Re-prompt this file if cancelled or editor unavailable
                    }
                    continue;
                }

                int apply_all = strchr(p, '!') != nullptr || strstr(p, "all") != nullptr;
                SbConflictResolution chosen = SB_CONFLICT_REPLACE;

                if (*p == '1' || strncmp(p, "top", 3) == 0 || *p == 't') {
                    chosen = SB_CONFLICT_TOP;
                } else if (*p == '2' || strncmp(p, "end", 3) == 0 || *p == 'e') {
                    chosen = SB_CONFLICT_END;
                } else if (*p == '3' || strncmp(p, "word", 4) == 0 || *p == 'w') {
                    chosen = SB_CONFLICT_WORDS;
                } else if (*p == '4' || strncmp(p, "replace", 7) == 0 || *p == 'r') {
                    chosen = SB_CONFLICT_REPLACE;
                } else if (*p == '5' || strncmp(p, "marker", 6) == 0 || *p == 'm') {
                    chosen = SB_CONFLICT_MARKERS;
                } else if (*p == '7' || strncmp(p, "skip", 4) == 0) {
                    sel[i] = 0;
                    continue;
                } else {
                    chosen = SB_CONFLICT_REPLACE;
                }

                PendingList_set_resolution(pl, i, chosen);
                if (apply_all) {
                    apply_all_res = (int)chosen;
                }
            }
        }
    }

    free(manually_resolved);

    int final_sel = 0;
    for (int i = 0; i < n; ++i) {
        final_sel += sel[i];
    }
    if (final_sel == 0) {
        printf("No files selected to commit. Commit cancelled.\n");
        free(sel);
        PendingList_destroy(pl);
        return;
    }

    char pwd_buf[256] = {0};
    bool passwordless_user = Sandbox_user_has_no_password(pw->pw_name) != 0;

    if (!g_auto_commit_enabled) {
        /* Confirmation and authentication
         * Restore canonical mode for the y/N prompt */
        struct termios saved2;
        int has_tc2 = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &saved2) == 0;
        if (has_tc2) {
            struct termios cooked2 = saved2;
            cooked2.c_lflag |= ICANON | ECHO;
            tcsetattr(STDIN_FILENO, TCSANOW, &cooked2);
        }

        printf("Proceed? (y/N): ");
        fflush(stdout);
        char confirm[16];
        int ok = fgets(confirm, sizeof(confirm), stdin) != nullptr;
        if (has_tc2) {
            tcsetattr(STDIN_FILENO, TCSANOW, &saved2);
        }

        confirm[strcspn(confirm, "\n")] = '\0';
        if (!ok || (strcmp(confirm, "y") != 0 && strcmp(confirm, "yes") != 0)) {
            printf("Commit cancelled.\n");
            free(sel);
            PendingList_destroy(pl);
            return;
        }
    }

    // Build index array from selection
    int *indices = malloc((size_t)n * sizeof(int));
    if (!indices) {
        fprintf(stderr, "commit: out of memory\n");
        free(sel);
        PendingList_destroy(pl);
        return;
    }
    int nidx = 0;
    for (int i = 0; i < n; ++i) {
        if (sel[i]) {
            indices[nidx++] = i;
        }
    }

    int fs_result = SB_COMMIT_ERR_AUTH;
    if (g_auto_commit_enabled) {
        fs_result = Sandbox_commit_selected(g_sandbox, pw->pw_name, g_auto_commit_password, pl, indices, nidx);
    } else if (passwordless_user) {
        fs_result = Sandbox_commit_selected(g_sandbox, pw->pw_name, "", pl, indices, nidx);
    } else {
        for (;;) {
            if (read_password_prompt("Enter your password: ", pwd_buf, sizeof(pwd_buf)) != 0 ||
                pwd_buf[0] == '\0') {
                secure_zero(pwd_buf, sizeof(pwd_buf));
                fprintf(stderr, "commit: no password provided\n");
                free(indices);
                free(sel);
                PendingList_destroy(pl);
                return;
            }
            fs_result = Sandbox_commit_selected(g_sandbox, pw->pw_name, pwd_buf, pl, indices, nidx);
            secure_zero(pwd_buf, sizeof(pwd_buf));
            if (fs_result != SB_COMMIT_ERR_AUTH) {
                break;
            }
            int fails = Sandbox_get_auth_failures(g_sandbox);
            int limit = Sandbox_get_max_auth_attempts(g_sandbox);
            int rem = limit - fails;
            if (rem > 0) {
                fprintf(stderr,
                        "commit: authentication failed (%d/%d attempt%s — %d remaining before automatic rollback)\n",
                        fails, limit, fails == 1 ? "" : "s", rem);
            }
        }
    }

    secure_zero(pwd_buf, sizeof(pwd_buf));
    free(indices);
    free(sel);
    PendingList_destroy(pl);

    if (fs_result == SB_COMMIT_ERR_AUTH_ROLLBACK) {
        if (g_auto_commit_enabled) {
            secure_zero(g_auto_commit_password, sizeof(g_auto_commit_password));
            g_auto_commit_enabled = false;
        }
        if (g_in_sandbox_dir) {
            const char *home = getenv("HOME");
            if (home && chdir(home) != 0) {
                // Best-effort return to $HOME
            }
            g_in_sandbox_dir = false;
        }
        populate_sandbox_mirror();
        fprintf(stderr,
                "\033[31;1mcommit: maximum password attempts (%d) reached — "
                "all staged sandbox changes have been automatically rolled back.\033[0m\n",
                Sandbox_get_max_auth_attempts(g_sandbox));
    } else if (fs_result == SB_COMMIT_ERR_AUTH) {
        fprintf(stderr, "commit: authentication failed\n");
    } else if (fs_result == SB_COMMIT_ERR_BUSY) {
        fprintf(stderr, "commit: timed out waiting for another sandbox session to finish committing\n");
    } else if (fs_result == SB_COMMIT_ERR_CONFLICT) {
        fprintf(stderr, "commit: aborted due to concurrent host modification (no files were written)\n");
    } else if (fs_result == SB_COMMIT_ERR_IO) {
        fprintf(stderr, "commit: failed due to I/O error (all changes were rolled back atomically)\n");
    } else if (fs_result == SB_COMMIT_ERR_PERM) {
        fprintf(stderr, "commit: root privileges required for system paths (sudo elevation failed — check sudoers)\n");
    } else if (fs_result < 0) {
        fprintf(stderr, "commit: failed (code %d)\n", fs_result);
    } else if (fs_result == 0) {
        printf("Nothing was committed.\n");
    } else {
        printf("Committed %d file(s) to the real filesystem.\n", fs_result);
        populate_sandbox_mirror();
    }
}

/* Interactive selective rollback of individual pending sandbox changes. */
static void builtin_rollback_selected(const char *initial_spec, bool file_query_mode) {
    PendingViewState vs;
    char remainder[1024] = {0};
    if (!cli_parse_pending_opts(initial_spec, &vs, remainder, sizeof(remainder), false)) {
        return;
    }

    populate_sandbox_mirror();

    PendingList *pl = Sandbox_collect_pending(g_sandbox);
    int n = PendingList_count(pl);
    if (n == 0) {
        PendingList_destroy(pl);
        printf("Nothing to rollback (sandbox is clean).\n");
        return;
    }

    int *view_idx = malloc((size_t)n * sizeof(int));
    int *sel = calloc((size_t)n, sizeof(int));
    if (!view_idx || !sel) {
        free(view_idx);
        free(sel);
        PendingList_destroy(pl);
        return;
    }

    PendingFilterSort opts;
    cli_view_state_to_opts(&vs, &opts);
    int view_n = PendingList_build_view(pl, &opts, view_idx);

    if (remainder[0] != '\0') {
        int *view_sel = calloc((size_t)(view_n > 0 ? view_n : 1), sizeof(int));
        if (view_sel) {
            if (file_query_mode) {
                char cwd[4096] = {0};
                const char *virt_cwd = nullptr;
                if (getcwd(cwd, sizeof(cwd)) != nullptr) {
                    virt_cwd = (g_in_sandbox_dir && g_sandbox) ? sandbox_virtual_path(cwd) : cwd;
                }
                char spec_copy[1024];
                snprintf(spec_copy, sizeof(spec_copy), "%s", remainder);
                char *sp = nullptr;
                char *tok = strtok_r(spec_copy, " \t,", &sp);
                while (tok) {
                    if (view_n > 0 && parser_parse_selection_token(tok, view_sel, view_n, nullptr)) {
                        for (int k = 0; k < view_n; ++k) {
                            if (view_sel[k]) {
                                sel[view_idx[k]] = 1;
                            }
                        }
                    } else {
                        char full_q[8192] = {0};
                        if (tok[0] != '/' && virt_cwd) {
                            snprintf(full_q, sizeof(full_q), "%s/%s", virt_cwd, tok);
                        }
                        for (int k = 0; k < view_n; ++k) {
                            int idx = view_idx[k];
                            const PendingEntry *e = PendingList_get(pl, idx);
                            if (!e) {
                                continue;
                            }
                            const char *base = strrchr(e->real_path, '/');
                            base = base ? base + 1 : e->real_path;
                            if (strcmp(e->real_path, tok) == 0 ||
                                (full_q[0] && strcmp(e->real_path, full_q) == 0) ||
                                strcmp(base, tok) == 0 ||
                                strstr(e->real_path, tok) != nullptr) {
                                sel[idx] = 1;
                            }
                        }
                    }
                    tok = strtok_r(nullptr, " \t,", &sp);
                }
            } else if (view_n > 0) {
                char spec_copy[sizeof(remainder)];
                copy_str_trunc(spec_copy, sizeof(spec_copy), remainder);
                char *sp = nullptr;
                char *tok = strtok_r(spec_copy, " \t,", &sp);
                while (tok) {
                    parser_parse_selection_token(tok, view_sel, view_n, nullptr);
                    tok = strtok_r(nullptr, " \t,", &sp);
                }
                for (int k = 0; k < view_n; ++k) {
                    if (view_sel[k]) {
                        sel[view_idx[k]] = 1;
                    }
                }
            }
            free(view_sel);
        }
    } else if (cli_view_state_is_filtered(&vs)) {
        for (int k = 0; k < view_n; ++k) {
            sel[view_idx[k]] = 1;
        }
    } else if (n == 1) {
        sel[0] = 1;
    }

    if (view_n == 0 && cli_view_state_is_filtered(&vs)) {
        print_no_matching_pending("rollback", &vs);
        free(view_idx);
        free(sel);
        PendingList_destroy(pl);
        return;
    }

    if (file_query_mode) {
        int matched = 0;
        for (int i = 0; i < n; ++i) {
            matched += sel[i];
        }
        if (matched == 0) {
            fprintf(stderr, "rollback: no pending file matching '%s'.\n", remainder);
            free(view_idx);
            free(sel);
            PendingList_destroy(pl);
            return;
        }
    }

    printf("Changes staged in sandbox (%d file%s):\n", n, n == 1 ? "" : "s");
    print_pending_table_view(pl, view_idx, view_n, sel, &vs);
    free(view_idx);

    if (!file_query_mode) {
        if (n > 1) {
            if (!interactive_select_pending(pl, sel, "rollback", false, &vs, nullptr)) {
                printf("Rollback cancelled.\n");
                free(sel);
                PendingList_destroy(pl);
                return;
            }
        }
    }

    int nsel = 0;
    for (int i = 0; i < n; ++i) {
        nsel += sel[i];
    }
    if (nsel == 0) {
        printf("No matching files selected. Rollback cancelled.\n");
        free(sel);
        PendingList_destroy(pl);
        return;
    }

    printf("About to discard changes to %d/%d file(s).\n", nsel, n);
    struct termios saved;
    int has_tc = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &saved) == 0;
    if (has_tc) {
        struct termios cooked = saved;
        cooked.c_lflag |= ICANON | ECHO;
        tcsetattr(STDIN_FILENO, TCSANOW, &cooked);
    }
    printf("Proceed with selective rollback? (y/N): ");
    fflush(stdout);
    char confirm[16];
    bool ok = fgets(confirm, sizeof(confirm), stdin) != nullptr;
    if (has_tc) {
        tcsetattr(STDIN_FILENO, TCSANOW, &saved);
    }
    if (!ok || (confirm[strcspn(confirm, "\r\n")] = '\0',
                strcmp(confirm, "y") != 0 && strcmp(confirm, "yes") != 0)) {
        printf("Rollback cancelled.\n");
        free(sel);
        PendingList_destroy(pl);
        return;
    }

    int *indices = malloc((size_t)nsel * sizeof(int));
    if (!indices) {
        free(sel);
        PendingList_destroy(pl);
        return;
    }
    int nidx = 0;
    for (int i = 0; i < n; ++i) {
        if (sel[i]) {
            indices[nidx++] = i;
        }
    }

    int rb = Sandbox_rollback_selected(g_sandbox, pl, indices, nidx);
    free(indices);
    free(sel);
    PendingList_destroy(pl);

    if (rb > 0) {
        populate_sandbox_mirror();
        printf("Rolled back %d selected file(s).\n", rb);
    } else if (rb == 0) {
        printf("No files were rolled back.\n");
    } else {
        fprintf(stderr, "rollback: failed to roll back selected files\n");
    }
}

/**
 * @brief Built-in: rollback [-i|--select | -f <file> | savepoint | history~N] — discard sandbox changes
 */
static void builtin_rollback(const char *arg) {
    if (!g_sandbox) {
        fprintf(stderr, "rollback: sandbox not active\n");
        return;
    }

    while (arg && isspace((unsigned char)*arg)) {
        ++arg;
    }

    if (!arg || *arg == '\0') {
        // No argument: rollback all changes
        if (Sandbox_rollback_all(g_sandbox) == 0) {
            if (g_in_sandbox_dir) {
                const char *home = getenv("HOME");
                if (home && chdir(home) != 0) {
                    // Best-effort return to $HOME
                }
                g_in_sandbox_dir = false;
            }
            populate_sandbox_mirror();
            printf("Rolled back all pending sandbox changes (sandbox is clean).\n");
        } else {
            fprintf(stderr, "rollback: failed to rollback sandbox changes\n");
        }
        return;
    }

    // Selective interactive rollback: rollback -i | --select | -s | select | files [spec]
    if ((strncmp(arg, "-i", 2) == 0 && (arg[2] == '\0' || isspace((unsigned char)arg[2]))) ||
        (strncmp(arg, "-s", 2) == 0 && (arg[2] == '\0' || isspace((unsigned char)arg[2]))) ||
        (strncmp(arg, "--select", 8) == 0 && (arg[8] == '\0' || isspace((unsigned char)arg[8]))) ||
        (strncmp(arg, "select", 6) == 0 && (arg[6] == '\0' || isspace((unsigned char)arg[6]))) ||
        (strncmp(arg, "files", 5) == 0 && (arg[5] == '\0' || isspace((unsigned char)arg[5])))) {
        const char *rest = arg;
        while (*rest && !isspace((unsigned char)*rest)) {
            ++rest;
        }
        while (*rest && isspace((unsigned char)*rest)) {
            ++rest;
        }
        builtin_rollback_selected(rest, false);
        return;
    }

    // Filter/sort flags passed directly to rollback imply selective rollback
    if (strncmp(arg, "--path", 6) == 0 || (strncmp(arg, "-p", 2) == 0 && (arg[2] == '\0' || isspace((unsigned char)arg[2]))) ||
        strncmp(arg, "--name", 6) == 0 || (strncmp(arg, "-n", 2) == 0 && (arg[2] == '\0' || isspace((unsigned char)arg[2]))) ||
        strncmp(arg, "--pattern", 9) == 0 || (strncmp(arg, "-g", 2) == 0 && (arg[2] == '\0' || isspace((unsigned char)arg[2]))) ||
        strncmp(arg, "--status", 8) == 0 ||
        strncmp(arg, "--sort", 6) == 0 || (strncmp(arg, "-o", 2) == 0 && (arg[2] == '\0' || isspace((unsigned char)arg[2]))) ||
        strncmp(arg, "--desc", 6) == 0 || strncmp(arg, "--asc", 5) == 0) {
        builtin_rollback_selected(arg, false);
        return;
    }

    // Direct file-target rollback: rollback -f <file|range> | --file <...> | file <...>
    if ((strncmp(arg, "-f", 2) == 0 && isspace((unsigned char)arg[2])) ||
        (strncmp(arg, "--file", 6) == 0 && isspace((unsigned char)arg[6])) ||
        (strncmp(arg, "file", 4) == 0 && isspace((unsigned char)arg[4]))) {
        const char *rest = arg;
        while (*rest && !isspace((unsigned char)*rest)) {
            ++rest;
        }
        while (*rest && isspace((unsigned char)*rest)) {
            ++rest;
        }
        builtin_rollback_selected(rest, true);
        return;
    }

    // History rollback: history~N, ~N, HEAD~N
    int history_steps = 0;
    if (strncmp(arg, "history~", 8) == 0) {
        history_steps = parser_parse_int_safe(arg + 8, 0);
    } else if (strncmp(arg, "HEAD~", 5) == 0) {
        history_steps = parser_parse_int_safe(arg + 5, 0);
    } else if (arg[0] == '~') {
        history_steps = parser_parse_int_safe(arg + 1, 0);
    }

    if (history_steps > 0) {
        if (Sandbox_rollback_history(g_sandbox, history_steps) == 0) {
            populate_sandbox_mirror();
            printf("Rolled back sandbox changes to %d command(s) ago.\n", history_steps);
        } else {
            fprintf(stderr, "rollback: history step %d not found or out of range\n", history_steps);
        }
        return;
    }

    // Savepoint rollback: savepoint <X>, sp <X>, or simply <X>
    const char *sp_name = arg;
    if (strncmp(sp_name, "savepoint", 9) == 0 && (sp_name[9] == '\0' || isspace((unsigned char)sp_name[9]))) {
        sp_name += 9;
        while (isspace((unsigned char)*sp_name)) {
            ++sp_name;
        }
    } else if (strncmp(sp_name, "sp", 2) == 0 && isspace((unsigned char)sp_name[2])) {
        sp_name += 2;
        while (isspace((unsigned char)*sp_name)) {
            ++sp_name;
        }
    }

    if (*sp_name == '\0') {
        fprintf(stderr, "rollback: missing savepoint name or number\n");
        return;
    }

    if (Sandbox_rollback_to_savepoint(g_sandbox, sp_name) == 0) {
        populate_sandbox_mirror();
        printf("Rolled back sandbox changes to savepoint %s.\n", sp_name);
    } else {
        fprintf(stderr, "rollback: savepoint '%s' not found (use 'sbx rollback -i' to pick files)\n", sp_name);
    }
}

/**
 * @brief Built-in: sbx savepoint [name] — create a rollback marker
 */
static void builtin_savepoint(const char *arg) {
    if (!g_sandbox) {
        fprintf(stderr, "savepoint: sandbox not active\n");
        return;
    }

    while (arg && isspace((unsigned char)*arg)) {
        ++arg;
    }

    char id_buf[64] = {0};
    if (Sandbox_savepoint_create(g_sandbox, (arg && *arg) ? arg : nullptr, id_buf, sizeof(id_buf)) != 0) {
        fprintf(stderr, "savepoint: failed to create savepoint\n");
        return;
    }

    printf("Savepoint %s created. Use 'sbx rollback %s' to return to this point.\n", id_buf, id_buf);
}

/**
 * @brief Built-in: sbx snapshot [status|refresh] — inspect or refresh Snapshot Isolation roots.
 */
static void builtin_snapshot(const char *arg) {
    if (!g_sandbox) {
        fprintf(stderr, "snapshot: sandbox not active\n");
        return;
    }
    char tok[32] = {0};
    if (arg && *arg != '\0') {
        const char *cur = arg;
        parser_next_token(&cur, tok, sizeof(tok));
    }

    if (tok[0] == '\0' || strcasecmp(tok, "status") == 0) {
        const TransactionIsolation *iso = g_sandbox->tx_isolation;
        SbIsolationLevel lvl = Sandbox_get_isolation_level(g_sandbox);
        if (lvl == SB_ISOLATION_READ_COMMITTED || !iso || iso->snapshot_root_count <= 0) {
            printf("Isolation: Read Committed%s (start with '-i repeatable-read' or '-i serializable' to freeze a workspace snapshot)\n",
                   g_exclusive_session ? " [exclusive single-session]" : "");
            return;
        }
        char time_buf[64] = "unknown";
        if (iso->snapshot_epoch_sec > 0) {
            time_t t = (time_t)iso->snapshot_epoch_sec;
            struct tm tm_val;
            if (localtime_r(&t, &tm_val) != nullptr) {
                strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", &tm_val);
            }
        }
        printf("Isolation : %s\n",
               lvl == SB_ISOLATION_SERIALIZABLE
                   ? "Serializable (Repeatable Read + exclusive single-session)"
                   : "Repeatable Read");
        printf("Budget    : %zu MiB%s (%s)\n",
               g_snapshot_max_bytes / (1024U * 1024U),
               g_snapshot_max_bytes == 0 ? " / unlimited" : "",
               iso->snapshot_used_reflink ? "instant copy-on-write" : "copied");
        printf("Captured  : %s\n", time_buf);
        printf("Folders (%d):\n", iso->snapshot_root_count);
        for (int i = 0; i < iso->snapshot_root_count; ++i) {
            printf("  - %s\n", iso->snapshot_roots[i]);
        }
        return;
    }

    if (strcasecmp(tok, "refresh") == 0) {
        const TransactionIsolation *iso = g_sandbox->tx_isolation;
        if (Sandbox_get_isolation_level(g_sandbox) == SB_ISOLATION_READ_COMMITTED ||
            !iso || iso->snapshot_root_count <= 0) {
            fprintf(stderr, "snapshot: session is in Read Committed mode (start with '-i repeatable-read' to use snapshots)\n");
            return;
        }
        PendingList *pl = Sandbox_collect_pending(g_sandbox);
        int pending = PendingList_count(pl);
        PendingList_destroy(pl);
        if (pending > 0) {
            fprintf(stderr,
                    "snapshot: refusing to refresh while %d staged change(s) exist.\n"
                    "          Run 'sbx commit' or 'sbx rollback' first, then 'sbx snapshot refresh'.\n",
                    pending);
            return;
        }
        if (Sandbox_refresh_snapshots(g_sandbox, g_snapshot_max_bytes) != 0) {
            fprintf(stderr, "snapshot: failed to refresh snapshots (check permissions or --snapshot-budget)\n");
            return;
        }
        printf("snapshot: refreshed %d snapshot folder(s) from current host state.\n",
               g_sandbox->tx_isolation->snapshot_root_count);
        return;
    }

    fprintf(stderr, "snapshot: unknown subcommand '%s' (use 'sbx snapshot status' or 'sbx snapshot refresh')\n", tok);
}

/**
 * @brief Built-in: sbx auto-commit [on|off|status] — toggle prompt-free `sbx commit` mode.
 */
static void builtin_auto_commit(const char *arg) {
    char tok[32] = {0};
    if (arg && *arg != '\0') {
        const char *cur = arg;
        parser_next_token(&cur, tok, sizeof(tok));
    }

    if (tok[0] == '\0' || strcasecmp(tok, "status") == 0) {
        if (g_auto_commit_enabled) {
            printf("auto-commit: enabled ('sbx commit' applies without prompts; run 'sbx auto-commit off' to disable)\n");
        } else {
            printf("auto-commit: disabled (run 'sbx auto-commit on' to enable prompt-free 'sbx commit')\n");
        }
        return;
    }

    if (strcasecmp(tok, "off") == 0 || strcasecmp(tok, "disable") == 0 || strcmp(tok, "0") == 0) {
        secure_zero(g_auto_commit_password, sizeof(g_auto_commit_password));
        g_auto_commit_enabled = false;
        printf("auto-commit: disabled (cached credentials wiped).\n");
        return;
    }

    if (strcasecmp(tok, "on") == 0 || strcasecmp(tok, "enable") == 0 || strcmp(tok, "1") == 0) {
        if (g_strict_mode) {
            fprintf(stderr, "auto-commit: cannot be enabled in --strict mode\n");
            return;
        }
        if (g_auto_commit_enabled) {
            printf("auto-commit: already enabled.\n");
            return;
        }
        struct passwd *pw = getpwuid(getuid());
        if (!pw) {
            fprintf(stderr, "auto-commit: cannot determine current user\n");
            return;
        }
        char pwd_buf[256] = {0};
        bool passwordless_user = Sandbox_user_has_no_password(pw->pw_name) != 0;
        if (!passwordless_user) {
            if (read_password_prompt("Enter your password to enable auto-commit: ", pwd_buf, sizeof(pwd_buf)) != 0) {
                secure_zero(pwd_buf, sizeof(pwd_buf));
                fprintf(stderr, "auto-commit: cancelled\n");
                return;
            }
        }
        if ((pwd_buf[0] == '\0' && !passwordless_user) || !Sandbox_verify_password(pw->pw_name, pwd_buf)) {
            secure_zero(pwd_buf, sizeof(pwd_buf));
            fprintf(stderr, "auto-commit: authentication failed\n");
            return;
        }
        memcpy(g_auto_commit_password, pwd_buf, sizeof(g_auto_commit_password));
        secure_zero(pwd_buf, sizeof(pwd_buf));
        g_auto_commit_enabled = true;
        printf("auto-commit: enabled ('sbx commit' will apply without prompts; run 'sbx auto-commit off' to disable).\n");
        return;
    }

    fprintf(stderr, "Usage: sbx auto-commit [on | off | status]\n");
}

/**
 * @brief Open a shell output redirection target (`>` or `>>`), performing a safe
 * OverlayFS copy-up on Tier-2 (LD_PRELOAD) hosts where open() executes in the
 * shell process before execvp() loads the preload library.
 */
static int open_redir_write(const char *path, int flags, mode_t mode) {
    int fd = open(path, flags, mode);
    if (fd >= 0 || errno != EACCES || g_strict_mode) {
        return fd;
    }
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        errno = EACCES;
        return -1;
    }
    int rfd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (rfd < 0) {
        errno = EACCES;
        return -1;
    }
    char tmp[4224];
    int tn = snprintf(tmp, sizeof(tmp), "%s.sb_redir_%d", path, (int)getpid());
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) {
        close(rfd);
        errno = EACCES;
        return -1;
    }
    int wfd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                   (st.st_mode & 0777) | 0600);
    if (wfd < 0) {
        close(rfd);
        errno = EACCES;
        return -1;
    }
    char buf[8192];
    ssize_t nr;
    bool ok = true;
    while ((nr = read(rfd, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < nr) {
            ssize_t nw = write(wfd, buf + off, (size_t)(nr - off));
            if (nw <= 0) {
                if (nw < 0 && errno == EINTR) {
                    continue;
                }
                ok = false;
                break;
            }
            off += nw;
        }
        if (!ok) {
            break;
        }
    }
    if (nr < 0) {
        ok = false;
    }
    close(rfd);
    close(wfd);
    if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);
        errno = EACCES;
        return -1;
    }
    return open(path, flags, mode);
}

/**
 * @brief Execute pipeline of commands connected by pipes
 */
static void exec_command_with_env(char *const *args) {
    if (!args || !args[0]) {
        _exit(EXIT_SUCCESS);
    }
    int idx = 0;
    while (args[idx] != nullptr) {
        const char *eq = strchr(args[idx], '=');
        if (!eq || eq == args[idx] || (!isalpha((unsigned char)args[idx][0]) && args[idx][0] != '_')) {
            break;
        }
        bool valid_key = true;
        for (const char *p = args[idx] + 1; p < eq; ++p) {
            if (!isalnum((unsigned char)*p) && *p != '_') {
                valid_key = false;
                break;
            }
        }
        if (!valid_key) {
            break;
        }
        size_t klen = (size_t)(eq - args[idx]);
        char key[256];
        if (klen < sizeof(key)) {
            memcpy(key, args[idx], klen);
            key[klen] = '\0';
            setenv(key, eq + 1, 1);
        }
        ++idx;
    }
    if (!args[idx]) {
        _exit(EXIT_SUCCESS);
    }
    execvp(args[idx], args + idx);
    perror("execvp");
    _exit(EXIT_FAILURE);
}

static bool pipeline_requests_sudo(const Command *first) {
    for (const Command *c = first; c && c->argc > 0; c = c->next) {
        int idx = 0;
        while (idx < c->argc && c->args[idx] != nullptr) {
            const char *tok = c->args[idx];
            const char *eq = strchr(tok, '=');
            if (!eq || eq == tok || (!isalpha((unsigned char)tok[0]) && tok[0] != '_')) {
                break;
            }
            bool valid_key = true;
            for (const char *p = tok + 1; p < eq; ++p) {
                if (!isalnum((unsigned char)*p) && *p != '_') {
                    valid_key = false;
                    break;
                }
            }
            if (!valid_key) {
                break;
            }
            ++idx;
        }
        if (idx < c->argc && c->args[idx] != nullptr) {
            const char *cmd = c->args[idx];
            if (strcmp(cmd, "sudo") == 0 ||
                strcmp(cmd, "/usr/bin/sudo") == 0 ||
                strcmp(cmd, "/bin/sudo") == 0) {
                return true;
            }
        }
        if (!c->pipe_to_next) {
            break;
        }
    }
    return false;
}

static void execute_pipeline(Command *first) {
    // Count commands in the pipeline
    int n = 0;
    for (Command *c = first; c && c->argc > 0; c = c->next) {
        ++n;
    }
    if (n == 0) {
        return;
    }

    /* Save shell terminal settings & PGID so foreground commands receive ^C/^Z
     * cleanly and terminal state is restored even if a command is cancelled. */
    struct termios saved_term;
    bool saved_tty = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &saved_term) == 0;
    pid_t shell_pgid = getpgrp();

    /* Fork a single container supervisor process that enters the container
     * namespaces (user, mount/OverlayFS, UTS) ONCE for the entire pipeline.
     * This ensures all stages of a pipeline (e.g. `curl ... | bash`) share
     * the exact same mount namespace and OverlayFS superblocks without
     * racing on upperdir/workdir initialization. */
    pid_t container_pid = fork();
    if (container_pid < 0) {
        perror("fork");
        return;
    }

    if (container_pid > 0) {
        /* Place the sandboxed pipeline in its own foreground process group so
         * Ctrl+C (SIGINT) and Ctrl+Z (SIGTSTP) target the running command(s)
         * without stopping or killing the parent sandboxshell. */
        if (setpgid(container_pid, container_pid) != 0 && errno != EACCES && errno != ESRCH) {
            /* Non-fatal: best-effort PGID assignment */
        }
        bool gave_tty = false;
        if (isatty(STDIN_FILENO) && tcsetpgrp(STDIN_FILENO, container_pid) == 0) {
            gave_tty = true;
        }
        g_fg_pgid = container_pid;

        int wstatus = 0;
        int forwarded_term = 0;
        while (true) {
            pid_t wr = waitpid(container_pid, &wstatus, WUNTRACED);
            if (wr < 0) {
                if (errno == EINTR) {
                    if (g_terminate_sig != 0 && !forwarded_term) {
                        kill(-container_pid, SIGTERM);
                        forwarded_term = 1;
                    }
                    continue;
                }
                break;
            }
            if (WIFSTOPPED(wstatus)) {
                /* Ctrl+Z: cleanly terminate the stopped sandbox process group so
                 * OverlayFS mounts and .work/<pid> are released immediately. */
                kill(-container_pid, SIGCONT);
                kill(-container_pid, SIGTERM);
                struct timespec ts = {.tv_sec = 0, .tv_nsec = 100L * 1000L * 1000L};
                nanosleep(&ts, nullptr);
                if (waitpid(container_pid, &wstatus, WNOHANG) == 0) {
                    kill(-container_pid, SIGKILL);
                    while (waitpid(container_pid, &wstatus, 0) < 0 && errno == EINTR) {
                        // retry
                    }
                }
                write_stdout_best_effort("\n^Z (cancelled)\n", 16);
                break;
            }
            break;
        }

        g_fg_pgid = 0;
        if (gave_tty) {
            tcsetpgrp(STDIN_FILENO, shell_pgid);
        }
        if (saved_tty) {
            tcsetattr(STDIN_FILENO, TCSADRAIN, &saved_term);
        }
        return;
    }

    /* Inside container supervisor child: create our own process group, restore
     * default signal dispositions (^C / ^Z / SIGTERM / SIGQUIT), wipe sensitive
     * parent credentials, and enter namespaces once. */
    setpgid(0, 0);
    signal(SIGINT, SIG_DFL);
    signal(SIGTSTP, SIG_DFL);
    signal(SIGTTIN, SIG_DFL);
    signal(SIGTTOU, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
    signal(SIGHUP, SIG_DFL);
    signal(SIGQUIT, SIG_DFL);
    secure_zero(g_auto_commit_password, sizeof(g_auto_commit_password));
    if (g_container) {
        if (g_strict_mode && pipeline_requests_sudo(first)) {
            Container_set_strict_sudo(g_container, 1);
        }
        Container_enter(g_container);
    } else if (g_sandbox) {
        char cwd[4096];
        if (getcwd(cwd, sizeof(cwd)) != nullptr) {
            const char *virt = sandbox_virtual_path(cwd);
            char mirror_cwd[8192];
            int mn = snprintf(mirror_cwd, sizeof(mirror_cwd), "%s%s", Sandbox_get_root(g_sandbox), virt);
            if (mn < 0 || (size_t)mn >= sizeof(mirror_cwd) || chdir(mirror_cwd) != 0) {
                perror("sandbox: chdir mirror");
                _exit(EXIT_FAILURE);
            }
        } else {
            perror("sandbox: getcwd");
            _exit(EXIT_FAILURE);
        }
    }

    // Fast path for a single command (n == 1): exec directly without a second fork
    if (n == 1) {
        if (first->redir_in) {
            int fd = open(first->redir_in, O_RDONLY);
            if (fd == -1) {
                perror(first->redir_in);
                _exit(EXIT_FAILURE);
            }
            dup2(fd, STDIN_FILENO);
            close(fd);
        }
        if (first->redir_append) {
            int fd = open_redir_write(first->redir_append, O_WRONLY | O_CREAT | O_APPEND, 0666);
            if (fd == -1) {
                perror(first->redir_append);
                _exit(EXIT_FAILURE);
            }
            dup2(fd, STDOUT_FILENO);
            close(fd);
        } else if (first->redir_out) {
            int fd = open_redir_write(first->redir_out, O_WRONLY | O_CREAT | O_TRUNC, 0666);
            if (fd == -1) {
                perror(first->redir_out);
                _exit(EXIT_FAILURE);
            }
            dup2(fd, STDOUT_FILENO);
            close(fd);
        }

        exec_command_with_env((char *const *)first->args);
    }

    /* Multi-stage pipeline (n > 1): allocate pipes and fork each stage
     * inside the already-entered container namespace. */
    int (*pipes)[2] = malloc(sizeof(int[2]) * (size_t)(n - 1));
    if (!pipes) {
        perror("malloc");
        _exit(EXIT_FAILURE);
    }
    for (int i = 0; i < n - 1; ++i) {
        if (pipe(pipes[i]) != 0) {
            perror("pipe");
            for (int j = 0; j < i; ++j) {
                close(pipes[j][0]);
                close(pipes[j][1]);
            }
            free(pipes);
            _exit(EXIT_FAILURE);
        }
    }

    pid_t *pids = malloc(sizeof(pid_t) * (size_t)n);
    if (!pids) {
        perror("malloc");
        for (int i = 0; i < n - 1; ++i) {
            close(pipes[i][0]);
            close(pipes[i][1]);
        }
        free(pipes);
        _exit(EXIT_FAILURE);
    }

    Command *cmd = first;
    for (int idx = 0; idx < n && cmd && cmd->argc > 0; ++idx, cmd = cmd->next) {
        pids[idx] = fork();
        if (pids[idx] < 0) {
            perror("fork");
            pids[idx] = -1;
            continue;
        }

        if (pids[idx] == 0) {
            // Connect pipe: stdin from previous pipe's read end
            if (idx > 0) {
                dup2(pipes[idx - 1][0], STDIN_FILENO);
            }

            // Connect pipe: stdout to next pipe's write end
            if (idx < n - 1) {
                dup2(pipes[idx][1], STDOUT_FILENO);
            }

            // Close all pipe ends in the child
            for (int j = 0; j < n - 1; ++j) {
                close(pipes[j][0]);
                close(pipes[j][1]);
            }

            // Set up explicit I/O redirections
            if (cmd->redir_in) {
                int fd = open(cmd->redir_in, O_RDONLY);
                if (fd == -1) {
                    perror(cmd->redir_in);
                    _exit(EXIT_FAILURE);
                }
                dup2(fd, STDIN_FILENO);
                close(fd);
            }
            if (cmd->redir_append) {
                int fd = open_redir_write(cmd->redir_append, O_WRONLY | O_CREAT | O_APPEND, 0666);
                if (fd == -1) {
                    perror(cmd->redir_append);
                    _exit(EXIT_FAILURE);
                }
                dup2(fd, STDOUT_FILENO);
                close(fd);
            } else if (cmd->redir_out) {
                int fd = open_redir_write(cmd->redir_out, O_WRONLY | O_CREAT | O_TRUNC, 0666);
                if (fd == -1) {
                    perror(cmd->redir_out);
                    _exit(EXIT_FAILURE);
                }
                dup2(fd, STDOUT_FILENO);
                close(fd);
            }

            exec_command_with_env((char *const *)cmd->args);
        }
    }

    // Supervisor: close all pipe ends so children can detect EOF
    for (int i = 0; i < n - 1; ++i) {
        close(pipes[i][0]);
        close(pipes[i][1]);
    }
    free(pipes);

    // Wait for all pipeline stages
    for (int i = 0; i < n; ++i) {
        if (pids[i] > 0) {
            while (waitpid(pids[i], nullptr, 0) < 0 && errno == EINTR) {
                // retry
            }
        }
    }
    free(pids);
    _exit(0);
}

/**
 * @brief Initialize Wayland, X11, and audio environment variables for GUI applications.
 *
 * Sudo and PAM login sessions often strip WAYLAND_DISPLAY and DISPLAY via env_reset.
 * Furthermore, under WSLg, XDG_RUNTIME_DIR defaults to /run/user/0 when running as root,
 * which blocks non-root users from connecting to the Wayland compositor socket.
 * Detecting active display sockets and configuring permissive runtime directories
 * ensures GUI applications launch seamlessly.
 */
static void init_gui_env() {
    uid_t uid = getuid();

    /* Wayland Display & Runtime Directory */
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
        // Generic Linux Wayland detection
        if (!getenv("WAYLAND_DISPLAY")) {
            char path[128];
            snprintf(path, sizeof(path), "/run/user/%u/wayland-0", (unsigned)uid);
            if (access(path, F_OK) == 0 || access("/run/user/0/wayland-0", F_OK) == 0) {
                setenv("WAYLAND_DISPLAY", "wayland-0", 1);
            }
        }
        if (!getenv("XDG_RUNTIME_DIR")) {
            char path[128];
            snprintf(path, sizeof(path), "/run/user/%u", (unsigned)uid);
            if (access(path, F_OK) == 0) {
                setenv("XDG_RUNTIME_DIR", path, 1);
            }
        }
    }

    // X11 Display
    if (!getenv("DISPLAY")) {
        if (access("/tmp/.X11-unix/X0", F_OK) == 0 || access("/mnt/wslg/.X11-unix/X0", F_OK) == 0) {
            setenv("DISPLAY", ":0", 1);
        }
    }

    // PulseAudio / Audio server
    if (!getenv("PULSE_SERVER") && access("/mnt/wslg/PulseServer", F_OK) == 0) {
        setenv("PULSE_SERVER", "unix:/mnt/wslg/PulseServer", 1);
    }
}

static bool is_safe_apparmor_path(const char *path) {
    if (!path || path[0] != '/') {
        return false;
    }
    for (const char *p = path; *p != '\0'; ++p) {
        unsigned char ch = (unsigned char)*p;
        if (ch < 0x20 || ch == 0x7f || ch == '"' || ch == '\'' || ch == '{' || ch == '}' || ch == '\\') {
            return false;
        }
    }
    return true;
}

static bool is_unpriv_ping_disabled() {
    FILE *f = fopen("/proc/sys/net/ipv4/ping_group_range", "re");
    if (!f) {
        return false;
    }
    long lo = 0;
    long hi = 0;
    int n = fscanf(f, "%ld %ld", &lo, &hi);
    fclose(f);
    return n == 2 && lo > hi;
}

static void enable_unpriv_ping_with_sudo() {
    if (!is_unpriv_ping_disabled()) {
        return;
    }
    static constexpr char SYSCTL_LINE[] = "net.ipv4.ping_group_range = 0 2147483647\n";
    int pfd[2];
    if (pipe(pfd) == 0) {
        pid_t pid = fork();
        if (pid == 0) {
            close(pfd[1]);
            if (dup2(pfd[0], STDIN_FILENO) < 0) {
                _exit(126);
            }
            close(pfd[0]);
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                dup2(devnull, STDOUT_FILENO);
                close(devnull);
            }
            char *tee_argv[] = {"sudo", "-n", "tee", "/etc/sysctl.d/99-sandboxshell-ping.conf", nullptr};
            execvp("sudo", tee_argv);
            _exit(127);
        }
        close(pfd[0]);
        if (pid > 0) {
            size_t len = sizeof(SYSCTL_LINE) - 1;
            size_t off = 0;
            while (off < len) {
                ssize_t w = write(pfd[1], SYSCTL_LINE + off, len - off);
                if (w < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    break;
                }
                off += (size_t)w;
            }
            close(pfd[1]);
            int st = 0;
            while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {
            }
        } else {
            close(pfd[1]);
        }
    }

    pid_t pid2 = fork();
    if (pid2 == 0) {
        char *sys_argv[] = {"sudo", "-n", "sysctl", "-q", "-w", "net.ipv4.ping_group_range=0 2147483647", nullptr};
        execvp("sudo", sys_argv);
        _exit(127);
    }
    if (pid2 > 0) {
        int st2 = 0;
        while (waitpid(pid2, &st2, 0) < 0 && errno == EINTR) {
        }
    }
}

static bool install_ubuntu_apparmor_profile(const char *self_exe) {
    if (!is_safe_apparmor_path(self_exe)) {
        fprintf(stderr, "sandboxshell: binary path contains characters unsafe for AppArmor profile: %s\n", self_exe);
        return false;
    }

    char profile[5120];
    int plen = snprintf(profile, sizeof(profile),
                        "abi <abi/4.0>,\n"
                        "include <tunables/global>\n\n"
                        "profile sandboxshell \"%s\" flags=(unconfined) {\n"
                        "  userns,\n"
                        "}\n",
                        self_exe);
    if (plen <= 0 || (size_t)plen >= sizeof(profile)) {
        return false;
    }

    /* Validate sudo credentials on the real TTY before piping profile bytes */
    pid_t pid_auth = fork();
    if (pid_auth < 0) {
        perror("fork");
        return false;
    }
    if (pid_auth == 0) {
        char *auth_argv[] = {"sudo", "-v", nullptr};
        execvp("sudo", auth_argv);
        _exit(127);
    }
    int auth_status = 0;
    while (waitpid(pid_auth, &auth_status, 0) < 0 && errno == EINTR) {
    }
    if (!WIFEXITED(auth_status) || WEXITSTATUS(auth_status) != 0) {
        return false;
    }

    int pfd[2];
    if (pipe(pfd) != 0) {
        perror("pipe");
        return false;
    }

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        close(pfd[0]);
        close(pfd[1]);
        return false;
    }
    if (pid == 0) {
        close(pfd[1]);
        if (dup2(pfd[0], STDIN_FILENO) < 0) {
            _exit(126);
        }
        close(pfd[0]);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            close(devnull);
        }
        char *tee_argv[] = {"sudo", "-n", "tee", "/etc/apparmor.d/sandboxshell", nullptr};
        execvp("sudo", tee_argv);
        _exit(127);
    }

    close(pfd[0]);
    size_t off = 0;
    while (off < (size_t)plen) {
        ssize_t w = write(pfd[1], profile + off, (size_t)plen - off);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        off += (size_t)w;
    }
    close(pfd[1]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (off != (size_t)plen || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return false;
    }

    pid_t pid2 = fork();
    if (pid2 < 0) {
        perror("fork");
        return false;
    }
    if (pid2 == 0) {
        char *aa_argv[] = {"sudo", "-n", "apparmor_parser", "-r", "/etc/apparmor.d/sandboxshell", nullptr};
        execvp("sudo", aa_argv);
        _exit(127);
    }
    int status2 = 0;
    while (waitpid(pid2, &status2, 0) < 0 && errno == EINTR) {
    }
    if (!WIFEXITED(status2) || WEXITSTATUS(status2) != 0) {
        return false;
    }
    enable_unpriv_ping_with_sudo();
    return true;
}

int main(int argc, char **argv) {
    setlocale(LC_ALL, "");

    if (argc == 4 && strcmp(argv[1], "--internal-commit-helper") == 0) {
        return Sandbox_run_commit_helper(argv[2], argv[3]);
    }

    CliArgs args = cli_args_parse(argc, argv);
    if (args.has_error) {
        return EXIT_FAILURE;
    }
    if (args.show_help) {
        cli_args_print_usage(argv[0]);
        return 0;
    }
    if (args.show_version) {
        cli_args_print_version();
        return 0;
    }

    if (args.strict_mode) {
        if (geteuid() == 0) {
            fprintf(stderr,
                    "sandboxshell: refusing to run --strict as root (UID 0).\n"
                    "Run as a regular unprivileged user instead (without sudo).\n");
            return EXIT_FAILURE;
        }
        if (args.auto_commit) {
            fprintf(stderr, "sandboxshell: --strict cannot be combined with --auto-commit\n");
            return EXIT_FAILURE;
        }
        if (args.allowed_write_count > 0) {
            fprintf(stderr, "sandboxshell: --strict cannot be combined with --allow-write\n");
            return EXIT_FAILURE;
        }
        g_strict_mode = true;
    } else {
        init_gui_env();
    }

    // Apply --workspace if given
    if (args.workspace_path) {
        if (chdir(args.workspace_path) != 0) {
            fprintf(stderr, "sandboxshell: --workspace %s: %s\n", args.workspace_path, strerror(errno));
            return EXIT_FAILURE;
        }
    }

    // Sandbox
    g_sandbox = Sandbox_create();
    if (!g_sandbox) {
        fprintf(stderr, "sandboxshell: failed to create sandbox\n");
        return EXIT_FAILURE;
    }
    Sandbox_set_max_auth_attempts(g_sandbox, args.max_auth_attempts);

    // Enforce single-sandbox concurrency when --exclusive (-ex) or -i serializable is active
    g_exclusive_session = args.exclusive_session != 0;
    pid_t lock_holder_pid = 0;
    g_session_lock_fd = Sandbox_acquire_session_lock(g_sandbox, g_exclusive_session, &lock_holder_pid);
    if (g_session_lock_fd < 0 && errno == EBUSY) {
        if (g_exclusive_session) {
            if (lock_holder_pid > 0) {
                fprintf(stderr,
                        "sandboxshell: cannot start exclusive/serializable session — another sandbox (PID %d) is already active.\n",
                        (int)lock_holder_pid);
            } else {
                fprintf(stderr,
                        "sandboxshell: cannot start exclusive/serializable session — another sandbox session is already active.\n");
            }
        } else {
            if (lock_holder_pid > 0) {
                fprintf(stderr,
                        "sandboxshell: another sandbox session (PID %d) is running in exclusive (--exclusive / serializable) mode.\n",
                        (int)lock_holder_pid);
            } else {
                fprintf(stderr,
                        "sandboxshell: another sandbox session is running in exclusive (--exclusive / serializable) mode.\n");
            }
        }
        Sandbox_destroy(g_sandbox);
        return EXIT_FAILURE;
    }

    g_snapshot_max_bytes = (size_t)args.snapshot_max_mb * 1024U * 1024U;
    if (args.isolation == SB_ISOLATION_REPEATABLE_READ || args.isolation == SB_ISOLATION_SERIALIZABLE) {
        char start_cwd[4096] = {0};
        if (getcwd(start_cwd, sizeof(start_cwd)) == nullptr) {
            fprintf(stderr, "sandboxshell: warning — failed to determine workspace directory; falling back to Read Committed mode.\n");
        } else {
            bool fell_back = false;
            SandboxError snap_err = Sandbox_create_snapshot(g_sandbox, start_cwd, g_snapshot_max_bytes);
            if (snap_err == SANDBOX_ERROR_SNAPSHOT_LIMIT) {
                fprintf(stderr,
                        "\033[33msandboxshell: warning — snapshot of '%s' exceeded --snapshot-budget (%d MiB); "
                        "falling back to Read Committed mode.\033[0m\n"
                        "  (Use '--snapshot-budget <MiB>' or '-sb 0' to raise/disable the limit.)\n",
                        start_cwd, args.snapshot_max_mb);
                Sandbox_clear_snapshots(g_sandbox);
                fell_back = true;
            } else if (snap_err != SANDBOX_SUCCESS) {
                fprintf(stderr,
                        "\033[33msandboxshell: warning — snapshot failed for '%s' (%s); "
                        "falling back to Read Committed mode.\033[0m\n",
                        start_cwd, Sandbox_strerror(snap_err));
                Sandbox_clear_snapshots(g_sandbox);
                fell_back = true;
            }

            for (int i = 0; !fell_back && i < args.snapshot_path_count; ++i) {
                snap_err = Sandbox_create_snapshot(g_sandbox, args.snapshot_paths[i], g_snapshot_max_bytes);
                if (snap_err == SANDBOX_ERROR_SNAPSHOT_LIMIT) {
                    fprintf(stderr,
                            "\033[33msandboxshell: warning — --snapshot-path '%s' exceeded --snapshot-budget (%d MiB); "
                            "falling back to Read Committed mode.\033[0m\n"
                            "  (Use '--snapshot-budget <MiB>' or '-sb 0' to raise/disable the limit.)\n",
                            args.snapshot_paths[i], args.snapshot_max_mb);
                    Sandbox_clear_snapshots(g_sandbox);
                    fell_back = true;
                } else if (snap_err != SANDBOX_SUCCESS) {
                    fprintf(stderr,
                            "\033[33msandboxshell: warning — --snapshot-path '%s' failed (%s); "
                            "falling back to Read Committed mode.\033[0m\n",
                            args.snapshot_paths[i], Sandbox_strerror(snap_err));
                    Sandbox_clear_snapshots(g_sandbox);
                    fell_back = true;
                }
            }
            if (!fell_back && args.isolation == SB_ISOLATION_SERIALIZABLE) {
                Sandbox_set_isolation_level(g_sandbox, SB_ISOLATION_SERIALIZABLE);
            }
        }
    }

    for (int i = 0; i < args.allowed_write_count; ++i) {
        SandboxError serr = Sandbox_allow_write(g_sandbox, args.allowed_write_paths[i]);
        if (serr != SANDBOX_SUCCESS) {
            fprintf(stderr, "sandboxshell: --allow-write %s: %s\n", args.allowed_write_paths[i], Sandbox_strerror(serr));
        }
    }

    /* Create sandbox mirror for the starting CWD and populate it with
     * the real directory contents (shallow copy-on-cd). */
    populate_sandbox_mirror();

    /* Container namespace isolation
     * Probes which Linux namespaces the kernel permits and prepares a
     * Container struct.  Container_enter() is called inside each child
     * fork() to apply the isolation.  Never returns nullptr. */
    g_container = Container_create(Sandbox_get_root(g_sandbox));
    if (g_container && !g_container->can_newns) {
        char self_exe[4096] = "/path/to/sandboxshell";
        if (!sb_resolve_self_exe(self_exe, sizeof(self_exe))) {
            snprintf(self_exe, sizeof(self_exe), "/path/to/sandboxshell");
        }
        if (g_container->apparmor_userns_restricted) {
            fprintf(stderr,
                    "sandboxshell: ERROR — Ubuntu AppArmor (kernel.apparmor_restrict_unprivileged_userns=1) "
                    "is blocking unprivileged user/mount namespaces.\n"
                    "  Refusing to start un-isolated (running commands without OverlayFS would modify your real host!).\n");
            if (!g_strict_mode && isatty(STDIN_FILENO)) {
                printf("Install AppArmor profile%s for '%s' now via sudo and restart? (y/N): ",
                       is_unpriv_ping_disabled() ? " & enable unprivileged ICMP ping" : "",
                       self_exe);
                fflush(stdout);
                char ans[16] = {0};
                if (fgets(ans, sizeof(ans), stdin) != nullptr && (ans[0] == 'y' || ans[0] == 'Y')) {
                    if (install_ubuntu_apparmor_profile(self_exe)) {
                        printf("AppArmor profile installed at /etc/apparmor.d/sandboxshell. Restarting sandboxshell...\n");
                        fflush(stdout);
                        Container_destroy(g_container);
                        Sandbox_destroy(g_sandbox);
                        Sandbox_release_session_lock(g_session_lock_fd);
                        g_session_lock_fd = -1;
                        execv(self_exe, argv);
                        perror("execv");
                        return EXIT_FAILURE;
                    }
                    fprintf(stderr, "sandboxshell: failed to install AppArmor profile automatically.\n");
                }
            }
            fprintf(stderr,
                    "  To enable full sandbox isolation manually:\n"
                    "    printf 'abi <abi/4.0>,\\ninclude <tunables/global>\\n\\n"
                    "profile sandboxshell \"%s\" flags=(unconfined) {\\n  userns,\\n}\\n' "
                    "| sudo tee /etc/apparmor.d/sandboxshell >/dev/null\n"
                    "    sudo apparmor_parser -r /etc/apparmor.d/sandboxshell\n"
                    "  (Or temporarily: sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0)\n",
                    self_exe);
        } else {
            fprintf(stderr,
                    "sandboxshell: ERROR — Linux mount namespaces are unavailable; "
                    "refusing to start un-isolated.\n");
        }
        Container_destroy(g_container);
        Sandbox_destroy(g_sandbox);
        Sandbox_release_session_lock(g_session_lock_fd);
        g_session_lock_fd = -1;
        return EXIT_FAILURE;
    }
    if (g_container && g_sandbox->tx_isolation && g_sandbox->tx_isolation->snapshot_root_count > 0) {
        const TransactionIsolation *iso = g_sandbox->tx_isolation;
        for (int i = 0; i < iso->snapshot_root_count; ++i) {
            Container_add_snapshot_root(g_container, iso->snapshot_roots[i]);
        }
        printf("sandboxshell: %s enabled (%d folder%s)\n",
               iso->level == SB_ISOLATION_SERIALIZABLE
                   ? "Serializable (Repeatable Read + single-session)"
                   : "Repeatable Read",
               iso->snapshot_root_count,
               iso->snapshot_root_count == 1 ? "" : "s");
    } else if (g_exclusive_session) {
        printf("sandboxshell: exclusive single-session lock enabled (no concurrent sandboxes allowed)\n");
    }

    if (g_strict_mode) {
        Container_set_strict(g_container, 1);
        printf("sandboxshell: strict mode enabled (network blocked, host processes and sensitive credentials hidden)\n");
    } else if (g_container) {
        for (int i = 0; i < g_sandbox->allowed_write_count; ++i) {
            Container_add_allow_write(g_container, g_sandbox->allowed_writes[i]);
        }
    }

    if (args.auto_commit) {
        struct passwd *pw = getpwuid(getuid());
        if (!pw) {
            fprintf(stderr, "sandboxshell: auto-commit: cannot determine current user\n");
            Container_destroy(g_container);
            Sandbox_destroy(g_sandbox);
            Sandbox_release_session_lock(g_session_lock_fd);
            g_session_lock_fd = -1;
            return EXIT_FAILURE;
        }

        char pwd_buf[256] = {0};
        const char *env_pw = getenv("SANDBOX_PASSWORD");
        if (env_pw && *env_pw) {
            strncpy(pwd_buf, env_pw, sizeof(pwd_buf) - 1);
            pwd_buf[sizeof(pwd_buf) - 1] = '\0';
        }
        // Always remove SANDBOX_PASSWORD from environment so sandboxed child processes cannot read it
        unsetenv("SANDBOX_PASSWORD");

        bool passwordless_user = Sandbox_user_has_no_password(pw->pw_name) != 0;
        if (pwd_buf[0] == '\0' && !passwordless_user) {
            read_password_prompt("sandboxshell: Enter password to enable auto-commit: ", pwd_buf, sizeof(pwd_buf));
        }

        if ((pwd_buf[0] == '\0' && !passwordless_user) || !Sandbox_verify_password(pw->pw_name, pwd_buf)) {
            secure_zero(pwd_buf, sizeof(pwd_buf));
            fprintf(stderr, "sandboxshell: auto-commit: authentication failed\n");
            Container_destroy(g_container);
            Sandbox_destroy(g_sandbox);
            Sandbox_release_session_lock(g_session_lock_fd);
            g_session_lock_fd = -1;
            return EXIT_FAILURE;
        }

        memcpy(g_auto_commit_password, pwd_buf, sizeof(g_auto_commit_password));
        secure_zero(pwd_buf, sizeof(pwd_buf));
        g_auto_commit_enabled = true;
        printf("sandboxshell: auto-commit enabled ('sbx commit' will apply without prompts; run 'sbx auto-commit off' to disable)\n");
    } else {
        // Scrub SANDBOX_PASSWORD from environment even when --auto-commit is not used
        unsetenv("SANDBOX_PASSWORD");
    }

    // Autocomplete (subcommands/flags for `sbx` are completed contextually via Autocomplete_complete_sb_command)
    g_autocomplete = Autocomplete_create();
    if (g_autocomplete) {
        Autocomplete_add(g_autocomplete, "cd");
        Autocomplete_add(g_autocomplete, "pwd");
        Autocomplete_add(g_autocomplete, "export");
        Autocomplete_add(g_autocomplete, "unset");
        Autocomplete_add(g_autocomplete, "exit");
        Autocomplete_add(g_autocomplete, "help");
        Autocomplete_add(g_autocomplete, "sbx");
        // Seed trie from system shell histories (bash/zsh/fish)
        history_load_system(g_autocomplete);
    }

    // Persistent history
    history_load();

    // Signal handling: ignore job-control stop signals in the shell itself so
    // tcsetpgrp() and ^Z never suspend sandboxshell; restore SIG_DFL in children.
    signal(SIGTSTP, SIG_IGN);
    signal(SIGTTIN, SIG_IGN);
    signal(SIGTTOU, SIG_IGN);

    // sigaction without SA_RESTART so read()/waitpid() return EINTR cleanly
    struct sigaction sa = {0};
    sa.sa_handler = handle_sigint;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, nullptr);

    struct sigaction sa_term = {0};
    sa_term.sa_handler = handle_term_signal;
    sigemptyset(&sa_term.sa_mask);
    sa_term.sa_flags = 0;
    sigaction(SIGTERM, &sa_term, nullptr);
    sigaction(SIGHUP, &sa_term, nullptr);
    sigaction(SIGQUIT, &sa_term, nullptr);

    // REPL
    while (g_terminate_sig == 0) {
        char *input = readline_with_completion(get_prompt());
        if (!input) {
            break; // EOF / Ctrl+D / termination signal
        }

        // Strip trailing whitespace
        size_t ilen = strlen(input);
        while (ilen > 0 && isspace((unsigned char)input[ilen - 1])) {
            input[--ilen] = '\0';
        }
        if (ilen == 0) {
            continue;
        }

        // Push to history (before we clobber the static buffer)
        history_push(input);
        /* Also seed the first token into the autocomplete trie so commands
         * typed in this session are immediately available as suggestions.  */
        if (g_autocomplete) {
            char first_tok[256];
            if (sscanf(input, "%255s", first_tok) == 1) {
                Autocomplete_add(g_autocomplete, first_tok);
            }
        }

        /* sudo interception: inside user-namespace sandbox UID 0 is already active */
        if (!g_strict_mode && strncmp(input, "sudo", 4) == 0 &&
            (input[4] == ' ' || input[4] == '\0')) {
            if (!parser_strip_sudo_prefix(input, RL_BUF_SIZE, getenv("SHELL"))) {
                continue;
            }
        }

        // Built-ins checked before tokenisation

        if (strcmp(input, "exit") == 0) {
            printf("Bye!\n");
            break;
        }

        if (strcmp(input, "pwd") == 0) {
            /* pwd shows the user's virtual CWD.  When inside a sandbox-only
             * directory the process CWD is under sandbox_root — strip that
             * prefix so the user sees the logical/virtual path.           */
            char cwd[4096];
            if (getcwd(cwd, sizeof(cwd)) == nullptr) {
                perror("pwd");
            } else {
                const char *display = (g_in_sandbox_dir && g_sandbox) ? sandbox_virtual_path(cwd) : cwd;
                printf("%s\n", *display ? display : "/");
            }
            continue;
        }

        if (strncmp(input, "help", 4) == 0 && (input[4] == '\0' || isspace((unsigned char)input[4]))) {
            const char *arg = input + 4;
            while (isspace((unsigned char)*arg)) {
                ++arg;
            }
            cli_print_sb_help(arg);
            continue;
        }

        SbCommand sb = cli_parse_sb_command(input);
        if (sb.kind != SB_CMD_NONE) {
            switch (sb.kind) {
            case SB_CMD_HELP:
                cli_print_sb_help(sb.args);
                break;
            case SB_CMD_STATUS:
                if (cli_args_want_help(sb.args)) {
                    cli_print_sb_help("status");
                } else {
                    builtin_list_changes(sb.args, 1);
                }
                break;
            case SB_CMD_COMMIT:
                if (cli_args_want_help(sb.args)) {
                    cli_print_sb_help("commit");
                } else {
                    builtin_commit(sb.args);
                }
                break;
            case SB_CMD_ROLLBACK:
                if (cli_args_want_help(sb.args)) {
                    cli_print_sb_help("rollback");
                } else {
                    builtin_rollback(sb.args);
                }
                break;
            case SB_CMD_SAVEPOINT:
                if (cli_args_want_help(sb.args)) {
                    cli_print_sb_help("savepoint");
                } else {
                    builtin_savepoint(sb.args);
                }
                break;
            case SB_CMD_SNAPSHOT:
                if (cli_args_want_help(sb.args)) {
                    cli_print_sb_help("snapshot");
                } else {
                    builtin_snapshot(sb.args);
                }
                break;
            case SB_CMD_AUTOCOMMIT:
                if (cli_args_want_help(sb.args)) {
                    cli_print_sb_help("auto-commit");
                } else {
                    builtin_auto_commit(sb.args);
                }
                break;
            case SB_CMD_UNKNOWN:
                fprintf(stderr, "sbx: unknown command '%s'. Run 'sbx help' for available commands.\n", sb.subcmd);
                break;
            case SB_CMD_NONE:
            default:
                break;
            }
            continue;
        }

        // Sync mirror with real FS changes (e.g. concurrent session commits) before command execution
        populate_sandbox_mirror();

        // Capture history checkpoint before executing modifying commands
        if (g_sandbox) {
            Sandbox_checkpoint_history(g_sandbox, input);
        }

        Tokenizer tokenizer = Tokenizer_new(input);
        Command *commands = parse_commands(&tokenizer);

        /* Walk the semicolon-separated command groups.
         * Each group is a potentially pipe-connected chain of Commands.  */
        Command *cmd = commands;
        while (cmd != nullptr && cmd->argc > 0) {

            if (strcmp(cmd->args[0], "cd") == 0) {
                /* cd is a built-in that updates the parent process CWD.
                 * After a successful cd, we also create/update the sandbox
                 * mirror so child processes can run there. */
                const char *target;
                if (cmd->argc < 2) {
                    // cd with no argument: go to $HOME
                    target = getenv("HOME");
                    if (!target) {
                        fprintf(stderr, "cd: HOME not set\n");
                        // advance past any pipe chain
                        while (cmd->pipe_to_next && cmd->next && cmd->next->argc > 0) {
                            cmd = cmd->next;
                        }
                        cmd = cmd->next;
                        continue;
                    }
                } else {
                    target = cmd->args[1];
                }

                if (chdir(target) != 0) {
                    /* Primary chdir failed.  If sandbox is active and the
                     * target exists inside the sandbox upper layer or mirror, cd there. */
                    bool fallback = false;
                    if (g_sandbox && errno == ENOENT) {
                        char cwd_buf[4096];
                        if (getcwd(cwd_buf, sizeof(cwd_buf)) != nullptr) {
                            const char *virt_cwd = g_in_sandbox_dir ? sandbox_virtual_path(cwd_buf) : cwd_buf;
                            char virt_target[8192];
                            if (target[0] == '/') {
                                copy_str_trunc(virt_target, sizeof(virt_target), target);
                            } else {
                                snprintf(virt_target, sizeof(virt_target), "%s/%s", virt_cwd, target);
                            }

                            // 1. If we were in a sandbox dir and target is relative, check real FS first
                            struct stat mst;
                            if (g_in_sandbox_dir && target[0] != '/' &&
                                stat(virt_target, &mst) == 0 && S_ISDIR(mst.st_mode) &&
                                chdir(virt_target) == 0) {
                                g_in_sandbox_dir = false;
                                populate_sandbox_mirror();
                                fallback = true;
                            }

                            // 2. Check OverlayFS upper directories: upper_snap, upper, lower_snap
                            if (!fallback) {
                                static const char *const sub_roots[] = {"/upper_snap", "/upper", "/lower_snap"};
                                for (size_t si = 0; si < sizeof(sub_roots) / sizeof(sub_roots[0]); ++si) {
                                    char upper_target[12288];
                                    snprintf(upper_target, sizeof(upper_target), "%s%s%s",
                                             Sandbox_get_root(g_sandbox), sub_roots[si], virt_target);
                                    if (stat(upper_target, &mst) == 0 && S_ISDIR(mst.st_mode) &&
                                        chdir(upper_target) == 0) {
                                        g_in_sandbox_dir = true;
                                        populate_sandbox_mirror();
                                        fallback = true;
                                        break;
                                    }
                                }
                            }

                            // 3. Check sandbox mirror directory: <sandbox_root><virt_target>
                            if (!fallback) {
                                char mirror_target[12288];
                                snprintf(mirror_target, sizeof(mirror_target), "%s%s", Sandbox_get_root(g_sandbox), virt_target);
                                if (stat(mirror_target, &mst) == 0 && S_ISDIR(mst.st_mode) &&
                                    chdir(mirror_target) == 0) {
                                    g_in_sandbox_dir = true;
                                    populate_sandbox_mirror();
                                    fallback = true;
                                }
                            }
                        }
                    }
                    if (!fallback) {
                        perror("cd");
                    }
                } else {
                    /* Successful chdir. Check if we left the sandbox directory
                     * or if the virtual path now exists on the real FS (e.g. cd ..). */
                    if (g_in_sandbox_dir && g_sandbox) {
                        char new_cwd[4096];
                        if (getcwd(new_cwd, sizeof(new_cwd)) != nullptr) {
                            const char *root = Sandbox_get_root(g_sandbox);
                            if (strncmp(new_cwd, root, strlen(root)) != 0) {
                                g_in_sandbox_dir = false; // back on real FS
                            } else {
                                const char *virt = sandbox_virtual_path(new_cwd);
                                struct stat rst;
                                if (virt && virt[0] == '/' && stat(virt, &rst) == 0 && S_ISDIR(rst.st_mode)) {
                                    if (chdir(virt) == 0) {
                                        g_in_sandbox_dir = false;
                                    }
                                }
                            }
                        }
                    }
                    // Populate sandbox mirror for the new directory
                    populate_sandbox_mirror();
                }
                // cd swallows the entire pipe chain if any (cd | foo is nonsense)
                while (cmd->pipe_to_next && cmd->next && cmd->next->argc > 0) {
                    cmd = cmd->next;
                }
            } else if (strcmp(cmd->args[0], "export") == 0) {
                if (cmd->argc == 1) {
                    // Print all exported environment variables
                    for (char **env = environ; *env; ++env) {
                        printf("%s\n", *env);
                    }
                } else {
                    for (int i = 1; i < cmd->argc; ++i) {
                        const char *eq = strchr(cmd->args[i], '=');
                        if (eq) {
                            char name[256];
                            size_t nlen = (size_t)(eq - cmd->args[i]);
                            if (nlen < sizeof(name)) {
                                memcpy(name, cmd->args[i], nlen);
                                name[nlen] = '\0';
                                setenv(name, eq + 1, 1);
                            }
                        }
                    }
                }
                while (cmd->pipe_to_next && cmd->next && cmd->next->argc > 0) {
                    cmd = cmd->next;
                }
            } else if (strcmp(cmd->args[0], "unset") == 0) {
                for (int i = 1; i < cmd->argc; ++i) {
                    unsetenv(cmd->args[i]);
                }
                while (cmd->pipe_to_next && cmd->next && cmd->next->argc > 0) {
                    cmd = cmd->next;
                }
            } else if (cmd->argc == 1 && strchr(cmd->args[0], '=') != nullptr && cmd->args[0][0] != '=') {
                // Standalone variable assignment: NAME=VALUE
                const char *eq = strchr(cmd->args[0], '=');
                char name[256];
                size_t nlen = (size_t)(eq - cmd->args[0]);
                if (nlen < sizeof(name)) {
                    memcpy(name, cmd->args[0], nlen);
                    name[nlen] = '\0';
                    setenv(name, eq + 1, 1);
                }
                while (cmd->pipe_to_next && cmd->next && cmd->next->argc > 0) {
                    cmd = cmd->next;
                }
            } else {
                /* Collect the pipeline starting at this node, stopping at a
                 * sequential separator (pipe_to_next == false) or nullptr. */
                Command *pipe_head = cmd;

                // Find the last node in this pipeline
                Command *pipe_end = pipe_head;
                while (pipe_end->pipe_to_next && pipe_end->next && pipe_end->next->argc > 0) {
                    pipe_end = pipe_end->next;
                }

                /* Temporarily break the chain so execute_pipeline only
                 * sees this pipeline, not future semicolon groups. */
                Command *after = pipe_end->next;
                pipe_end->next = nullptr;

                execute_pipeline(pipe_head);

                // Restore chain
                pipe_end->next = after;

                // Advance cmd to the first node of the next semicolon group
                cmd = pipe_end;
            }

            cmd = cmd->next;
        }

        free_commands(commands);
    }

    // Cleanup
    secure_zero(g_auto_commit_password, sizeof(g_auto_commit_password));
    history_save();
    history_free();
    if (g_autocomplete) {
        Autocomplete_destroy(g_autocomplete);
    }
    if (g_container) {
        Container_destroy(g_container);
    }
    if (g_sandbox) {
        if (g_in_sandbox_dir) {
            if (chdir("/") != 0) {
                // Best-effort leave sandbox_root before removing it
            }
        }
        Sandbox_destroy(g_sandbox);
    }
    Sandbox_release_session_lock(g_session_lock_fd);
    g_session_lock_fd = -1;

    return g_terminate_sig != 0 ? 128 + (int)g_terminate_sig : 0;
}
