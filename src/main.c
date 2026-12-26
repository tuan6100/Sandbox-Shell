#define _GNU_SOURCE

#include "tokenizer.h"
#include "parser.h"
#include "cli_args.h"
#include "sandbox.h"
#include "container.h"
#include "transaction.h"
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
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/types.h>
#ifdef __linux__
    #include <sys/vfs.h>
#endif
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#include <wchar.h>

/** Global active filesystem sandbox instance */
static Sandbox *g_sandbox = nullptr;

/** Global transaction journal tracking mutations for commit and rollback */
static TransactionLog *g_txlog = nullptr;

/** Global prefix-trie autocomplete engine populated from $PATH & shell history */
static Autocomplete *g_autocomplete = nullptr;

/** Global Linux unprivileged user/mount/UTS namespace container handle */
static Container *g_container = nullptr;

/** Cached user authentication password for auto-commit sessions */
static char g_auto_commit_password[256] = {0};

/** Flag indicating whether --auto-commit (-ac) mode is active */
static bool g_auto_commit_enabled = false;

/** Flag indicating whether --strict / --untrusted (-s) hardened mode is active */
static bool g_strict_mode = false;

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

/* Safe integer parsing helper replacing atoi(). */
static int parse_int_safe(const char *s, int fallback) {
    if (!s || *s == '\0') {
        return fallback;
    }
    errno = 0;
    char *end = nullptr;
    long val = strtol(s, &end, 10);
    if (end == s || errno == ERANGE || val < INT_MIN || val > INT_MAX) {
        return fallback;
    }
    return (int)val;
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
    int has_tc = (isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &saved_tc) == 0);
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

static void populate_sandbox_mirror(void);

/**
 * @brief Automatically commit staged changes after command execution.
 */
static void auto_commit_run() {
    if (!g_auto_commit_enabled || !g_sandbox || g_auto_commit_password[0] == '\0') {
        return;
    }

    struct passwd const *pw = getpwuid(getuid());
    if (!pw) {
        return;
    }

    populate_sandbox_mirror();
    int committed = Sandbox_commit(g_sandbox, pw->pw_name, g_auto_commit_password);
    if (committed > 0) {
        printf("[auto-commit] Committed %d file(s) to real filesystem.\n", committed);
        populate_sandbox_mirror();
    }
}

/**
 * Flag set to 1 when the parent shell has cd'd into a path that exists
 * solely within the sandbox mirror (e.g. following git clone in sandbox).
 */
static bool g_in_sandbox_dir = false;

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
static void history_save(void) {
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
    for (;;) {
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

static void populate_sandbox_mirror(void) {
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
     * because this directory doesn't exist on the real FS yet.            */
    if (g_in_sandbox_dir) {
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
                symlinkat(target, mirror_fd, ent->d_name);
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
                if (lstat(dst_path, &dst_st) == 0 && S_ISREG(dst_st.st_mode)) {
                    if (Sandbox_has_sidecar(g_sandbox, src_path)) {
                        uint32_t mirror_crc = Sandbox_read_sidecar_crc(g_sandbox, src_path);
                        uint32_t sb_crc = Sandbox_calc_crc(dst_path);
                        if (sb_crc == mirror_crc) {
                            unlink(dst_path);
                            Sandbox_remove_sidecar(g_sandbox, src_path);
                        }
                    }
                }
            }
        }
        closedir(mdp);
    }
}

/* Recover virtual (real-FS) path from a process CWD that may be inside
 * <sandbox_root>/upper<virt> or <sandbox_root><virt>. */
static const char *sandbox_virtual_path(const char *cwd) {
    if (!cwd || !g_sandbox) {
        return cwd;
    }
    const char *root = Sandbox_get_root(g_sandbox);
    size_t rlen = strlen(root);
    if (rlen > 0 && strncmp(cwd, root, rlen) == 0) {
        const char *after = cwd + rlen;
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
    static char prompt[4608];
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
    } else {
        snprintf(prompt, sizeof(prompt), "[%s@%s %s]> ", username, hostname, cwd);
    }
    return prompt;
}

static volatile sig_atomic_t g_terminate_sig = 0;

static void handle_term_signal(int sig) {
    g_terminate_sig = sig;
}

static void handle_sigint([[maybe_unused]] int sig) {
    static const char msg[] = "\nUse 'exit' or Ctrl+D to quit the shell.\n";
    [[maybe_unused]] ssize_t ignored = write(STDOUT_FILENO, msg, sizeof(msg) - 1);
}

/* Interactive line editor supporting cursor navigation, history, and completion */
static constexpr int RL_BUF_SIZE = 4096;
static constexpr int RL_UNDO_DEPTH = 64;
static constexpr int RL_KILL_SIZE = 4096;

/* Cursor navigation helpers */
static void rl_cursor_fwd(int n) {
    if (n <= 0) {
        return;
    }
    char seq[16];
    int slen = snprintf(seq, sizeof(seq), "\x1b[%dC", n);
    if (slen > 0) {
        size_t wlen = (size_t)slen < sizeof(seq) ? (size_t)slen : sizeof(seq) - 1;
        write(STDOUT_FILENO, seq, wlen);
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
        write(STDOUT_FILENO, seq, wlen);
    }
}

/* UTF-8 helpers */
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
        write(STDOUT_FILENO, buf + cur, (size_t)(len - cur));
    }
    write(STDOUT_FILENO, "  ", 2);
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

/* Timed read of a single byte */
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

/* Push current state as an undo snapshot; clears redo stack. */
static void rl_push_snap(const char *buf, int cur) {
    if (rl_undo_top >= RL_UNDO_DEPTH) {
        memmove(rl_undo, rl_undo + 1, (size_t)(RL_UNDO_DEPTH - 1) * sizeof(RLSnap));
        rl_undo_top = RL_UNDO_DEPTH - 1;
    }
    strncpy(rl_undo[rl_undo_top].buf, buf, RL_BUF_SIZE - 1);
    rl_undo[rl_undo_top].buf[RL_BUF_SIZE - 1] = '\0';
    rl_undo[rl_undo_top].cur = cur;
    ++rl_undo_top;
    rl_redo_top = 0; /* new edit clears redo */
}
static bool rl_undo_step(char *buf, int *len, int *cur) {
    if (!rl_undo_top) {
        return false;
    }
    if (rl_redo_top < RL_UNDO_DEPTH) {
        strncpy(rl_redo_s[rl_redo_top].buf, buf, RL_BUF_SIZE - 1);
        rl_redo_s[rl_redo_top].buf[RL_BUF_SIZE - 1] = '\0';
        rl_redo_s[rl_redo_top].cur = *cur;
        ++rl_redo_top;
    }
    --rl_undo_top;
    strncpy(buf, rl_undo[rl_undo_top].buf, RL_BUF_SIZE - 1);
    buf[RL_BUF_SIZE - 1] = '\0';
    *cur = rl_undo[rl_undo_top].cur;
    *len = (int)strlen(buf);
    return true;
}
static bool rl_redo_step(char *buf, int *len, int *cur) {
    if (!rl_redo_top) {
        return false;
    }
    if (rl_undo_top < RL_UNDO_DEPTH) {
        strncpy(rl_undo[rl_undo_top].buf, buf, RL_BUF_SIZE - 1);
        rl_undo[rl_undo_top].buf[RL_BUF_SIZE - 1] = '\0';
        rl_undo[rl_undo_top].cur = *cur;
        ++rl_undo_top;
    }
    --rl_redo_top;
    strncpy(buf, rl_redo_s[rl_redo_top].buf, RL_BUF_SIZE - 1);
    buf[RL_BUF_SIZE - 1] = '\0';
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

static RLKey rl_parse_escape(void) {
    unsigned char b;
    if (!rl_read_timed(&b, 50)) {
        return KEY_BARE_ESC;
    }

    /* ESC O <x>  — xterm SS3 */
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

    /* ESC [ ...  — CSI */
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

        /* ESC [ <letter> — no parameters */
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
                return KEY_BARE_ESC; /* Shift+Tab — ignore */
            }
        }

        /* ESC [ <n> ~ */
        if (fin == '~') {
            int n = parse_int_safe(param, -1);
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

        /* ESC [ 1 ; <mod> <letter>  — modified keys */
        if (fin == 'C' || fin == 'D' || fin == 'A' || fin == 'B') {
            char *sc = strchr(param, ';');
            if (sc) {
                int mod = parse_int_safe(sc + 1, -1);
                /* mod: 2=Shift 3=Alt 5=Ctrl 6=Shift+Ctrl 7=Alt+Ctrl */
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

    /* ESC <letter>  — Alt/Meta sequences */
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

/* readline_with_completion — main entry */
static char *readline_with_completion(const char *prompt) {
    static char buf[RL_BUF_SIZE];
    int len = 0;
    int cur = 0;
    int tab_cnt = 0;
    int hist_idx = -1;
    char saved_line[RL_BUF_SIZE] = {0}; /* partial line saved before Up */

    /* Undo state tracking: batch consecutive same-type edits */
    typedef enum {
        EDIT_NONE,
        EDIT_INSERT,
        EDIT_DELETE,
        EDIT_KILL
    } EditType;
    EditType last_edit = EDIT_NONE;

    /* Reset undo/redo stacks for each new command */
    rl_undo_top = 0;
    rl_redo_top = 0;

    buf[0] = '\0';
    printf("%s", prompt);
    fflush(stdout);

    struct termios old_term, raw;
    int have_term = (tcgetattr(STDIN_FILENO, &old_term) == 0);

    if (!have_term) {
        /* Non-interactive (pipe / script) */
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
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw);

/* Snapshot before a destructive edit — batch by edit type so consecutive
 * inserts of the same type are one undo step (word-level granularity). */
#define SNAP_IF_NEW(et)             \
    do {                            \
        if (last_edit != (et)) {    \
            rl_push_snap(buf, cur); \
            last_edit = (et);       \
        }                           \
    } while (0)
/* Always snapshot (kills, pastes, history) */
#define SNAP()                  \
    do {                        \
        rl_push_snap(buf, cur); \
        last_edit = EDIT_KILL;  \
    } while (0)
/* Word-boundary insert: force a snapshot at space so each word is one step */
#define SNAP_INSERT(ch)                                \
    do {                                               \
        if (last_edit != EDIT_INSERT || (ch) == ' ') { \
            rl_push_snap(buf, cur);                    \
        }                                              \
        last_edit = EDIT_INSERT;                       \
    } while (0)

    for (;;) {
        unsigned char c;
        ssize_t nr = read(STDIN_FILENO, &c, 1);

        /* SIGINT / termination signal */
        if (nr < 0 && errno == EINTR) {
            if (g_terminate_sig != 0) {
                tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_term);
                return nullptr;
            }
            write(STDOUT_FILENO, "^C\n", 3);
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
        if (nr <= 0) { /* true EOF */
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

        /* Enter */
        if (c == '\n' || c == '\r') {
            buf[len] = '\0';
            printf("\n");
            fflush(stdout);
            break;
        }

        /* Escape sequences */
        if (c == '\x1b') {
            tab_cnt = 0;
            RLKey key = rl_parse_escape();
            switch (key) {

            case KEY_UP: { /* older history */
                int nidx = hist_idx + 1;
                const char *entry = history_get(nidx);
                if (entry) {
                    if (hist_idx == -1) {
                        strncpy(saved_line, buf, RL_BUF_SIZE - 1);
                    }
                    hist_idx = nidx;
                    strncpy(buf, entry, RL_BUF_SIZE - 1);
                    buf[RL_BUF_SIZE - 1] = '\0';
                    len = cur = (int)strlen(buf);
                    rl_repaint_full(prompt, buf, len, cur);
                }
                break;
            }
            case KEY_DOWN: { /* newer history */
                if (hist_idx < 0) {
                    break;
                }
                --hist_idx;
                const char *src = (hist_idx < 0) ? saved_line : history_get(hist_idx);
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
            case KEY_DEL: /* Delete — forward delete */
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
                break;        /* ignore */
            case KEY_ALT_D: { /* kill word forward */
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
            case KEY_ALT_BACKSPACE: { /* kill word backward */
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

        /* Control characters */

        /* Ctrl+D: EOF on empty line; delete-forward otherwise */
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

        /* Ctrl+C: cancel line */
        if (c == 3) {
            write(STDOUT_FILENO, "^C\n", 3);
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

        /* Backspace / Ctrl+H */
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

        /* Ctrl+A — BOL */
        if (c == 1) {
            int cols = utf8_str_width(buf, cur);
            rl_cursor_back(cols);
            cur = 0;
            tab_cnt = 0;
            continue;
        }
        /* Ctrl+B — char back */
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
        /* Ctrl+E — EOL */
        if (c == 5) {
            int cols = utf8_str_width(buf + cur, len - cur);
            rl_cursor_fwd(cols);
            cur = len;
            tab_cnt = 0;
            continue;
        }
        /* Ctrl+F — char forward */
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

        /* Ctrl+K — kill to end of line */
        if (c == 11) {
            if (cur < len) {
                SNAP();
                rl_kill_save(buf + cur, len - cur);
                len = cur;
                buf[len] = '\0';
                write(STDOUT_FILENO, "\x1b[K", 3);
            }
            tab_cnt = 0;
            continue;
        }

        /* Ctrl+L — clear screen, redraw */
        if (c == 12) {
            write(STDOUT_FILENO, "\x1b[H\x1b[2J", 7); /* cursor home + clear */
            printf("%s%.*s", prompt, len, buf);
            if (len > cur) {
                int cols = utf8_str_width(buf + cur, len - cur);
                rl_cursor_back(cols);
            }
            fflush(stdout);
            tab_cnt = 0;
            continue;
        }

        /* Ctrl+N — next history */
        if (c == 14) {
            if (hist_idx >= 0) {
                hist_idx--;
                const char *src = (hist_idx < 0) ? saved_line
                                                 : history_get(hist_idx);
                strncpy(buf, src ? src : "", RL_BUF_SIZE - 1);
                buf[RL_BUF_SIZE - 1] = '\0';
                len = cur = (int)strlen(buf);
                rl_repaint_full(prompt, buf, len, cur);
            }
            tab_cnt = 0;
            continue;
        }

        /* Ctrl+P — previous history */
        if (c == 16) {
            int nidx = hist_idx + 1;
            const char *entry = history_get(nidx);
            if (entry) {
                if (hist_idx == -1) {
                    strncpy(saved_line, buf, RL_BUF_SIZE - 1);
                }
                hist_idx = nidx;
                strncpy(buf, entry, RL_BUF_SIZE - 1);
                buf[RL_BUF_SIZE - 1] = '\0';
                len = cur = (int)strlen(buf);
                rl_repaint_full(prompt, buf, len, cur);
            }
            tab_cnt = 0;
            continue;
        }

        /* Ctrl+U — kill to beginning of line */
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

        /* Ctrl+W — kill word to the left */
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

        /* Ctrl+Y — yank (paste kill ring) */
        if (c == 25) {
            int kl = (int)strlen(rl_kill);
            if (kl > 0 && len + kl < RL_BUF_SIZE - 1) {
                SNAP();
                memmove(buf + cur + kl, buf + cur, (size_t)(len - cur));
                memcpy(buf + cur, rl_kill, (size_t)kl);
                len += kl;
                buf[len] = '\0';
                write(STDOUT_FILENO, buf + cur, (size_t)(len - cur));
                int back_cols = utf8_str_width(buf + cur + kl, len - cur - kl);
                rl_cursor_back(back_cols);
                cur += kl;
            }
            tab_cnt = 0;
            continue;
        }

        /* Ctrl+Z — undo */
        if (c == 26) {
            if (rl_undo_step(buf, &len, &cur)) {
                rl_repaint_full(prompt, buf, len, cur);
            }
            last_edit = EDIT_NONE;
            tab_cnt = 0;
            continue;
        }

        /* Ctrl+G — redo */
        if (c == 7) {
            if (rl_redo_step(buf, &len, &cur)) {
                rl_repaint_full(prompt, buf, len, cur);
            }
            last_edit = EDIT_NONE;
            tab_cnt = 0;
            continue;
        }

        /* Tab completion: path completion or command/history completion */
        if (c == '\t') {
            buf[cur] = '\0';

            int ws = cur;
            while (ws > 0 && buf[ws - 1] != ' ') {
                --ws;
            }
            const char *prefix = buf + ws;
            int is_first_word = (ws == 0);
            char saved_ch = buf[cur];

            /* Path completion */
            int is_path = (strchr(prefix, '/') != nullptr || prefix[0] == '~' || (prefix[0] == '.' && prefix[1] == '/'));

            if (is_path) {
                /* Expand leading ~ to $HOME */
                char expanded[RL_BUF_SIZE];
                const char *pfx = prefix;
                if (pfx[0] == '~') {
                    const char *home = getenv("HOME");
                    if (home) {
                        snprintf(expanded, sizeof(expanded), "%s%s", home, pfx + 1);
                        pfx = expanded;
                    }
                }

                /* Split into dir + basename */
                char dir_part[RL_BUF_SIZE] = ".";
                char base_part[RL_BUF_SIZE] = "";
                const char *slash = strrchr(pfx, '/');
                if (slash) {
                    size_t dl = (size_t)(slash - pfx);
                    if (dl == 0) {
                        dl = 1; /* root "/" */
                    }
                    if (dl >= sizeof(dir_part)) {
                        dl = sizeof(dir_part) - 1;
                    }
                    memcpy(dir_part, pfx, dl);
                    dir_part[dl] = '\0';
                    strncpy(base_part, slash + 1, RL_BUF_SIZE - 1);
                    base_part[RL_BUF_SIZE - 1] = '\0';
                } else {
                    strncpy(base_part, pfx, RL_BUF_SIZE - 1);
                    base_part[RL_BUF_SIZE - 1] = '\0';
                }

                /* Collect matching directory entries */
                char **matches = nullptr;
                int nmatch = 0, mcap = 0;
                size_t blen = strlen(base_part);
                DIR *dp = opendir(dir_part);
                if (dp) {
                    struct dirent *ent;
                    while ((ent = readdir(dp)) != nullptr) {
                        if (ent->d_name[0] == '.' && base_part[0] != '.') {
                            continue; /* hide dot-files unless asked */
                        }
                        if (strncmp(ent->d_name, base_part, blen) != 0) {
                            continue;
                        }
                        /* Build the full candidate (as typed, not expanded) */
                        char cand[RL_BUF_SIZE];
                        if (slash) {
                            /* Reconstruct using the original (non-expanded) dir */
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
                        /* Append '/' for directories */
                        char full[RL_BUF_SIZE];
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
                    /* No matches — just ring the bell */
                    write(STDOUT_FILENO, "\a", 1);
                    tab_cnt = 0;
                    continue;
                }

                if (nmatch == 1 || tab_cnt == 0) {
                    /* Compute LCP of all matches */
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
                        /* Insert the LCP */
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
                            write(STDOUT_FILENO, buf + ws, (size_t)(len - ws));
                            int back_cols2 = utf8_str_width(buf + nc2, len - nc2);
                            rl_cursor_back(back_cols2);
                            cur = nc2;
                        }
                        tab_cnt = (nmatch > 1) ? 1 : 0;
                    } else {
                        /* Already at LCP — bump counter for listing */
                        ++tab_cnt;
                    }
                    free(best_path);
                } else {
                    /* Second Tab — list candidates in columns */
                    const char *cols_env = getenv("COLUMNS");
                    int term_w = cols_env ? parse_int_safe(cols_env, 80) : 80;
                    if (term_w <= 0) {
                        term_w = 80;
                    }

                    /* Find the longest match for column width */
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
            } /* end TIER 1 */

            /* Command and history completion */
            {
                /* Build a combined candidate set:
                 *   - History ring matches (most-recent first)
                 *   - Trie matches (de-duplicated against history set)     */
                char **cands = nullptr;
                int ncands = 0, ccap = 0;

                /* Helper to append (owns the string) */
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

                /* Deduplicate helper: O(n) linear scan is fine for ≤500 */
#define ALREADY_HAVE(s) ({                                         \
    int _found = 0;                                                \
    for (int _i = 0; _i < ncands && !_found; ++_i) {               \
        if (strcmp(cands[_i], (s)) == 0) {                         \
            _found = 1;                                            \
        }                                                          \
    }                                                              \
    _found; })

                /* history ring scan */
                for (int hi = 0; hi < g_history.count; ++hi) {
                    const char *hcmd = history_get(hi);
                    if (!hcmd) {
                        continue;
                    }

                    if (is_first_word) {
                        /* Extract first token */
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
                        /* Look at the argument in the same position as cursor */
                        /* Simple heuristic: match ANY token in the cmd line  */
                        char line_copy[RL_BUF_SIZE];
                        strncpy(line_copy, hcmd, RL_BUF_SIZE - 1);
                        line_copy[RL_BUF_SIZE - 1] = '\0';
                        char *sp = nullptr;
                        char *tok = strtok_r(line_copy, " \t", &sp);
                        tok = strtok_r(nullptr, " \t", &sp); /* skip cmd */
                        while (tok) {
                            if (strncmp(tok, prefix, pfxlen) == 0 && !ALREADY_HAVE(tok)) {
                                PUSH_CAND(strdup(tok));
                            }
                            tok = strtok_r(nullptr, " \t", &sp);
                        }
                    }
                }

                /* trie candidates */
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
                        free(tresults[ti]);
                    }
                    free(tresults);
                }

#undef PUSH_CAND
#undef ALREADY_HAVE

                buf[cur] = saved_ch;

                if (ncands == 0) {
                    write(STDOUT_FILENO, "\a", 1); /* bell — no match */
                    tab_cnt = 0;
                    continue;
                }

                /* Compute LCP across all candidates */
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
                    /* Expand to LCP */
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
                        write(STDOUT_FILENO, buf + ws, (size_t)(len - ws));
                        int back_cols2 = utf8_str_width(buf + new_cur, len - new_cur);
                        rl_cursor_back(back_cols2);
                        cur = new_cur;
                    }
                    tab_cnt = (ncands > 1) ? 1 : 0;
                } else {
                    /* Already at LCP or single exact match */
                    ++tab_cnt;
                    if (tab_cnt >= 2) {
                        /* List candidates in columns */
                        const char *cols_env = getenv("COLUMNS");
                        int term_w = cols_env ? parse_int_safe(cols_env, 80) : 80;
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
                            /* Dim history-only entries slightly */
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
            } /* end TIER 2/3 */
        } /* end Tab */

        /* Printable character or multibyte UTF-8 sequence — insert */
        int char_len = 1;
        char mb_char[8];
        mb_char[0] = (char)c;
        int is_valid_char = 0;

        if ((unsigned char)c >= 0x80) {
            char_len = utf8_charlen((unsigned char)c);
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
        } else if (isprint((unsigned char)c)) {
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
            write(STDOUT_FILENO, buf + cur, (size_t)(len - cur));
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

/* Built-in: commit staged changes with interactive file selection and authentication */

/* Toggle entries according to a single "3" or "2-5" token.
 * sel[] is 1/0 per entry, n is the total count.  Returns false on bad input. */
static bool parse_selection_token(const char *tok, int *sel, int n) {
    int a = 0, b = 0;
    if (sscanf(tok, "%d-%d", &a, &b) == 2) {
        if (a < 1 || b > n || a > b) {
            return false;
        }
        for (int i = a - 1; i < b; ++i) {
            sel[i] = !sel[i];
        }
        return true;
    }
    if (sscanf(tok, "%d", &a) == 1) {
        if (a < 1 || a > n) {
            return false;
        }
        sel[a - 1] = !sel[a - 1];
        return true;
    }
    return false;
}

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

static void print_pending_table(PendingList *pl, const int *sel) {
    int n = PendingList_count(pl);
    printf("\n  %-4s  %-8s  %-12s  %s\n", "#", "Status", "Size (+/-)", "File");
    printf("  %-4s  %-8s  %-12s  %s\n", "----", "--------", "------------", "------------------------------------------------------------");
    for (int i = 0; i < n; ++i) {
        const PendingEntry *e = PendingList_get(pl, i);
        const char *kind =
            e->kind == SB_PENDING_NEW      ? "\033[32mNEW     \033[0m"
            : e->kind == SB_PENDING_MODIFY ? "\033[33mMODIFY  \033[0m"
            : e->kind == SB_PENDING_DELETE ? "\033[31mDELETE  \033[0m"
                                           : "\033[35mCONFLICT\033[0m";
        const char *chk = sel[i] ? "\033[32m✓\033[0m" : " ";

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

        printf("  [%s] %-2d  %s  %s  %s\n", chk, i + 1, kind, sz_col, e->real_path);
    }

    int64_t added = 0, removed = 0;
    int64_t net = PendingList_total_size_delta(pl, &added, &removed);
    char add_s[24], rem_s[24], net_s[24];
    format_size_bytes(added, add_s, sizeof(add_s));
    format_size_bytes(removed, rem_s, sizeof(rem_s));
    format_size_bytes(net, net_s, sizeof(net_s));

    printf("  ----  --------  ------------  ------------------------------------------------------------\n");
    if (net > 0) {
        printf("  Disk size change: \033[32m+%s\033[0m  (\033[32m+%s\033[0m increased, \033[31m-%s\033[0m decreased)\n\n",
               net_s, add_s, rem_s);
    } else if (net < 0) {
        printf("  Disk size change: \033[31m-%s\033[0m  (\033[32m+%s\033[0m increased, \033[31m-%s\033[0m decreased)\n\n",
               net_s, add_s, rem_s);
    } else {
        printf("  Disk size change: \033[2m0 B\033[0m  (\033[32m+%s\033[0m increased, \033[31m-%s\033[0m decreased)\n\n",
               add_s, rem_s);
    }
}

/* Match and display content diff for one or more entries in PendingList by index, range, or path */
static bool find_and_print_pending_diff(PendingList *pl, const char *query) {
    if (!pl || !query) {
        return false;
    }
    int n = PendingList_count(pl);
    if (n == 0) {
        return false;
    }

    while (*query == ' ' || *query == '\t') {
        ++query;
    }
    if (*query == '\0') {
        return false;
    }

    if (strcmp(query, "*") == 0 || strcmp(query, "a") == 0 || strcmp(query, "all") == 0) {
        for (int i = 0; i < n; ++i) {
            Sandbox_print_entry_diff(PendingList_get(pl, i));
        }
        return true;
    }

    // Check if query is a single number or range (e.g. "2" or "1-3")
    int a = 0, b = 0;
    char tail = '\0';
    if (sscanf(query, "%d-%d %c", &a, &b, &tail) == 2) {
        if (a >= 1 && b <= n && a <= b) {
            for (int i = a - 1; i < b; ++i) {
                Sandbox_print_entry_diff(PendingList_get(pl, i));
            }
            return true;
        }
        return false;
    }
    if (sscanf(query, "%d %c", &a, &tail) == 1) {
        if (a >= 1 && a <= n) {
            Sandbox_print_entry_diff(PendingList_get(pl, a - 1));
            return true;
        }
        return false;
    }

    /* Match by exact path, relative path from CWD, basename, or substring */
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
    for (int i = 0; i < n; ++i) {
        const PendingEntry *e = PendingList_get(pl, i);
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

/* Raw-mode interactive line reader for sub-prompts (status/inspect, commit).
 * Properly handles arrow keys, Home/End, Delete/Backspace, UTF-8, Ctrl+U/K/W,
 * and local Up/Down history without leaking raw escape codes like ^[[A^[[D.
 * Returns true if a line was read into `out`, false on EOF/Ctrl+C. */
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
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw);

    printf("%s", prompt);
    fflush(stdout);

    int max_len = (int)out_sz - 1;
    int len = 0;
    int cur = 0;
    int hist_idx = -1;
    char saved_line[256] = {0};

    for (;;) {
        unsigned char c = 0;
        ssize_t nr = read(STDIN_FILENO, &c, 1);
        if (nr < 0 && errno == EINTR) {
            write(STDOUT_FILENO, "^C\n", 3);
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
            write(STDOUT_FILENO, "^C\n", 3);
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
                len -= (cur - prev);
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
                /* Consume KEY_PGUP, KEY_PGDN, KEY_BARE_ESC silently */
                break;
            }
            continue;
        }

        /* Printable ASCII or UTF-8 multibyte character */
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

/* Measure visible column width of a line containing ANSI CSI escape sequences. */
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

/* Render horizontal slice [hscroll, hscroll + max_cols) of an ANSI-colored line. */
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

/* Display diff text in a built-in interactive scrollable pager when output
 * exceeds the terminal viewport. Supports Up/Down/Left/Right, PgUp/PgDn,
 * Home/End, j/k/h/l/g/G, and q/Esc to return. */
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
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw);

    // Switch to alternate screen buffer and hide cursor
    fputs("\x1b[?1049h\x1b[?25l", stdout);
    fflush(stdout);

    int top = 0;
    int hscroll = 0;

    for (;;) {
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
static bool show_pending_diff_paged(PendingList *pl, const char *query) {
    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
        return find_and_print_pending_diff(pl, query);
    }

    fflush(stdout);
    int pfd[2];
    if (pipe(pfd) != 0) {
        return find_and_print_pending_diff(pl, query);
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return find_and_print_pending_diff(pl, query);
    }
    if (pid == 0) {
        close(pfd[0]);
        if (dup2(pfd[1], STDOUT_FILENO) < 0) {
            _exit(2);
        }
        close(pfd[1]);
        bool ok = find_and_print_pending_diff(pl, query);
        fflush(stdout);
        _exit(ok ? 0 : 1);
    }

    close(pfd[1]);
    constexpr size_t MAX_CAPTURE = 4U * 1024U * 1024U;
    size_t cap = 8192;
    size_t used = 0;
    char *buf = malloc(cap);
    char chunk[4096];
    for (;;) {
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
        /* retry */
    }
    bool matched = (WIFEXITED(st) && WEXITSTATUS(st) == 0);
    if (matched && buf && used > 0) {
        buf[used] = '\0';
        display_text_with_pager(buf, used);
    }
    free(buf);
    return matched;
}

static void print_all_pending_changes(PendingList *pl) {
    int n = PendingList_count(pl);
    printf("Pending sandbox changes (%d file%s):\n", n, n == 1 ? "" : "s");
    int *all = malloc((size_t)n * sizeof(int));
    if (all) {
        for (int i = 0; i < n; ++i) {
            all[i] = 1;
        }
        print_pending_table(pl, all);
        free(all);
    }
}

static void builtin_list_changes(const char *arg, int allow_interactive) {
    if (!g_sandbox) {
        fprintf(stderr, "status: sandbox not active\n");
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

    while (arg && isspace((unsigned char)*arg)) {
        ++arg;
    }
    if (arg && *arg != '\0') {
        if (!show_pending_diff_paged(pl, arg)) {
            printf("  ! No pending file matching '%s' (use 1-%d or file path)\n", arg, n);
        }
        PendingList_destroy(pl);
        return;
    }

    print_all_pending_changes(pl);

    if (allow_interactive && isatty(STDIN_FILENO)) {
        char prompt_buf[128];
        snprintf(prompt_buf, sizeof(prompt_buf),
                 "  Inspect file changes [1-%d or path, 0 = list, * = all, <Enter>/q = return]: ", n);

        char inspect_hist[32][256];
        int inspect_hist_cnt = 0;
        char line[512];
        while (read_interactive_line(prompt_buf, line, sizeof(line), inspect_hist, inspect_hist_cnt)) {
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
                strncpy(inspect_hist[inspect_hist_cnt], p, sizeof(inspect_hist[0]) - 1);
                inspect_hist[inspect_hist_cnt][sizeof(inspect_hist[0]) - 1] = '\0';
                ++inspect_hist_cnt;
            }

            if (strcmp(p, "0") == 0 || strcmp(p, "l") == 0 || strcmp(p, "list") == 0) {
                print_all_pending_changes(pl);
                continue;
            }
            if (!show_pending_diff_paged(pl, p)) {
                printf("  ! Invalid selection '%s' (enter 1-%d, file name, 0 = list, '*' = all, or <Enter>/q to return)\n", p, n);
            }
        }
    } else {
        printf("Tip: run 'list changes <1-%d|file>' or 'show <1-%d|file>' to inspect changed file content.\n\n", n, n);
    }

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

static void builtin_commit(const char *arg) {
    if (!g_sandbox) {
        fprintf(stderr, "commit: sandbox not active\n");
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

    // Selection state (default: all selected)
    int *sel = calloc((size_t)n, sizeof(int));
    if (!sel) {
        PendingList_destroy(pl);
        return;
    }
    for (int i = 0; i < n; ++i) {
        sel[i] = 1;
    }

    int num_conflicts = 0;
    for (int i = 0; i < n; ++i) {
        const PendingEntry *e = PendingList_get(pl, i);
        if (e && e->kind == SB_PENDING_CONFLICT) {
            ++num_conflicts;
        }
    }

    printf("Changes staged in sandbox (%d file%s):\n", n, n == 1 ? "" : "s");
    print_pending_table(pl, sel);
    if (g_strict_mode) {
        printf("  \033[31;1m! WARNING: Strict/untrusted mode is active — review every file carefully before committing to host!\033[0m\n\n");
    }
    if (num_conflicts > 0) {
        printf("  \033[33m! Warning: %d conflict(s) detected with changes committed by another session.\033[0m\n\n", num_conflicts);
    }

    if (n > 1) {
        // Interactive selection loop
        printf("Select files to commit.\n");
        printf("  number(s)/range (e.g. 1 3, 2-4), 0 = list, * = all, n = none, v <#> = view diff\n");
        printf("  d/done = proceed   q/quit = cancel   <enter> = proceed\n\n");

        char commit_hist[32][256];
        int commit_hist_cnt = 0;
        char line[256];
        char prompt_buf[64];
        int done = 0;
        while (!done) {
            int nsel = 0;
            for (int i = 0; i < n; ++i) {
                nsel += sel[i];
            }
            snprintf(prompt_buf, sizeof(prompt_buf), "  [%d/%d selected] > ", nsel, n);

            if (!read_interactive_line(prompt_buf, line, sizeof(line), commit_hist, commit_hist_cnt)) {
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

            if (*p == '\0') {
                if (nsel > 0) {
                    done = 1;
                    break;
                }
                // Nothing selected → select all
                for (int i = 0; i < n; ++i) {
                    sel[i] = 1;
                }
                print_pending_table(pl, sel);
                continue;
            }
            if (commit_hist_cnt == 0 || strcmp(commit_hist[commit_hist_cnt - 1], p) != 0) {
                if (commit_hist_cnt >= 32) {
                    memmove(commit_hist, commit_hist + 1, 31 * sizeof(commit_hist[0]));
                    commit_hist_cnt = 31;
                }
                strncpy(commit_hist[commit_hist_cnt], p, sizeof(commit_hist[0]) - 1);
                commit_hist[commit_hist_cnt][sizeof(commit_hist[0]) - 1] = '\0';
                ++commit_hist_cnt;
            }
            if (strcmp(p, "q") == 0 || strcmp(p, "quit") == 0) {
                printf("Commit cancelled.\n");
                free(sel);
                PendingList_destroy(pl);
                return;
            }
            if (strcmp(p, "d") == 0 || strcmp(p, "done") == 0) {
                done = 1;
                break;
            }
            if (strcmp(p, "0") == 0 || strcmp(p, "l") == 0 || strcmp(p, "list") == 0) {
                print_pending_table(pl, sel);
                continue;
            }
            if ((strncmp(p, "v ", 2) == 0) || (strncmp(p, "view ", 5) == 0) ||
                (strncmp(p, "show ", 5) == 0) || (strncmp(p, "diff ", 5) == 0)) {
                const char *q = strchr(p, ' ') + 1;
                if (!show_pending_diff_paged(pl, q)) {
                    printf("  ! invalid file '%s' (use v 1-%d or file name)\n", q, n);
                }
                continue;
            }
            if (strcmp(p, "*") == 0 || strcmp(p, "a") == 0) {
                for (int i = 0; i < n; ++i) {
                    sel[i] = 1;
                }
                print_pending_table(pl, sel);
                continue;
            }
            if (strcmp(p, "n") == 0) {
                for (int i = 0; i < n; ++i) {
                    sel[i] = 0;
                }
                print_pending_table(pl, sel);
                continue;
            }

            int any = 0;
            char *sp = nullptr;
            char *tok = strtok_r(p, " \t,", &sp);
            while (tok) {
                if (!parse_selection_token(tok, sel, n)) {
                    printf("  ! invalid: '%s' (use 1-%d or ranges)\n", tok, n);
                } else {
                    any = 1;
                }
                tok = strtok_r(nullptr, " \t,", &sp);
            }
            if (any) {
                print_pending_table(pl, sel);
            }
        }

        int nsel = 0;
        for (int i = 0; i < n; ++i) {
            nsel += sel[i];
        }
        if (nsel == 0) {
            printf("No files selected. Commit cancelled.\n");
            free(sel);
            PendingList_destroy(pl);
            return;
        }
        printf("About to commit %d/%d file(s).\n", nsel, n);
    }

    // Conflict resolution handling
    int global_res = -1;
    if (arg && *arg) {
        while (isspace((unsigned char)*arg)) {
            ++arg;
        }
        if (strcmp(arg, "--top") == 0 || strcmp(arg, "-t") == 0 || strcmp(arg, "top") == 0) {
            global_res = SB_CONFLICT_TOP;
        } else if (strcmp(arg, "--end") == 0 || strcmp(arg, "-e") == 0 || strcmp(arg, "end") == 0) {
            global_res = SB_CONFLICT_END;
        } else if (strcmp(arg, "--words") == 0 || strcmp(arg, "-w") == 0 || strcmp(arg, "words") == 0) {
            global_res = SB_CONFLICT_WORDS;
        } else if (strcmp(arg, "--replace") == 0 || strcmp(arg, "-r") == 0 || strcmp(arg, "replace") == 0) {
            global_res = SB_CONFLICT_REPLACE;
        } else if (strcmp(arg, "--markers") == 0 || strcmp(arg, "-m") == 0 || strcmp(arg, "markers") == 0) {
            global_res = SB_CONFLICT_MARKERS;
        }
    }

    if (global_res != -1) {
        PendingList_set_all_resolution(pl, (SbConflictResolution)global_res);
    } else if (num_conflicts > 0) {
        int apply_all_res = -1;
        for (int i = 0; i < n; ++i) {
            if (!sel[i]) {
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
                printf("    [s] Skip this file\n");
                printf("  Selection [1-5/s, add '!' for all remaining] (default: 4): ");
                fflush(stdout);

                struct termios saved_c;
                int has_tc_c = (isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &saved_c) == 0);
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

                int apply_all = (strchr(p, '!') != nullptr || strstr(p, "all") != nullptr);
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
                } else if (*p == 's' || strncmp(p, "skip", 4) == 0) {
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

    /* Confirmation and authentication
     * Restore canonical mode for the y/N prompt
     */
    struct termios saved2;
    int has_tc2 = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &saved2) == 0;
    if (has_tc2) {
        struct termios cooked2 = saved2;
        cooked2.c_lflag |= (ICANON | ECHO);
        tcsetattr(STDIN_FILENO, TCSANOW, &cooked2);
    }

    printf("Proceed? (y/N): ");
    fflush(stdout);
    char confirm[16];
    int ok = fgets(confirm, sizeof(confirm), stdin) != nullptr;
    if (has_tc2) {
        tcsetattr(STDIN_FILENO, TCSANOW, &saved2);
    }

    if (!ok || (confirm[strcspn(confirm, "\n")] = '\0',
                strcmp(confirm, "y") != 0 && strcmp(confirm, "yes") != 0)) {
        printf("Commit cancelled.\n");
        free(sel);
        PendingList_destroy(pl);
        return;
    }

    char pwd_buf[256] = {0};
    const char *pwd = nullptr;
    if (g_auto_commit_enabled && g_auto_commit_password[0] != '\0') {
        pwd = g_auto_commit_password;
    } else {
        if (read_password_prompt("Enter your password: ", pwd_buf, sizeof(pwd_buf)) == 0) {
            pwd = pwd_buf;
        }
    }

    if (!pwd || *pwd == '\0') {
        secure_zero(pwd_buf, sizeof(pwd_buf));
        fprintf(stderr, "commit: no password provided\n");
        free(sel);
        PendingList_destroy(pl);
        return;
    }

    // Build index array from selection
    int *indices = malloc((size_t)n * sizeof(int));
    if (!indices) {
        secure_zero(pwd_buf, sizeof(pwd_buf));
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

    int fs_result = Sandbox_commit_selected(g_sandbox, pw->pw_name, pwd, pl, indices, nidx);
    secure_zero(pwd_buf, sizeof(pwd_buf));
    free(indices);
    free(sel);
    PendingList_destroy(pl);

    if (fs_result < 0) {
        fprintf(stderr, "commit: authentication failed\n");
    } else if (fs_result == 0) {
        printf("Nothing was committed.\n");
    } else {
        printf("Committed %d file(s) to the real filesystem.\n", fs_result);
        populate_sandbox_mirror();
    }
}

/**
 * @brief Built-in: rollback [savepoint | history~N] — discard sandbox changes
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
            if (g_txlog) {
                TransactionLog_rollback(g_txlog);
            }
            if (g_in_sandbox_dir) {
                const char *home = getenv("HOME");
                if (home) {
                    chdir(home);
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

    // History rollback: history~N, ~N, HEAD~N
    int history_steps = 0;
    if (strncmp(arg, "history~", 8) == 0) {
        history_steps = parse_int_safe(arg + 8, 0);
    } else if (strncmp(arg, "HEAD~", 5) == 0) {
        history_steps = parse_int_safe(arg + 5, 0);
    } else if (arg[0] == '~') {
        history_steps = parse_int_safe(arg + 1, 0);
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
        if (g_txlog) {
            int sp_id = parse_int_safe(sp_name, 0);
            if (sp_id > 0) {
                TransactionLog_rollback_to(g_txlog, sp_id);
            }
        }
        populate_sandbox_mirror();
        printf("Rolled back sandbox changes to savepoint %s.\n", sp_name);
    } else {
        fprintf(stderr, "rollback: savepoint '%s' not found\n", sp_name);
    }
}

/**
 * @brief Built-in: savepoint [name] — create a rollback marker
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

    if (g_txlog) {
        TransactionLog_savepoint(g_txlog);
    }

    printf("Savepoint %s created. Use 'rollback %s' or 'rollback savepoint %s' to return to this point.\n", id_buf, id_buf, id_buf);
}

/**
 * @brief Execute pipeline of commands connected by pipes
 */
static void execute_pipeline(Command *first) {
    // Count commands in the pipeline
    int n = 0;
    for (Command *c = first; c && c->argc > 0; c = c->next) {
        ++n;
    }
    if (n == 0) {
        return;
    }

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
        /* Parent shell: wait for the container supervisor to finish so all
         * OverlayFS mounts referencing .work/<pid> are released before exit. */
        int forwarded_term = 0;
        while (waitpid(container_pid, nullptr, 0) < 0 && errno == EINTR) {
            if (g_terminate_sig != 0 && !forwarded_term) {
                kill(container_pid, SIGTERM);
                forwarded_term = 1;
            }
        }
        return;
    }

    /* Inside container supervisor child: restore default termination signals,
     * wipe sensitive parent credentials, and enter namespaces once. */
    signal(SIGTERM, SIG_DFL);
    signal(SIGHUP, SIG_DFL);
    signal(SIGQUIT, SIG_DFL);
    secure_zero(g_auto_commit_password, sizeof(g_auto_commit_password));
    if (g_container) {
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
            int fd = open(first->redir_append, O_WRONLY | O_CREAT | O_APPEND, 0666);
            if (fd == -1) {
                perror(first->redir_append);
                _exit(EXIT_FAILURE);
            }
            dup2(fd, STDOUT_FILENO);
            close(fd);
        } else if (first->redir_out) {
            int fd = open(first->redir_out, O_WRONLY | O_CREAT | O_TRUNC, 0666);
            if (fd == -1) {
                perror(first->redir_out);
                _exit(EXIT_FAILURE);
            }
            dup2(fd, STDOUT_FILENO);
            close(fd);
        }

        execvp(first->args[0], (char *const *)first->args);
        perror("execvp");
        _exit(EXIT_FAILURE);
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
                int fd = open(cmd->redir_append, O_WRONLY | O_CREAT | O_APPEND, 0666);
                if (fd == -1) {
                    perror(cmd->redir_append);
                    _exit(EXIT_FAILURE);
                }
                dup2(fd, STDOUT_FILENO);
                close(fd);
            } else if (cmd->redir_out) {
                int fd = open(cmd->redir_out, O_WRONLY | O_CREAT | O_TRUNC, 0666);
                if (fd == -1) {
                    perror(cmd->redir_out);
                    _exit(EXIT_FAILURE);
                }
                dup2(fd, STDOUT_FILENO);
                close(fd);
            }

            execvp(cmd->args[0], (char *const *)cmd->args);
            perror("execvp");
            _exit(EXIT_FAILURE);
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

    /* PulseAudio / Audio server */
    if (!getenv("PULSE_SERVER") && access("/mnt/wslg/PulseServer", F_OK) == 0) {
        setenv("PULSE_SERVER", "unix:/mnt/wslg/PulseServer", 1);
    }
}

int main(int argc, char **argv) {
    setlocale(LC_ALL, "");

    CliArgs args = cli_args_parse(argc, argv);
    if (args.show_help) {
        cli_args_print_usage(argv[0]);
        return 0;
    }

    if (args.strict_mode) {
        if (geteuid() == 0) {
            fprintf(stderr,
                    "sandboxshell: refusing to run --strict/--untrusted as root (UID 0).\n"
                    "Run as a regular unprivileged user instead (without sudo).\n");
            return EXIT_FAILURE;
        }
        if (args.auto_commit) {
            fprintf(stderr, "sandboxshell: --strict/--untrusted cannot be combined with --auto-commit\n");
            return EXIT_FAILURE;
        }
        if (args.allowed_write_count > 0) {
            fprintf(stderr, "sandboxshell: --strict/--untrusted cannot be combined with --allow-write\n");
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

    for (int i = 0; i < args.allowed_write_count; ++i) {
        SandboxError serr = Sandbox_allow_write(g_sandbox, args.allowed_write_paths[i]);
        if (serr != SANDBOX_SUCCESS) {
            fprintf(stderr, "sandboxshell: --allow-write %s: %s\n", args.allowed_write_paths[i], Sandbox_strerror(serr));
        }
    }

    /* Create sandbox mirror for the starting CWD and populate it with
     * the real directory contents (shallow copy-on-cd).
     */
    populate_sandbox_mirror();

    /* Container namespace isolation
     *Probes which Linux namespaces the kernel permits and prepares a
     * Container struct.  Container_enter() is called inside each child
     * fork() to apply the isolation.  Never returns nullptr.
     */
    g_container = Container_create(Sandbox_get_root(g_sandbox));
    if (g_strict_mode) {
        Container_set_strict(g_container, 1);
        printf("sandboxshell: strict/untrusted mode enabled (no-net, PID/IPC/mount isolation, seccomp, sensitive paths masked)\n");
    }

    // Transaction log
    g_txlog = TransactionLog_create(1024);
    if (!g_txlog) {
        fprintf(stderr, "sandboxshell: failed to create transaction log\n");
        Container_destroy(g_container);
        Sandbox_destroy(g_sandbox);
        return EXIT_FAILURE;
    }
    if (args.auto_commit) {
        struct passwd *pw = getpwuid(getuid());
        if (!pw) {
            fprintf(stderr, "sandboxshell: auto-commit: cannot determine current user\n");
            TransactionLog_destroy(g_txlog);
            Container_destroy(g_container);
            Sandbox_destroy(g_sandbox);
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

        if (pwd_buf[0] == '\0') {
            read_password_prompt("sandboxshell: Enter password to enable auto-commit: ", pwd_buf, sizeof(pwd_buf));
        }

        if (pwd_buf[0] == '\0' || !Sandbox_verify_password(pw->pw_name, pwd_buf)) {
            secure_zero(pwd_buf, sizeof(pwd_buf));
            fprintf(stderr, "sandboxshell: auto-commit: authentication failed\n");
            TransactionLog_destroy(g_txlog);
            Container_destroy(g_container);
            Sandbox_destroy(g_sandbox);
            return EXIT_FAILURE;
        }

        memcpy(g_auto_commit_password, pwd_buf, sizeof(g_auto_commit_password));
        secure_zero(pwd_buf, sizeof(pwd_buf));
        g_auto_commit_enabled = true;
        TransactionLog_set_auto_commit(g_txlog, 1);
        printf("sandboxshell: auto-commit enabled\n");
    } else {
        // Scrub SANDBOX_PASSWORD from environment even when --auto-commit is not used
        unsetenv("SANDBOX_PASSWORD");
    }

    // Autocomplete
    g_autocomplete = Autocomplete_create();
    if (g_autocomplete) {
        Autocomplete_add(g_autocomplete, "cd");
        Autocomplete_add(g_autocomplete, "pwd");
        Autocomplete_add(g_autocomplete, "commit");
        Autocomplete_add(g_autocomplete, "commit --top");
        Autocomplete_add(g_autocomplete, "commit --end");
        Autocomplete_add(g_autocomplete, "commit --words");
        Autocomplete_add(g_autocomplete, "commit --replace");
        Autocomplete_add(g_autocomplete, "commit --markers");
        Autocomplete_add(g_autocomplete, "rollback");
        Autocomplete_add(g_autocomplete, "status");
        Autocomplete_add(g_autocomplete, "show");
        Autocomplete_add(g_autocomplete, "list changes");
        Autocomplete_add(g_autocomplete, "list-changes");
        Autocomplete_add(g_autocomplete, "savepoint");
        Autocomplete_add(g_autocomplete, "exit");
        // Seed trie from system shell histories (bash/zsh/fish)
        history_load_system(g_autocomplete);
    }

    // Persistent history
    history_load();

    // Signal handling (sigaction without SA_RESTART so read() returns EINTR)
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
            if (g_terminate_sig == 0) {
                auto_commit_run();
            }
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

        /* sudo interception
         * Inside the sandbox's user namespace, the child process is already
         * mapped to UID 0 (namespace root) via uid_map.  The setuid bit on
         * /usr/bin/sudo is ignored by the kernel in user namespaces, so sudo
         * always fails.  We intercept it here in the parent and strip the
         * prefix so the real command runs directly with the namespace-root
         * privileges it already has.
         */
        if (!g_strict_mode && strncmp(input, "sudo", 4) == 0 &&
            (input[4] == ' ' || input[4] == '\0')) {
            const char *rest = input + 4;
            while (*rest == ' ') {
                ++rest;
            }

            // Strip well-known flags
            while (*rest == '-') {
                if (rest[1] == 'E' || rest[1] == 'n' || rest[1] == 'H') {
                    // Single-char flag, no argument
                    rest += 2;
                    while (*rest == ' ') {
                        ++rest;
                    }
                } else if (rest[1] == 'u') {
                    /* -u <user>: preserve the full sudo command so .sandbox_bin/sudo
                     * (or /usr/bin/sudo when root) switches to the target user. */
                    rest = input;
                    break;
                } else if (rest[1] == 'g') {
                    // -g <group>: skip flag + next token
                    rest += 2;
                    while (*rest == ' ') {
                        ++rest;
                    }
                    while (*rest && *rest != ' ') {
                        ++rest;
                    }
                    while (*rest == ' ') {
                        ++rest;
                    }
                } else if ((rest[1] == 'i' || rest[1] == 's') && (!rest[2] || rest[2] == ' ')) {
                    // -i / -s: launch the user's login shell
                    const char *sh = getenv("SHELL");
                    if (!sh) {
                        sh = "/bin/sh";
                    }
                    snprintf(input, RL_BUF_SIZE, "%s", sh);
                    ilen = strlen(input);
                    rest = input;
                    break;
                } else {
                    // Unknown flag — stop consuming flags
                    break;
                }
            }

            // Shift remaining command to the start of the buffer
            if (rest > input) {
                memmove(input, rest, strlen(rest) + 1);
                ilen = strlen(input);
                if (ilen == 0) {
                    continue;
                }
            }
        }

        // Built-ins checked before tokenisation

        if (strcmp(input, "exit") == 0) {
            auto_commit_run();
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

        if (strncmp(input, "commit", 6) == 0 &&
            (input[6] == '\0' || isspace((unsigned char)input[6]))) {
            const char *arg = input + 6;
            while (isspace((unsigned char)*arg)) {
                ++arg;
            }
            builtin_commit(arg);
            continue;
        }

        if (strncmp(input, "rollback", 8) == 0 &&
            (input[8] == '\0' || isspace((unsigned char)input[8]))) {
            const char *arg = input + 8;
            while (isspace((unsigned char)*arg)) {
                ++arg;
            }
            builtin_rollback(arg);
            continue;
        }

        if (strncmp(input, "savepoint", 9) == 0 &&
            (input[9] == '\0' || isspace((unsigned char)input[9]))) {
            const char *arg = input + 9;
            while (isspace((unsigned char)*arg)) {
                ++arg;
            }
            builtin_savepoint(arg);
            continue;
        }

        // status / list changes / show — show staged sandbox modifications and file diffs
        if ((strncmp(input, "list changes", 12) == 0 && (input[12] == '\0' || isspace((unsigned char)input[12]))) ||
            (strncmp(input, "list-changes", 12) == 0 && (input[12] == '\0' || isspace((unsigned char)input[12])))) {
            const char *arg = input + 12;
            builtin_list_changes(arg, 1);
            continue;
        }
        if (strncmp(input, "show", 4) == 0 && (input[4] == '\0' || isspace((unsigned char)input[4]))) {
            const char *arg = input + 4;
            builtin_list_changes(arg, 1);
            continue;
        }
        if (strncmp(input, "status", 6) == 0 && (input[6] == '\0' || isspace((unsigned char)input[6]))) {
            const char *arg = input + 6;
            builtin_list_changes(arg, 1);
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
                        while (cmd->next && cmd->next->argc > 0) {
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
                            char virt_target[4096];
                            if (target[0] == '/') {
                                snprintf(virt_target, sizeof(virt_target), "%s", target);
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

                            // 2. Check OverlayFS upper directory: <sandbox_root>/upper<virt_target>
                            if (!fallback) {
                                char upper_target[8192];
                                snprintf(upper_target, sizeof(upper_target), "%s/upper%s", Sandbox_get_root(g_sandbox), virt_target);
                                if (stat(upper_target, &mst) == 0 && S_ISDIR(mst.st_mode) &&
                                    chdir(upper_target) == 0) {
                                    g_in_sandbox_dir = true;
                                    populate_sandbox_mirror();
                                    fallback = true;
                                }
                            }

                            // 3. Check sandbox mirror directory: <sandbox_root><virt_target>
                            if (!fallback) {
                                char mirror_target[8192];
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
                    /* Populate sandbox mirror for the new directory */
                    populate_sandbox_mirror();
                }
                // cd swallows the entire pipe chain if any (cd | foo is nonsense)
                while (cmd->next && cmd->next->argc > 0) {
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
                while (cmd->next && cmd->next->argc > 0) {
                    cmd = cmd->next;
                }
            } else if (strcmp(cmd->args[0], "unset") == 0) {
                for (int i = 1; i < cmd->argc; ++i) {
                    unsetenv(cmd->args[i]);
                }
                while (cmd->next && cmd->next->argc > 0) {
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
                while (cmd->next && cmd->next->argc > 0) {
                    cmd = cmd->next;
                }
            } else {
                /* Collect the pipeline starting at this node, stopping
                 * at a node with argc == 0 (semicolon-introduced) or nullptr. */
                Command *pipe_head = cmd;

                // Find the last node in this pipeline
                Command *pipe_end = pipe_head;
                while (pipe_end->next && pipe_end->next->argc > 0) {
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
        auto_commit_run();
    }

    // Cleanup
    secure_zero(g_auto_commit_password, sizeof(g_auto_commit_password));
    history_save();
    history_free();
    if (g_autocomplete) {
        Autocomplete_destroy(g_autocomplete);
    }
    if (g_txlog) {
        TransactionLog_destroy(g_txlog);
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

    return (g_terminate_sig != 0) ? (128 + (int)g_terminate_sig) : 0;
}
