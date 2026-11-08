#ifndef SANDBOX_H
#define SANDBOX_H

/**
 * ============================================================================
 * Filesystem Sandbox & Change Tracking Engine for SandboxShell
 * ============================================================================
 *
 * This header defines the primary filesystem isolation and commit engine.
 * It provides:
 *   - Ephemeral Sandbox Mirror Management (/tmp/sandbox_XXXXXX)
 *   - CRC-32 Content-Based Change Detection with Metadata Sidecars
 *   - Conflict Detection & Three-Way Resolution Strategies (TOP, END, WORDS, etc.)
 *   - Multi-Tier Operating System Password Verification (PAM / Shadow / unix_chkpwd)
 *   - Granular Selective Commit and Pending Item Collection
 *   - Snapshot-Based Savepoints and History Rollback Engines
 * ============================================================================
 */

#include <stdint.h>    /* uint32_t: standard fixed-width CRC-32 hash scalar */
#include <sys/types.h> /* pid_t, size_t, time_t: POSIX system scalar types  */

/**
 * @enum SandboxError
 * @brief Error classification codes returned by Sandbox operations.
 */
typedef enum {
    SANDBOX_SUCCESS = 0,            /**< Operation completed successfully              */
    SANDBOX_ERROR_CREATE = 1,       /**< Failed to create sandbox directory or mirror  */
    SANDBOX_ERROR_COPY = 2,         /**< Failed to mirror or copy file into sandbox    */
    SANDBOX_ERROR_CHROOT = 3,       /**< Chroot or namespace transition failed         */
    SANDBOX_ERROR_EXECUTE = 4,      /**< Fork or exec failure during command execution */
    SANDBOX_ERROR_CLEANUP = 5,      /**< Failed to unmount or remove sandbox tree      */
    SANDBOX_ERROR_INVALID_PATH = 6, /**< Provided path is invalid or non-existent      */
} SandboxError;

/**
 * @struct Sandbox
 * @brief Represents an active filesystem sandbox instance.
 *
 * @var Sandbox::sandbox_root
 *   Absolute path on the host filesystem where sandbox mirror files, overlay
 *   upperdirs, metadata sidecars, and checkpoints reside.
 * @var Sandbox::allowed_writes
 *   Array of real host paths explicitly permitted for direct, unsandboxed writes.
 * @var Sandbox::allowed_write_count
 *   Number of entries currently stored in allowed_writes.
 * @var Sandbox::is_active
 *   Flag indicating whether the sandbox environment is active (1) or closed (0).
 * @var Sandbox::sandbox_pid
 *   PID of active child process inside the sandbox, or 0.
 */
typedef struct {
    char sandbox_root[4096];   /* Path to sandbox root directory (PATH_MAX) */
    char *allowed_writes[256]; /* Paths allowed to be written to directly   */
    int allowed_write_count;   /* Count of active allowed write paths       */
    int is_active;             /* 1 = active; 0 = inactive / destroyed      */
    pid_t sandbox_pid;         /* Process ID of sandboxed child             */
} Sandbox;

/**
 * @enum SbPendingKind
 * @brief Classification of changes detected within the sandbox mirror.
 */
typedef enum {
    SB_PENDING_NEW = 0,     /**< File created in sandbox; does not exist on host */
    SB_PENDING_MODIFY = 1,  /**< File exists on host but was modified in sandbox */
    SB_PENDING_DELETE = 2,  /**< File deleted or marked with OverlayFS whiteout  */
    SB_PENDING_CONFLICT = 3 /**< File modified in sandbox AND changed on host   */
} SbPendingKind;

/**
 * @enum SbConflictResolution
 * @brief Merge and conflict resolution strategies for concurrent file edits.
 */
typedef enum {
    SB_CONFLICT_REPLACE = 0, /**< Overwrite real host file with sandbox version    */
    SB_CONFLICT_TOP = 1,     /**< Prepend sandbox content to top of host file      */
    SB_CONFLICT_END = 2,     /**< Append sandbox content to bottom of host file    */
    SB_CONFLICT_WORDS = 3,   /**< Replace differing words using LCS word diff      */
    SB_CONFLICT_MARKERS = 4, /**< Insert git-style <<<<<<< / ======= markers       */
    SB_CONFLICT_SKIP = 5     /**< Skip committing this file; retain pending state  */
} SbConflictResolution;

/**
 * @struct PendingEntry
 * @brief Describes a single staged filesystem mutation.
 *
 * @var PendingEntry::kind
 *   Change classification (NEW, MODIFY, DELETE, CONFLICT).
 * @var PendingEntry::conflict_resolution
 *   Selected resolution strategy if kind == SB_PENDING_CONFLICT.
 * @var PendingEntry::real_path
 *   Absolute target destination path on the real host filesystem.
 * @var PendingEntry::src_path
 *   Path to source file in sandbox (empty string if kind == DELETE).
 * @var PendingEntry::is_symlink
 *   Flag (1 = symbolic link, 0 = regular file or directory).
 */
typedef struct {
    SbPendingKind kind;
    SbConflictResolution conflict_resolution;
    char real_path[4096]; /* Absolute real-FS destination path (PATH_MAX) */
    char src_path[4096];  /* Sandbox source path (empty for DELETE)       */
    int is_symlink;       /* 1 = symlink; 0 = regular file/directory      */
} PendingEntry;

/**
 * @struct PendingList
 * @brief Opaque container managing dynamic collection of PendingEntry records.
 */
typedef struct PendingList PendingList;

/**
 * @brief Collect all pending changes into a dynamically allocated PendingList.
 *
 * Algorithm:
 *   1. Traverses the OverlayFS upper directory via nftw(3) to gather package
 *      manager and system file writes.
 *   2. Traverses the sandbox workspace mirror directory via nftw(3).
 *   3. Compares each sandbox file against its host counterpart:
 *      - Checks existence on host (if absent, marks SB_PENDING_NEW).
 *      - Computes current CRC-32 and compares against baseline sidecar CRC
 *        recorded when mirrored.
 *      - Detects conflicts if host file was also modified since mirroring.
 *   4. Traverses `.sandbox_meta/` to identify deleted files (whiteouts).
 *   5. Populates and returns heap-allocated PendingList.
 *
 * @param sandbox Active sandbox instance.
 * @return Allocated PendingList pointer, or NULL on error. Free with PendingList_destroy().
 */
PendingList *Sandbox_collect_pending(Sandbox *sandbox);

/**
 * @brief Get total number of pending entries in the list.
 * @param pl Pointer to PendingList.
 * @return Number of entries, or 0 if list is NULL.
 */
int PendingList_count(const PendingList *pl);

/**
 * @brief Retrieve a pointer to the entry at index i.
 * @param pl Pointer to PendingList.
 * @param i  0-based index.
 * @return Constant pointer to PendingEntry, or NULL if out of bounds.
 */
const PendingEntry *PendingList_get(const PendingList *pl, int i);

/**
 * @brief Set the conflict resolution strategy for a specific entry.
 * @param pl  Pointer to PendingList.
 * @param i   0-based index.
 * @param res Conflict resolution enum (REPLACE, TOP, END, WORDS, MARKERS, SKIP).
 */
void PendingList_set_resolution(PendingList *pl, int i, SbConflictResolution res);

/**
 * @brief Set the conflict resolution strategy for all entries in the list.
 * @param pl  Pointer to PendingList.
 * @param res Conflict resolution enum.
 */
void PendingList_set_all_resolution(PendingList *pl, SbConflictResolution res);

/**
 * @brief Merge a conflicted sandbox file into the host file using the chosen strategy.
 *
 * Algorithm:
 *   - SB_CONFLICT_TOP: Reads both files into memory; writes sandbox content
 *     followed immediately by host content into destination.
 *   - SB_CONFLICT_END: Writes host content followed by sandbox content.
 *   - SB_CONFLICT_WORDS: Tokenizes both files into word and whitespace tokens;
 *     computes Longest Common Subsequence (LCS) matrix via dynamic programming;
 *     replaces differing tokens from sandbox into host file.
 *   - SB_CONFLICT_REPLACE: Directly copies sandbox file over host destination.
 *   - SB_CONFLICT_MARKERS: Emits "<<<<<<< REAL (HOST)\n", real text, "=======\n",
 *     sandbox text, and ">>>>>>> SANDBOX\n".
 *
 * @param src Source path in sandbox.
 * @param dst Destination path on host filesystem.
 * @param res Selected resolution strategy.
 * @return 0 on success, -1 on I/O or merge failure.
 */
int Sandbox_apply_conflict_merge(const char *src, const char *dst, SbConflictResolution res);

/**
 * @brief Free a PendingList allocated by Sandbox_collect_pending().
 * @param pl Pointer to PendingList (safely ignored if NULL).
 */
void PendingList_destroy(PendingList *pl);

/**
 * @brief Selectively commit specified pending entries to the real filesystem.
 *
 * Algorithm:
 *   1. Validates OS credentials using `Sandbox_verify_password()`. Returns -1 on failure.
 *   2. Sets up path filters matching only the paths indexed in `selected[]`.
 *   3. Walks upper overlay and mirror directories, committing only files
 *      passing filter.
 *   4. For conflicted files, invokes `Sandbox_apply_conflict_merge()` with the
 *      configured resolution.
 *   5. Updates baseline sidecar CRC hashes for committed files.
 *   6. Returns total count of successfully committed files.
 *
 * @param sandbox    Active sandbox.
 * @param username   Host OS username.
 * @param password   Host OS password.
 * @param list       Pending list from Sandbox_collect_pending().
 * @param selected   Array of 0-based indices into list to commit.
 * @param n_selected Number of elements in selected array.
 * @return Number of files committed, or -1 on authentication error.
 */
int Sandbox_commit_selected(Sandbox *sandbox, const char *username, const char *password, PendingList *list, const int *selected, int n_selected);

/**
 * @brief Create and initialize a new filesystem sandbox environment.
 *
 * Algorithm:
 *   1. Allocates zero-initialized Sandbox struct on heap.
 *   2. Generates unique temporary root path under `/tmp/sandbox_XXXXXX` using mkdtemp(3).
 *   3. Sets permissions of root directory to 0700.
 *   4. Initializes allowed write lists and flags.
 *   5. Returns pointer to created Sandbox instance.
 *
 * @return Pointer to Sandbox, or NULL on error.
 */
Sandbox *Sandbox_create(void);

/**
 * @brief Register a real host filesystem path for direct (unsandboxed) writes.
 * @param sandbox Active sandbox.
 * @param path    Absolute path on host.
 * @return SANDBOX_SUCCESS, or SANDBOX_ERROR_INVALID_PATH.
 */
SandboxError Sandbox_allow_write(Sandbox *sandbox, const char *path);

/**
 * @brief Copy a file or directory tree from host into the sandbox mirror.
 * @param sandbox      Active sandbox.
 * @param real_path    Source path on host.
 * @param sandbox_path Target destination path inside sandbox mirror.
 * @return SANDBOX_SUCCESS on success, or error code.
 */
SandboxError Sandbox_copy_file(Sandbox *sandbox, const char *real_path, const char *sandbox_path);

/**
 * @brief Execute a command within the sandboxed filesystem view.
 * @param sandbox Active sandbox.
 * @param argv    NULL-terminated argument vector.
 * @return SANDBOX_SUCCESS on success, or execution error code.
 */
SandboxError Sandbox_execute(Sandbox *sandbox, char *const *argv);

/**
 * @brief Get absolute root directory path of the sandbox.
 * @param sandbox Active sandbox.
 * @return String pointer to sandbox root path.
 */
const char *Sandbox_get_root(Sandbox *sandbox);

/**
 * @brief Check whether a real host path is allowed to be written directly.
 * @param sandbox Active sandbox.
 * @param path    Path to check.
 * @return 1 if allowed, 0 if sandboxed.
 */
int Sandbox_can_write(Sandbox *sandbox, const char *path);

/**
 * @brief Clean up and destroy the sandbox environment.
 *
 * Algorithm:
 *   1. Recursively removes sandbox temporary directory tree using nftw(3).
 *   2. Frees all allocated write path strings.
 *   3. Frees Sandbox structure memory.
 *
 * @param sandbox Active sandbox.
 * @return SANDBOX_SUCCESS on success.
 */
SandboxError Sandbox_destroy(Sandbox *sandbox);

/**
 * @brief Get human-readable description for SandboxError enum.
 * @param error Error enum value.
 * @return Constant string description.
 */
const char *Sandbox_strerror(SandboxError error);

/**
 * @brief Print listing of all pending changes staged in the sandbox to stdout.
 * @param sandbox Active sandbox.
 */
void Sandbox_print_pending(Sandbox *sandbox);

/**
 * @brief Commit all staged changes to the real filesystem after authentication.
 *
 * Algorithm:
 *   1. Verifies user password using multi-tier OS authentication.
 *   2. Phase 0: Walks overlay upper directory (`upper/`), applying system files,
 *      packages, and config modifications to host root.
 *   3. Phase 1: Walks sandbox CWD mirror, applying regular and new files.
 *   4. Phase 2: Walks `.sandbox_meta/` sidecars to delete files deleted in sandbox.
 *   5. Returns total count of files committed.
 *
 * @param sandbox  Active sandbox.
 * @param username Current OS username.
 * @param password User login password.
 * @return Number of files committed on success; -1 on auth failure.
 */
int Sandbox_commit(Sandbox *sandbox, const char *username, const char *password);

/**
 * @brief Verify host operating system credentials.
 *
 * Multi-Tier Authentication Protocol:
 *   1. /etc/shadow via getspnam(3) and crypt(3) (if caller has shadow group access).
 *   2. unix_chkpwd setuid helper pipe (works for unprivileged users on PAM systems).
 *   3. /etc/passwd crypt(3) hash fallback (for non-shadow legacy Unix systems).
 *
 * @param username Host OS username.
 * @param password Login password to authenticate.
 * @return 1 if valid, 0 if invalid or denied.
 */
int Sandbox_verify_password(const char *username, const char *password);

/**
 * @brief Record baseline CRC-32 checksum for a mirrored host file into a sidecar.
 * @param sandbox   Active sandbox.
 * @param real_path Absolute host path of mirrored file.
 */
void Sandbox_write_mirror_hash(Sandbox *sandbox, const char *real_path);

/**
 * @brief Check if a baseline sidecar CRC file exists for real_path.
 * @param sandbox   Active sandbox.
 * @param real_path Absolute host path.
 * @return 1 if sidecar exists, 0 otherwise.
 */
int Sandbox_has_sidecar(Sandbox *sandbox, const char *real_path);

/**
 * @brief Read baseline CRC-32 value from sidecar file.
 * @param sandbox   Active sandbox.
 * @param real_path Absolute host path.
 * @return Baseline CRC-32 scalar, or 0 if absent.
 */
uint32_t Sandbox_read_sidecar_crc(Sandbox *sandbox, const char *real_path);

/**
 * @brief Calculate IEEE 802.3 CRC-32 checksum of a file.
 * @param path File path to hash.
 * @return Computed CRC-32 value.
 */
uint32_t Sandbox_calc_crc(const char *path);

/**
 * @brief Remove baseline CRC sidecar for a given path.
 * @param sandbox   Active sandbox.
 * @param real_path Absolute host path.
 */
void Sandbox_remove_sidecar(Sandbox *sandbox, const char *real_path);

/**
 * @brief Create a named savepoint snapshot of the current sandbox state.
 * @param sandbox     Active sandbox.
 * @param name        Savepoint identifier name (or NULL for auto-numbering).
 * @param out_id      Output buffer to receive generated ID string.
 * @param out_id_size Size of out_id buffer.
 * @return 0 on success, -1 on error.
 */
int Sandbox_savepoint_create(Sandbox *sandbox, const char *name, char *out_id, size_t out_id_size);

/**
 * @brief Record automatic history checkpoint before command execution.
 * @param sandbox Active sandbox.
 * @param cmd_str Command string executed.
 * @return History index (>= 1), or -1 on error.
 */
int Sandbox_checkpoint_history(Sandbox *sandbox, const char *cmd_str);

/**
 * @brief Roll back the sandbox to the initial clean state, discarding all changes.
 * @param sandbox Active sandbox.
 * @return 0 on success, -1 on error.
 */
int Sandbox_rollback_all(Sandbox *sandbox);

/**
 * @brief Roll back the sandbox state to a designated savepoint.
 * @param sandbox Active sandbox.
 * @param name    Savepoint name or ID string.
 * @return 0 on success, -1 if not found.
 */
int Sandbox_rollback_to_savepoint(Sandbox *sandbox, const char *name);

/**
 * @brief Roll back sandbox filesystem state to N commands ago.
 * @param sandbox Active sandbox.
 * @param steps   Number of commands to rewind (e.g. 1 for ~1).
 * @return 0 on success, -1 if steps out of range.
 */
int Sandbox_rollback_history(Sandbox *sandbox, int steps);

#endif /* SANDBOX_H */
