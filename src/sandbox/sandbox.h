#ifndef SANDBOX_H
#define SANDBOX_H

/**
 * Filesystem Sandbox & Change Tracking Engine for SandboxShell
 * This header defines the primary filesystem isolation and commit engine.
 * It provides:
 *   - Ephemeral Sandbox Mirror Management (/var/tmp/sandbox_XXXXXX)
 *   - CRC-32 Content-Based Change Detection with Metadata Sidecars
 *   - Conflict Detection & Three-Way Resolution Strategies (TOP, END, WORDS, etc.)
 *   - Multi-Tier Operating System Password Verification (PAM / Shadow / unix_chkpwd)
 *   - Granular Selective Commit and Pending Item Collection
 *   - Snapshot-Based Savepoints and History Rollback Engines
 */

#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @enum SandboxError
 * @brief Error classification codes returned by Sandbox operations.
 */
typedef enum {
    SANDBOX_SUCCESS = 0, // Operation completed successfully
    SANDBOX_ERROR_CREATE = 1, // Failed to create sandbox directory or mirror
    SANDBOX_ERROR_COPY = 2, // Failed to mirror or copy file into sandbox
    SANDBOX_ERROR_CHROOT = 3, // Chroot or namespace transition failed
    SANDBOX_ERROR_EXECUTE = 4, // Fork or exec failure during command execution
    SANDBOX_ERROR_CLEANUP = 5, // Failed to unmount or remove sandbox tree
    SANDBOX_ERROR_INVALID_PATH = 6, // Provided path is invalid or non-existent
} SandboxError;

/**
 * @enum SandboxCommitError
 * @brief Negative status codes returned by Sandbox_commit / Sandbox_commit_selected.
 */
typedef enum {
    SB_COMMIT_ERR_AUTH = -1, // Authentication failed or invalid arguments
    SB_COMMIT_ERR_BUSY = -2, // Commit lock busy (another session is committing)
    SB_COMMIT_ERR_CONFLICT = -3, // Host file modified concurrently after collect
    SB_COMMIT_ERR_IO = -4, // I/O failure during commit (batch rolled back)
    SB_COMMIT_ERR_PERM = -5, // Root privileges required and elevation via sudo failed
} SandboxCommitError;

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
    char sandbox_root[4096]; // Path to sandbox root directory (PATH_MAX)
    char *allowed_writes[256]; // Paths allowed to be written to directly
    int allowed_write_count; // Count of active allowed to write paths
    int is_active; // 1 = active; 0 = inactive / destroyed
    pid_t sandbox_pid; // Process ID of sandboxed child
    int savepoint_counter; // Per-instance savepoint auto-increment counter
    int hist_counter; // Per-instance command history checkpoint counter
    int64_t baseline_sec; // Session baseline timestamp (CLOCK_REALTIME sec)
    int64_t baseline_nsec; // Session baseline timestamp (CLOCK_REALTIME nsec)
} Sandbox;

/**
 * @enum SbPendingKind
 * @brief Classification of changes detected within the sandbox mirror.
 */
typedef enum {
    SB_PENDING_NEW = 0, // File created in sandbox; does not exist on host
    SB_PENDING_MODIFY = 1, // File exists on host but was modified in sandbox
    SB_PENDING_DELETE = 2, // File deleted or marked with OverlayFS whiteout
    SB_PENDING_CONFLICT = 3 // File modified in sandbox AND changed on host
} SbPendingKind;

/**
 * @enum SbConflictResolution
 * @brief Merge and conflict resolution strategies for concurrent file edits.
 */
typedef enum {
    SB_CONFLICT_REPLACE = 0, // Overwrite real host file with sandbox version
    SB_CONFLICT_TOP = 1, // Prepend sandbox content to top of host file
    SB_CONFLICT_END = 2, // Append sandbox content to bottom of host file
    SB_CONFLICT_WORDS = 3, // Replace differing words using LCS word diff
    SB_CONFLICT_MARKERS = 4, // Insert git-style <<<<<<< / ======= markers
    SB_CONFLICT_SKIP = 5 // Skip committing this file; retain pending state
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
    char real_path[4096]; // Absolute real-FS destination path (PATH_MAX)
    char src_path[4096]; // Sandbox source path (empty for DELETE)
    char whiteout_path[4096]; // OverlayFS whiteout path to remove after commit
    int is_symlink; // 1 = symlink; 0 = regular file/directory
    int is_delete_conflict; // 1 = DELETE conflicts with concurrent host edit
    int host_existed; // 1 = host file existed at collect time
    uint32_t host_crc; // Host regular-file CRC-32 at collect time
    int64_t host_mtime_sec; // Host mtime seconds at collect time
    int64_t host_mtime_nsec; // Host mtime nanoseconds at collect time
    int64_t old_size; // Host file size in bytes before change
    int64_t new_size; // Sandbox file size in bytes after change
    int64_t size_delta; // Net disk size change (new_size - old_size)
} PendingEntry;

/**
 * @struct PendingList
 * @brief Opaque container managing dynamic collection of PendingEntry records.
 */
typedef struct {
    PendingEntry *items;
    int count;
    int capacity;
} PendingList;

/**
 * @brief Collect all pending changes into a dynamically allocated PendingList.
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
 * @enum SbSortField
 * @brief Supported sort keys for pending sandbox change lists.
 */
typedef enum {
    SB_SORT_NONE = 0,
    SB_SORT_PATH = 1,   // Full real_path lexicographical order
    SB_SORT_NAME = 2,   // File basename lexicographical order
    SB_SORT_SIZE = 3,   // Net size_delta order
    SB_SORT_STATUS = 4, // Status priority (CONFLICT, NEW, MODIFY, DELETE)
} SbSortField;

/**
 * @struct PendingFilterSort
 * @brief Filter and sort criteria applied to a PendingList view.
 */
typedef struct {
    const char *path_filter; // Substring or glob (*, ?) matched against real_path
    const char *name_filter; // Substring or glob (*, ?) matched against basename
    int status_mask;         // 0 = all; otherwise bitmask of (1 << SbPendingKind)
    SbSortField sort_by;     // Sort key (SB_SORT_NONE = keep discovery order)
    int sort_desc;           // 1 = descending, 0 = ascending
} PendingFilterSort;

/**
 * @brief Test whether a single PendingEntry satisfies the given filter options.
 */
int PendingList_entry_matches(const PendingEntry *entry, const PendingFilterSort *opts);

/**
 * @brief Build a filtered & sorted index view into `pl` without mutating `pl`.
 * @param pl          Source PendingList.
 * @param opts        Filter and sort options (NULL = all entries in original order).
 * @param out_indices Caller-allocated array of at least PendingList_count(pl) ints.
 * @return Number of indices written to out_indices.
 */
int PendingList_build_view(const PendingList *pl, const PendingFilterSort *opts, int *out_indices);

/**
 * @brief Filter and sort a PendingList in-place.
 */
void PendingList_filter_and_sort(PendingList *pl, const PendingFilterSort *opts);

/**
 * @brief Compute net, increased, and decreased disk size across all pending entries.
 * @param pl Pointer to PendingList.
 * @param out_added Optional pointer receiving total bytes added (sum of positive deltas).
 * @param out_removed Optional pointer receiving total bytes removed (sum of negative delta magnitudes).
 * @return Net disk size change in bytes (new_size - old_size).
 */
int64_t PendingList_total_size_delta(const PendingList *pl, int64_t *out_added, int64_t *out_removed);

/**
 * @brief Display a colorized content diff for a single PendingEntry to stdout.
 * @param e Pointer to the PendingEntry to inspect.
 */
void Sandbox_print_entry_diff(const PendingEntry *e);

/**
 * @brief Acquire the per-UID global commit lock (non-blocking flock with timeout).
 * @param sandbox Active sandbox (used to place lock in the same non-overlaid parent dir).
 * @param timeout_ms Maximum time in milliseconds to wait for another session's commit.
 * @return Lock file descriptor (>= 0) on success, or -1 on timeout/error.
 */
int Sandbox_acquire_commit_lock(const Sandbox *sandbox, int timeout_ms);

/**
 * @brief Release a commit lock acquired via Sandbox_acquire_commit_lock().
 * @param lock_fd Lock file descriptor (no-op if < 0).
 */
void Sandbox_release_commit_lock(int lock_fd);

/**
 * @brief Internal entry point invoked via `sudo` to commit system paths that
 *        require root privileges while preserving atomicity and rollback.
 * @param sandbox_root  Sandbox root directory path.
 * @param manifest_path Path to the binary commit manifest inside sandbox_root/.work/.
 * @return Process exit code (0 if result written, non-zero on fatal error).
 */
int Sandbox_run_commit_helper(const char *sandbox_root, const char *manifest_path);

/**
 * @brief Selectively commit specified pending entries to the real filesystem.
 * @param sandbox Active sandbox.
 * @param username Host OS username.
 * @param password Host OS password.
 * @param list Pending list from Sandbox_collect_pending().
 * @param selected Array of 0-based indices into list to commit.
 * @param n_selected Number of elements in selected array.
 * @return Number of files committed, or -1 on authentication error.
 */
int Sandbox_commit_selected(Sandbox *sandbox, const char *username, const char *password, PendingList *list, const int *selected, int n_selected);

/**
 * @brief Create and initialize a new filesystem sandbox environment.
 * @return Pointer to Sandbox, or NULL on error.
 */
Sandbox *Sandbox_create();

/**
 * @brief Register a real host filesystem path for direct (unsandboxed) writes.
 * @param sandbox Active sandbox.
 * @param path Absolute path on host.
 * @return SANDBOX_SUCCESS, or SANDBOX_ERROR_INVALID_PATH.
 */
SandboxError Sandbox_allow_write(Sandbox *sandbox, const char *path);

/**
 * @brief Copy a file or directory tree from host into the sandbox mirror.
 * @param sandbox Active sandbox.
 * @param real_path Source path on host.
 * @param sandbox_path Target destination path inside sandbox mirror.
 * @return SANDBOX_SUCCESS on success, or error code.
 */
SandboxError Sandbox_copy_file(Sandbox *sandbox, const char *real_path, const char *sandbox_path);

/**
 * @brief Execute a command within the sandboxed filesystem view.
 * @param sandbox Active sandbox.
 * @param argv NULL-terminated argument vector.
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
 * @param path Path to check.
 * @return 1 if allowed, 0 if sandboxed.
 */
int Sandbox_can_write(Sandbox *sandbox, const char *path);

/**
 * @brief Clean up and destroy the sandbox environment.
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
 * @param sandbox Active sandbox.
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
 * @param sandbox Active sandbox.
 * @param real_path Absolute host path of mirrored file.
 */
void Sandbox_write_mirror_hash(Sandbox *sandbox, const char *real_path);

/**
 * @brief Check if a baseline sidecar CRC file exists for real_path.
 * @param sandbox Active sandbox.
 * @param real_path Absolute host path.
 * @return 1 if sidecar exists, 0 otherwise.
 */
int Sandbox_has_sidecar(Sandbox *sandbox, const char *real_path);

/**
 * @brief Read baseline CRC-32 value from sidecar file.
 * @param sandbox Active sandbox.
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
 * @param sandbox Active sandbox.
 * @param real_path Absolute host path.
 */
void Sandbox_remove_sidecar(Sandbox *sandbox, const char *real_path);

/**
 * @brief Create a named savepoint snapshot of the current sandbox state.
 * @param sandbox Active sandbox.
 * @param name Savepoint identifier name (or NULL for auto-numbering).
 * @param out_id Output buffer to receive generated ID string.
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
 * @brief Selectively discard specific staged changes from the sandbox without
 *        affecting other pending modifications or touching the real host FS.
 * @param sandbox    Active sandbox.
 * @param list       Pending list obtained from Sandbox_collect_pending().
 * @param selected   Array of 0-based indices into list to roll back.
 * @param n_selected Number of elements in selected array.
 * @return Number of entries rolled back (>= 0), or -1 on invalid arguments.
 */
int Sandbox_rollback_selected(Sandbox *sandbox, PendingList *list, const int *selected, int n_selected);

/**
 * @brief Roll back the sandbox state to a designated savepoint.
 * @param sandbox Active sandbox.
 * @param name Savepoint name or ID string.
 * @return 0 on success, -1 if not found.
 */
int Sandbox_rollback_to_savepoint(Sandbox *sandbox, const char *name);

/**
 * @brief Roll back sandbox filesystem state to N commands ago.
 * @param sandbox Active sandbox.
 * @param steps Number of commands to rewind (e.g. 1 for ~1).
 * @return 0 on success, -1 if steps out of range.
 */
int Sandbox_rollback_history(Sandbox *sandbox, int steps);

#ifdef __cplusplus
}
#endif

#endif /* SANDBOX_H */
