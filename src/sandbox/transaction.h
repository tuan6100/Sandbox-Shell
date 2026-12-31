#ifndef TRANSACTION_H
#define TRANSACTION_H

/**
 * @file transaction.h
 * @brief Transactional Commit, Isolation, Pending Inspection & Rollback API for SandboxShell
 *
 * This header defines the transactional filesystem layer built on top of Sandbox:
 *   - Transaction Isolation Levels (Read Committed, Repeatable Read, and Serializable
 *     single-session concurrency control)
 *   - Workspace Snapshot Capture (CoW FICLONE reflink + copy fallback) & Atomic Refresh
 *   - Pending Change Discovery, Filtering, Sorting & Colorized Diff Inspection
 *   - Commit Isolation (per-UID global flock serialization & TOCTOU re-validation)
 *   - Atomic All-or-Nothing Batch Commit with Backup/Undo Rollback & Sudo Elevation
 *   - Three-Way Conflict Resolution Strategies (REPLACE, TOP, END, WORDS, MARKERS, SKIP)
 *   - Deduplicated Snapshot Savepoints, History Checkpoints & Full/Selective Rollback
 *
 * Transaction Isolation Levels:
 *   1. READ COMMITTED:
 *      - OverlayFS mounts directly against the live host directory (`lowerdir=<host>`).
 *      - Guarantees: Prevents Dirty Reads (uncommitted edits in other sandboxes stay isolated
 *        inside their private `upper/` trees until explicitly committed).
 *      - Trade-offs: Instant 0 ms startup and 0 B extra disk; external IDE saves appear
 *        immediately inside the sandbox. However, concurrent commits or direct host file
 *        modifications/deletions remain visible mid-session (Non-Repeatable Reads and
 *        Phantom Reads are possible).
 *
 *   2. REPEATABLE READ:
 *      - Captures an immutable point-in-time baseline (`<sandbox_root>/lower_snap<dir>`) of
 *        the workspace (and any `--snapshot-path` directories) via `ioctl(FICLONE)` zero-copy
 *        CoW reflink with buffered copy fallback, and overlays `lower_snap` with a dedicated
 *        `upper_snap/` write layer.
 *      - Guarantees: Prevents Dirty Reads, Non-Repeatable Reads, and Phantom Reads inside
 *        snapshotted roots. External host edits/deletions and concurrent commits from other
 *        sandboxes do not alter reads until `sbx snapshot refresh` (or per-file sync after a
 *        partial commit). Conflict detection verifies host state against the true T0 BASE
 *        checksum (immune to preserved mtimes; detects Modify/Delete, Delete/Modify, Add/Add).
 *      - Trade-offs: On non-reflink filesystems (ext4), physical copy size is bounded by
 *        `--snapshot-budget` and falls back to Read Committed with a warning if exceeded.
 *
 *   3. SERIALIZABLE:
 *      - Combines full Repeatable Read snapshot isolation (`lower_snap` / `upper_snap`) with
 *        an exclusive per-UID kernel `flock(LOCK_EX | LOCK_NB)` session lock so at most ONE
 *        sandbox session may run at a time for the current user.
 *      - Guarantees: Eliminates concurrent inter-sandbox write conflicts and write skew
 *        entirely while also isolating reads from external host file edits. The kernel
 *        releases the lock automatically on process exit or SIGKILL (never leaves stale locks).
 *
 * Isolation Summary:
 *
 * | Level | Dirty Read | Non-Repeatable | Phantom Read | Concurrent Sandboxes |
 * | :--- | :--- | :--- | :--- | :--- |
 * | READ_COMMITTED | Prevented | Possible | Possible | Allowed (LOCK_SH) |
 * | REPEATABLE_READ | Prevented | Prevented | Prevented | Allowed (LOCK_SH) |
 * | SERIALIZABLE | Prevented | Prevented | Prevented | Blocked (LOCK_EX) |
 */

#include "sandbox.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Maximum number of independent snapshot roots tracked per transaction session. */
#define SB_MAX_SNAPSHOT_ROOTS 32
/** Default maximum failed commit password attempts before automatic full rollback. */
#define SB_DEFAULT_MAX_AUTH_ATTEMPTS 5

/**
 * @enum SbIsolationLevel
 * @brief Transaction isolation level governing snapshot reads and session concurrency.
 */
typedef enum {
    SB_ISOLATION_READ_COMMITTED = 0, ///< Live host lowerdir; shared session lock (default)
    SB_ISOLATION_REPEATABLE_READ = 1, ///< Point-in-time lower_snap (Repeatable Read / Snapshot Isolation)
    SB_ISOLATION_SERIALIZABLE = 2 ///< Repeatable Read snapshot + exclusive single-sandbox session lock
} SbIsolationLevel;

/**
 * @struct TransactionIsolation
 * @brief Per-sandbox transaction isolation and point-in-time snapshot state.
 */
typedef struct TransactionIsolation {
    SbIsolationLevel level; ///< Active transaction isolation level
    char *snapshot_roots[SB_MAX_SNAPSHOT_ROOTS]; ///< Canonical host paths captured in lower_snap/
    int snapshot_root_count; ///< Number of active snapshot_roots entries
    int snapshot_used_reflink; ///< 1 if FICLONE CoW reflink succeeded for at least one file, 0 otherwise
    int64_t snapshot_epoch_sec; ///< CLOCK_REALTIME seconds when snapshots were last captured/refreshed
} TransactionIsolation;

/**
 * @enum SandboxCommitError
 * @brief Negative status codes returned by Sandbox_commit_selected().
 */
typedef enum {
    SB_COMMIT_ERR_AUTH = -1, ///< Authentication failed or invalid arguments
    SB_COMMIT_ERR_BUSY = -2, ///< Commit lock busy (another session is committing)
    SB_COMMIT_ERR_CONFLICT = -3, ///< Host file modified concurrently after collect
    SB_COMMIT_ERR_IO = -4, ///< I/O failure during commit (batch rolled back)
    SB_COMMIT_ERR_PERM = -5, ///< Root privileges required and elevation via sudo failed
    SB_COMMIT_ERR_AUTH_ROLLBACK = -6, ///< Max wrong password attempts reached; all staged changes rolled back
} SandboxCommitError;

/**
 * @enum SbPendingKind
 * @brief Classification of changes detected within the sandbox overlay/mirror.
 */
typedef enum {
    SB_PENDING_NEW = 0, ///< File created in sandbox; does not exist on host
    SB_PENDING_MODIFY = 1, ///< File exists on host but was modified in sandbox
    SB_PENDING_DELETE = 2, ///< File or directory deleted / OverlayFS whiteout
    SB_PENDING_CONFLICT = 3 ///< File modified in sandbox AND changed on host
} SbPendingKind;

/**
 * @enum SbConflictResolution
 * @brief Merge and conflict resolution strategies for concurrent file edits.
 */
typedef enum {
    SB_CONFLICT_REPLACE = 0, ///< Overwrite real host file with sandbox version
    SB_CONFLICT_TOP = 1, ///< Prepend sandbox content to top of host file
    SB_CONFLICT_END = 2, ///< Append sandbox content to bottom of host file
    SB_CONFLICT_WORDS = 3, ///< Replace differing words using LCS word diff
    SB_CONFLICT_MARKERS = 4, ///< Insert git-style <<<<<<< / ======= markers
    SB_CONFLICT_SKIP = 5 ///< Skip committing this file; retain pending state
} SbConflictResolution;

/**
 * @struct PendingEntry
 * @brief Describes a single staged filesystem mutation.
 */
typedef struct {
    SbPendingKind kind; ///< Type of staged mutation (NEW, MODIFY, DELETE, CONFLICT)
    SbConflictResolution conflict_resolution; ///< Merge strategy applied when kind == SB_PENDING_CONFLICT
    char real_path[4096]; ///< Absolute real-FS destination path (PATH_MAX)
    char src_path[4096]; ///< Sandbox source path (empty for DELETE)
    char whiteout_path[4096]; ///< OverlayFS whiteout path to remove after commit
    char base_path[4096]; ///< Snapshot baseline path (<sandbox_root>/lower_snap<real_path>) when in snapshot mode
    int has_base; ///< 1 if entry falls under an active snapshot root, 0 otherwise
    int is_symlink; ///< 1 = symlink; 0 = regular file/directory
    int is_delete_conflict; ///< 1 = DELETE conflicts with concurrent host edit
    int host_existed; ///< 1 = existed, 0 = did not exist, -1 = inaccessible
    uint32_t host_crc; ///< Host regular-file CRC-32 at collect time
    int64_t host_mtime_sec; ///< Host mtime seconds at collect time
    int64_t host_mtime_nsec; ///< Host mtime nanoseconds at collect time
    int64_t old_size; ///< Host file size in bytes before change
    int64_t new_size; ///< Sandbox file size in bytes after change
    int64_t size_delta; ///< Net disk size change (new_size - old_size)
} PendingEntry;

/**
 * @struct PendingList
 * @brief Dynamic collection of PendingEntry records staged in the sandbox.
 */
typedef struct {
    PendingEntry *items; ///< Heap-allocated contiguous array of pending entries
    int count; ///< Number of valid entries currently stored
    int capacity; ///< Allocated array capacity in entries
} PendingList;

/**
 * @enum SbSortField
 * @brief Supported sort keys for pending sandbox change lists.
 */
typedef enum {
    SB_SORT_NONE = 0, ///< Preserve original discovery order
    SB_SORT_PATH = 1, ///< Full real_path lexicographical order
    SB_SORT_NAME = 2, ///< File basename lexicographical order
    SB_SORT_SIZE = 3, ///< Net size_delta order
    SB_SORT_STATUS = 4, ///< Status priority (CONFLICT, NEW, MODIFY, DELETE)
} SbSortField;

/**
 * @struct PendingFilterSort
 * @brief Filter and sort criteria applied to a PendingList view.
 */
typedef struct {
    const char *path_filter; ///< Substring or glob (*, ?) matched against real_path
    const char *name_filter; ///< Substring or glob (*, ?) matched against basename
    const char *pattern_filter; ///< Glob, /regex/, re:regex, or substring (optional '!' negate)
    int status_mask; ///< 0 = all; otherwise bitmask of (1 << SbPendingKind)
    SbSortField sort_by; ///< Sort key (SB_SORT_NONE = keep discovery order)
    int sort_desc; ///< 1 = descending, 0 = ascending
} PendingFilterSort;


/**
 * @brief Return the active transaction isolation level of a sandbox session.
 * @param sandbox Active sandbox instance (returns SB_ISOLATION_READ_COMMITTED if NULL).
 * @return Active SbIsolationLevel enum value.
 */
SbIsolationLevel Sandbox_get_isolation_level(const Sandbox *sandbox);

/**
 * @brief Set the transaction isolation level recorded on a sandbox session.
 * @param sandbox Active sandbox instance (no-op if NULL).
 * @param level Target SbIsolationLevel enum value.
 */
void Sandbox_set_isolation_level(Sandbox *sandbox, SbIsolationLevel level);

/**
 * @brief Capture a point-in-time immutable snapshot of `dir_path` into
 * `<sandbox_root>/lower_snap<canonical_path>` for Snapshot Isolation.
 *
 * Uses `ioctl(FICLONE)` for zero-copy CoW cloning on Btrfs/XFS/bcachefs, and
 * falls back to `copy_file_range()` / buffered copy on ext4/tmpfs/DrvFS while
 * enforcing `max_bytes` (0 = unlimited) on physical bytes copied.
 *
 * @param sandbox   Active sandbox instance.
 * @param dir_path  Existing host directory path (refuses "/" and paths inside sandbox_root).
 * @param max_bytes Maximum physical bytes to copy when reflink is unavailable (0 = unlimited).
 * @return SANDBOX_SUCCESS, SANDBOX_ERROR_INVALID_PATH, SANDBOX_ERROR_SNAPSHOT_LIMIT, or SANDBOX_ERROR_COPY.
 */
SandboxError Sandbox_create_snapshot(Sandbox *sandbox, const char *dir_path, size_t max_bytes);

/**
 * @brief Check whether `real_path` falls under an active snapshot root and optionally
 * format its corresponding baseline snapshot path (`<sandbox_root>/lower_snap<real_path>`).
 * @param sandbox Active sandbox instance.
 * @param real_path Canonical absolute host path.
 * @param base_out Optional output buffer for the snapshot baseline path.
 * @param base_out_sz Capacity of `base_out` in bytes.
 * @return true if `real_path` is covered by a registered snapshot root, false otherwise.
 */
bool Sandbox_path_in_snapshot(const Sandbox *sandbox, const char *real_path,
                              char *base_out, size_t base_out_sz);

/**
 * @brief Atomically re-capture all registered snapshot roots from the current host state
 * and advance the session baseline timestamp.
 * If any root fails (e.g. exceeds `max_bytes`), existing snapshots remain intact.
 * @param sandbox Active sandbox instance.
 * @param max_bytes Maximum physical bytes budget per refresh (0 = unlimited).
 * @return 0 on success, -1 on error (or NULL sandbox).
 */
int Sandbox_refresh_snapshots(Sandbox *sandbox, size_t max_bytes);

/**
 * @brief Discard all captured snapshots (`<sandbox_root>/lower_snap`), free isolation
 * metadata, and revert the sandbox session to SB_ISOLATION_READ_COMMITTED.
 * @param sandbox Active sandbox instance (no-op if NULL).
 */
void Sandbox_clear_snapshots(Sandbox *sandbox);

/**
 * @brief Acquire a per-UID session concurrency lock using non-blocking kernel flock(2).
 * - Normal sessions (`exclusive == false`) take a shared lock (`LOCK_SH`):
 *   multiple normal sandboxes run concurrently, but are blocked if an exclusive
 *   session is active.
 * - Exclusive sessions (`exclusive == true`, `--exclusive` / `--isolation serializable`)
 *   take an exclusive lock (`LOCK_EX`): fails immediately with `errno = EBUSY` if any
 *   other sandbox session (normal or exclusive) is active, and blocks any new sandbox
 *   until this session exits (automatically released by the kernel even on SIGKILL).
 *
 * @param sandbox Active sandbox (determines lock directory next to sandbox_root).
 * @param exclusive true for single-sandbox exclusive mode, false for normal shared mode.
 * @param holder_pid_out Optional output receiving the PID of an exclusive holder when blocked (0 if unknown).
 * @return Lock file descriptor (>= 0) on success, or -1 on contention (`errno == EBUSY`) / I/O error.
 */
int Sandbox_acquire_session_lock(const Sandbox *sandbox, bool exclusive, pid_t *holder_pid_out);

/**
 * @brief Release a session concurrency lock acquired via Sandbox_acquire_session_lock().
 * Automatically unlinks the lock file when no other active sessions hold it.
 * @param lock_fd Lock file descriptor (safely ignored if < 0).
 */
void Sandbox_release_session_lock(int lock_fd);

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
 * @param i 0-based index.
 * @return Constant pointer to PendingEntry, or NULL if out of bounds.
 */
const PendingEntry *PendingList_get(const PendingList *pl, int i);

/**
 * @brief Set the conflict resolution strategy for a specific entry.
 * @param pl Pointer to PendingList.
 * @param i 0-based index.
 * @param res Conflict resolution enum (REPLACE, TOP, END, WORDS, MARKERS, SKIP).
 */
void PendingList_set_resolution(PendingList *pl, int i, SbConflictResolution res);

/**
 * @brief Set the conflict resolution strategy for all entries in the list.
 * @param pl Pointer to PendingList.
 * @param res Conflict resolution enum.
 */
void PendingList_set_all_resolution(PendingList *pl, SbConflictResolution res);

/**
 * @brief Build a filtered & sorted index view into `pl` without mutating `pl`.
 * @param pl Source PendingList.
 * @param opts Filter and sort options (NULL = all entries in original order).
 * @param out_indices Caller-allocated array of at least PendingList_count(pl) ints.
 * @return Number of indices written to out_indices.
 */
int PendingList_build_view(const PendingList *pl, const PendingFilterSort *opts, int *out_indices);

/**
 * @brief Free a PendingList allocated by Sandbox_collect_pending().
 * @param pl Pointer to PendingList (safely ignored if NULL).
 */
void PendingList_destroy(PendingList *pl);

/**
 * @brief Display a colorized content diff for a single PendingEntry to stdout.
 * @param e Pointer to the PendingEntry to inspect.
 */
void Sandbox_print_entry_diff(const PendingEntry *e);

/**
 * @brief Write an LCS conflict-marker file combining real host (`host_dst`)
 * and staged sandbox (`sb_src`) contents into `out_path` for manual editing.
 * @param sb_src   Path to the staged file inside the sandbox.
 * @param host_dst Path to the current file on the real host filesystem.
 * @param out_path Destination file path (opened with O_NOFOLLOW, mode 0600).
 * @return 0 on success, -1 on invalid arguments or I/O error.
 */
int Sandbox_write_conflict_markers_file(const char *sb_src, const char *host_dst, const char *out_path);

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
 * @brief Configure the maximum number of consecutive failed commit password attempts
 *        allowed before Sandbox_commit_selected() automatically rolls back all staged changes.
 * @param sandbox      Active sandbox instance (no-op if NULL).
 * @param max_attempts Positive threshold (>= 1; values < 1 are ignored).
 */
void Sandbox_set_max_auth_attempts(Sandbox *sandbox, int max_attempts);

/**
 * @brief Return the effective maximum failed commit password attempts threshold for a sandbox.
 * @param sandbox Active sandbox instance (returns SB_DEFAULT_MAX_AUTH_ATTEMPTS if NULL or unset).
 * @return Configured threshold (>= 1).
 */
int Sandbox_get_max_auth_attempts(const Sandbox *sandbox);

/**
 * @brief Return the current count of consecutive failed commit password attempts.
 * @param sandbox Active sandbox instance (returns 0 if NULL).
 * @return Number of consecutive failed attempts (>= 0).
 */
int Sandbox_get_auth_failures(const Sandbox *sandbox);

/**
 * @brief Selectively commit specified pending entries to the real filesystem.
 * Tracks consecutive wrong password failures; reaching Sandbox_get_max_auth_attempts()
 * automatically executes Sandbox_rollback_all() and returns SB_COMMIT_ERR_AUTH_ROLLBACK.
 * @param sandbox Active sandbox.
 * @param username Host OS username.
 * @param password Host OS password (or "" for passwordless accounts).
 * @param list Pending list from Sandbox_collect_pending().
 * @param selected Array of 0-based indices into list to commit.
 * @param n_selected Number of elements in selected array.
 * @return Number of files committed on success, or negative SandboxCommitError code.
 */
int Sandbox_commit_selected(Sandbox *sandbox, const char *username, const char *password,
                            PendingList *list, const int *selected, int n_selected);

/**
 * @brief Internal entry point invoked via `sudo` to commit system paths that
 * require root privileges while preserving atomicity and rollback.
 * @param sandbox_root  Sandbox root directory path.
 * @param manifest_path Path to the binary commit manifest inside sandbox_root/.work/.
 * @return Process exit code (0 if result written, non-zero on fatal error).
 */
int Sandbox_run_commit_helper(const char *sandbox_root, const char *manifest_path);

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
 * affecting other pending modifications or touching the real host FS.
 * @param sandbox Active sandbox.
 * @param list Pending list obtained from Sandbox_collect_pending().
 * @param selected Array of 0-based indices into list to roll back.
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
 * If `steps` exceeds the number of recorded history checkpoints,
 * falls back to Sandbox_rollback_all() to restore the clean baseline.
 * @param sandbox Active sandbox.
 * @param steps Number of commands to rewind (must be >= 1, e.g. 1 for ~1).
 * @return 0 on success, -1 if sandbox is NULL, steps <= 0, or restore fails.
 */
int Sandbox_rollback_history(Sandbox *sandbox, int steps);

#ifdef __cplusplus
}
#endif

#endif /* TRANSACTION_H */
