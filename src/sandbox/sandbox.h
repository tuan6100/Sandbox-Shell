#ifndef SANDBOX_H
#define SANDBOX_H

#include <stdint.h>
#include <sys/types.h>

typedef enum {
    SANDBOX_SUCCESS = 0,
    SANDBOX_ERROR_CREATE = 1,
    SANDBOX_ERROR_COPY = 2,
    SANDBOX_ERROR_CHROOT = 3,
    SANDBOX_ERROR_EXECUTE = 4,
    SANDBOX_ERROR_CLEANUP = 5,
    SANDBOX_ERROR_INVALID_PATH = 6,
} SandboxError;

typedef struct {
    char sandbox_root[4096];   /* Path to sandbox root directory */
    char *allowed_writes[256]; /* Paths allowed to be written to */
    int allowed_write_count;
    int is_active;     /* Whether sandbox is currently active */
    pid_t sandbox_pid; /* PID of sandboxed process */
} Sandbox;

/* Pending-change types used by Sandbox_collect_pending and Sandbox_commit_selected */

typedef enum {
    SB_PENDING_NEW = 0,     /* file does not exist in real FS */
    SB_PENDING_MODIFY = 1,  /* file exists but was changed in sandbox */
    SB_PENDING_DELETE = 2,  /* file was deleted inside the sandbox */
    SB_PENDING_CONFLICT = 3 /* file modified in sandbox AND changed on real FS by another committer */
} SbPendingKind;

typedef enum {
    SB_CONFLICT_REPLACE = 0, /* Overwrite real file with sandbox copy */
    SB_CONFLICT_TOP = 1,     /* Write to top (prepend sandbox copy to real file) */
    SB_CONFLICT_END = 2,     /* Write to end (append sandbox copy to real file) */
    SB_CONFLICT_WORDS = 3,   /* Replace distinguish / differing words */
    SB_CONFLICT_MARKERS = 4, /* Distinguish with conflict markers */
    SB_CONFLICT_SKIP = 5     /* Skip committing this conflicted file */
} SbConflictResolution;

typedef struct {
    SbPendingKind kind;
    SbConflictResolution conflict_resolution;
    char real_path[4096]; /* absolute real-FS destination */
    char src_path[4096];  /* sandbox source path (empty for DELETE) */
    int is_symlink;
} PendingEntry;

typedef struct PendingList PendingList;

/**
 * Collect all pending changes into a heap-allocated PendingList.
 * Returns NULL on allocation failure.
 * Caller must free with PendingList_destroy().
 */
PendingList *Sandbox_collect_pending(Sandbox *sandbox);

/** Return the number of entries in the list. */
int PendingList_count(const PendingList *pl);

/** Return a pointer to entry at index i (0-based). NULL if out of range. */
const PendingEntry *PendingList_get(const PendingList *pl, int i);

/** Set the conflict resolution strategy for entry at index i. */
void PendingList_set_resolution(PendingList *pl, int i, SbConflictResolution res);

/** Set the conflict resolution strategy for all entries in the list. */
void PendingList_set_all_resolution(PendingList *pl, SbConflictResolution res);

/**
 * Apply conflict resolution to merge a sandbox file into a real file.
 * Supports:
 *   SB_CONFLICT_TOP     - Prepend sandbox content to top of real file
 *   SB_CONFLICT_END     - Append sandbox content to end of real file
 *   SB_CONFLICT_WORDS   - Replace differing words
 *   SB_CONFLICT_REPLACE - Overwrite entire real file
 *   SB_CONFLICT_MARKERS - Distinguish with conflict markers
 * @return 0 on success, -1 on error.
 */
int Sandbox_apply_conflict_merge(const char *src, const char *dst, SbConflictResolution res);

/** Free a PendingList returned by Sandbox_collect_pending(). */
void PendingList_destroy(PendingList *pl);

/**
 * Commit only the entries whose 0-based indices appear in selected[].
 *
 * @param sandbox    Active sandbox.
 * @param username   OS username for PAM authentication.
 * @param password   OS login password.
 * @param list       Full pending list (from Sandbox_collect_pending).
 * @param selected   Array of 0-based indices into list.
 * @param n_selected Length of selected[].
 * @return  Number of files committed, or -1 on auth error.
 */
int Sandbox_commit_selected(Sandbox *sandbox, const char *username, const char *password, PendingList *list, const int *selected, int n_selected);

/**
 * Initialize a new sandbox with a temporary root directory.
 * Allocates minimal memory for lightweight operation.
 */
Sandbox *Sandbox_create(void);

/**
 * Add a path to the list of directories allowed to be written to.
 * Path should be absolute path relative to real filesystem.
 */
SandboxError Sandbox_allow_write(Sandbox *sandbox, const char *path);

/**
 * Copy a file or directory tree into the sandbox.
 * Useful for preparing environment for sandboxed commands.
 */
SandboxError Sandbox_copy_file(Sandbox *sandbox, const char *real_path, const char *sandbox_path);

/**
 * Execute a command inside the sandbox.
 * Command runs with restricted filesystem access.
 */
SandboxError Sandbox_execute(Sandbox *sandbox, char *const *argv);

/**
 * Get the sandbox root path.
 */
const char *Sandbox_get_root(Sandbox *sandbox);

/**
 * Check if a path is allowed to be written to.
 */
int Sandbox_can_write(Sandbox *sandbox, const char *path);

/**
 * Cleanup and destroy the sandbox.
 * Removes all temporary files created.
 */
SandboxError Sandbox_destroy(Sandbox *sandbox);

/**
 * Get human-readable error message.
 */
const char *Sandbox_strerror(SandboxError error);

/**
 * Print a listing of all files currently staged in the sandbox.
 * Shows the real-filesystem path each file will land on after commit.
 */
void Sandbox_print_pending(Sandbox *sandbox);

/**
 * Commit all staged files in the sandbox to the real filesystem.
 *
 * Password is verified against the OS via PAM before anything is written.
 * Creates parent directories in the real FS as needed.
 *
 * @param sandbox   Active sandbox to commit from.
 * @param username  Current OS username (from getpwuid).
 * @param password  The user's login password for PAM verification.
 * @return  Number of files committed on success; -1 on auth error.
 */
int Sandbox_commit(Sandbox *sandbox, const char *username, const char *password);

/**
 * Verify user's OS password.
 * @param username OS username.
 * @param password OS login password.
 * @return 1 on success, 0 on failure.
 */
int Sandbox_verify_password(const char *username, const char *password);

/**
 * Record the CRC-32 hash of real_path into a sidecar file inside the
 * sandbox's .sandbox_meta tree.  Call this immediately after mirroring a
 * real file into the sandbox so that Sandbox_commit() can later detect
 * whether the user actually modified the file.
 *
 * @param sandbox   Active sandbox.
 * @param real_path Absolute real-filesystem path of the mirrored file.
 */
void Sandbox_write_mirror_hash(Sandbox *sandbox, const char *real_path);

/**
 * Check if a baseline sidecar CRC exists for real_path in the sandbox metadata.
 */
int Sandbox_has_sidecar(Sandbox *sandbox, const char *real_path);

/**
 * Read the baseline CRC-32 recorded in the sidecar for real_path.
 */
uint32_t Sandbox_read_sidecar_crc(Sandbox *sandbox, const char *real_path);

/**
 * Calculate CRC-32 for the specified file path.
 */
uint32_t Sandbox_calc_crc(const char *path);

/**
 * Remove baseline sidecar for real_path.
 */
void Sandbox_remove_sidecar(Sandbox *sandbox, const char *real_path);

/**
 * Create a named savepoint snapshot of the current sandbox state.
 * @param sandbox Active sandbox.
 * @param name Savepoint name or NULL/empty for automatic numeric ID.
 * @param out_id Output buffer to store assigned ID string (if non-NULL, size >= out_id_size).
 * @param out_id_size Size of out_id buffer.
 * @return 0 on success, -1 on failure.
 */
int Sandbox_savepoint_create(Sandbox *sandbox, const char *name, char *out_id, size_t out_id_size);

/**
 * Capture an automatic history checkpoint of the sandbox state before running a command.
 * Keeps a rolling window of recent command states.
 * @param sandbox Active sandbox.
 * @param cmd_str The command string being executed.
 * @return Current history index (>= 1), or -1 on error.
 */
int Sandbox_checkpoint_history(Sandbox *sandbox, const char *cmd_str);

/**
 * Rollback the sandbox state to the initial clean state (discard all changes).
 * @param sandbox Active sandbox.
 * @return 0 on success, -1 on error.
 */
int Sandbox_rollback_all(Sandbox *sandbox);

/**
 * Rollback the sandbox state to a specified savepoint (by ID or name).
 * @param sandbox Active sandbox.
 * @param name Savepoint ID or name (e.g., "1", "sp1", "my_savepoint").
 * @return 0 on success, -1 if savepoint not found or error.
 */
int Sandbox_rollback_to_savepoint(Sandbox *sandbox, const char *name);

/**
 * Rollback the sandbox state to N commands ago.
 * @param sandbox Active sandbox.
 * @param steps Number of commands to rewind (e.g., 1 for ~1, 2 for ~2).
 * @return 0 on success, -1 if steps out of range or error.
 */
int Sandbox_rollback_history(Sandbox *sandbox, int steps);

#endif /* SANDBOX_H */
