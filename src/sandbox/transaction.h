#ifndef TRANSACTION_H
#define TRANSACTION_H

/**
 * ============================================================================
 * Transaction Logging Subsystem for SandboxShell
 * ============================================================================
 *
 * This header defines the transaction logging interface for recording,
 * committing, and rolling back file system operations (CREATE, MODIFY, DELETE,
 * RENAME) performed within the sandbox mirror.
 *
 * Concepts:
 *   - Write-Ahead Transaction Journal: Records pending mutations before or as
 *     they occur in the sandbox mirror.
 *   - Two-Phase Commit Gate: User confirms pending transactions, followed by
 *     batch synchronization to the real filesystem.
 *   - Granular Savepoints: Checkpoints within the transaction stream that allow
 *     partial rollbacks without losing prior uncommitted work.
 * ============================================================================
 */

#include <time.h> /* time_t: system clock timestamp storage */

/**
 * @enum TransactionOpType
 * @brief Categorizes file operations tracked within the sandbox.
 */
typedef enum {
    TRANSACTION_OP_CREATE = 1, /**< New file creation in the sandbox */
    TRANSACTION_OP_MODIFY = 2, /**< In-place file modification */
    TRANSACTION_OP_DELETE = 3, /**< File deletion/removal marker */
    TRANSACTION_OP_RENAME = 4, /**< File renaming/moving operation */
} TransactionOpType;

/**
 * @struct Transaction
 * @brief Records an individual file mutation entry.
 *
 * @var Transaction::type
 *   The type of operation (CREATE, MODIFY, DELETE, RENAME).
 * @var Transaction::original_path
 *   Absolute path on the host / real filesystem (PATH_MAX = 4096).
 * @var Transaction::modified_path
 *   Path within the sandbox mirror storing the modified content.
 * @var Transaction::timestamp
 *   Epoch timestamp (seconds) when the operation was recorded via time(NULL).
 * @var Transaction::applied
 *   Flag indicating commit state (1 = committed or discarded, 0 = pending).
 */
typedef struct {
    TransactionOpType type;
    char original_path[4096]; /* Original path in real filesystem (PATH_MAX) */
    char modified_path[4096]; /* Path in sandbox mirror where file resides   */
    time_t timestamp;         /* System timestamp captured at record time    */
    int applied;              /* 1 = committed / discarded; 0 = pending      */
} Transaction;

/**
 * @struct TransactionLog
 * @brief Transaction journal holding an array of recorded operations.
 *
 * @var TransactionLog::operations
 *   Heap-allocated array of Transaction entries.
 * @var TransactionLog::operation_count
 *   Total number of recorded transactions in the journal.
 * @var TransactionLog::max_operations
 *   Maximum capacity of the operations array before exhaustion.
 * @var TransactionLog::is_active
 *   Status flag indicating whether logging is active.
 * @var TransactionLog::auto_commit
 *   Flag indicating whether operations should automatically commit.
 */
typedef struct {
    Transaction *operations;
    int operation_count;
    int max_operations;
    int is_active;    /* Whether transaction tracking is active */
    char auto_commit; /* Auto-commit flag */
} TransactionLog;

/**
 * @brief Allocate and initialize a new transaction log.
 *
 * Algorithm:
 *   1. Allocates `sizeof(TransactionLog)` memory via malloc(3).
 *   2. Allocates `sizeof(Transaction) * max_operations` buffer for entries.
 *   3. Initializes operation counters to 0, is_active to 1, and auto_commit to 0.
 *   4. Returns pointer to log, or NULL if memory allocation fails.
 *
 * @param max_operations Maximum number of transaction entries to accommodate.
 * @return Allocated TransactionLog pointer, or NULL on error.
 */
TransactionLog *TransactionLog_create(int max_operations);

/**
 * @brief Append a file operation to the transaction log.
 *
 * Algorithm:
 *   1. Validates non-NULL parameters and checks if log capacity is exceeded.
 *   2. Retrieves the next available slot at `operations[operation_count]`.
 *   3. Sets operation type, current system epoch time via `time(NULL)`, and applied = 0.
 *   4. Safely copies `real_path` to `original_path` and `sandbox_path` to `modified_path`.
 *   5. Increments `operation_count` by 1.
 *
 * @param log          Active TransactionLog pointer.
 * @param type         Operation type (CREATE, MODIFY, DELETE, RENAME).
 * @param real_path    Destination path on real host filesystem.
 * @param sandbox_path Source path in the sandbox mirror.
 * @return 0 on success, -1 on capacity error or invalid argument.
 */
int TransactionLog_record(TransactionLog *log, TransactionOpType type, const char *real_path, const char *sandbox_path);

/**
 * @brief Count how many transactions remain uncommitted (applied == 0).
 *
 * Algorithm:
 *   1. Iterates through all operations from index 0 to `operation_count - 1`.
 *   2. Increments counter whenever `operations[i].applied == 0`.
 *   3. Returns final accumulated count.
 *
 * @param log Active TransactionLog pointer.
 * @return Number of pending transactions, or 0 if log is NULL.
 */
int TransactionLog_pending_count(TransactionLog *log);

/**
 * @brief Print formatted summary of all uncommitted transactions to stdout.
 *
 * Algorithm:
 *   1. Prints header banner.
 *   2. Loops through operations: for every entry with `applied == 0`, prints
 *      entry index, operation string (CREATE/MODIFY/DELETE/RENAME), original path,
 *      and modified sandbox path.
 *   3. If zero pending transactions found, prints "No pending transactions".
 *
 * @param log Active TransactionLog pointer.
 */
void TransactionLog_print_pending(TransactionLog *log);

/**
 * @brief Apply a single recorded operation from the sandbox to the real filesystem.
 *
 * Algorithm:
 *   1. Validates index bounds and checks if `tx->applied` is already true.
 *   2. Builds corresponding shell/filesystem command string:
 *      - CREATE / MODIFY: executes `cp '<modified_path>' '<original_path>'`
 *      - DELETE:          executes `rm -f '<original_path>'`
 *      - RENAME:          executes `mv '<modified_path>' '<original_path>'`
 *   3. Executes command via system(3); checks return exit status.
 *   4. On success, marks `tx->applied = 1` and returns 0; returns -1 on error.
 *
 * @param log   Active TransactionLog pointer.
 * @param index 0-based index of operation to apply.
 * @return 0 on success, -1 on command error.
 */
int TransactionLog_commit_operation(TransactionLog *log, int index);

/**
 * @brief Interactively confirm and commit all pending transactions.
 *
 * Algorithm:
 *   1. Checks pending count; returns 0 if nothing to commit.
 *   2. Displays pending list via `TransactionLog_print_pending()`.
 *   3. Prompts user with "Commit all pending transactions? (y/N): " via fgets(3).
 *   4. If user inputs "y" or "yes", sequentially applies every unapplied entry
 *      using `TransactionLog_commit_operation()`.
 *   5. Tracks successfully applied transactions and prints summary.
 *
 * @param log      Active TransactionLog pointer.
 * @param password OS password argument (retained for API compatibility).
 * @return Number of transactions committed, 0 if canceled, or -1 on error.
 */
int TransactionLog_commit_all(TransactionLog *log, const char *password);

/**
 * @brief Discard all uncommitted transactions without modifying real filesystem.
 *
 * Algorithm:
 *   1. Iterates across all entries from 0 to `operation_count - 1`.
 *   2. For each unapplied entry, sets `applied = 1` (discarded).
 *   3. Prints completion message with count of discarded operations.
 *
 * @param log Active TransactionLog pointer.
 */
void TransactionLog_rollback(TransactionLog *log);

/**
 * @brief Query auto-commit status.
 *
 * @param log Active TransactionLog pointer.
 * @return 1 if auto-commit is enabled, 0 otherwise.
 */
int TransactionLog_is_auto_commit(TransactionLog *log);

/**
 * @brief Enable or disable auto-commit mode.
 *
 * @param log    Active TransactionLog pointer.
 * @param enable 1 to enable auto-commit, 0 to disable.
 */
void TransactionLog_set_auto_commit(TransactionLog *log, int enable);

/**
 * @brief Translate TransactionOpType enum to a human-readable string.
 *
 * @param type Operation enum value.
 * @return String literal ("CREATE", "MODIFY", "DELETE", "RENAME", or "UNKNOWN").
 */
const char *TransactionLog_op_type_str(TransactionOpType type);

/**
 * @brief Create a savepoint marking the current transaction position.
 *
 * Algorithm:
 *   1. Returns the current `operation_count` as an opaque integer savepoint ID.
 *   2. Any operations recorded after this call will have indices >= this value.
 *
 * @param log Active TransactionLog pointer.
 * @return Non-negative savepoint ID, or -1 if log is NULL.
 */
int TransactionLog_savepoint(TransactionLog *log);

/**
 * @brief Roll back only the operations recorded after a designated savepoint.
 *
 * Algorithm:
 *   1. Validates log and verifies `savepoint_id` is within [0, operation_count].
 *   2. Iterates from index `savepoint_id` up to `operation_count - 1`.
 *   3. For each unapplied operation in this range, sets `applied = 1` (discarded).
 *   4. Operations recorded before or at `savepoint_id` remain intact in their state.
 *
 * @param log          Active TransactionLog pointer.
 * @param savepoint_id Integer returned by a prior TransactionLog_savepoint() call.
 */
void TransactionLog_rollback_to(TransactionLog *log, int savepoint_id);

/**
 * @brief Destroy the transaction log and free all allocated heap memory.
 *
 * Algorithm:
 *   1. If log is non-NULL:
 *      a. Frees internal `operations` dynamic array via free(3).
 *      b. Frees the `TransactionLog` container struct.
 *
 * @param log Active TransactionLog pointer (safe to call with NULL).
 */
void TransactionLog_destroy(TransactionLog *log);

#endif /* TRANSACTION_H */
