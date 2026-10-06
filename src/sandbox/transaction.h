#ifndef TRANSACTION_H
#define TRANSACTION_H

#include <time.h>

typedef enum {
    TRANSACTION_OP_CREATE = 1,
    TRANSACTION_OP_MODIFY = 2,
    TRANSACTION_OP_DELETE = 3,
    TRANSACTION_OP_RENAME = 4,
} TransactionOpType;

typedef struct {
    TransactionOpType type;
    char original_path[4096]; /* Original path in real filesystem */
    char modified_path[4096]; /* Path in sandbox where modified file is */
    time_t timestamp;
    int applied; /* Whether this operation was committed */
} Transaction;

typedef struct {
    Transaction *operations;
    int operation_count;
    int max_operations;
    int is_active;    /* Whether transaction tracking is active */
    char auto_commit; /* Auto-commit flag */
} TransactionLog;

/**
 * Create a new transaction log
 */
TransactionLog *TransactionLog_create(int max_operations);

/**
 * Record a file operation in the transaction log
 */
int TransactionLog_record(TransactionLog *log, TransactionOpType type, const char *real_path, const char *sandbox_path);

/**
 * Get the number of pending operations
 */
int TransactionLog_pending_count(TransactionLog *log);

/**
 * Print all pending operations
 */
void TransactionLog_print_pending(TransactionLog *log);

/**
 * Commit a single operation to the real filesystem
 * Returns 0 on success, -1 on error
 */
int TransactionLog_commit_operation(TransactionLog *log, int index);

/**
 * Commit all pending operations
 * Requires password confirmation
 * Returns number of operations committed, -1 on error
 */
int TransactionLog_commit_all(TransactionLog *log, const char *password);

/**
 * Rollback pending operations (discard changes)
 */
void TransactionLog_rollback(TransactionLog *log);

/**
 * Check if auto-commit is enabled
 */
int TransactionLog_is_auto_commit(TransactionLog *log);

/**
 * Enable or disable auto-commit
 */
void TransactionLog_set_auto_commit(TransactionLog *log, int enable);

/**
 * Get human-readable operation type string
 */
const char *TransactionLog_op_type_str(TransactionOpType type);

/**
 * Create a savepoint at the current transaction position.
 * Returns a savepoint ID (opaque int index) that can be passed to
 * TransactionLog_rollback_to() to undo only the operations recorded
 * after this point.  Returns -1 if the log is NULL.
 */
int TransactionLog_savepoint(TransactionLog *log);

/**
 * Rollback all unapplied operations recorded *after* the given savepoint.
 * Operations at or before the savepoint index are preserved.
 * The savepoint_id must be a value previously returned by
 * TransactionLog_savepoint().
 */
void TransactionLog_rollback_to(TransactionLog *log, int savepoint_id);

/**
 * Destroy the transaction log
 */
void TransactionLog_destroy(TransactionLog *log);

#endif /* TRANSACTION_H */
