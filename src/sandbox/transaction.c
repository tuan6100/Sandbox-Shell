/**
 * ============================================================================
 * Transaction Logging Subsystem Implementation
 * ============================================================================
 *
 * This module tracks and manages file mutations within SandboxShell.
 * Recorded transactions can be individually applied, batch committed with user
 * confirmation, or rolled back either entirely or to designated savepoints.
 * ============================================================================
 */

#include "transaction.h"

/*
 * ----------------------------------------------------------------------------
 * System & Standard Header Dependencies
 * ----------------------------------------------------------------------------
 */
#include <errno.h>     /* errno: error number tracking                           */
#include <stdio.h>     /* printf, fprintf, fgets, perror, snprintf: I/O          */
#include <stdlib.h>    /* malloc, free, system: dynamic memory & shell execution */
#include <string.h>    /* strncpy, strcmp, strcspn: string manipulation          */
#include <sys/stat.h>  /* stat, struct stat: file status checking                */
#include <sys/types.h> /* size_t, time_t: system scalar types                    */
#include <time.h>      /* time: epoch time acquisition                           */
#include <unistd.h>    /* POSIX API constants and helpers                        */

/**
 * ============================================================================
 * Function Implementations
 * ============================================================================
 */

TransactionLog *TransactionLog_create(int max_operations) {
    TransactionLog *log = malloc(sizeof(TransactionLog));
    if (!log) {
        perror("malloc");
        return NULL;
    }

    log->operations = malloc(sizeof(Transaction) * max_operations);
    if (!log->operations) {
        perror("malloc");
        free(log);
        return NULL;
    }

    log->operation_count = 0;
    log->max_operations = max_operations;
    log->is_active = 1;
    log->auto_commit = 0;

    return log;
}

int TransactionLog_record(TransactionLog *log, TransactionOpType type, const char *real_path, const char *sandbox_path) {
    if (!log || !real_path || !sandbox_path) {
        return -1;
    }

    if (log->operation_count >= log->max_operations) {
        fprintf(stderr, "Transaction log is full\n");
        return -1;
    }

    Transaction *tx = &log->operations[log->operation_count];
    tx->type = type;
    tx->timestamp = time(NULL);
    tx->applied = 0;

    strncpy(tx->original_path, real_path, sizeof(tx->original_path) - 1);
    tx->original_path[sizeof(tx->original_path) - 1] = '\0';

    strncpy(tx->modified_path, sandbox_path, sizeof(tx->modified_path) - 1);
    tx->modified_path[sizeof(tx->modified_path) - 1] = '\0';

    log->operation_count++;
    return 0;
}

int TransactionLog_pending_count(TransactionLog *log) {
    if (!log) {
        return 0;
    }

    int count = 0;
    for (int i = 0; i < log->operation_count; i++) {
        if (!log->operations[i].applied) {
            count++;
        }
    }
    return count;
}

void TransactionLog_print_pending(TransactionLog *log) {
    if (!log) {
        return;
    }

    printf("Pending transactions:\n");
    printf("=====================\n");

    int pending = 0;
    for (int i = 0; i < log->operation_count; i++) {
        Transaction *tx = &log->operations[i];
        if (!tx->applied) {
            pending++;
            printf("%d. [%s] %s -> %s\n", pending, TransactionLog_op_type_str(tx->type), tx->original_path, tx->modified_path);
        }
    }

    if (pending == 0) {
        printf("No pending transactions\n");
    }
    printf("=====================\n");
}

int TransactionLog_commit_operation(TransactionLog *log, int index) {
    if (!log || index < 0 || index >= log->operation_count) {
        return -1;
    }

    Transaction *tx = &log->operations[index];
    if (tx->applied) {
        return 0;
    }

    char cmd[12288]; /* 2 * PATH_MAX(4096) + shell overhead */

    switch (tx->type) {
    case TRANSACTION_OP_CREATE:
    case TRANSACTION_OP_MODIFY:
        snprintf(cmd, sizeof(cmd), "cp '%s' '%s'", tx->modified_path, tx->original_path);
        if (system(cmd) != 0) {
            fprintf(stderr, "Failed to commit operation on %s\n", tx->original_path);
            return -1;
        }
        break;

    case TRANSACTION_OP_DELETE:
        snprintf(cmd, sizeof(cmd), "rm -f '%s'", tx->original_path);
        if (system(cmd) != 0) {
            fprintf(stderr, "Failed to delete %s\n", tx->original_path);
            return -1;
        }
        break;

    case TRANSACTION_OP_RENAME:
        snprintf(cmd, sizeof(cmd), "mv '%s' '%s'", tx->modified_path, tx->original_path);
        if (system(cmd) != 0) {
            fprintf(stderr, "Failed to rename %s\n", tx->original_path);
            return -1;
        }
        break;
    }

    tx->applied = 1;
    return 0;
}

int TransactionLog_commit_all(TransactionLog *log, const char *password) {
    if (!log) {
        return -1;
    }

    int pending = TransactionLog_pending_count(log);
    if (pending == 0) {
        printf("No pending transactions to commit\n");
        return 0;
    }

    TransactionLog_print_pending(log);

    printf("\nCommit all pending transactions? (y/N): ");
    char response[10];
    if (fgets(response, sizeof(response), stdin) == NULL) {
        return -1;
    }
    response[strcspn(response, "\n")] = 0;
    if (strcmp(response, "yes") != 0 && strcmp(response, "y") != 0) {
        printf("Commit cancelled\n");
        return 0;
    }

    /* Password verification is handled in Sandbox_commit() via PAM.
     * The 'password' parameter is kept for API compatibility but is unused
     * here — real authentication happens before files are copied. */
    (void)password;

    int committed = 0;
    for (int i = 0; i < log->operation_count; i++) {
        if (!log->operations[i].applied) {
            if (TransactionLog_commit_operation(log, i) == 0) {
                committed++;
            }
        }
    }

    printf("Committed %d transaction(s)\n", committed);
    return committed;
}

void TransactionLog_rollback(TransactionLog *log) {
    if (!log) {
        return;
    }

    int pending = TransactionLog_pending_count(log);
    if (pending > 0) {
        printf("Rolling back %d pending transaction(s)...\n", pending);
    }

    for (int i = 0; i < log->operation_count; i++) {
        if (!log->operations[i].applied) {
            log->operations[i].applied = 1; /* Mark as discarded */
        }
    }

    if (pending > 0) {
        printf("Rollback complete\n");
    }
}

int TransactionLog_is_auto_commit(TransactionLog *log) {
    if (!log) {
        return 0;
    }
    return log->auto_commit;
}

void TransactionLog_set_auto_commit(TransactionLog *log, int enable) {
    if (log) {
        log->auto_commit = enable ? 1 : 0;
    }
}

const char *TransactionLog_op_type_str(TransactionOpType type) {
    switch (type) {
    case TRANSACTION_OP_CREATE:
        return "CREATE";
    case TRANSACTION_OP_MODIFY:
        return "MODIFY";
    case TRANSACTION_OP_DELETE:
        return "DELETE";
    case TRANSACTION_OP_RENAME:
        return "RENAME";
    default:
        return "UNKNOWN";
    }
}

void TransactionLog_destroy(TransactionLog *log) {
    if (log) {
        free(log->operations);
        free(log);
    }
}

int TransactionLog_savepoint(TransactionLog *log) {
    if (!log) return -1;
    /* The savepoint ID is the current operation count.
     * TransactionLog_rollback_to() will discard all operations at indices
     * >= this value that have not yet been applied. */
    return log->operation_count;
}

void TransactionLog_rollback_to(TransactionLog *log, int savepoint_id) {
    if (!log || savepoint_id < 0) return;
    if (savepoint_id > log->operation_count) savepoint_id = log->operation_count;

    int discarded = 0;
    for (int i = savepoint_id; i < log->operation_count; i++) {
        if (!log->operations[i].applied) {
            log->operations[i].applied = 1; /* mark as discarded */
            discarded++;
        }
    }
    if (discarded > 0) {
        printf("Rolled back %d pending transaction(s) to savepoint %d.\n", discarded, savepoint_id);
    }
}
