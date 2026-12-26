#define _POSIX_C_SOURCE 200809L

#include "transaction.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static unsigned long s_tx_atomic_seq = 0;

/**
 * @brief Atomic fd-based file copy (temp sibling + renameat) refusing destination
 * symlinks (O_NOFOLLOW) and eliminating fork/exec overhead and torn reads.
 */
static int tx_copy_file_atomic(const char *src, const char *dst) {
    struct stat dst_st;
    if (lstat(dst, &dst_st) == 0 && S_ISLNK(dst_st.st_mode)) {
        errno = ELOOP;
        return -1;
    }

    int sfd = open(src, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) {
        return -1;
    }
    struct stat st;
    bool has_st = fstat(sfd, &st) == 0;
    mode_t mode = has_st ? (st.st_mode & 0777) : 0644;

    const char *sl = strrchr(dst, '/');
    char parent[4096];
    const char *leaf = dst;
    if (sl) {
        if (sl[1] == '\0') {
            close(sfd);
            errno = EINVAL;
            return -1;
        }
        leaf = sl + 1;
        if (sl == dst) {
            snprintf(parent, sizeof(parent), "/");
        } else {
            size_t plen = (size_t)(sl - dst);
            if (plen >= sizeof(parent)) {
                close(sfd);
                errno = ENAMETOOLONG;
                return -1;
            }
            memcpy(parent, dst, plen);
            parent[plen] = '\0';
        }
    } else {
        snprintf(parent, sizeof(parent), ".");
    }

    int pfd = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (pfd < 0) {
        close(sfd);
        return -1;
    }

    char tmp_name[128];
    ++s_tx_atomic_seq;
    snprintf(tmp_name, sizeof(tmp_name), ".sb_tx_%d_%lu", (int)getpid(), s_tx_atomic_seq);

    int dfd = openat(pfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (dfd < 0) {
        close(pfd);
        close(sfd);
        return -1;
    }

    char buf[65536];
    bool ok = true;
    while (true) {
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
        fchmod(dfd, mode);
    }
    close(sfd);
    if (close(dfd) != 0) {
        ok = false;
    }
    if (ok) {
        if (renameat(pfd, tmp_name, pfd, leaf) != 0) {
            unlinkat(pfd, tmp_name, 0);
            ok = false;
        }
    } else {
        unlinkat(pfd, tmp_name, 0);
    }
    close(pfd);
    return ok ? 0 : -1;
}

TransactionLog *TransactionLog_create(int max_operations) {
    if (max_operations <= 0 || (size_t)max_operations > SIZE_MAX / sizeof(Transaction)) {
        return nullptr;
    }

    TransactionLog *log = malloc(sizeof(TransactionLog));
    if (!log) {
        perror("malloc");
        return nullptr;
    }

    log->operations = malloc(sizeof(Transaction) * (size_t)max_operations);
    if (!log->operations) {
        perror("malloc");
        free(log);
        return nullptr;
    }
    log->operation_count = 0;
    log->max_operations = max_operations;
    log->is_active = 1;
    log->auto_commit = 0;
    return log;
}

int TransactionLog_record(TransactionLog *log, const TransactionOpType type, const char *real_path, const char *sandbox_path) {
    if (!log || !real_path || !sandbox_path) {
        return -1;
    }

    if (log->operation_count >= log->max_operations) {
        fprintf(stderr, "Transaction log is full\n");
        return -1;
    }

    Transaction *tx = &log->operations[log->operation_count];
    tx->type = type;
    tx->timestamp = time(nullptr);
    tx->applied = 0;
    strncpy(tx->original_path, real_path, sizeof(tx->original_path) - 1);
    tx->original_path[sizeof(tx->original_path) - 1] = '\0';
    strncpy(tx->modified_path, sandbox_path, sizeof(tx->modified_path) - 1);
    tx->modified_path[sizeof(tx->modified_path) - 1] = '\0';
    ++log->operation_count;
    return 0;
}

int TransactionLog_pending_count(TransactionLog *log) {
    if (!log) {
        return 0;
    }

    int count = 0;
    for (int i = 0; i < log->operation_count; ++i) {
        if (!log->operations[i].applied) {
            ++count;
        }
    }
    return count;
}

void TransactionLog_print_pending(TransactionLog *log) {
    if (!log) {
        return;
    }

    printf("Pending transactions:\n");
    printf("---------------------------------\n");
    int pending = 0;
    for (int i = 0; i < log->operation_count; ++i) {
        Transaction *tx = &log->operations[i];
        if (!tx->applied) {
            ++pending;
            printf("%d. [%s] %s -> %s\n", pending, TransactionLog_op_type_str(tx->type), tx->original_path, tx->modified_path);
        }
    }
    if (pending == 0) {
        printf("No pending transactions\n");
    }
    printf("---------------------------------\n");
}

int TransactionLog_commit_operation(TransactionLog *log, int index) {
    if (!log || index < 0 || index >= log->operation_count) {
        return -1;
    }

    Transaction *tx = &log->operations[index];
    if (tx->applied) {
        return 0;
    }

    switch (tx->type) {
    case TRANSACTION_OP_CREATE:
    case TRANSACTION_OP_MODIFY:
        if (tx_copy_file_atomic(tx->modified_path, tx->original_path) != 0) {
            fprintf(stderr, "Failed to commit operation on %s\n", tx->original_path);
            return -1;
        }
        break;

    case TRANSACTION_OP_DELETE:
        if (unlink(tx->original_path) != 0 && errno != ENOENT) {
            fprintf(stderr, "Failed to delete %s\n", tx->original_path);
            return -1;
        }
        break;

    case TRANSACTION_OP_RENAME:
        if (rename(tx->modified_path, tx->original_path) != 0) {
            if (tx_copy_file_atomic(tx->modified_path, tx->original_path) != 0 ||
                unlink(tx->modified_path) != 0) {
                fprintf(stderr, "Failed to rename %s\n", tx->original_path);
                return -1;
            }
        }
        break;
    }

    tx->applied = 1;
    return 0;
}

int TransactionLog_commit_all(TransactionLog *log, [[maybe_unused]] const char *password) {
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
    if (fgets(response, sizeof(response), stdin) == nullptr) {
        return -1;
    }

    response[strcspn(response, "\n")] = 0;
    if (strcmp(response, "yes") != 0 && strcmp(response, "y") != 0) {
        printf("Commit cancelled\n");
        return 0;
    }

    /* Password verification is handled in Sandbox_commit() via PAM.
     * The 'password' parameter is kept for API compatibility. */

    int committed = 0;
    for (int i = 0; i < log->operation_count; ++i) {
        if (!log->operations[i].applied) {
            if (TransactionLog_commit_operation(log, i) != 0) {
                fprintf(stderr, "Commit aborted after %d transaction(s) due to error.\n", committed);
                return -1;
            }
            ++committed;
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

    for (int i = 0; i < log->operation_count; ++i) {
        if (!log->operations[i].applied) {
            log->operations[i].applied = 1; // Mark as discarded
        }
    }

    if (pending > 0) {
        printf("Rollback complete\n");
    }
}

int TransactionLog_is_auto_commit(const TransactionLog *log) {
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
    if (!log) {
        return -1;
    }
    /* The savepoint ID is the current operation count.
     * TransactionLog_rollback_to() will discard all operations at indices
     * >= this value that have not yet been applied. */
    return log->operation_count;
}

void TransactionLog_rollback_to(TransactionLog *log, int savepoint_id) {
    if (!log || savepoint_id < 0) {
        return;
    }
    if (savepoint_id > log->operation_count) {
        savepoint_id = log->operation_count;
    }

    int discarded = 0;
    for (int i = savepoint_id; i < log->operation_count; ++i) {
        if (!log->operations[i].applied) {
            log->operations[i].applied = 1; // mark as discarded
            ++discarded;
        }
    }
    if (discarded > 0) {
        printf("Rolled back %d pending transaction(s) to savepoint %d.\n", discarded, savepoint_id);
    }
}
