#include "transaction.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Test counter */
static int tests_run = 0;
static int tests_passed = 0;

#define ASSERT_EQ(expected, actual, msg)                                                 \
    do {                                                                                 \
        tests_run++;                                                                     \
        if ((expected) == (actual)) {                                                    \
            tests_passed++;                                                              \
            printf("✓ %s\n", msg);                                                       \
        } else {                                                                         \
            printf("✗ %s (expected %d, got %d)\n", msg, (int)(expected), (int)(actual)); \
        }                                                                                \
    } while (0)

#define ASSERT_NOT_NULL(ptr, msg)                    \
    do {                                             \
        tests_run++;                                 \
        if ((ptr) != NULL) {                         \
            tests_passed++;                          \
            printf("✓ %s\n", msg);                   \
        } else {                                     \
            printf("✗ %s (pointer is NULL)\n", msg); \
        }                                            \
    } while (0)

#define ASSERT_STR_EQ(expected, actual, msg)                                       \
    do {                                                                           \
        tests_run++;                                                               \
        if (strcmp((expected), (actual)) == 0) {                                   \
            tests_passed++;                                                        \
            printf("✓ %s\n", msg);                                                 \
        } else {                                                                   \
            printf("✗ %s (expected '%s', got '%s')\n", msg, (expected), (actual)); \
        }                                                                          \
    } while (0)

/* Test 1: Transaction log creation */
static void test_transaction_create(void) {
    printf("\n=== Test 1: Transaction Log Creation ===\n");

    TransactionLog *log = TransactionLog_create(100);
    ASSERT_NOT_NULL(log, "Transaction log creation");

    ASSERT_EQ(0, TransactionLog_pending_count(log), "No pending transactions initially");

    TransactionLog_destroy(log);
}

/* Test 2: Record operations */
static void test_record_operations(void) {
    printf("\n=== Test 2: Record Operations ===\n");

    TransactionLog *log = TransactionLog_create(100);
    ASSERT_NOT_NULL(log, "Transaction log creation");

    /* Record different types of operations */
    int result1 = TransactionLog_record(log, TRANSACTION_OP_CREATE, "/tmp/file1.txt", "/sandbox/file1.txt");
    ASSERT_EQ(0, result1, "Record CREATE operation");

    int result2 = TransactionLog_record(log, TRANSACTION_OP_MODIFY, "/tmp/file2.txt", "/sandbox/file2.txt");
    ASSERT_EQ(0, result2, "Record MODIFY operation");

    int result3 = TransactionLog_record(log, TRANSACTION_OP_DELETE, "/tmp/file3.txt", "/sandbox/file3.txt");
    ASSERT_EQ(0, result3, "Record DELETE operation");

    ASSERT_EQ(3, TransactionLog_pending_count(log), "Three pending transactions");

    TransactionLog_destroy(log);
}

/* Test 3: Operation type strings */
static void test_op_type_strings(void) {
    printf("\n=== Test 3: Operation Type Strings ===\n");

    ASSERT_STR_EQ("CREATE", TransactionLog_op_type_str(TRANSACTION_OP_CREATE), "CREATE string");
    ASSERT_STR_EQ("MODIFY", TransactionLog_op_type_str(TRANSACTION_OP_MODIFY), "MODIFY string");
    ASSERT_STR_EQ("DELETE", TransactionLog_op_type_str(TRANSACTION_OP_DELETE), "DELETE string");
    ASSERT_STR_EQ("RENAME", TransactionLog_op_type_str(TRANSACTION_OP_RENAME), "RENAME string");
}

/* Test 4: Auto-commit flag */
static void test_auto_commit(void) {
    printf("\n=== Test 4: Auto-Commit Flag ===\n");

    TransactionLog *log = TransactionLog_create(100);
    ASSERT_NOT_NULL(log, "Transaction log creation");

    int auto_commit_initial = TransactionLog_is_auto_commit(log);
    ASSERT_EQ(0, auto_commit_initial, "Auto-commit disabled initially");

    TransactionLog_set_auto_commit(log, 1);
    int auto_commit_enabled = TransactionLog_is_auto_commit(log);
    ASSERT_EQ(1, auto_commit_enabled, "Auto-commit enabled");

    TransactionLog_set_auto_commit(log, 0);
    int auto_commit_disabled = TransactionLog_is_auto_commit(log);
    ASSERT_EQ(0, auto_commit_disabled, "Auto-commit disabled");

    TransactionLog_destroy(log);
}

/* Test 5: Rollback operations */
static void test_rollback(void) {
    printf("\n=== Test 5: Rollback Operations ===\n");

    TransactionLog *log = TransactionLog_create(100);
    ASSERT_NOT_NULL(log, "Transaction log creation");

    /* Record some operations */
    TransactionLog_record(log, TRANSACTION_OP_CREATE, "/tmp/file1.txt", "/sandbox/file1.txt");
    TransactionLog_record(log, TRANSACTION_OP_MODIFY, "/tmp/file2.txt", "/sandbox/file2.txt");

    int pending_before = TransactionLog_pending_count(log);
    ASSERT_EQ(2, pending_before, "Two operations recorded");

    printf("Before rollback:\n");
    TransactionLog_print_pending(log);

    TransactionLog_rollback(log);

    int pending_after = TransactionLog_pending_count(log);
    ASSERT_EQ(0, pending_after, "No pending operations after rollback");

    printf("After rollback:\n");
    TransactionLog_print_pending(log);

    TransactionLog_destroy(log);
}

/* Test 6: Mixed operations */
static void test_mixed_operations(void) {
    printf("\n=== Test 6: Mixed Operations ===\n");

    TransactionLog *log = TransactionLog_create(100);
    ASSERT_NOT_NULL(log, "Transaction log creation");

    /* Record various operations */
    TransactionLog_record(log, TRANSACTION_OP_CREATE, "/tmp/new_file.txt", "/sandbox/new_file.txt");
    TransactionLog_record(log, TRANSACTION_OP_MODIFY, "/etc/config.conf", "/sandbox/config.conf");
    TransactionLog_record(log, TRANSACTION_OP_DELETE, "/tmp/old_file.txt", "/sandbox/old_file.txt");
    TransactionLog_record(log, TRANSACTION_OP_RENAME, "/tmp/oldname.txt", "/sandbox/newname.txt");
    TransactionLog_record(log, TRANSACTION_OP_CREATE, "/var/log/app.log", "/sandbox/app.log");

    int total_pending = TransactionLog_pending_count(log);
    ASSERT_EQ(5, total_pending, "Five operations recorded");

    printf("\nAll operations:\n");
    TransactionLog_print_pending(log);

    TransactionLog_destroy(log);
}

/* Test 7: Transaction log bounds */
static void test_transaction_bounds(void) {
    printf("\n=== Test 7: Transaction Log Bounds ===\n");

    TransactionLog *log = TransactionLog_create(3);
    ASSERT_NOT_NULL(log, "Transaction log creation with size 3");

    int result1 = TransactionLog_record(log, TRANSACTION_OP_CREATE, "/tmp/file1.txt", "/sandbox/file1.txt");
    ASSERT_EQ(0, result1, "First record successful");

    int result2 = TransactionLog_record(log, TRANSACTION_OP_MODIFY, "/tmp/file2.txt", "/sandbox/file2.txt");
    ASSERT_EQ(0, result2, "Second record successful");

    int result3 = TransactionLog_record(log, TRANSACTION_OP_DELETE, "/tmp/file3.txt", "/sandbox/file3.txt");
    ASSERT_EQ(0, result3, "Third record successful");

    /* This should fail - log is full */
    int result4 = TransactionLog_record(log, TRANSACTION_OP_CREATE, "/tmp/file4.txt", "/sandbox/file4.txt");
    ASSERT_EQ(-1, result4, "Fourth record fails (log full)");

    ASSERT_EQ(3, TransactionLog_pending_count(log), "Exactly three operations in log");

    TransactionLog_destroy(log);
}

static void test_invalid_input(void) {
    printf("\n=== Test 8: Invalid Input Handling ===\n");
    TransactionLog *log = TransactionLog_create(100);
    int result1 = TransactionLog_record(NULL, TRANSACTION_OP_CREATE, "/tmp/file.txt", "/sandbox/file.txt");
    ASSERT_EQ(-1, result1, "Record on NULL log fails");
    int result2 = TransactionLog_record(log, TRANSACTION_OP_CREATE, NULL, "/sandbox/file.txt");
    ASSERT_EQ(-1, result2, "Record with NULL real_path fails");
    int result3 = TransactionLog_record(log, TRANSACTION_OP_CREATE, "/tmp/file.txt", NULL);
    ASSERT_EQ(-1, result3, "Record with NULL sandbox_path fails");
    ASSERT_EQ(0, TransactionLog_pending_count(log), "No operations after errors");
    TransactionLog_destroy(log);
}

static void test_savepoint_create(void) {
    printf("\n=== Test 9: Savepoint Creation ===\n");

    TransactionLog *log = TransactionLog_create(100);
    ASSERT_NOT_NULL(log, "Transaction log creation");

    int sp0 = TransactionLog_savepoint(log);
    ASSERT_EQ(0, sp0, "Savepoint on empty log returns 0");

    /* Record some operations */
    TransactionLog_record(log, TRANSACTION_OP_CREATE, "/tmp/a.txt", "/sb/a.txt");
    TransactionLog_record(log, TRANSACTION_OP_MODIFY, "/tmp/b.txt", "/sb/b.txt");

    int sp2 = TransactionLog_savepoint(log);
    ASSERT_EQ(2, sp2, "Savepoint after 2 ops returns 2");

    TransactionLog_destroy(log);
}

/* Test 10: Savepoint — partial rollback preserves earlier ops */
static void test_savepoint_partial_rollback(void) {
    printf("\n=== Test 10: Savepoint Partial Rollback ===\n");

    TransactionLog *log = TransactionLog_create(100);
    ASSERT_NOT_NULL(log, "Transaction log creation");

    /* Record 2 operations before savepoint */
    TransactionLog_record(log, TRANSACTION_OP_CREATE, "/tmp/a.txt", "/sb/a.txt");
    TransactionLog_record(log, TRANSACTION_OP_MODIFY, "/tmp/b.txt", "/sb/b.txt");

    int sp = TransactionLog_savepoint(log);
    ASSERT_EQ(2, sp, "Savepoint at 2");

    /* Record 3 more operations after savepoint */
    TransactionLog_record(log, TRANSACTION_OP_CREATE, "/tmp/c.txt", "/sb/c.txt");
    TransactionLog_record(log, TRANSACTION_OP_DELETE, "/tmp/d.txt", "/sb/d.txt");
    TransactionLog_record(log, TRANSACTION_OP_MODIFY, "/tmp/e.txt", "/sb/e.txt");

    ASSERT_EQ(5, TransactionLog_pending_count(log), "Five pending ops before rollback");

    /* Rollback to savepoint — should discard only the 3 post-savepoint ops */
    TransactionLog_rollback_to(log, sp);

    ASSERT_EQ(2, TransactionLog_pending_count(log), "Two ops remain pending after partial rollback");

    TransactionLog_destroy(log);
}

/* Test 11: Savepoint — NULL safety */
static void test_savepoint_null(void) {
    printf("\n=== Test 11: Savepoint NULL Safety ===\n");

    int sp = TransactionLog_savepoint(NULL);
    ASSERT_EQ(-1, sp, "savepoint(NULL) returns -1");

    /* rollback_to(NULL) must not crash */
    TransactionLog_rollback_to(NULL, 0);
    tests_run++;
    tests_passed++;
    printf("rollback_to(NULL) does not crash\n");
}

int main(void) {

    test_transaction_create();
    test_record_operations();
    test_op_type_strings();
    test_auto_commit();
    test_rollback();
    test_mixed_operations();
    test_transaction_bounds();
    test_invalid_input();
    test_savepoint_create();
    test_savepoint_partial_rollback();
    test_savepoint_null();

    printf("\n╔════════════════════════════════════════════════╗\n");
    printf("║      Test Results                              ║\n");
    printf("╠════════════════════════════════════════════════╣\n");
    printf("║  Passed: %d/%d                                ║\n", tests_passed, tests_run);
    printf("║  Failed: %d/%d                                ║\n", tests_run - tests_passed, tests_run);

    if (tests_run == tests_passed) {
        printf("║  Status: ✓ ALL TESTS PASSED                    ║\n");
    } else {
        printf("║  Status: ✗ SOME TESTS FAILED                   ║\n");
    }

    printf("╚════════════════════════════════════════════════╝\n\n");

    return (tests_run == tests_passed) ? EXIT_SUCCESS : EXIT_FAILURE;
}
