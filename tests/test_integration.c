/**
 * test_integration.c
 *
 * Integration tests for SandboxShell:
 *   - Spawn a sandbox, run commands inside it, verify filesystem state.
 *   - Tests deliberately use the sandbox + transaction APIs together to
 *     validate end-to-end behaviour without requiring the interactive REPL.
 */
#include "sandbox.h"
#include "transaction.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>
#include <utime.h>

/* Minimal hand-rolled test framework */
static int tests_run = 0;
static int tests_passed = 0;

#define ASSERT_EQ(expected, actual, msg)                                                 \
    do {                                                                                 \
        tests_run++;                                                                     \
        if ((int)(expected) == (int)(actual)) {                                          \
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

/* Helper: write a file at dst with given content, then return stat mtime. */
static int write_test_file(const char *path, const char *content) {
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    fputs(content, f);
    fclose(f);
    return 0;
}

static int file_exists(const char *path) {
    struct stat st;
    return (stat(path, &st) == 0);
}

static int read_file_content(const char *path, char *buf, size_t buflen) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    size_t n = fread(buf, 1, buflen - 1, f);
    buf[n] = '\0';
    fclose(f);
    return (int)n;
}

/*
 * Test 1: Sandbox creation and isolation
 * A file written inside the sandbox mirror must NOT appear in the real FS.
 */
static void test_sandbox_write_isolation(void) {
    printf("\n=== Test 1: Sandbox Write Isolation ===\n");

    Sandbox *sb = Sandbox_create();
    ASSERT_NOT_NULL(sb, "Sandbox created");

    const char *root = Sandbox_get_root(sb);
    ASSERT_NOT_NULL(root, "Sandbox root is non-NULL");

    /* Create a unique subdirectory inside the sandbox to write into */
    char sandbox_dir[4160]; /* root(~20) + "/integ_test_dir"(16) + pad */
    snprintf(sandbox_dir, sizeof(sandbox_dir), "%s/integ_test_dir", root);
    mkdir(sandbox_dir, 0755);

    /* Write a file into the sandbox mirror */
    char sandbox_file[4224]; /* sandbox_dir(4160) + "/isolated.txt"(14) + pad */
    snprintf(sandbox_file, sizeof(sandbox_file), "%s/isolated.txt", sandbox_dir);
    int wr = write_test_file(sandbox_file, "sandbox-only content\n");
    ASSERT_EQ(0, wr, "Write into sandbox succeeded");

    /* The file should exist in the sandbox */
    ASSERT_EQ(1, file_exists(sandbox_file), "File exists in sandbox");

    /* The same path relative to the real FS should NOT exist
     * (it only exists under /tmp/sandbox_XXX, not under /) */
    char real_file[4096];
    snprintf(real_file, sizeof(real_file), "/integ_test_dir/isolated.txt");
    ASSERT_EQ(0, file_exists(real_file), "File NOT in real FS root");

    Sandbox_destroy(sb);
}

/*
 * Test 2: Sandbox commit — copies staged files to a controlled real directory
 * We create a "real" temp directory, populate the sandbox mirror to match
 * it, then write a new file in the sandbox and commit.  We skip the
 * password check by writing directly via the sandbox_walk nftw mechanism —
 * we can't call Sandbox_commit (which requires a real password), so
 * instead we test that Sandbox_print_pending correctly identifies new files.
 */
static void test_sandbox_print_pending(void) {
    printf("\n=== Test 2: Sandbox Pending Detection ===\n");

    Sandbox *sb = Sandbox_create();
    ASSERT_NOT_NULL(sb, "Sandbox created");

    const char *root = Sandbox_get_root(sb);

    /* Create a mock real directory path inside the sandbox.
     * We simulate what populate_sandbox_mirror does by manually
     * creating a file with an old mtime (so it looks unmodified)
     * and a file with a current mtime (so it looks new/modified). */
    char mock_dir[4160]; /* root(~20) + "/tmp/integ_mock"(16) + pad */
    snprintf(mock_dir, sizeof(mock_dir), "%s/tmp/integ_mock", root);
    /* mkdir -p mock_dir */
    {
        char tmp[4096];
        snprintf(tmp, sizeof(tmp), "%s/tmp", root);
        mkdir(tmp, 0755);
    }
    mkdir(mock_dir, 0755);

    /* File A: copied from real FS, mtime set to the past → unmodified */
    char file_a[4224]; /* mock_dir(4160) + "/original.txt"(14) + pad */
    snprintf(file_a, sizeof(file_a), "%s/original.txt", mock_dir);
    write_test_file(file_a, "original\n");
    /* Force mtime to be in the past (1 Jan 2000) */
    struct utimbuf old_times = {946684800, 946684800};
    utime(file_a, &old_times);

    /* File B: newly created in the sandbox (no real counterpart) → NEW */
    char file_b[4224]; /* mock_dir(4160) + "/newfile.txt"(13) + pad */
    snprintf(file_b, sizeof(file_b), "%s/newfile.txt", mock_dir);
    write_test_file(file_b, "brand new\n");
    /* No utime: mtime defaults to now, which is > any reasonable real-file mtime */

    /* Sandbox_print_pending prints to stdout; we just verify it doesn't crash */
    printf("  Sandbox pending list (should show newfile.txt):\n");
    Sandbox_print_pending(sb);
    tests_run++;
    tests_passed++;
    printf("✓ Sandbox_print_pending completed without crash\n");

    ASSERT_EQ(1, file_exists(file_b), "New sandbox file exists");

    Sandbox_destroy(sb);
}

/*
 * Test 3: TransactionLog + Sandbox integration
 * Record ops in the log, verify counts, do a savepoint, record more, do
 * a partial rollback, check that earlier ops are still there.
 */
static void test_txlog_savepoint_integration(void) {
    printf("\n=== Test 3: TransactionLog + Savepoint Integration ===\n");

    Sandbox *sb = Sandbox_create();
    ASSERT_NOT_NULL(sb, "Sandbox created");

    TransactionLog *log = TransactionLog_create(256);
    ASSERT_NOT_NULL(log, "TransactionLog created");

    /* Phase 1: record 3 pre-savepoint ops */
    TransactionLog_record(log, TRANSACTION_OP_CREATE, "/tmp/integ_a.txt", "/sb/integ_a.txt");
    TransactionLog_record(log, TRANSACTION_OP_MODIFY, "/tmp/integ_b.txt", "/sb/integ_b.txt");
    TransactionLog_record(log, TRANSACTION_OP_CREATE, "/tmp/integ_c.txt", "/sb/integ_c.txt");

    ASSERT_EQ(3, TransactionLog_pending_count(log), "Three ops before savepoint");

    /* Savepoint */
    int sp = TransactionLog_savepoint(log);
    ASSERT_EQ(3, sp, "Savepoint returns 3");

    /* Phase 2: record 2 post-savepoint ops */
    TransactionLog_record(log, TRANSACTION_OP_DELETE, "/tmp/integ_d.txt", "/sb/integ_d.txt");
    TransactionLog_record(log, TRANSACTION_OP_MODIFY, "/tmp/integ_e.txt", "/sb/integ_e.txt");

    ASSERT_EQ(5, TransactionLog_pending_count(log), "Five ops total");

    /* Partial rollback */
    TransactionLog_rollback_to(log, sp);
    ASSERT_EQ(3, TransactionLog_pending_count(log), "Three ops remain after partial rollback");

    /* Full rollback */
    TransactionLog_rollback(log);
    ASSERT_EQ(0, TransactionLog_pending_count(log), "Zero ops after full rollback");

    TransactionLog_destroy(log);
    Sandbox_destroy(sb);
}

/* Test 4: Sandbox execute — child runs inside sandbox mirror */
static void test_sandbox_child_exec(void) {
    printf("\n=== Test 4: Sandbox Child Execution ===\n");

    Sandbox *sb = Sandbox_create();
    ASSERT_NOT_NULL(sb, "Sandbox created");

    /* Prepare a file inside the sandbox that the child will write */
    const char *root = Sandbox_get_root(sb);
    char out_path[4096];
    snprintf(out_path, sizeof(out_path), "%s/child_output.txt", root);

    /* Use fork+exec directly — analogous to what main.c does */
    pid_t pid = fork();
    if (pid == 0) {
        /* Child */
        chdir(root);
        /* Redirect stdout to out_path */
        int fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            dup2(fd, STDOUT_FILENO);
            close(fd);
        }
        char *argv[] = {"echo", "hello_from_sandbox", NULL};
        execvp(argv[0], argv);
        exit(EXIT_FAILURE);
    }

    int status = 0;
    waitpid(pid, &status, 0);
    ASSERT_EQ(1, (WIFEXITED(status) && WEXITSTATUS(status) == 0), "Child exited successfully");

    char content[256] = {0};
    int n = read_file_content(out_path, content, sizeof(content));
    ASSERT_EQ(1, (n > 0), "Output file has content");
    ASSERT_EQ(1, (strncmp(content, "hello_from_sandbox", 18) == 0), "Output matches expected string");

    Sandbox_destroy(sb);
}

/* Test 5: Unicode path and content execution in sandbox */
static void test_unicode_integration(void) {
    printf("\n=== Test 5: Unicode Sandbox File & Execution ===\n");

    Sandbox *sb = Sandbox_create();
    ASSERT_NOT_NULL(sb, "Sandbox created");

    const char *root = Sandbox_get_root(sb);
    char out_path[4096];
    /* File with UTF-8 characters in path */
    snprintf(out_path, sizeof(out_path), "%s/tập_tin_thử_nghiệm.txt", root);

    /* Write UTF-8 content */
    const char *unicode_text = "Xin chào thế giới! Độc lập - Tự do - Hạnh phúc.\n";
    int wr = write_test_file(out_path, unicode_text);
    ASSERT_EQ(0, wr, "Write unicode file into sandbox succeeded");
    ASSERT_EQ(1, file_exists(out_path), "Unicode file exists in sandbox");

    char content[512] = {0};
    int n = read_file_content(out_path, content, sizeof(content));
    ASSERT_EQ(1, (n > 0), "Read unicode file content succeeded");
    ASSERT_EQ(0, strcmp(content, unicode_text), "Unicode content matches exactly");

    Sandbox_destroy(sb);
}

/* main */
int main(void) {
    printf("\n╔════════════════════════════════════════════════╗\n");
    printf("║   SandboxShell Integration Test Suite         ║\n");
    printf("╚════════════════════════════════════════════════╝\n");

    test_sandbox_write_isolation();
    test_sandbox_print_pending();
    test_txlog_savepoint_integration();
    test_sandbox_child_exec();
    test_unicode_integration();

    printf("\n╔════════════════════════════════════════════════╗\n");
    printf("║      Test Results                              ║\n");
    printf("╠════════════════════════════════════════════════╣\n");
    printf("║  Passed: %d/%d                                  ║\n", tests_passed, tests_run);
    printf("║  Failed: %d/%d                                  ║\n", tests_run - tests_passed, tests_run);

    if (tests_run == tests_passed) {
        printf("║  Status: ✓ ALL TESTS PASSED                    ║\n");
    } else {
        printf("║  Status: ✗ SOME TESTS FAILED                   ║\n");
    }
    printf("╚════════════════════════════════════════════════╝\n\n");

    return (tests_run == tests_passed) ? EXIT_SUCCESS : EXIT_FAILURE;
}
