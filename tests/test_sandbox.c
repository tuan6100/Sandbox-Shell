#include "sandbox.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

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

#define ASSERT_STR_EQ(expected, actual, msg)                                               \
    do {                                                                                   \
        tests_run++;                                                                       \
        if ((expected) != NULL && (actual) != NULL && strcmp((expected), (actual)) == 0) { \
            tests_passed++;                                                                \
            printf("✓ %s\n", msg);                                                         \
        } else {                                                                           \
            printf("✗ %s (expected \"%s\", got \"%s\")\n", msg, (expected), (actual));     \
        }                                                                                  \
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

#define ASSERT_NULL(ptr, msg)                            \
    do {                                                 \
        tests_run++;                                     \
        if ((ptr) == NULL) {                             \
            tests_passed++;                              \
            printf("✓ %s\n", msg);                       \
        } else {                                         \
            printf("✗ %s (pointer is not NULL)\n", msg); \
        }                                                \
    } while (0)

/* Test 1: Sandbox creation and destruction */
static void test_sandbox_create_destroy(void) {
    printf("\n=== Test 1: Sandbox Creation and Destruction ===\n");

    Sandbox *sandbox = Sandbox_create();
    ASSERT_NOT_NULL(sandbox, "Sandbox creation");

    const char *root = Sandbox_get_root(sandbox);
    ASSERT_NOT_NULL(root, "Get sandbox root");

    printf("Sandbox root: %s\n", root);

    /* Verify directory exists */
    struct stat stat_buf;
    int exists = (stat(root, &stat_buf) == 0);
    ASSERT_EQ(1, exists, "Sandbox root directory exists");

    SandboxError err = Sandbox_destroy(sandbox);
    ASSERT_EQ(SANDBOX_SUCCESS, err, "Sandbox destruction");
}

/* Test 2: Allow write paths */
static void test_allow_write(void) {
    printf("\n=== Test 2: Allow Write Paths ===\n");

    Sandbox *sandbox = Sandbox_create();
    ASSERT_NOT_NULL(sandbox, "Sandbox creation");

    SandboxError err1 = Sandbox_allow_write(sandbox, "/tmp");
    ASSERT_EQ(SANDBOX_SUCCESS, err1, "Allow write /tmp");

    SandboxError err2 = Sandbox_allow_write(sandbox, "/home");
    ASSERT_EQ(SANDBOX_SUCCESS, err2, "Allow write /home");

    int can_write1 = Sandbox_can_write(sandbox, "/tmp/test.txt");
    ASSERT_EQ(1, can_write1, "Can write to allowed /tmp");

    int can_write2 = Sandbox_can_write(sandbox, "/var/test.txt");
    ASSERT_EQ(0, can_write2, "Cannot write to disallowed /var");

    Sandbox_destroy(sandbox);
}

/* Test 3: Copy files into sandbox */
static void test_copy_file(void) {
    printf("\n=== Test 3: Copy Files Into Sandbox ===\n");

    Sandbox *sandbox = Sandbox_create();
    ASSERT_NOT_NULL(sandbox, "Sandbox creation");

    /* Create a temporary test file */
    const char *test_file = "/tmp/sandbox_test_source.txt";
    FILE *f = fopen(test_file, "w");
    if (f) {
        fprintf(f, "Test content\n");
        fclose(f);

        SandboxError err = Sandbox_copy_file(sandbox, test_file, "/test_copied.txt");
        ASSERT_EQ(SANDBOX_SUCCESS, err, "Copy file into sandbox");

        /* Verify file was copied */
        char full_path[4096];
        snprintf(full_path, sizeof(full_path), "%s/test_copied.txt", Sandbox_get_root(sandbox));

        struct stat stat_buf;
        int exists = (stat(full_path, &stat_buf) == 0);
        ASSERT_EQ(1, exists, "Copied file exists in sandbox");

        /* Cleanup test file */
        remove(test_file);
    }

    Sandbox_destroy(sandbox);
}

/* Test 4: Execute simple command in sandbox */
static void test_execute_command(void) {
    printf("\n=== Test 4: Execute Command in Sandbox ===\n");

    Sandbox *sandbox = Sandbox_create();
    ASSERT_NOT_NULL(sandbox, "Sandbox creation");

    /* Create a test directory in sandbox */
    char test_dir[4096];
    snprintf(test_dir, sizeof(test_dir), "%s/testdir", Sandbox_get_root(sandbox));
    mkdir(test_dir, 0755);

    /* Execute 'ls' command */
    const char *ls_argv[] = {"ls", Sandbox_get_root(sandbox), NULL};
    char *argv[] = {(char *)ls_argv[0], (char *)ls_argv[1], NULL};
    SandboxError err = Sandbox_execute(sandbox, argv);
    ASSERT_EQ(SANDBOX_SUCCESS, err, "Execute ls command in sandbox");

    Sandbox_destroy(sandbox);
}

/* Test 5: Sandbox error messages */
static void test_error_messages(void) {
    printf("\n=== Test 5: Error Messages ===\n");

    const char *msg_success = Sandbox_strerror(SANDBOX_SUCCESS);
    ASSERT_NOT_NULL(msg_success, "Error message for SUCCESS");
    printf("SUCCESS: %s\n", msg_success);

    const char *msg_create = Sandbox_strerror(SANDBOX_ERROR_CREATE);
    ASSERT_NOT_NULL(msg_create, "Error message for CREATE");
    printf("CREATE: %s\n", msg_create);

    const char *msg_invalid = Sandbox_strerror(SANDBOX_ERROR_INVALID_PATH);
    ASSERT_NOT_NULL(msg_invalid, "Error message for INVALID_PATH");
    printf("INVALID_PATH: %s\n", msg_invalid);
}

/* Test 6: Multiple allowed write paths */
static void test_multiple_write_paths(void) {
    printf("\n=== Test 6: Multiple Allowed Write Paths ===\n");

    Sandbox *sandbox = Sandbox_create();
    ASSERT_NOT_NULL(sandbox, "Sandbox creation");

    /* Add multiple paths */
    Sandbox_allow_write(sandbox, "/tmp");
    Sandbox_allow_write(sandbox, "/home/user");
    Sandbox_allow_write(sandbox, "/var/log");

    /* Test various paths */
    ASSERT_EQ(1, Sandbox_can_write(sandbox, "/tmp/file.txt"), "Can write to /tmp");
    ASSERT_EQ(1, Sandbox_can_write(sandbox, "/home/user/docs/file.txt"), "Can write to /home/user");
    ASSERT_EQ(1, Sandbox_can_write(sandbox, "/var/log/app.log"), "Can write to /var/log");
    ASSERT_EQ(0, Sandbox_can_write(sandbox, "/etc/config.txt"), "Cannot write to /etc");
    ASSERT_EQ(0, Sandbox_can_write(sandbox, "/root/secret.txt"), "Cannot write to /root");

    Sandbox_destroy(sandbox);
}

/* Helper to write string to file */
static void write_test_file(const char *path, const char *content) {
    FILE *f = fopen(path, "w");
    if (f) {
        fputs(content, f);
        fclose(f);
    }
}

/* Helper to read string from file */
static char *read_test_file(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = malloc(sz + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    size_t r = fread(buf, 1, sz, f);
    buf[r] = '\0';
    fclose(f);
    return buf;
}

/* Test 7: Conflict merge strategies */
static void test_conflict_merge(void) {
    printf("\n=== Test 7: Conflict Merge Strategies ===\n");

    const char *dst = "/tmp/test_conflict_real.txt";
    const char *src = "/tmp/test_conflict_sb.txt";

    /* Case 1: SB_CONFLICT_TOP (write to top / prepend) */
    write_test_file(dst, "line 1\nline 2\n");
    write_test_file(src, "TOP_HEADER\n");
    int rc = Sandbox_apply_conflict_merge(src, dst, SB_CONFLICT_TOP);
    ASSERT_EQ(0, rc, "apply_conflict_merge TOP returns 0");
    char *res = read_test_file(dst);
    ASSERT_STR_EQ("TOP_HEADER\nline 1\nline 2\n", res, "Content prepended to top");
    free(res);

    /* Case 2: SB_CONFLICT_END (write to end / append) */
    write_test_file(dst, "line 1\nline 2\n");
    write_test_file(src, "END_FOOTER\n");
    rc = Sandbox_apply_conflict_merge(src, dst, SB_CONFLICT_END);
    ASSERT_EQ(0, rc, "apply_conflict_merge END returns 0");
    res = read_test_file(dst);
    ASSERT_STR_EQ("line 1\nline 2\nEND_FOOTER\n", res, "Content appended to end");
    free(res);

    /* Case 3: SB_CONFLICT_WORDS (replace distinguish words) */
    write_test_file(dst, "the quick brown fox\n");
    write_test_file(src, "the fast brown wolf\n");
    rc = Sandbox_apply_conflict_merge(src, dst, SB_CONFLICT_WORDS);
    ASSERT_EQ(0, rc, "apply_conflict_merge WORDS returns 0");
    res = read_test_file(dst);
    ASSERT_STR_EQ("the fast brown wolf\n", res, "Differing words replaced with sandbox words");
    free(res);

    /* Case 4: SB_CONFLICT_REPLACE (replace entire file) */
    write_test_file(dst, "original content\n");
    write_test_file(src, "completely replaced\n");
    rc = Sandbox_apply_conflict_merge(src, dst, SB_CONFLICT_REPLACE);
    ASSERT_EQ(0, rc, "apply_conflict_merge REPLACE returns 0");
    res = read_test_file(dst);
    ASSERT_STR_EQ("completely replaced\n", res, "Entire file overwritten with sandbox content");
    free(res);

    /* Clean up temp files */
    unlink(dst);
    unlink(src);
}

/* Test 8: Password verification validation */
static void test_verify_password(void) {
    printf("\n=== Test 8: Password Verification ===\n");

    /* Null username should fail safely */
    int rc = Sandbox_verify_password(NULL, "password");
    ASSERT_EQ(0, rc, "Sandbox_verify_password with NULL username returns 0");

    /* Null password should fail safely */
    rc = Sandbox_verify_password("root", NULL);
    ASSERT_EQ(0, rc, "Sandbox_verify_password with NULL password returns 0");

    /* Nonexistent user should fail */
    rc = Sandbox_verify_password("nonexistent_user_99999", "password");
    ASSERT_EQ(0, rc, "Sandbox_verify_password with nonexistent user returns 0");

    /* Invalid password for current user should fail */
    const char *curr_user = getenv("USER");
    if (!curr_user) curr_user = "root";
    rc = Sandbox_verify_password(curr_user, "incorrect_passwd_12345");
    ASSERT_EQ(0, rc, "Sandbox_verify_password with invalid password returns 0");
}

int main(void) {
    printf("\n╔════════════════════════════════════════════════╗\n");
    printf("║      Sandbox - Test Suite              ║\n");
    printf("╚════════════════════════════════════════════════╝\n");

    test_sandbox_create_destroy();
    test_allow_write();
    test_copy_file();
    test_execute_command();
    test_error_messages();
    test_multiple_write_paths();
    test_conflict_merge();
    test_verify_password();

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
