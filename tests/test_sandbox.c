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
