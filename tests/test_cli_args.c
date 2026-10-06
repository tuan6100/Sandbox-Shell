#include "cli_args.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Minimal hand-rolled test framework (same style as test_sandbox.c) */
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

#define ASSERT_STR_EQ(expected, actual, msg)                                                                                     \
    do {                                                                                                                         \
        tests_run++;                                                                                                             \
        if ((expected) && (actual) && strcmp((expected), (actual)) == 0) {                                                       \
            tests_passed++;                                                                                                      \
            printf("✓ %s\n", msg);                                                                                               \
        } else {                                                                                                                 \
            printf("✗ %s (expected '%s', got '%s')\n", msg, (expected) ? (expected) : "<NULL>", (actual) ? (actual) : "<NULL>"); \
        }                                                                                                                        \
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

/* Test 1: No arguments → zero paths, no flags */
static void test_no_args(void) {
    printf("\n=== Test 1: No arguments ===\n");

    char *argv[] = {"sandboxshell"};
    CliArgs args = cli_args_parse(1, argv);

    ASSERT_EQ(0, args.allowed_write_count, "No allowed_write paths");
    ASSERT_EQ(0, args.auto_commit, "auto_commit is off");
    ASSERT_EQ(0, args.show_help, "show_help is off");
}

/* Test 2: --allow-write (long form) adds one path */
static void test_allow_write_long(void) {
    printf("\n=== Test 2: --allow-write (long form) ===\n");

    char *argv[] = {"sanboxshell", "--allow-write", "/tmp"};
    CliArgs args = cli_args_parse(3, argv);

    ASSERT_EQ(1, args.allowed_write_count, "One allowed_write path");
    ASSERT_STR_EQ("/tmp", args.allowed_write_paths[0], "Path is /tmp");
    ASSERT_EQ(0, args.auto_commit, "auto_commit not set");
}

/* Test 3: -aw (short form) adds one path */
static void test_allow_write_short(void) {
    printf("\n=== Test 3: -aw (short form) ===\n");

    char *argv[] = {"sandboxshell", "-aw", "/home/user"};
    CliArgs args = cli_args_parse(3, argv);

    ASSERT_EQ(1, args.allowed_write_count, "One allowed_write path");
    ASSERT_STR_EQ("/home/user", args.allowed_write_paths[0], "Path is /home/user");
}

/* Test 4: --auto-commit (long form) sets flag */
static void test_auto_commit_long(void) {
    printf("\n=== Test 4: --auto-commit (long form) ===\n");

    char *argv[] = {"sandboxshell", "--auto-commit"};
    CliArgs args = cli_args_parse(2, argv);

    ASSERT_EQ(1, args.auto_commit, "auto_commit is set");
    ASSERT_EQ(0, args.allowed_write_count, "No paths added");
}

/* Test 5: -ac (short form) sets flag */
static void test_auto_commit_short(void) {
    printf("\n=== Test 5: -ac (short form) ===\n");

    char *argv[] = {"sandboxshell", "-ac"};
    CliArgs args = cli_args_parse(2, argv);

    ASSERT_EQ(1, args.auto_commit, "auto_commit is set via -ac");
}

/* Test 6: Multiple --allow-write / -aw flags accumulate correctly */
static void test_multiple_allow_write(void) {
    printf("\n=== Test 6: Multiple allow-write paths ===\n");

    char *argv[] = {"sandboxshell", "-aw", "/tmp", "--allow-write", "/var/log"};
    CliArgs args = cli_args_parse(5, argv);

    ASSERT_EQ(2, args.allowed_write_count, "Two allowed_write paths");
    ASSERT_STR_EQ("/tmp", args.allowed_write_paths[0], "First path is /tmp");
    ASSERT_STR_EQ("/var/log", args.allowed_write_paths[1], "Second path is /var/log");
}

/* Test 7: Combined flags work together */
static void test_combined_flags(void) {
    printf("\n=== Test 7: Combined flags ===\n");

    char *argv[] = {"sandboxshell", "-aw", "/tmp", "-ac"};
    CliArgs args = cli_args_parse(4, argv);

    ASSERT_EQ(1, args.allowed_write_count, "One path");
    ASSERT_STR_EQ("/tmp", args.allowed_write_paths[0], "Path is /tmp");
    ASSERT_EQ(1, args.auto_commit, "auto_commit is set");
}

/* Test 8: Unknown flags are silently ignored (no crash, no state change) */
static void test_unknown_flag_ignored(void) {
    printf("\n=== Test 8: Unknown flag ignored ===\n");

    char *argv[] = {"sandboxshell", "--unknown-option", "--also-unknown", "value"};
    CliArgs args = cli_args_parse(4, argv);

    ASSERT_EQ(0, args.allowed_write_count, "No paths after unknown flag");
    ASSERT_EQ(0, args.auto_commit, "auto_commit not set");
    ASSERT_EQ(0, args.show_help, "show_help not set");
}

/* Test 9: --help / -h sets show_help flag */
static void test_help_flag(void) {
    printf("\n=== Test 9: --help / -h flag ===\n");

    char *argv_long[] = {"sandboxshell", "--help"};
    CliArgs args_long = cli_args_parse(2, argv_long);
    ASSERT_EQ(1, args_long.show_help, "--help sets show_help");

    char *argv_short[] = {"sandboxshell", "-h"};
    CliArgs args_short = cli_args_parse(2, argv_short);
    ASSERT_EQ(1, args_short.show_help, "-h sets show_help");
}

/*
 * Test 10: --allow-write at end of argv without a following path
 * (missing argument) does not crash and adds no path
 */
static void test_allow_write_missing_path(void) {
    printf("\n=== Test 10: --allow-write with missing path ===\n");

    char *argv[] = {"sandboxshell", "--allow-write"};
    CliArgs args = cli_args_parse(2, argv);

    ASSERT_EQ(0, args.allowed_write_count, "--allow-write with no following arg adds nothing");
}

/* Test 11: --workspace (long form) sets workspace_path */
static void test_workspace_long(void) {
    printf("\n=== Test 11: --workspace (long form) ===\n");

    char *argv[] = {"sandboxshell", "--workspace", "/tmp/myworkspace"};
    CliArgs args = cli_args_parse(3, argv);

    ASSERT_NOT_NULL(args.workspace_path, "--workspace sets workspace_path");
    ASSERT_STR_EQ("/tmp/myworkspace", args.workspace_path, "--workspace path is /tmp/myworkspace");
    ASSERT_EQ(0, args.auto_commit, "auto_commit not set");
}

/* Test 12: -ws (short form) sets workspace_path */
static void test_workspace_short(void) {
    printf("\n=== Test 12: -ws (short form) ===\n");

    char *argv[] = {"sandboxshell", "-ws", "/home/user/project"};
    CliArgs args = cli_args_parse(3, argv);

    ASSERT_NOT_NULL(args.workspace_path, "-ws sets workspace_path");
    ASSERT_STR_EQ("/home/user/project", args.workspace_path, "-ws path is /home/user/project");
}

/*
 * Test 13: --workspace at end of argv without a following path
 * (missing argument) does not crash and leaves workspace_path NULL
 */
static void test_workspace_missing_path(void) {
    printf("\n=== Test 13: --workspace with missing path ===\n");

    char *argv[] = {"sandboxshell", "--workspace"};
    CliArgs args = cli_args_parse(2, argv);

    /* workspace_path should remain NULL when the argument is missing */
    ASSERT_EQ(1, (args.workspace_path == NULL), "--workspace with no following arg leaves workspace_path NULL");
}

/* Test 14: workspace + allow-write + auto-commit combined */
static void test_workspace_combined(void) {
    printf("\n=== Test 14: workspace combined with other flags ===\n");

    char *argv[] = {"sandboxshell", "-ws", "/tmp", "-aw", "/var/log", "-ac"};
    CliArgs args = cli_args_parse(6, argv);

    ASSERT_NOT_NULL(args.workspace_path, "workspace_path set");
    ASSERT_STR_EQ("/tmp", args.workspace_path, "workspace is /tmp");
    ASSERT_EQ(1, args.allowed_write_count, "one allow-write path");
    ASSERT_STR_EQ("/var/log", args.allowed_write_paths[0], "allow-write /var/log");
    ASSERT_EQ(1, args.auto_commit, "auto_commit set");
}

/* main */
int main(void) {
    printf("\n╔════════════════════════════════════════════════╗\n");
    printf("║    Sandboxshell CLI Args Parser - Test Suite        ║\n");
    printf("╚════════════════════════════════════════════════╝\n");

    test_no_args();
    test_allow_write_long();
    test_allow_write_short();
    test_auto_commit_long();
    test_auto_commit_short();
    test_multiple_allow_write();
    test_combined_flags();
    test_unknown_flag_ignored();
    test_help_flag();
    test_allow_write_missing_path();
    test_workspace_long();
    test_workspace_short();
    test_workspace_missing_path();
    test_workspace_combined();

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
