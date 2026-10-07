#include "autocomplete.h"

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

#define ASSERT_NULL(ptr, msg)                                       \
    do {                                                            \
        tests_run++;                                                \
        if ((ptr) == NULL) {                                        \
            tests_passed++;                                         \
            printf("✓ %s\n", msg);                                  \
        } else {                                                    \
            printf("✗ %s (expected NULL but got non-NULL)\n", msg); \
        }                                                           \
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

/* Test 1: create and destroy without crash */
static void test_create_destroy(void) {
    printf("\n=== Test 1: Create and Destroy ===\n");

    Autocomplete *ac = Autocomplete_create();
    ASSERT_NOT_NULL(ac, "Autocomplete_create returns non-NULL");

    /* Just call destroy — must not crash */
    Autocomplete_destroy(ac);
    printf("  Autocomplete_destroy completed without crash\n");
    tests_run++;
    tests_passed++;
    printf("✓ Autocomplete_destroy does not crash\n");
}

/* Test 2: Add a word and query it exactly */
static void test_add_and_query_exact(void) {
    printf("\n=== Test 2: Add and Query Exact ===\n");

    Autocomplete *ac = Autocomplete_create();
    ASSERT_NOT_NULL(ac, "Autocomplete creation");

    /* Use a deliberately unusual word to avoid PATH false positives */
    Autocomplete_add(ac, "xyzzy_sandbox_test_cmd");

    int count = 0;
    char **results = Autocomplete_query(ac, "xyzzy_sandbox_test_cmd", &count);
    ASSERT_EQ(1, count, "Exact query returns 1 result");
    if (results && count > 0) {
        ASSERT_STR_EQ("xyzzy_sandbox_test_cmd", results[0], "Result matches inserted word");
    }
    Autocomplete_free_results(results, count);
    Autocomplete_destroy(ac);
}

/* Test 3: Prefix matching — multiple words sharing a prefix */
static void test_prefix_match(void) {
    printf("\n=== Test 3: Prefix Matching ===\n");

    /* Use an empty Autocomplete (destroy PATH words by using a fresh empty one)
     * We simulate this by querying a very unlikely prefix, then adding our own.
     * Since Autocomplete_create scans PATH, we work around it by picking a prefix
     * that ONLY our inserted words start with. */
    Autocomplete *ac = Autocomplete_create();
    ASSERT_NOT_NULL(ac, "Autocomplete creation");

    /* Insert words with a highly unlikely prefix */
    Autocomplete_add(ac, "zzz_alpha");
    Autocomplete_add(ac, "zzz_beta");
    Autocomplete_add(ac, "zzz_gamma");

    int count = 0;
    char **results = Autocomplete_query(ac, "zzz_", &count);

    /* count must be AT LEAST 3 (PATH may also have zzz_ entries, but unlikely) */
    int found = (count >= 3);
    tests_run++;
    if (found) {
        tests_passed++;
        printf("✓ Prefix 'zzz_' returns at least 3 results (got %d)\n", count);
    } else {
        printf("✗ Prefix 'zzz_' returned only %d result(s), expected >= 3\n", count);
    }

    Autocomplete_free_results(results, count);
    Autocomplete_destroy(ac);
}

/* Test 4: No match for an absent prefix */
static void test_no_match(void) {
    printf("\n=== Test 4: No Match ===\n");

    Autocomplete *ac = Autocomplete_create();
    ASSERT_NOT_NULL(ac, "Autocomplete creation");

    /* A prefix almost certainly not in $PATH */
    int count = 0;
    char **results = Autocomplete_query(ac, "ZZZZ_no_such_cmd_9999", &count);

    ASSERT_EQ(0, count, "Non-existent prefix returns 0 results");
    ASSERT_NULL(results, "Result array is NULL when no matches");

    Autocomplete_free_results(results, count);
    Autocomplete_destroy(ac);
}

/* Test 5: Autocomplete_best on multiple matches returns LCP */
static void test_best_common_prefix(void) {
    printf("\n=== Test 5: Best Common Prefix (LCP) ===\n");

    Autocomplete *ac = Autocomplete_create();
    ASSERT_NOT_NULL(ac, "Autocomplete creation");

    Autocomplete_add(ac, "qqq_grep");
    Autocomplete_add(ac, "qqq_greet");
    Autocomplete_add(ac, "qqq_grill");

    char *best = Autocomplete_best(ac, "qqq_gr");
    ASSERT_NOT_NULL(best, "Autocomplete_best returns non-NULL");
    if (best) {
        /* LCP of "qqq_grep", "qqq_greet", "qqq_grill" from prefix "qqq_gr" is "qqq_gr" */
        int correct = (strncmp(best, "qqq_gr", 6) == 0 && strlen(best) >= 6);
        tests_run++;
        if (correct) {
            tests_passed++;
            printf("✓ LCP is at least 'qqq_gr' (got '%s')\n", best);
        } else {
            printf("✗ LCP expected to start with 'qqq_gr', got '%s'\n", best);
        }
        free(best);
    }

    Autocomplete_destroy(ac);
}

/* Test 6: Autocomplete_best with an exact single match returns that word */
static void test_best_single_match(void) {
    printf("\n=== Test 6: Best with Single Match ===\n");

    Autocomplete *ac = Autocomplete_create();
    ASSERT_NOT_NULL(ac, "Autocomplete creation");

    Autocomplete_add(ac, "unique_word_abc123");

    char *best = Autocomplete_best(ac, "unique_word_abc123");
    ASSERT_NOT_NULL(best, "Autocomplete_best for exact word is non-NULL");
    if (best) {
        ASSERT_STR_EQ("unique_word_abc123", best, "Best for exact word is the word itself");
        free(best);
    }

    Autocomplete_destroy(ac);
}

/* Test 7: Empty prefix returns all inserted words */
static void test_empty_prefix(void) {
    printf("\n=== Test 7: Empty Prefix ===\n");

    /* Build a fresh engine with no PATH to avoid counting PATH words.
     * We can't avoid PATH in Autocomplete_create, so we test that count >= 3.
     * Insert 3 unique words and verify all three appear in the full result. */
    Autocomplete *ac = Autocomplete_create();
    ASSERT_NOT_NULL(ac, "Autocomplete creation");

    Autocomplete_add(ac, "ppp_word1");
    Autocomplete_add(ac, "ppp_word2");
    Autocomplete_add(ac, "ppp_word3");

    int count = 0;
    char **results = Autocomplete_query(ac, "", &count);

    /* We expect at least 3 results (the 3 we just added) */
    int at_least_three = (count >= 3);
    tests_run++;
    if (at_least_three) {
        tests_passed++;
        printf("✓ Empty prefix returns at least 3 results (got %d)\n", count);
    } else {
        printf("✗ Empty prefix returned %d result(s), expected >= 3\n", count);
    }

    /* Check our three words appear somewhere in the results */
    int found1 = 0, found2 = 0, found3 = 0;
    for (int i = 0; i < count; i++) {
        if (strcmp(results[i], "ppp_word1") == 0) found1 = 1;
        if (strcmp(results[i], "ppp_word2") == 0) found2 = 1;
        if (strcmp(results[i], "ppp_word3") == 0) found3 = 1;
    }
    ASSERT_EQ(1, found1, "ppp_word1 appears in empty-prefix results");
    ASSERT_EQ(1, found2, "ppp_word2 appears in empty-prefix results");
    ASSERT_EQ(1, found3, "ppp_word3 appears in empty-prefix results");

    Autocomplete_free_results(results, count);
    Autocomplete_destroy(ac);
}

/* Test 8: Large insertion — insert N words and verify count */
static void test_large_insert(void) {
    printf("\n=== Test 8: Large Insert ===\n");

    Autocomplete *ac = Autocomplete_create();
    ASSERT_NOT_NULL(ac, "Autocomplete creation");

    /* Insert 500 words with a unique prefix */
    char word[64];
    for (int i = 0; i < 500; i++) {
        snprintf(word, sizeof(word), "lrg_%04d", i);
        Autocomplete_add(ac, word);
    }

    int count = 0;
    char **results = Autocomplete_query(ac, "lrg_", &count);

    ASSERT_EQ(500, count, "500 words with prefix 'lrg_' found");
    Autocomplete_free_results(results, count);

    /* Spot-check: first and last */
    int cnt2 = 0;
    char **r2 = Autocomplete_query(ac, "lrg_0000", &cnt2);
    ASSERT_EQ(1, cnt2, "Exact query for lrg_0000 returns 1");
    Autocomplete_free_results(r2, cnt2);

    int cnt3 = 0;
    char **r3 = Autocomplete_query(ac, "lrg_0499", &cnt3);
    ASSERT_EQ(1, cnt3, "Exact query for lrg_0499 returns 1");
    Autocomplete_free_results(r3, cnt3);

    Autocomplete_destroy(ac);
}

/* Test 9: NULL/invalid inputs do not crash */
static void test_null_inputs(void) {
    printf("\n=== Test 9: NULL / Invalid Inputs ===\n");

    /* NULL engine */
    Autocomplete_add(NULL, "word");
    int count = 99;
    char **r = Autocomplete_query(NULL, "word", &count);
    ASSERT_EQ(0, count, "query on NULL engine sets count to 0");
    ASSERT_NULL(r, "query on NULL engine returns NULL");

    char *best = Autocomplete_best(NULL, "word");
    ASSERT_NULL(best, "best on NULL engine returns NULL");

    /* NULL word */
    Autocomplete *ac = Autocomplete_create();
    Autocomplete_add(ac, NULL); /* must not crash */
    tests_run++;
    tests_passed++;
    printf("✓ add(NULL word) does not crash\n");

    Autocomplete_destroy(ac);
    Autocomplete_destroy(NULL); /* must not crash */
    tests_run++;
    tests_passed++;
    printf("✓ destroy(NULL) does not crash\n");
}

/* Test 10: Duplicate inserts — same word twice yields one result */
static void test_duplicate_insert(void) {
    printf("\n=== Test 10: Duplicate Insert ===\n");

    Autocomplete *ac = Autocomplete_create();
    ASSERT_NOT_NULL(ac, "Autocomplete creation");

    Autocomplete_add(ac, "dup_test_word");
    Autocomplete_add(ac, "dup_test_word"); /* insert again */

    int count = 0;
    char **results = Autocomplete_query(ac, "dup_test_word", &count);
    ASSERT_EQ(1, count, "Duplicate word appears only once in results");
    Autocomplete_free_results(results, count);

    Autocomplete_destroy(ac);
}

/* Test 11: Unicode support in autocomplete */
static void test_unicode_autocomplete(void) {
    printf("\n=== Test 11: Unicode Autocomplete ===\n");

    Autocomplete *ac = Autocomplete_create();
    ASSERT_NOT_NULL(ac, "Autocomplete creation");

    Autocomplete_add(ac, "tiếng_việt_1");
    Autocomplete_add(ac, "tiếng_việt_2");
    Autocomplete_add(ac, "café_au_lait");

    int count = 0;
    char **results = Autocomplete_query(ac, "tiếng_việt", &count);
    ASSERT_EQ(2, count, "Unicode prefix 'tiếng_việt' returns 2 results");
    Autocomplete_free_results(results, count);

    char *best = Autocomplete_best(ac, "tiếng_");
    ASSERT_NOT_NULL(best, "Autocomplete_best with unicode prefix returns non-NULL");
    if (best) {
        ASSERT_STR_EQ("tiếng_việt_", best, "Best common prefix for unicode words is 'tiếng_việt_'");
        free(best);
    }

    Autocomplete_destroy(ac);
}

/* main */
int main(void) {
    printf("\n╔════════════════════════════════════════════════╗\n");
    printf("║   Sandboxshell Autocomplete Engine - Test Suite     ║\n");
    printf("╚════════════════════════════════════════════════╝\n");

    test_create_destroy();
    test_add_and_query_exact();
    test_prefix_match();
    test_no_match();
    test_best_common_prefix();
    test_best_single_match();
    test_empty_prefix();
    test_large_insert();
    test_null_inputs();
    test_duplicate_insert();
    test_unicode_autocomplete();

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
