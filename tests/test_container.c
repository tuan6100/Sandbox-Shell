#include "container.h"

#include <cmocka.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Tests */

/* Container_create() must never return NULL */
static void test_create_never_null(void **state) {
    (void)state;
    Container *c = Container_create("/tmp");
    assert_non_null(c);
    Container_destroy(c);
}

/* sandbox_root is stored correctly */
static void test_create_stores_root(void **state) {
    (void)state;
    Container *c = Container_create("/tmp/test_root");
    assert_non_null(c);
    assert_string_equal(c->sandbox_root, "/tmp/test_root");
    Container_destroy(c);
}

/* NULL sandbox_root is handled gracefully */
static void test_create_null_root(void **state) {
    (void)state;
    Container *c = Container_create(NULL);
    assert_non_null(c);
    assert_int_equal(c->sandbox_root[0], '\0');
    Container_destroy(c);
}

/* capability flags are boolean (0 or 1) */
static void test_capability_flags_are_boolean(void **state) {
    (void)state;
    Container *c = Container_create("/tmp");
    assert_non_null(c);
    assert_true(c->can_newuser == 0 || c->can_newuser == 1);
    assert_true(c->can_newns == 0 || c->can_newns == 1);
    assert_true(c->can_newuts == 0 || c->can_newuts == 1);
    Container_destroy(c);
}

/* Container_enter() with NULL is a no-op that returns 0 */
static void test_enter_null(void **state) {
    (void)state;
    int rc = Container_enter(NULL);
    assert_int_equal(rc, 0);
}

/* Container_enter() on a zeroed (no-capability) container succeeds */
static void test_enter_no_caps(void **state) {
    (void)state;
    Container c;
    memset(&c, 0, sizeof(c));
    /* All can_* flags are 0: enter should set SANDBOXSHELL_ACTIVE and return 0 */
    int rc = Container_enter(&c);
    assert_int_equal(rc, 0);
    const char *env = getenv("SANDBOXSHELL_ACTIVE");
    assert_non_null(env);
    assert_string_equal(env, "1");
    unsetenv("SANDBOXSHELL_ACTIVE");
}

/* Container_destroy() with NULL is a no-op */
static void test_destroy_null(void **state) {
    (void)state;
    Container_destroy(NULL); /* must not crash */
}

/* Container_destroy() frees without double-free (call once) */
static void test_destroy_once(void **state) {
    (void)state;
    Container *c = Container_create("/tmp");
    assert_non_null(c);
    Container_destroy(c); /* must not crash */
}

/* Runner */
static int banner_setup(void **state) {
    (void)state;
    printf("\n\xe2\x95\x94\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x97\n");
    printf("\xe2\x95\x91   Container Namespace Unit Test Suite      \xe2\x95\x91\n");
    printf("\xe2\x95\x9a\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x90\xe2\x95\x9d\n\n");
    return 0;
}

static const struct CMUnitTest container_tests[] = {
    cmocka_unit_test(test_create_never_null),
    cmocka_unit_test(test_create_stores_root),
    cmocka_unit_test(test_create_null_root),
    cmocka_unit_test(test_capability_flags_are_boolean),
    cmocka_unit_test(test_enter_null),
    cmocka_unit_test(test_enter_no_caps),
    cmocka_unit_test(test_destroy_null),
    cmocka_unit_test(test_destroy_once),
};

int main(void) {
    return cmocka_run_group_tests(container_tests, banner_setup, NULL);
}
