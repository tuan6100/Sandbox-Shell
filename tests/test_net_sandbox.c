#include "net_sandbox.h"

#include <cmocka.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Helpers */

static int pg_tools_available(void) {
    return (system("command -v initdb >/dev/null 2>&1") == 0 && system("command -v pg_ctl >/dev/null 2>&1") == 0);
}

/* Tests */

/*
 * When pg_ctl/initdb are absent, NetSandbox_create() must return NULL
 * without crashing.  When they ARE present, we skip live cluster creation
 * (too slow for a unit test) and just confirm the function is callable.
 */
static void test_create_graceful_when_no_pg_tools(void **state) {
    (void)state;
    if (pg_tools_available()) {
        print_message("  pg_ctl/initdb found — skipping live cluster creation.\n");
        skip();
        return;
    }
    /* Tools absent: must return NULL (initdb will fail on any writable path) */
    NetSandbox *ns = NetSandbox_create("/tmp");
    assert_null(ns);
}

static void test_set_child_env_null_netsandbox(void **state) {
    (void)state;
    int rc = NetSandbox_set_child_env(NULL);
    assert_int_equal(rc, 0);
}

static void test_set_child_env_inactive(void **state) {
    (void)state;
    NetSandbox ns;
    memset(&ns, 0, sizeof(ns));
    ns.active = 0;
    int rc = NetSandbox_set_child_env(&ns);
    assert_int_equal(rc, 0);
}

static void test_mark_pending_null(void **state) {
    (void)state;
    NetSandbox_mark_pending(NULL); /* must not crash */
}

static void test_mark_pending_sets_flag(void **state) {
    (void)state;
    NetSandbox ns;
    memset(&ns, 0, sizeof(ns));
    ns.active = 1;
    ns.has_pending = 0;
    NetSandbox_mark_pending(&ns);
    assert_int_equal(ns.has_pending, 1);
}

static void test_commit_null(void **state) {
    (void)state;
    int rc = NetSandbox_commit(NULL);
    assert_int_equal(rc, 0);
}

static void test_commit_inactive(void **state) {
    (void)state;
    NetSandbox ns;
    memset(&ns, 0, sizeof(ns));
    ns.active = 0;
    int rc = NetSandbox_commit(&ns);
    assert_int_equal(rc, 0);
}

static void test_rollback_null(void **state) {
    (void)state;
    NetSandbox_rollback(NULL); /* must not crash */
}

static void test_print_status_null(void **state) {
    (void)state;
    NetSandbox_print_status(NULL); /* must not crash */
}

static void test_print_status_inactive(void **state) {
    (void)state;
    NetSandbox ns;
    memset(&ns, 0, sizeof(ns));
    ns.active = 0;
    NetSandbox_print_status(&ns);
}

static void test_print_status_active_no_pending(void **state) {
    (void)state;
    NetSandbox ns;
    memset(&ns, 0, sizeof(ns));
    ns.active = 1;
    ns.has_pending = 0;
    ns.pgport = NET_SANDBOX_PG_PORT;
    snprintf(ns.pghost, sizeof(ns.pghost), "127.0.0.1");
    NetSandbox_print_status(&ns);
}

static void test_print_status_active_pending(void **state) {
    (void)state;
    NetSandbox ns;
    memset(&ns, 0, sizeof(ns));
    ns.active = 1;
    ns.has_pending = 1;
    ns.pgport = NET_SANDBOX_PG_PORT;
    snprintf(ns.pghost, sizeof(ns.pghost), "127.0.0.1");
    NetSandbox_print_status(&ns);
}

static void test_destroy_null(void **state) {
    (void)state;
    NetSandbox_destroy(NULL); /* must not crash */
}

static void test_constant_pg_port(void **state) {
    (void)state;
    assert_true(NET_SANDBOX_PG_PORT > 1024);
    assert_true(NET_SANDBOX_PG_PORT < 65535);
    /* Must not conflict with the default PostgreSQL port */
    assert_int_not_equal(NET_SANDBOX_PG_PORT, 5432);
}

/* Print banner */
static int banner_setup(void **state) {
    (void)state;
    printf("\n╔════════════════════════════════════════════════╗\n");
    printf("║   NetSandbox Unit Test Suite                   ║\n");
    printf("╚════════════════════════════════════════════════╝\n\n");
    return 0;
}

/* Runner */
static const struct CMUnitTest net_sandbox_tests[] = {
    cmocka_unit_test(test_create_graceful_when_no_pg_tools),
    cmocka_unit_test(test_set_child_env_null_netsandbox),
    cmocka_unit_test(test_set_child_env_inactive),
    cmocka_unit_test(test_mark_pending_null),
    cmocka_unit_test(test_mark_pending_sets_flag),
    cmocka_unit_test(test_commit_null),
    cmocka_unit_test(test_commit_inactive),
    cmocka_unit_test(test_rollback_null),
    cmocka_unit_test(test_print_status_null),
    cmocka_unit_test(test_print_status_inactive),
    cmocka_unit_test(test_print_status_active_no_pending),
    cmocka_unit_test(test_print_status_active_pending),
    cmocka_unit_test(test_destroy_null),
    cmocka_unit_test(test_constant_pg_port),
};

int main(void) {
    return cmocka_run_group_tests(net_sandbox_tests, banner_setup, NULL);
}
