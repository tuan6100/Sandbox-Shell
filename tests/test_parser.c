#include "parser.h"
#include "tokenizer.h"

#include <string.h>
#include <stdlib.h>
#include <cmocka.h>
#include <stdint.h>

/* Helper: parse input and verify the command list matches expectations. */
typedef struct {
    int argc;
    const char *args[16];
    const char *redir_in;
    const char *redir_out;
    const char *redir_append;
} ExpectedCmd;

static void verify_commands(const char *input, ExpectedCmd expected[], int command_count) {
    Tokenizer tokenizer = Tokenizer_new(input);
    Command *commands = parse_commands(&tokenizer);
    Command *command = commands;
    int i = 0;

    for (command = commands; command != NULL; command = command->next) {
        assert_int_equal(command->argc, expected[i].argc);
        assert_ptr_equal(command->args[command->argc], NULL);

        for (int j = 0; j < command->argc; j++)
            assert_string_equal(command->args[j], expected[i].args[j]);

        /* Redirection fields */
        if (expected[i].redir_in)
            assert_string_equal(command->redir_in, expected[i].redir_in);
        else
            assert_null(command->redir_in);

        if (expected[i].redir_out)
            assert_string_equal(command->redir_out, expected[i].redir_out);
        else
            assert_null(command->redir_out);

        if (expected[i].redir_append)
            assert_string_equal(command->redir_append, expected[i].redir_append);
        else
            assert_null(command->redir_append);

        i++;
    }
    assert_int_equal(i, command_count);
    free_commands(commands);
}

/* Tests */

/* Basic single word */
void test_handlesBasic(void **state) {
    (void)state;
    ExpectedCmd expected[] = {{1, {"ls"}, NULL, NULL, NULL}};
    verify_commands("ls", expected, 1);
}

/* Pipe with two commands */
void test_handlesMultiple(void **state) {
    (void)state;
    ExpectedCmd expected[] = {
        {1, {"ls"}, NULL, NULL, NULL},
        {2, {"grep", "test.txt"}, NULL, NULL, NULL},
    };
    verify_commands("ls | grep test.txt", expected, 2);
}

/* Output redirect  > */
void test_redirectOut(void **state) {
    (void)state;
    ExpectedCmd expected[] = {
        {2, {"echo", "hello"}, NULL, "out.txt", NULL},
    };
    verify_commands("echo hello > out.txt", expected, 1);
}

/* Append redirect  >> */
void test_redirectAppend(void **state) {
    (void)state;
    ExpectedCmd expected[] = {
        {2, {"echo", "more"}, NULL, NULL, "log.txt"},
    };
    verify_commands("echo more >> log.txt", expected, 1);
}

/* Input redirect  < */
void test_redirectIn(void **state) {
    (void)state;
    ExpectedCmd expected[] = {
        {1, {"cat"}, "input.txt", NULL, NULL},
    };
    verify_commands("cat < input.txt", expected, 1);
}

/* Input + output redirect on same command */
void test_redirectInAndOut(void **state) {
    (void)state;
    ExpectedCmd expected[] = {
        {1, {"sort"}, "raw.txt", "sorted.txt", NULL},
    };
    verify_commands("sort < raw.txt > sorted.txt", expected, 1);
}

/* Single-quoted argument preserves spaces */
void test_singleQuotes(void **state) {
    (void)state;
    ExpectedCmd expected[] = {
        {2, {"echo", "hello world"}, NULL, NULL, NULL},
    };
    verify_commands("echo 'hello world'", expected, 1);
}

/* Single-quoted argument redirected */
void test_singleQuotesWithRedirect(void **state) {
    (void)state;
    ExpectedCmd expected[] = {
        {2, {"echo", "hello world"}, NULL, "test.txt", NULL},
    };
    verify_commands("echo 'hello world' > test.txt", expected, 1);
}

/* Double-quoted argument */
void test_doubleQuotes(void **state) {
    (void)state;
    ExpectedCmd expected[] = {
        {2, {"echo", "hello world"}, NULL, NULL, NULL},
    };
    verify_commands("echo \"hello world\"", expected, 1);
}

/* Semicolon separates two independent commands */
void test_semicolon(void **state) {
    (void)state;
    ExpectedCmd expected[] = {
        {2, {"touch", "a.txt"}, NULL, NULL, NULL},
        {2, {"touch", "b.txt"}, NULL, NULL, NULL},
    };
    verify_commands("touch a.txt ; touch b.txt", expected, 2);
}

/* Runner */
const struct CMUnitTest parser_tests[] = {
    cmocka_unit_test(test_handlesBasic),
    cmocka_unit_test(test_handlesMultiple),
    cmocka_unit_test(test_redirectOut),
    cmocka_unit_test(test_redirectAppend),
    cmocka_unit_test(test_redirectIn),
    cmocka_unit_test(test_redirectInAndOut),
    cmocka_unit_test(test_singleQuotes),
    cmocka_unit_test(test_singleQuotesWithRedirect),
    cmocka_unit_test(test_doubleQuotes),
    cmocka_unit_test(test_semicolon),
};

int main(void) {
    return cmocka_run_group_tests(parser_tests, NULL, NULL);
}
