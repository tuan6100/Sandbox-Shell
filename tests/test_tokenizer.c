#include "tokenizer.h"

#include <string.h>
#include <cmocka.h>
#include <stdint.h>

typedef struct {
    TokenType type;
    const char *value;
} ExpectedToken;

static void verify_tokens(const char *input, ExpectedToken expected[]) {
    Tokenizer tokenizer = Tokenizer_new(input);
    Token token;
    size_t i = 0;

    do {
        token = Tokenizer_next(&tokenizer);
        assert_int_equal(token.type, expected[i].type);
        if (expected[i].value)
            assert_string_equal(token.value, expected[i].value);
        else
            assert_null(token.value);
        i++;
    } while (token.type != TOKEN_EMPTY);
}

/* Tests */

void test_handlesBasicWords(void **state) {
    (void)state;
    ExpectedToken expected[] = {
        {TOKEN_WORD, "echo"},
        {TOKEN_EMPTY, NULL}
    };
    verify_tokens("echo", expected);

    ExpectedToken expected2[] = {
        {TOKEN_WORD, "cat"},
        {TOKEN_WORD, "hello.txt"},
        {TOKEN_EMPTY, NULL}
    };
    verify_tokens("cat hello.txt", expected2);
}

void test_handlesQuotedStrings(void **state) {
    (void)state;
    /* Double quotes */
    ExpectedToken expected[] = {
        {TOKEN_WORD, "echo"},
        {TOKEN_WORD, "Hello, World!"},
        {TOKEN_EMPTY, NULL}
    };
    verify_tokens("echo \"Hello, World!\"", expected);

    /* Redirection inside double quotes is literal */
    ExpectedToken expected2[] = {
        {TOKEN_WORD, "echo"},
        {TOKEN_WORD, ">>"},
        {TOKEN_EMPTY, NULL}
    };
    verify_tokens("echo \">>\"", expected2);

    /* Single quotes — spaces preserved */
    ExpectedToken expected3[] = {
        {TOKEN_WORD, "echo"},
        {TOKEN_WORD, "hello world"},
        {TOKEN_EMPTY, NULL}
    };
    verify_tokens("echo 'hello world'", expected3);

    /* Single quotes with redirect chars inside are literal */
    ExpectedToken expected4[] = {
        {TOKEN_WORD, "echo"},
        {TOKEN_WORD, "> not a redir"},
        {TOKEN_EMPTY, NULL}
    };
    verify_tokens("echo '> not a redir'", expected4);
}

void test_handlesRedirection(void **state) {
    (void)state;

    /* >> append */
    ExpectedToken expected[] = {
        {TOKEN_WORD, "ls"},
        {TOKEN_WORD, "-al"},
        {TOKEN_REDIR_APPEND, ">>"},
        {TOKEN_WORD, "test.txt"},
        {TOKEN_EMPTY, NULL}
    };
    verify_tokens("ls -al >> test.txt", expected);

    /* > overwrite, glued to previous word (no space before >) */
    ExpectedToken expected2[] = {
        {TOKEN_WORD, "ls"},
        {TOKEN_WORD, "-al"},
        {TOKEN_REDIR_OUT, ">"},
        {TOKEN_WORD, "cat.txt"},
        {TOKEN_EMPTY, NULL}
    };
    verify_tokens("ls -al>cat.txt", expected2);

    /* fd redirect 2>> (digit + >>) */
    ExpectedToken expected3[] = {
        {TOKEN_WORD, "ls"},
        {TOKEN_WORD, "-al"},
        {TOKEN_REDIR_APPEND, "2>>"},
        {TOKEN_WORD, "cat.txt"},
        {TOKEN_EMPTY, NULL}
    };
    verify_tokens("ls -al 2>> cat.txt", expected3);

    /* -al2>> — the 2 is part of the word "-al2", NOT a fd prefix */
    ExpectedToken expected4[] = {
        {TOKEN_WORD, "ls"},
        {TOKEN_WORD, "-al2"},
        {TOKEN_REDIR_APPEND, ">>"},
        {TOKEN_WORD, "cat.txt"},
        {TOKEN_EMPTY, NULL}
    };
    verify_tokens("ls -al2>> cat.txt", expected4);

    /* < input redirect */
    ExpectedToken expected5[] = {
        {TOKEN_WORD, "cat"},
        {TOKEN_REDIR_IN, "<"},
        {TOKEN_WORD, "input.txt"},
        {TOKEN_EMPTY, NULL}
    };
    verify_tokens("cat < input.txt", expected5);
}

void test_handlesPipes(void **state) {
    (void)state;
    ExpectedToken expected[] = {
        {TOKEN_WORD, "ls"},
        {TOKEN_WORD, "-al"},
        {TOKEN_PIPE, "|"},
        {TOKEN_WORD, "grep"},
        {TOKEN_WORD, "main.cpp"},
        {TOKEN_EMPTY, NULL}
    };
    verify_tokens("ls -al | grep main.cpp", expected);

    /* Pipe glued to word */
    ExpectedToken expected2[] = {
        {TOKEN_WORD, "ls"},
        {TOKEN_WORD, "-al"},
        {TOKEN_PIPE, "|"},
        {TOKEN_WORD, "cat.txt"},
        {TOKEN_EMPTY, NULL}
    };
    verify_tokens("ls -al|cat.txt", expected2);
}

void test_handlesCapacity(void **state) {
    (void)state;
    ExpectedToken expected[] = {
        {TOKEN_WORD, "ls"},
        {TOKEN_WORD, "-al"},
        {TOKEN_PIPE, "|"},
        {TOKEN_WORD, "grep"},
        {TOKEN_WORD, "main.cpp"},
        {TOKEN_REDIR_APPEND, ">>"},
        {TOKEN_WORD, "a.txt"},
        {TOKEN_REDIR_APPEND, ">>"},
        {TOKEN_WORD, "b.txt"},
        {TOKEN_REDIR_APPEND, ">>"},
        {TOKEN_WORD, "c.txt"},
        {TOKEN_REDIR_APPEND, ">>"},
        {TOKEN_WORD, "d.txt"},
        {TOKEN_EMPTY, NULL}
    };
    verify_tokens(
        "ls -al | grep main.cpp >> a.txt >> b.txt >> c.txt >> d.txt",
        expected
    );
}

void test_handlesSemicolons(void **state) {
    (void)state;
    ExpectedToken expected[] = {
        {TOKEN_WORD, "ls"},
        {TOKEN_WORD, "-al"},
        {TOKEN_SEMICOLON, ";"},
        {TOKEN_WORD, "cat"},
        {TOKEN_WORD, "test.txt"},
        {TOKEN_SEMICOLON, ";"},
        {TOKEN_WORD, "vim"},
        {TOKEN_WORD, "hello.txt"},
        {TOKEN_EMPTY, NULL}
    };
    verify_tokens("ls -al; cat test.txt; vim hello.txt", expected);
}

/* Variable expansion tests */

void test_expandsEnvVarUnquoted(void **state) {
    (void)state;
    setenv("TEST_VAR_TK", "/home/user", 1);
    ExpectedToken expected[] = {
        {TOKEN_WORD, "echo"},
        {TOKEN_WORD, "/home/user"}, /* $TEST_VAR_TK expanded */
        {TOKEN_EMPTY, NULL}
    };
    verify_tokens("echo $TEST_VAR_TK", expected);
    unsetenv("TEST_VAR_TK");
}

void test_expandsBracedEnvVar(void **state) {
    (void)state;
    setenv("TEST_VAR2_TK", "world", 1);
    ExpectedToken expected[] = {
        {TOKEN_WORD, "helloworld"}, /* hello${TEST_VAR2_TK} */
        {TOKEN_EMPTY, NULL}
    };
    verify_tokens("hello${TEST_VAR2_TK}", expected);
    unsetenv("TEST_VAR2_TK");
}

void test_expandsVarInDoubleQuotes(void **state) {
    (void)state;
    setenv("GREET_TK", "world", 1);
    ExpectedToken expected[] = {
        {TOKEN_WORD, "hello world"}, /* "hello $GREET_TK" */
        {TOKEN_EMPTY, NULL}
    };
    verify_tokens("\"hello $GREET_TK\"", expected);
    unsetenv("GREET_TK");
}

void test_noExpandInSingleQuotes(void **state) {
    (void)state;
    setenv("SHOULD_NOT_EXPAND", "expanded", 1);
    /* Single-quoted: $SHOULD_NOT_EXPAND must remain literal */
    ExpectedToken expected[] = {
        {TOKEN_WORD, "$SHOULD_NOT_EXPAND"},
        {TOKEN_EMPTY, NULL}
    };
    verify_tokens("'$SHOULD_NOT_EXPAND'", expected);
    unsetenv("SHOULD_NOT_EXPAND");
}

/* Runner */
const struct CMUnitTest tokenizer_tests[] = {
    cmocka_unit_test(test_handlesBasicWords),
    cmocka_unit_test(test_handlesQuotedStrings),
    cmocka_unit_test(test_handlesRedirection),
    cmocka_unit_test(test_handlesPipes),
    cmocka_unit_test(test_handlesCapacity),
    cmocka_unit_test(test_handlesSemicolons),
    cmocka_unit_test(test_expandsEnvVarUnquoted),
    cmocka_unit_test(test_expandsBracedEnvVar),
    cmocka_unit_test(test_expandsVarInDoubleQuotes),
    cmocka_unit_test(test_noExpandInSingleQuotes),
};

int main(void) {
    return cmocka_run_group_tests(tokenizer_tests, NULL, NULL);
}
