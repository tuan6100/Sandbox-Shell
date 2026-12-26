#include <gtest/gtest.h>
#include <cstdlib>
#include <optional>
#include <string>
#include <vector>
#include "tokenizer.h"

namespace {

struct ExpectedToken {
    TokenType type;
    std::optional<std::string> value = std::nullopt;
};

class ScopedEnvVar {
public:
    ScopedEnvVar(std::string name, const std::string &value) : name_(std::move(name)) {
        const char *existing = std::getenv(name_.c_str());
        if (existing != nullptr) {
            previous_ = existing;
        }
        setenv(name_.c_str(), value.c_str(), 1);
    }

    ~ScopedEnvVar() {
        if (previous_.has_value()) {
            setenv(name_.c_str(), previous_->c_str(), 1);
        } else {
            unsetenv(name_.c_str());
        }
    }

private:
    std::string name_;
    std::optional<std::string> previous_;
};

void ExpectTokens(const std::string &input, const std::vector<ExpectedToken> &expected) {
    SCOPED_TRACE("Input: " + input);

    Tokenizer tokenizer = Tokenizer_new(input.c_str());
    size_t idx = 0;

    Token token;
    do {
        token = Tokenizer_next(&tokenizer);
        ASSERT_LT(idx, expected.size()) << "Produced more tokens than expected";

        EXPECT_EQ(token.type, expected[idx].type) << "Mismatch at token index " << idx;
        if (expected[idx].value.has_value()) {
            ASSERT_NE(token.value, nullptr) << "Expected non-null token at index " << idx;
            EXPECT_STREQ(token.value, expected[idx].value->c_str());
        } else {
            EXPECT_EQ(token.value, nullptr);
        }

        std::free(token.value);
        ++idx;
    } while (token.type != TOKEN_EMPTY);

    EXPECT_EQ(idx, expected.size());
}

TEST(TokenizerTest, ScansBasicWords) {
    ExpectTokens("echo", {
        {TOKEN_WORD, "echo"},
        {TOKEN_EMPTY, std::nullopt},
    });

    ExpectTokens("cat hello.txt", {
        {TOKEN_WORD, "cat"},
        {TOKEN_WORD, "hello.txt"},
        {TOKEN_EMPTY, std::nullopt},
    });
}

TEST(TokenizerTest, ScansDoubleAndSingleQuotedStrings) {
    ExpectTokens("echo \"Hello, World!\"", {
        {TOKEN_WORD, "echo"},
        {TOKEN_WORD, "Hello, World!"},
        {TOKEN_EMPTY, std::nullopt},
    });

    ExpectTokens("echo \">>\"", {
        {TOKEN_WORD, "echo"},
        {TOKEN_WORD, ">>"},
        {TOKEN_EMPTY, std::nullopt},
    });

    ExpectTokens("echo 'hello world'", {
        {TOKEN_WORD, "echo"},
        {TOKEN_WORD, "hello world"},
        {TOKEN_EMPTY, std::nullopt},
    });

    ExpectTokens("echo '> not a redir'", {
        {TOKEN_WORD, "echo"},
        {TOKEN_WORD, "> not a redir"},
        {TOKEN_EMPTY, std::nullopt},
    });
}

TEST(TokenizerTest, ScansRedirectionOperators) {
    ExpectTokens("ls -al >> test.txt", {
        {TOKEN_WORD, "ls"},
        {TOKEN_WORD, "-al"},
        {TOKEN_REDIR_APPEND, ">>"},
        {TOKEN_WORD, "test.txt"},
        {TOKEN_EMPTY, std::nullopt},
    });

    ExpectTokens("ls -al>cat.txt", {
        {TOKEN_WORD, "ls"},
        {TOKEN_WORD, "-al"},
        {TOKEN_REDIR_OUT, ">"},
        {TOKEN_WORD, "cat.txt"},
        {TOKEN_EMPTY, std::nullopt},
    });

    ExpectTokens("ls -al 2>> cat.txt", {
        {TOKEN_WORD, "ls"},
        {TOKEN_WORD, "-al"},
        {TOKEN_REDIR_APPEND, "2>>"},
        {TOKEN_WORD, "cat.txt"},
        {TOKEN_EMPTY, std::nullopt},
    });

    ExpectTokens("ls -al2>> cat.txt", {
        {TOKEN_WORD, "ls"},
        {TOKEN_WORD, "-al2"},
        {TOKEN_REDIR_APPEND, ">>"},
        {TOKEN_WORD, "cat.txt"},
        {TOKEN_EMPTY, std::nullopt},
    });

    ExpectTokens("cat < input.txt", {
        {TOKEN_WORD, "cat"},
        {TOKEN_REDIR_IN, "<"},
        {TOKEN_WORD, "input.txt"},
        {TOKEN_EMPTY, std::nullopt},
    });
}

TEST(TokenizerTest, ScansPipesWithAndWithoutSpaces) {
    ExpectTokens("ls -al | grep main.cpp", {
        {TOKEN_WORD, "ls"},
        {TOKEN_WORD, "-al"},
        {TOKEN_PIPE, "|"},
        {TOKEN_WORD, "grep"},
        {TOKEN_WORD, "main.cpp"},
        {TOKEN_EMPTY, std::nullopt},
    });

    ExpectTokens("ls -al|cat.txt", {
        {TOKEN_WORD, "ls"},
        {TOKEN_WORD, "-al"},
        {TOKEN_PIPE, "|"},
        {TOKEN_WORD, "cat.txt"},
        {TOKEN_EMPTY, std::nullopt},
    });
}

TEST(TokenizerTest, ScansLongTokenSequence) {
    ExpectTokens("ls -al | grep main.cpp >> a.txt >> b.txt >> c.txt >> d.txt", {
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
        {TOKEN_EMPTY, std::nullopt},
    });
}

TEST(TokenizerTest, ScansSemicolons) {
    ExpectTokens("ls -al; cat test.txt; vim hello.txt", {
        {TOKEN_WORD, "ls"},
        {TOKEN_WORD, "-al"},
        {TOKEN_SEMICOLON, ";"},
        {TOKEN_WORD, "cat"},
        {TOKEN_WORD, "test.txt"},
        {TOKEN_SEMICOLON, ";"},
        {TOKEN_WORD, "vim"},
        {TOKEN_WORD, "hello.txt"},
        {TOKEN_EMPTY, std::nullopt},
    });
}

TEST(TokenizerTest, ExpandsUnquotedEnvVar) {
    ScopedEnvVar env("TEST_VAR_TK", "/home/user");
    ExpectTokens("echo $TEST_VAR_TK", {
        {TOKEN_WORD, "echo"},
        {TOKEN_WORD, "/home/user"},
        {TOKEN_EMPTY, std::nullopt},
    });
}

TEST(TokenizerTest, ExpandsBracedEnvVar) {
    ScopedEnvVar env("TEST_VAR2_TK", "world");
    ExpectTokens("hello${TEST_VAR2_TK}", {
        {TOKEN_WORD, "helloworld"},
        {TOKEN_EMPTY, std::nullopt},
    });
}

TEST(TokenizerTest, ExpandsEnvVarInsideDoubleQuotes) {
    ScopedEnvVar env("GREET_TK", "world");
    ExpectTokens("\"hello $GREET_TK\"", {
        {TOKEN_WORD, "hello world"},
        {TOKEN_EMPTY, std::nullopt},
    });
}

TEST(TokenizerTest, DoesNotExpandEnvVarInsideSingleQuotes) {
    ScopedEnvVar env("SHOULD_NOT_EXPAND", "expanded");
    ExpectTokens("'$SHOULD_NOT_EXPAND'", {
        {TOKEN_WORD, "$SHOULD_NOT_EXPAND"},
        {TOKEN_EMPTY, std::nullopt},
    });
}

} // namespace
