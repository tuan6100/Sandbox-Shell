#include <gtest/gtest.h>
#include <climits>
#include <cstdio>
#include <optional>
#include <string>
#include <vector>
#include "parser.h"
#include "tokenizer.h"

namespace {

    struct ExpectedCommand {
        std::vector<std::string> args;
        std::optional<std::string> redir_in = std::nullopt;
        std::optional<std::string> redir_out = std::nullopt;
        std::optional<std::string> redir_append = std::nullopt;
        std::optional<bool> pipe_to_next = std::nullopt;
    };

    void ExpectParsedCommands(const std::string &input, const std::vector<ExpectedCommand> &expected) {
        SCOPED_TRACE("Input: " + input);

        Tokenizer tokenizer = Tokenizer_new(input.c_str());
        Command *commands = parse_commands(&tokenizer);
        ASSERT_NE(commands, nullptr);

        size_t idx = 0;
        for (Command *cmd = commands; cmd != nullptr; cmd = cmd->next) {
            ASSERT_LT(idx, expected.size()) << "Parsed more commands than expected";

            const ExpectedCommand &exp = expected[idx];
            EXPECT_EQ(cmd->argc, static_cast<int>(exp.args.size()));
            EXPECT_EQ(cmd->args[cmd->argc], nullptr);

            for (size_t arg_idx = 0; arg_idx < exp.args.size() && arg_idx < static_cast<size_t>(cmd->argc); ++arg_idx) {
                ASSERT_NE(cmd->args[arg_idx], nullptr);
                EXPECT_STREQ(cmd->args[arg_idx], exp.args[arg_idx].c_str());
            }
            if (exp.redir_in.has_value()) {
                ASSERT_NE(cmd->redir_in, nullptr);
                EXPECT_STREQ(cmd->redir_in, exp.redir_in->c_str());
            } else {
                EXPECT_EQ(cmd->redir_in, nullptr);
            }
            if (exp.redir_out.has_value()) {
                ASSERT_NE(cmd->redir_out, nullptr);
                EXPECT_STREQ(cmd->redir_out, exp.redir_out->c_str());
            } else {
                EXPECT_EQ(cmd->redir_out, nullptr);
            }
            if (exp.redir_append.has_value()) {
                ASSERT_NE(cmd->redir_append, nullptr);
                EXPECT_STREQ(cmd->redir_append, exp.redir_append->c_str());
            } else {
                EXPECT_EQ(cmd->redir_append, nullptr);
            }
            if (exp.pipe_to_next.has_value()) {
                EXPECT_EQ(cmd->pipe_to_next, *exp.pipe_to_next);
            }
            ++idx;
        }

        EXPECT_EQ(idx, expected.size());
        free_commands(commands);
    }

} // namespace

namespace parse_commands_test {

    TEST(parse_commands, ParsesSingleCommandAndEmptyInput) {
        ExpectParsedCommands("ls", {{{"ls"}}});

        Tokenizer empty_tok = Tokenizer_new("");
        Command *empty_cmd = parse_commands(&empty_tok);
        if (empty_cmd != nullptr) {
            EXPECT_EQ(empty_cmd->argc, 0);
            free_commands(empty_cmd);
        }
    }

    TEST(parse_commands, ParsesMultiStagePipelinesWithPipeFlag) {
        ExpectParsedCommands("ls | grep test.txt", {
            {{"ls"}, std::nullopt, std::nullopt, std::nullopt, true},
            {{"grep", "test.txt"}, std::nullopt, std::nullopt, std::nullopt, false},
        });

        ExpectParsedCommands("cat a.txt | sort | uniq", {
            {{"cat", "a.txt"}, std::nullopt, std::nullopt, std::nullopt, true},
            {{"sort"}, std::nullopt, std::nullopt, std::nullopt, true},
            {{"uniq"}, std::nullopt, std::nullopt, std::nullopt, false},
        });
    }

    TEST(parse_commands, ParsesRedirectionsAndCombinations) {
        ExpectParsedCommands("echo hello > out.txt", {
            {{"echo", "hello"}, std::nullopt, "out.txt", std::nullopt},
        });

        ExpectParsedCommands("echo more >> log.txt", {
            {{"echo", "more"}, std::nullopt, std::nullopt, "log.txt"},
        });

        ExpectParsedCommands("cat < input.txt", {
            {{"cat"}, "input.txt", std::nullopt, std::nullopt},
        });

        ExpectParsedCommands("sort < raw.txt > sorted.txt", {
            {{"sort"}, "raw.txt", "sorted.txt", std::nullopt},
        });
    }

    TEST(parse_commands, PreservesQuotedArgumentsWithSpacesAndRedirections) {
        ExpectParsedCommands("echo 'hello world'", {
            {{"echo", "hello world"}},
        });

        ExpectParsedCommands("echo 'hello world' > test.txt", {
            {{"echo", "hello world"}, std::nullopt, "test.txt", std::nullopt},
        });

        ExpectParsedCommands("echo \"hello world\"", {
            {{"echo", "hello world"}},
        });
    }

    TEST(parse_commands, SeparatesSequentialCommandsWithSemicolon) {
        ExpectParsedCommands("touch a.txt ; touch b.txt", {
            {{"touch", "a.txt"}, std::nullopt, std::nullopt, std::nullopt, false},
            {{"touch", "b.txt"}, std::nullopt, std::nullopt, std::nullopt, false},
        });
    }

} // namespace parse_commands_test

namespace free_commands_test {

    TEST(free_commands, HandlesNullGracefully) {
        free_commands(nullptr);
        SUCCEED();
    }

    TEST(free_commands, FreesLinkedChainWithRedirectionsWithoutLeaks) {
        Tokenizer tok = Tokenizer_new("cat < in.txt | grep foo > out.txt ; echo done >> log.txt");
        Command *head = parse_commands(&tok);
        ASSERT_NE(head, nullptr);
        free_commands(head);
        SUCCEED();
    }

} // namespace free_commands_test

namespace parser_parse_int_safe_test {

    TEST(parser_parse_int_safe, ParsesValidSignedIntegersAndBoundaries) {
        EXPECT_EQ(parser_parse_int_safe("0", -1), 0);
        EXPECT_EQ(parser_parse_int_safe("42", -1), 42);
        EXPECT_EQ(parser_parse_int_safe("-7", 0), -7);
        EXPECT_EQ(parser_parse_int_safe(std::to_string(INT_MAX).c_str(), -1), INT_MAX);
        EXPECT_EQ(parser_parse_int_safe(std::to_string(INT_MIN).c_str(), 0), INT_MIN);
    }

    TEST(parser_parse_int_safe, ReturnsFallbackOnInvalidOrOverflowInputs) {
        EXPECT_EQ(parser_parse_int_safe(nullptr, 99), 99);
        EXPECT_EQ(parser_parse_int_safe("", 99), 99);
        EXPECT_EQ(parser_parse_int_safe("   ", 99), 99);
        EXPECT_EQ(parser_parse_int_safe("abc", 12), 12);
        EXPECT_EQ(parser_parse_int_safe("42abc", 12), 42);
        EXPECT_EQ(parser_parse_int_safe("99999999999999999999999", 5), 5);
        EXPECT_EQ(parser_parse_int_safe("-99999999999999999999999", 5), 5);
    }

} // namespace parser_parse_int_safe_test

namespace parser_next_token_test {

    TEST(parser_next_token, ExtractsQuotedAndEscapedTokens) {
        const char *src = R"(  --path '/tmp/my dir' --name "*.log" escaped\ arg  )";
        const char *cur = src;
        char tok[128];

        ASSERT_TRUE(parser_next_token(&cur, tok, sizeof(tok)));
        EXPECT_STREQ(tok, "--path");
        ASSERT_TRUE(parser_next_token(&cur, tok, sizeof(tok)));
        EXPECT_STREQ(tok, "/tmp/my dir");
        ASSERT_TRUE(parser_next_token(&cur, tok, sizeof(tok)));
        EXPECT_STREQ(tok, "--name");
        ASSERT_TRUE(parser_next_token(&cur, tok, sizeof(tok)));
        EXPECT_STREQ(tok, "*.log");
        ASSERT_TRUE(parser_next_token(&cur, tok, sizeof(tok)));
        EXPECT_STREQ(tok, "escaped arg");
        EXPECT_FALSE(parser_next_token(&cur, tok, sizeof(tok)));
    }

    TEST(parser_next_token, HandlesInvalidArgumentsEmptyStringAndTruncation) {
        char tok[5] = {};
        const char *cur = nullptr;
        EXPECT_FALSE(parser_next_token(nullptr, tok, sizeof(tok)));
        EXPECT_FALSE(parser_next_token(&cur, tok, sizeof(tok)));

        cur = "   \t ";
        EXPECT_FALSE(parser_next_token(&cur, tok, sizeof(tok)));

        cur = "abcdefghij";
        EXPECT_FALSE(parser_next_token(&cur, nullptr, sizeof(tok)));
        EXPECT_FALSE(parser_next_token(&cur, tok, 1));
        ASSERT_TRUE(parser_next_token(&cur, tok, sizeof(tok)));
        EXPECT_STREQ(tok, "abcd");
    }

} // namespace parser_next_token_test

namespace parser_parse_selection_token_test {

    TEST(parser_parse_selection_token, ParsesDirectAddAndRemoveTokensAndRanges) {
        int sel[5] = {0, 0, 0, 0, 0};
        int mode = 99;

        EXPECT_TRUE(parser_parse_selection_token("2-4", sel, 5, &mode));
        EXPECT_EQ(mode, 0);
        EXPECT_EQ(sel[0], 0);
        EXPECT_EQ(sel[1], 1);
        EXPECT_EQ(sel[2], 1);
        EXPECT_EQ(sel[3], 1);
        EXPECT_EQ(sel[4], 0);

        EXPECT_TRUE(parser_parse_selection_token("+1", sel, 5, &mode));
        EXPECT_EQ(mode, 1);
        EXPECT_EQ(sel[0], 1);

        EXPECT_TRUE(parser_parse_selection_token("-3", sel, 5, &mode));
        EXPECT_EQ(mode, -1);
        EXPECT_EQ(sel[2], 0);

        EXPECT_TRUE(parser_parse_selection_token("!2-4", sel, 5, &mode));
        EXPECT_EQ(mode, -1);
        EXPECT_EQ(sel[1], 0);
        EXPECT_EQ(sel[3], 0);

        // Validation-only mode (sel == nullptr)
        EXPECT_TRUE(parser_parse_selection_token("+1-5", nullptr, 5, &mode));
        EXPECT_EQ(mode, 1);
    }

    TEST(parser_parse_selection_token, RejectsOutOfBoundsAndMalformedInputs) {
        int sel[5] = {0};
        EXPECT_FALSE(parser_parse_selection_token(nullptr, sel, 5, nullptr));
        EXPECT_FALSE(parser_parse_selection_token("", sel, 5, nullptr));
        EXPECT_FALSE(parser_parse_selection_token("1", sel, 0, nullptr));
        EXPECT_FALSE(parser_parse_selection_token("0", sel, 5, nullptr));
        EXPECT_FALSE(parser_parse_selection_token("6", sel, 5, nullptr));
        EXPECT_FALSE(parser_parse_selection_token("4-2", sel, 5, nullptr));
        EXPECT_FALSE(parser_parse_selection_token("2-6", sel, 5, nullptr));
        EXPECT_FALSE(parser_parse_selection_token("bad", sel, 5, nullptr));
        EXPECT_FALSE(parser_parse_selection_token("+", sel, 5, nullptr));
        EXPECT_FALSE(parser_parse_selection_token("-", sel, 5, nullptr));
    }

} // namespace parser_parse_selection_token_test

namespace parser_strip_sudo_prefix_test {

    TEST(parser_strip_sudo_prefix, StripsSudoAndCommonFlags) {
        char buf[128];

        std::snprintf(buf, sizeof(buf), "sudo ls -la");
        EXPECT_TRUE(parser_strip_sudo_prefix(buf, sizeof(buf), "/bin/bash"));
        EXPECT_STREQ(buf, "ls -la");

        std::snprintf(buf, sizeof(buf), "sudo -E -n -H ls -la");
        EXPECT_TRUE(parser_strip_sudo_prefix(buf, sizeof(buf), "/bin/bash"));
        EXPECT_STREQ(buf, "ls -la");

        std::snprintf(buf, sizeof(buf), "sudo -g wheel id");
        EXPECT_TRUE(parser_strip_sudo_prefix(buf, sizeof(buf), "/bin/bash"));
        EXPECT_STREQ(buf, "id");

        // Unrecognized flags stop flag stripping and remain intact
        std::snprintf(buf, sizeof(buf), "sudo -- ls -la");
        EXPECT_TRUE(parser_strip_sudo_prefix(buf, sizeof(buf), "/bin/bash"));
        EXPECT_STREQ(buf, "-- ls -la");
    }

    TEST(parser_strip_sudo_prefix, PreservesUserSwitchAndExpandsInteractiveShell) {
        char buf[128];

        std::snprintf(buf, sizeof(buf), "sudo -u bob whoami");
        EXPECT_TRUE(parser_strip_sudo_prefix(buf, sizeof(buf), "/bin/bash"));
        EXPECT_STREQ(buf, "sudo -u bob whoami");

        std::snprintf(buf, sizeof(buf), "sudo -i");
        EXPECT_TRUE(parser_strip_sudo_prefix(buf, sizeof(buf), "/bin/zsh"));
        EXPECT_STREQ(buf, "/bin/zsh");

        std::snprintf(buf, sizeof(buf), "sudo -s");
        EXPECT_TRUE(parser_strip_sudo_prefix(buf, sizeof(buf), nullptr));
        EXPECT_STREQ(buf, "/bin/sh");
    }

    TEST(parser_strip_sudo_prefix, RejectsBareSudoAndInvalidBuffers) {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "sudo   ");
        EXPECT_FALSE(parser_strip_sudo_prefix(buf, sizeof(buf), "/bin/sh"));
        EXPECT_FALSE(parser_strip_sudo_prefix(nullptr, sizeof(buf), "/bin/sh"));
        EXPECT_FALSE(parser_strip_sudo_prefix(buf, 0, "/bin/sh"));
    }

} // namespace parser_strip_sudo_prefix_test
