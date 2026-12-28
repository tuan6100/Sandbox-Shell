#include <gtest/gtest.h>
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

        ++idx;
    }

    EXPECT_EQ(idx, expected.size());
    free_commands(commands);
}

TEST(ParserTest, ParsesSingleCommand) {
    ExpectParsedCommands("ls", {
        {{"ls"}},
    });
}

TEST(ParserTest, ParsesPipelineWithTwoCommands) {
    ExpectParsedCommands("ls | grep test.txt", {
        {{"ls"}},
        {{"grep", "test.txt"}},
    });
}

TEST(ParserTest, ParsesOutputRedirection) {
    ExpectParsedCommands("echo hello > out.txt", {
        {{"echo", "hello"}, std::nullopt, "out.txt", std::nullopt},
    });
}

TEST(ParserTest, ParsesAppendRedirection) {
    ExpectParsedCommands("echo more >> log.txt", {
        {{"echo", "more"}, std::nullopt, std::nullopt, "log.txt"},
    });
}

TEST(ParserTest, ParsesInputRedirection) {
    ExpectParsedCommands("cat < input.txt", {
        {{"cat"}, "input.txt", std::nullopt, std::nullopt},
    });
}

TEST(ParserTest, ParsesCombinedInputAndOutputRedirection) {
    ExpectParsedCommands("sort < raw.txt > sorted.txt", {
        {{"sort"}, "raw.txt", "sorted.txt", std::nullopt},
    });
}

TEST(ParserTest, PreservesSpacesInsideSingleQuotes) {
    ExpectParsedCommands("echo 'hello world'", {
        {{"echo", "hello world"}},
    });
}

TEST(ParserTest, ParsesSingleQuotedArgumentWithRedirection) {
    ExpectParsedCommands("echo 'hello world' > test.txt", {
        {{"echo", "hello world"}, std::nullopt, "test.txt", std::nullopt},
    });
}

TEST(ParserTest, PreservesSpacesInsideDoubleQuotes) {
    ExpectParsedCommands("echo \"hello world\"", {
        {{"echo", "hello world"}},
    });
}

TEST(ParserTest, SeparatesCommandsWithSemicolon) {
    ExpectParsedCommands("touch a.txt ; touch b.txt", {
        {{"touch", "a.txt"}},
        {{"touch", "b.txt"}},
    });

    Tokenizer tok_semi = Tokenizer_new("echo a ; echo b");
    Command *semi = parse_commands(&tok_semi);
    ASSERT_NE(semi, nullptr);
    EXPECT_FALSE(semi->pipe_to_next);
    free_commands(semi);

    Tokenizer tok_pipe = Tokenizer_new("echo a | cat");
    Command *piped = parse_commands(&tok_pipe);
    ASSERT_NE(piped, nullptr);
    EXPECT_TRUE(piped->pipe_to_next);
    free_commands(piped);
}

TEST(ParserTest, ParsesSafeIntegersWithFallback) {
    EXPECT_EQ(parser_parse_int_safe("42", -1), 42);
    EXPECT_EQ(parser_parse_int_safe("-7", 0), -7);
    EXPECT_EQ(parser_parse_int_safe("", 99), 99);
    EXPECT_EQ(parser_parse_int_safe(nullptr, 99), 99);
    EXPECT_EQ(parser_parse_int_safe("abc", 12), 12);
    EXPECT_EQ(parser_parse_int_safe("99999999999999999999999", 5), 5);
}

TEST(ParserTest, ExtractsQuoteAwareCliTokens) {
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

TEST(ParserTest, ParsesSelectionTokensAndRanges) {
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

    EXPECT_FALSE(parser_parse_selection_token("0", sel, 5, nullptr));
    EXPECT_FALSE(parser_parse_selection_token("6", sel, 5, nullptr));
    EXPECT_FALSE(parser_parse_selection_token("4-2", sel, 5, nullptr));
    EXPECT_FALSE(parser_parse_selection_token("bad", sel, 5, nullptr));
}

TEST(ParserTest, StripsSudoPrefixAndPreservesUserSwitch) {
    char buf[128];

    snprintf(buf, sizeof(buf), "sudo -E -n ls -la");
    EXPECT_TRUE(parser_strip_sudo_prefix(buf, sizeof(buf), "/bin/bash"));
    EXPECT_STREQ(buf, "ls -la");

    snprintf(buf, sizeof(buf), "sudo -g wheel id");
    EXPECT_TRUE(parser_strip_sudo_prefix(buf, sizeof(buf), "/bin/bash"));
    EXPECT_STREQ(buf, "id");

    snprintf(buf, sizeof(buf), "sudo -u bob whoami");
    EXPECT_TRUE(parser_strip_sudo_prefix(buf, sizeof(buf), "/bin/bash"));
    EXPECT_STREQ(buf, "sudo -u bob whoami");

    snprintf(buf, sizeof(buf), "sudo -i");
    EXPECT_TRUE(parser_strip_sudo_prefix(buf, sizeof(buf), "/bin/zsh"));
    EXPECT_STREQ(buf, "/bin/zsh");

    snprintf(buf, sizeof(buf), "sudo   ");
    EXPECT_FALSE(parser_strip_sudo_prefix(buf, sizeof(buf), "/bin/sh"));
}

} // namespace
