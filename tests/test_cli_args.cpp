#include <gtest/gtest.h>
#include <string>
#include <vector>
#include "cli_args.h"

namespace {

/* Owns the backing argv strings so pointers stored inside CliArgs remain valid. */
struct ParsedCli {
    std::vector<std::string> storage;
    std::vector<char *> argv;
    CliArgs args{};

    explicit ParsedCli(std::vector<std::string> tokens) : storage(std::move(tokens)) {
        argv.reserve(storage.size());
        for (std::string &token : storage) {
            argv.push_back(token.data());
        }
        args = cli_args_parse(static_cast<int>(argv.size()), argv.data());
    }
};

TEST(CliArgsTest, DefaultsWhenNoArgumentsGiven) {
    ParsedCli parsed({"sandboxshell"});
    EXPECT_EQ(parsed.args.allowed_write_count, 0);
    EXPECT_EQ(parsed.args.auto_commit, 0);
    EXPECT_EQ(parsed.args.workspace_path, nullptr);
    EXPECT_EQ(parsed.args.show_help, 0);
}

TEST(CliArgsTest, ParsesAllowWriteLongFlag) {
    ParsedCli parsed({"sandboxshell", "--allow-write", "/tmp"});
    ASSERT_EQ(parsed.args.allowed_write_count, 1);
    EXPECT_STREQ(parsed.args.allowed_write_paths[0], "/tmp");
    EXPECT_EQ(parsed.args.auto_commit, 0);
}

TEST(CliArgsTest, ParsesAllowWriteShortFlag) {
    ParsedCli parsed({"sandboxshell", "-aw", "/home/user"});
    ASSERT_EQ(parsed.args.allowed_write_count, 1);
    EXPECT_STREQ(parsed.args.allowed_write_paths[0], "/home/user");
}

TEST(CliArgsTest, ParsesAutoCommitLongAndShortFlags) {
    ParsedCli long_parsed({"sandboxshell", "--auto-commit"});
    EXPECT_EQ(long_parsed.args.auto_commit, 1);
    EXPECT_EQ(long_parsed.args.allowed_write_count, 0);

    ParsedCli short_parsed({"sandboxshell", "-ac"});
    EXPECT_EQ(short_parsed.args.auto_commit, 1);
}

TEST(CliArgsTest, AccumulatesMultipleAllowWritePaths) {
    ParsedCli parsed({"sandboxshell", "-aw", "/tmp", "--allow-write", "/var/log"});
    ASSERT_EQ(parsed.args.allowed_write_count, 2);
    EXPECT_STREQ(parsed.args.allowed_write_paths[0], "/tmp");
    EXPECT_STREQ(parsed.args.allowed_write_paths[1], "/var/log");
}

TEST(CliArgsTest, CombinesAllowWriteAndAutoCommit) {
    ParsedCli parsed({"sandboxshell", "-aw", "/tmp", "-ac"});
    ASSERT_EQ(parsed.args.allowed_write_count, 1);
    EXPECT_STREQ(parsed.args.allowed_write_paths[0], "/tmp");
    EXPECT_EQ(parsed.args.auto_commit, 1);
}

TEST(CliArgsTest, IgnoresUnknownFlagsSafely) {
    ParsedCli parsed({"sandboxshell", "--unknown-option", "--also-unknown", "value"});
    EXPECT_EQ(parsed.args.allowed_write_count, 0);
    EXPECT_EQ(parsed.args.auto_commit, 0);
    EXPECT_EQ(parsed.args.show_help, 0);
}

TEST(CliArgsTest, ParsesHelpLongAndShortFlags) {
    ParsedCli long_parsed({"sandboxshell", "--help"});
    EXPECT_EQ(long_parsed.args.show_help, 1);

    ParsedCli short_parsed({"sandboxshell", "-h"});
    EXPECT_EQ(short_parsed.args.show_help, 1);
}

TEST(CliArgsTest, HandlesAllowWriteMissingPathGracefully) {
    ParsedCli parsed({"sandboxshell", "--allow-write"});
    EXPECT_EQ(parsed.args.allowed_write_count, 0);
}

TEST(CliArgsTest, ParsesWorkspaceLongAndShortFlags) {
    ParsedCli long_parsed({"sandboxshell", "--workspace", "/tmp/myworkspace"});
    ASSERT_NE(long_parsed.args.workspace_path, nullptr);
    EXPECT_STREQ(long_parsed.args.workspace_path, "/tmp/myworkspace");
    EXPECT_EQ(long_parsed.args.auto_commit, 0);

    ParsedCli short_parsed({"sandboxshell", "-ws", "/home/user/project"});
    ASSERT_NE(short_parsed.args.workspace_path, nullptr);
    EXPECT_STREQ(short_parsed.args.workspace_path, "/home/user/project");
}

TEST(CliArgsTest, HandlesWorkspaceMissingPathGracefully) {
    ParsedCli parsed({"sandboxshell", "--workspace"});
    EXPECT_EQ(parsed.args.workspace_path, nullptr);
}

TEST(CliArgsTest, CombinesWorkspaceAllowWriteAndAutoCommit) {
    ParsedCli parsed({"sandboxshell", "-ws", "/tmp", "-aw", "/var/log", "-ac"});
    ASSERT_NE(parsed.args.workspace_path, nullptr);
    EXPECT_STREQ(parsed.args.workspace_path, "/tmp");
    ASSERT_EQ(parsed.args.allowed_write_count, 1);
    EXPECT_STREQ(parsed.args.allowed_write_paths[0], "/var/log");
    EXPECT_EQ(parsed.args.auto_commit, 1);
    EXPECT_EQ(parsed.args.strict_mode, 0);
}

TEST(CliArgsTest, ParsesStrictAndUntrustedFlags) {
    ParsedCli strict_parsed({"sandboxshell", "--strict"});
    EXPECT_EQ(strict_parsed.args.strict_mode, 1);

    ParsedCli untrusted_parsed({"sandboxshell", "--untrusted"});
    EXPECT_EQ(untrusted_parsed.args.strict_mode, 1);

    ParsedCli short_parsed({"sandboxshell", "-s"});
    EXPECT_EQ(short_parsed.args.strict_mode, 1);
}

} // namespace
