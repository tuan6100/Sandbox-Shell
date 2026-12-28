#include <gtest/gtest.h>
#include <string>
#include <vector>
#include "cli_args.h"
#include "config.h"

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
    EXPECT_EQ(parsed.args.show_version, 0);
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

TEST(CliArgsTest, ParsesVersionFlagsAndExposesCmakeMetadata) {
    ParsedCli long_parsed({"sandboxshell", "--version"});
    EXPECT_EQ(long_parsed.args.show_version, 1);

    ParsedCli short_lower({"sandboxshell", "-v"});
    EXPECT_EQ(short_lower.args.show_version, 1);

    ParsedCli short_upper({"sandboxshell", "-V"});
    EXPECT_EQ(short_upper.args.show_version, 1);

    EXPECT_STRNE(SANDBOX_PROJECT_NAME, "");
    EXPECT_STRNE(SANDBOX_PROJECT_VERSION, "");
    EXPECT_STRNE(SANDBOX_PROJECT_DESCRIPTION, "");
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

TEST(CliArgsTest, ParsesSbSubcommandsAndAvoidsCollisions) {
    SbCommand bare = cli_parse_sb_command("sb");
    EXPECT_EQ(bare.kind, SB_CMD_HELP);

    SbCommand help_cmd = cli_parse_sb_command("sb help commit");
    EXPECT_EQ(help_cmd.kind, SB_CMD_HELP);
    EXPECT_STREQ(help_cmd.args, "commit");

    SbCommand status_cmd = cli_parse_sb_command("sb status --path /etc --sort size:desc");
    EXPECT_EQ(status_cmd.kind, SB_CMD_STATUS);
    EXPECT_STREQ(status_cmd.args, "--path /etc --sort size:desc");

    SbCommand commit_cmd = cli_parse_sb_command("sb commit --markers");
    EXPECT_EQ(commit_cmd.kind, SB_CMD_COMMIT);
    EXPECT_STREQ(commit_cmd.args, "--markers");

    SbCommand rb_cmd = cli_parse_sb_command("sb rollback -i");
    EXPECT_EQ(rb_cmd.kind, SB_CMD_ROLLBACK);
    EXPECT_STREQ(rb_cmd.args, "-i");

    SbCommand sp_cmd = cli_parse_sb_command("sb savepoint v1");
    EXPECT_EQ(sp_cmd.kind, SB_CMD_SAVEPOINT);
    EXPECT_STREQ(sp_cmd.args, "v1");

    SbCommand ac_cmd = cli_parse_sb_command("sb auto-commit off");
    EXPECT_EQ(ac_cmd.kind, SB_CMD_AUTOCOMMIT);
    EXPECT_STREQ(ac_cmd.args, "off");

    SbCommand unk_cmd = cli_parse_sb_command("sb nonexistent");
    EXPECT_EQ(unk_cmd.kind, SB_CMD_UNKNOWN);
    EXPECT_STREQ(unk_cmd.subcmd, "nonexistent");

    // External commands must never be captured as `sb` built-ins
    EXPECT_EQ(cli_parse_sb_command("status").kind, SB_CMD_NONE);
    EXPECT_EQ(cli_parse_sb_command("commit").kind, SB_CMD_NONE);
    EXPECT_EQ(cli_parse_sb_command("sbatch job.sh").kind, SB_CMD_NONE);
    EXPECT_TRUE(cli_args_want_help("--help"));
    EXPECT_TRUE(cli_args_want_help("-p /tmp -h"));
    EXPECT_FALSE(cli_args_want_help("--path /tmp"));
}

TEST(CliArgsTest, ParsesPendingFilterSortOptionsAndInteractiveCommands) {
    PendingViewState vs{};
    char rem[256] = {0};
    ASSERT_TRUE(cli_parse_pending_opts(
        "--path /etc --name '*.conf' --pattern '!*.bak' --status modify,conflict --sort size:desc --markers",
        &vs, rem, sizeof(rem), true));
    EXPECT_STREQ(vs.path_filter, "/etc");
    EXPECT_STREQ(vs.name_filter, "*.conf");
    EXPECT_STREQ(vs.pattern_filter, "!*.bak");
    EXPECT_EQ(vs.status_mask, (1 << SB_PENDING_MODIFY) | (1 << SB_PENDING_CONFLICT));
    EXPECT_EQ(vs.sort_by, SB_SORT_SIZE);
    EXPECT_TRUE(vs.sort_desc);
    EXPECT_STREQ(rem, "--markers");

    PendingViewState bad_vs{};
    EXPECT_FALSE(cli_parse_pending_opts("--pattern '/[unterminated/'", &bad_vs, rem, sizeof(rem), true));

    EXPECT_EQ(cli_handle_interactive_filter_sort("fp /home", &vs), CLI_FS_FILTERED);
    EXPECT_STREQ(vs.path_filter, "/home");
    EXPECT_EQ(cli_handle_interactive_filter_sort("fg *.log", &vs), CLI_FS_FILTERED);
    EXPECT_STREQ(vs.pattern_filter, "*.log");
    EXPECT_EQ(cli_handle_interactive_filter_sort("/httpd.*\\.conf$/", &vs), CLI_FS_FILTERED);
    EXPECT_STREQ(vs.pattern_filter, "/httpd.*\\.conf$/");
    EXPECT_EQ(cli_handle_interactive_filter_sort("fg /[invalid/", &vs), CLI_FS_ERROR);
    EXPECT_EQ(cli_handle_interactive_filter_sort("s name asc", &vs), CLI_FS_SORTED);
    EXPECT_EQ(vs.sort_by, SB_SORT_NAME);
    EXPECT_FALSE(vs.sort_desc);
    EXPECT_EQ(cli_handle_interactive_filter_sort("fc", &vs), CLI_FS_CLEARED);
    EXPECT_FALSE(cli_view_state_is_filtered(&vs));
    EXPECT_EQ(cli_handle_interactive_filter_sort("1-3", &vs), CLI_FS_NONE);
}

} // namespace
