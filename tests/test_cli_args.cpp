#include "cli_args.h"
#include <gtest/gtest.h>
#include <string>
#include <vector>
#include "config.h"

namespace {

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

} // namespace

namespace cli_args_parse_test {

    TEST(cli_args_parse, ReturnsDefaultsWhenNoArgumentsGiven) {
        ParsedCli parsed({"sandboxshell"});
        EXPECT_EQ(parsed.args.allowed_write_count, 0);
        EXPECT_EQ(parsed.args.auto_commit, 0);
        EXPECT_EQ(parsed.args.workspace_path, nullptr);
        EXPECT_EQ(parsed.args.strict_mode, 0);
        EXPECT_EQ(parsed.args.show_help, 0);
        EXPECT_EQ(parsed.args.show_version, 0);
        EXPECT_EQ(parsed.args.has_error, 0);
    }

    TEST(cli_args_parse, ParsesAllowWriteSingleMultipleAndMissingArg) {
        ParsedCli long_p({"sandboxshell", "--allow-write", "/tmp"});
        EXPECT_EQ(long_p.args.has_error, 0);
        ASSERT_EQ(long_p.args.allowed_write_count, 1);
        EXPECT_STREQ(long_p.args.allowed_write_paths[0], "/tmp");

        ParsedCli multi_p({"sandboxshell", "-aw", "/tmp", "--allow-write", "/var/log"});
        EXPECT_EQ(multi_p.args.has_error, 0);
        ASSERT_EQ(multi_p.args.allowed_write_count, 2);
        EXPECT_STREQ(multi_p.args.allowed_write_paths[0], "/tmp");
        EXPECT_STREQ(multi_p.args.allowed_write_paths[1], "/var/log");

        testing::internal::CaptureStderr();
        ParsedCli missing_p({"sandboxshell", "--allow-write"});
        std::string err = testing::internal::GetCapturedStderr();
        EXPECT_EQ(missing_p.args.allowed_write_count, 0);
        EXPECT_EQ(missing_p.args.has_error, 1);
        EXPECT_NE(err.find("requires a path argument"), std::string::npos);
        EXPECT_NE(err.find("--help"), std::string::npos);
    }

    TEST(cli_args_parse, ParsesWorkspaceAutoCommitStrictHelpAndVersionFlags) {
        ParsedCli combined({"sandboxshell", "-ws", "/tmp/ws", "-aw", "/var/log", "-ac", "--strict", "-h", "-V"});
        EXPECT_EQ(combined.args.has_error, 0);
        ASSERT_NE(combined.args.workspace_path, nullptr);
        EXPECT_STREQ(combined.args.workspace_path, "/tmp/ws");
        ASSERT_EQ(combined.args.allowed_write_count, 1);
        EXPECT_EQ(combined.args.auto_commit, 1);
        EXPECT_EQ(combined.args.strict_mode, 1);
        EXPECT_EQ(combined.args.show_help, 1);
        EXPECT_EQ(combined.args.show_version, 1);

        EXPECT_EQ(ParsedCli({"sandboxshell", "-st"}).args.strict_mode, 1);
        EXPECT_EQ(ParsedCli({"sandboxshell", "--version"}).args.show_version, 1);
        EXPECT_EQ(ParsedCli({"sandboxshell", "-v"}).args.show_version, 1);
        EXPECT_EQ(ParsedCli({"sandboxshell", "--help"}).args.show_help, 1);

        testing::internal::CaptureStderr();
        ParsedCli missing_ws({"sandboxshell", "--workspace"});
        std::string err = testing::internal::GetCapturedStderr();
        EXPECT_EQ(missing_ws.args.workspace_path, nullptr);
        EXPECT_EQ(missing_ws.args.has_error, 1);
        EXPECT_NE(err.find("requires a directory argument"), std::string::npos);
        EXPECT_NE(err.find("--help"), std::string::npos);
    }

    TEST(cli_args_parse, ReportsUnknownFlagsWithHelpHintAndSetsError) {
        testing::internal::CaptureStderr();
        ParsedCli parsed({"sandboxshell", "--unknown-option", "--also-unknown"});
        std::string err = testing::internal::GetCapturedStderr();
        EXPECT_EQ(parsed.args.has_error, 1);
        EXPECT_EQ(parsed.args.allowed_write_count, 0);
        EXPECT_EQ(parsed.args.auto_commit, 0);
        EXPECT_EQ(parsed.args.show_help, 0);
        EXPECT_EQ(parsed.args.show_version, 0);
        EXPECT_NE(err.find("Unknown option '--unknown-option'"), std::string::npos);
        EXPECT_NE(err.find("Try 'sandboxshell --help'"), std::string::npos);

        testing::internal::CaptureStderr();
        ParsedCli bad_short({"sandboxshell", "-z"});
        std::string err_short = testing::internal::GetCapturedStderr();
        EXPECT_EQ(bad_short.args.has_error, 1);
        EXPECT_NE(err_short.find("Unknown option '-z'"), std::string::npos);
        EXPECT_NE(err_short.find("--help"), std::string::npos);
    }

    TEST(cli_args_parse, ParsesSnapshotIsolationFlagsAndValidatesErrors) {
        ParsedCli defaults({"sandboxshell"});
        EXPECT_EQ(defaults.args.isolation, SB_ISOLATION_READ_COMMITTED);
        EXPECT_EQ(defaults.args.exclusive_session, 0);
        EXPECT_EQ(defaults.args.snapshot_path_count, 0);
        EXPECT_EQ(defaults.args.snapshot_max_mb, CLI_DEFAULT_SNAPSHOT_MAX_MB);

        ParsedCli rr({"sandboxshell", "-i", "repeatable-read", "--snapshot-path", "/tmp/a", "-sp", "/tmp/b", "--snapshot-budget", "128"});
        EXPECT_EQ(rr.args.has_error, 0);
        EXPECT_EQ(rr.args.isolation, SB_ISOLATION_REPEATABLE_READ);
        EXPECT_EQ(rr.args.exclusive_session, 0);
        ASSERT_EQ(rr.args.snapshot_path_count, 2);
        EXPECT_STREQ(rr.args.snapshot_paths[0], "/tmp/a");
        EXPECT_STREQ(rr.args.snapshot_paths[1], "/tmp/b");
        EXPECT_EQ(rr.args.snapshot_max_mb, 128);

        EXPECT_EQ(ParsedCli({"sandboxshell", "--isolation", "repeatable-read"}).args.isolation, SB_ISOLATION_REPEATABLE_READ);
        EXPECT_EQ(ParsedCli({"sandboxshell", "-i", "rr"}).args.isolation, SB_ISOLATION_REPEATABLE_READ);
        EXPECT_EQ(ParsedCli({"sandboxshell", "--isolation=repeatable-read"}).args.isolation, SB_ISOLATION_REPEATABLE_READ);
        EXPECT_EQ(ParsedCli({"sandboxshell", "-sp", "/tmp/a"}).args.isolation, SB_ISOLATION_REPEATABLE_READ);
        EXPECT_EQ(ParsedCli({"sandboxshell", "--isolation=read-committed"}).args.isolation, SB_ISOLATION_READ_COMMITTED);
        EXPECT_EQ(ParsedCli({"sandboxshell", "-i", "rc"}).args.isolation, SB_ISOLATION_READ_COMMITTED);
        EXPECT_EQ(ParsedCli({"sandboxshell", "-sb", "0"}).args.snapshot_max_mb, 0);
        EXPECT_EQ(ParsedCli({"sandboxshell", "--snapshot-budget=256"}).args.snapshot_max_mb, 256);

        ParsedCli ser({"sandboxshell", "-i", "serializable"});
        EXPECT_EQ(ser.args.has_error, 0);
        EXPECT_EQ(ser.args.isolation, SB_ISOLATION_SERIALIZABLE);
        EXPECT_EQ(ser.args.exclusive_session, 1);

        ParsedCli excl({"sandboxshell", "--exclusive"});
        EXPECT_EQ(excl.args.has_error, 0);
        EXPECT_EQ(excl.args.exclusive_session, 1);
        EXPECT_EQ(excl.args.isolation, SB_ISOLATION_READ_COMMITTED);

        EXPECT_EQ(ParsedCli({"sandboxshell", "-ex"}).args.exclusive_session, 1);

        testing::internal::CaptureStderr();
        ParsedCli bad_iso({"sandboxshell", "--isolation", "snapshot"});
        std::string err1 = testing::internal::GetCapturedStderr();
        EXPECT_EQ(bad_iso.args.has_error, 1);
        EXPECT_NE(err1.find("--help"), std::string::npos);

        testing::internal::CaptureStderr();
        ParsedCli bad_mb({"sandboxshell", "--snapshot-budget", "-5"});
        std::string err2 = testing::internal::GetCapturedStderr();
        EXPECT_EQ(bad_mb.args.has_error, 1);
        EXPECT_NE(err2.find("--help"), std::string::npos);

        testing::internal::CaptureStderr();
        ParsedCli missing_sp({"sandboxshell", "--snapshot-path"});
        std::string err3 = testing::internal::GetCapturedStderr();
        EXPECT_EQ(missing_sp.args.has_error, 1);
        EXPECT_NE(err3.find("--help"), std::string::npos);
    }

    TEST(cli_args_parse, ParsesMaxAuthAttemptsAndRejectsInvalidValues) {
        ParsedCli def({"sandboxshell"});
        EXPECT_EQ(def.args.has_error, 0);
        EXPECT_EQ(def.args.max_auth_attempts, CLI_DEFAULT_MAX_AUTH_ATTEMPTS);
        EXPECT_EQ(def.args.max_auth_attempts, 5);

        ParsedCli long_opt({"sandboxshell", "--max-auth-attempts", "3"});
        EXPECT_EQ(long_opt.args.has_error, 0);
        EXPECT_EQ(long_opt.args.max_auth_attempts, 3);

        ParsedCli short_opt({"sandboxshell", "-ma", "1"});
        EXPECT_EQ(short_opt.args.has_error, 0);
        EXPECT_EQ(short_opt.args.max_auth_attempts, 1);

        ParsedCli eq_opt({"sandboxshell", "--max-auth-attempts=10"});
        EXPECT_EQ(eq_opt.args.has_error, 0);
        EXPECT_EQ(eq_opt.args.max_auth_attempts, 10);

        for (const auto &bad_argv : std::vector<std::vector<std::string>>{
                 {"sandboxshell", "--max-auth-attempts"},
                 {"sandboxshell", "--max-auth-attempts", "0"},
                 {"sandboxshell", "-ma", "-2"},
                 {"sandboxshell", "-ma", "abc"},
                 {"sandboxshell", "--max-auth-attempts=0"},
                 {"sandboxshell", "--max-auth-attempts=xyz"},
             }) {
            testing::internal::CaptureStderr();
            ParsedCli bad(bad_argv);
            std::string err = testing::internal::GetCapturedStderr();
            EXPECT_EQ(bad.args.has_error, 1);
            EXPECT_NE(err.find("--help"), std::string::npos);
        }
    }

} // namespace cli_args_parse_test

namespace cli_args_print_usage_test {

    TEST(cli_args_print_usage, PrintsProjectMetadataAndSbxCommands) {
        testing::internal::CaptureStdout();
        cli_args_print_usage("sandboxshell");
        std::string out = testing::internal::GetCapturedStdout();

        EXPECT_NE(out.find(SANDBOX_PROJECT_NAME), std::string::npos);
        EXPECT_NE(out.find(SANDBOX_PROJECT_DESCRIPTION), std::string::npos);
        EXPECT_NE(out.find("sbx status"), std::string::npos);
        EXPECT_NE(out.find("--version"), std::string::npos);

        testing::internal::CaptureStdout();
        cli_args_print_usage(nullptr);
        std::string fallback_out = testing::internal::GetCapturedStdout();
        EXPECT_NE(fallback_out.find("Usage: sandboxshell"), std::string::npos);
    }

} // namespace cli_args_print_usage_test

namespace cli_args_print_version_test {

    TEST(cli_args_print_version, PrintsNameAndVersionFromCmakeConfig) {
        EXPECT_STRNE(SANDBOX_PROJECT_NAME, "");
        EXPECT_STRNE(SANDBOX_PROJECT_VERSION, "");
        EXPECT_STRNE(SANDBOX_PROJECT_DESCRIPTION, "");

        testing::internal::CaptureStdout();
        cli_args_print_version();
        std::string out = testing::internal::GetCapturedStdout();
        EXPECT_EQ(out, std::string(SANDBOX_PROJECT_VERSION) + "\n");
    }

} // namespace cli_args_print_version_test

namespace cli_parse_sb_command_test {

    TEST(cli_parse_sb_command, ParsesAllSbxBuiltinsAndAliases) {
        EXPECT_EQ(cli_parse_sb_command("sbx").kind, SB_CMD_HELP);
        EXPECT_EQ(cli_parse_sb_command("  sbx   -h").kind, SB_CMD_HELP);
        EXPECT_EQ(cli_parse_sb_command("sbx --help").kind, SB_CMD_HELP);

        SbCommand help_cmd = cli_parse_sb_command("sbx help commit");
        EXPECT_EQ(help_cmd.kind, SB_CMD_HELP);
        EXPECT_STREQ(help_cmd.args, "commit");

        SbCommand status_cmd = cli_parse_sb_command("sbx status --path /etc --sort size:desc");
        EXPECT_EQ(status_cmd.kind, SB_CMD_STATUS);
        EXPECT_STREQ(status_cmd.args, "--path /etc --sort size:desc");

        SbCommand commit_cmd = cli_parse_sb_command("sbx commit --markers");
        EXPECT_EQ(commit_cmd.kind, SB_CMD_COMMIT);
        EXPECT_STREQ(commit_cmd.args, "--markers");

        SbCommand rb_cmd = cli_parse_sb_command("sbx rollback -i");
        EXPECT_EQ(rb_cmd.kind, SB_CMD_ROLLBACK);
        EXPECT_STREQ(rb_cmd.args, "-i");

        SbCommand sp_cmd = cli_parse_sb_command("sbx savepoint v1");
        EXPECT_EQ(sp_cmd.kind, SB_CMD_SAVEPOINT);
        EXPECT_STREQ(sp_cmd.args, "v1");

        SbCommand snap_cmd = cli_parse_sb_command("sbx snapshot refresh");
        EXPECT_EQ(snap_cmd.kind, SB_CMD_SNAPSHOT);
        EXPECT_STREQ(snap_cmd.args, "refresh");
        EXPECT_EQ(cli_parse_sb_command("sbx snap status").kind, SB_CMD_SNAPSHOT);

        EXPECT_EQ(cli_parse_sb_command("sbx auto-commit off").kind, SB_CMD_AUTOCOMMIT);
        EXPECT_EQ(cli_parse_sb_command("sbx autocommit status").kind, SB_CMD_AUTOCOMMIT);
        EXPECT_EQ(cli_parse_sb_command("sbx -ac on").kind, SB_CMD_AUTOCOMMIT);

        SbCommand unk_cmd = cli_parse_sb_command("sbx nonexistent");
        EXPECT_EQ(unk_cmd.kind, SB_CMD_UNKNOWN);
        EXPECT_STREQ(unk_cmd.subcmd, "nonexistent");
    }

    TEST(cli_parse_sb_command, DoesNotCaptureExternalCommandsOrNull) {
        EXPECT_EQ(cli_parse_sb_command(nullptr).kind, SB_CMD_NONE);
        EXPECT_EQ(cli_parse_sb_command("").kind, SB_CMD_NONE);
        EXPECT_EQ(cli_parse_sb_command("sb").kind, SB_CMD_NONE);
        EXPECT_EQ(cli_parse_sb_command("sb file.bin").kind, SB_CMD_NONE);
        EXPECT_EQ(cli_parse_sb_command("status").kind, SB_CMD_NONE);
        EXPECT_EQ(cli_parse_sb_command("commit").kind, SB_CMD_NONE);
        EXPECT_EQ(cli_parse_sb_command("sbatch job.sh").kind, SB_CMD_NONE);
        EXPECT_EQ(cli_parse_sb_command("sbxtool arg").kind, SB_CMD_NONE);
    }

} // namespace cli_parse_sb_command_test

namespace cli_args_want_help_test {

    TEST(cli_args_want_help, DetectsHelpSwitchesAndIgnoresOtherArgs) {
        EXPECT_TRUE(cli_args_want_help("--help"));
        EXPECT_TRUE(cli_args_want_help("-h"));
        EXPECT_TRUE(cli_args_want_help("-p /tmp -h"));
        EXPECT_FALSE(cli_args_want_help("--path /tmp"));
        EXPECT_FALSE(cli_args_want_help(""));
        EXPECT_FALSE(cli_args_want_help(nullptr));
    }

} // namespace cli_args_want_help_test

namespace cli_print_sb_help_test {

    TEST(cli_print_sb_help, PrintsOverviewAndPerCommandTopics) {
        testing::internal::CaptureStdout();
        cli_print_sb_help(nullptr);
        std::string overview = testing::internal::GetCapturedStdout();
        EXPECT_NE(overview.find("sbx status"), std::string::npos);
        EXPECT_NE(overview.find("sbx commit"), std::string::npos);
        EXPECT_NE(overview.find("sbx rollback"), std::string::npos);
        EXPECT_NE(overview.find("sbx savepoint"), std::string::npos);
        EXPECT_NE(overview.find("sbx snapshot"), std::string::npos);
        EXPECT_NE(overview.find("sbx auto-commit"), std::string::npos);

        for (const char *topic : {"status", "commit", "rollback", "savepoint", "snapshot", "auto-commit"}) {
            testing::internal::CaptureStdout();
            cli_print_sb_help(topic);
            std::string out = testing::internal::GetCapturedStdout();
            EXPECT_NE(out.find("Usage:"), std::string::npos) << "Missing Usage for topic " << topic;
        }

        testing::internal::CaptureStderr();
        cli_print_sb_help("no_such_topic");
        std::string err = testing::internal::GetCapturedStderr();
        EXPECT_NE(err.find("unknown command"), std::string::npos);
    }

} // namespace cli_print_sb_help_test

namespace cli_view_state_to_opts_test {

TEST(cli_view_state_to_opts, ConvertsPopulatedEmptyAndNullStates) {
    PendingViewState vs{};
    snprintf(vs.path_filter, sizeof(vs.path_filter), "/etc");
    snprintf(vs.name_filter, sizeof(vs.name_filter), "*.conf");
    snprintf(vs.pattern_filter, sizeof(vs.pattern_filter), "!*.bak");
    vs.status_mask = 1 << SB_PENDING_MODIFY;
    vs.sort_by = SB_SORT_SIZE;
    vs.sort_desc = true;

    PendingFilterSort opts{};
    cli_view_state_to_opts(&vs, &opts);
    EXPECT_STREQ(opts.path_filter, "/etc");
    EXPECT_STREQ(opts.name_filter, "*.conf");
    EXPECT_STREQ(opts.pattern_filter, "!*.bak");
    EXPECT_EQ(opts.status_mask, (1 << SB_PENDING_MODIFY));
    EXPECT_EQ(opts.sort_by, SB_SORT_SIZE);
    EXPECT_EQ(opts.sort_desc, 1);

    cli_view_state_to_opts(nullptr, &opts);
    EXPECT_EQ(opts.path_filter, nullptr);
    EXPECT_EQ(opts.name_filter, nullptr);
    EXPECT_EQ(opts.pattern_filter, nullptr);
    EXPECT_EQ(opts.status_mask, 0);
    EXPECT_EQ(opts.sort_by, SB_SORT_NONE);
}

} // namespace cli_view_state_to_opts_test

namespace cli_view_state_is_filtered_test {

    TEST(cli_view_state_is_filtered, DetectsAnyActiveFilterCriterion) {
        PendingViewState vs{};
        EXPECT_FALSE(cli_view_state_is_filtered(nullptr));
        EXPECT_FALSE(cli_view_state_is_filtered(&vs));

        vs.sort_by = SB_SORT_NAME;
        EXPECT_FALSE(cli_view_state_is_filtered(&vs));

        snprintf(vs.path_filter, sizeof(vs.path_filter), "/tmp");
        EXPECT_TRUE(cli_view_state_is_filtered(&vs));
        vs.path_filter[0] = '\0';

        snprintf(vs.name_filter, sizeof(vs.name_filter), "*.txt");
        EXPECT_TRUE(cli_view_state_is_filtered(&vs));
        vs.name_filter[0] = '\0';

        snprintf(vs.pattern_filter, sizeof(vs.pattern_filter), "/foo/");
        EXPECT_TRUE(cli_view_state_is_filtered(&vs));
        vs.pattern_filter[0] = '\0';

        vs.status_mask = 1 << SB_PENDING_NEW;
        EXPECT_TRUE(cli_view_state_is_filtered(&vs));
    }

} // namespace cli_view_state_is_filtered_test

namespace cli_view_state_is_active_test {

    TEST(cli_view_state_is_active, DetectsEitherFilterOrSort) {
        PendingViewState vs{};
        EXPECT_FALSE(cli_view_state_is_active(nullptr));
        EXPECT_FALSE(cli_view_state_is_active(&vs));

        vs.sort_by = SB_SORT_PATH;
        EXPECT_TRUE(cli_view_state_is_active(&vs));
        vs.sort_by = SB_SORT_NONE;

        vs.status_mask = (1 << SB_PENDING_DELETE);
        EXPECT_TRUE(cli_view_state_is_active(&vs));
    }

} // namespace cli_view_state_is_active_test

namespace cli_sort_field_name_test {

TEST(cli_sort_field_name, ReturnsCanonicalNamesForAllSortFields) {
    EXPECT_STREQ(cli_sort_field_name(SB_SORT_NONE), "none");
    EXPECT_STREQ(cli_sort_field_name(SB_SORT_PATH), "path");
    EXPECT_STREQ(cli_sort_field_name(SB_SORT_NAME), "name");
    EXPECT_STREQ(cli_sort_field_name(SB_SORT_SIZE), "size");
    EXPECT_STREQ(cli_sort_field_name(SB_SORT_STATUS), "status");
    EXPECT_STREQ(cli_sort_field_name(static_cast<SbSortField>(99)), "none");
}

} // namespace cli_sort_field_name_test

namespace cli_parse_sort_spec_test {

    TEST(cli_parse_sort_spec, ParsesKeysAliasesPrefixesAndDirections) {
        SbSortField field = SB_SORT_NONE;
        bool desc = false;
        bool exp_dir = false;

        ASSERT_TRUE(cli_parse_sort_spec("path", &field, &desc, &exp_dir));
        EXPECT_EQ(field, SB_SORT_PATH);
        EXPECT_FALSE(desc);
        EXPECT_FALSE(exp_dir);

        ASSERT_TRUE(cli_parse_sort_spec("-size", &field, &desc, &exp_dir));
        EXPECT_EQ(field, SB_SORT_SIZE);
        EXPECT_TRUE(desc);
        EXPECT_TRUE(exp_dir);

        ASSERT_TRUE(cli_parse_sort_spec("+name", &field, &desc, &exp_dir));
        EXPECT_EQ(field, SB_SORT_NAME);
        EXPECT_FALSE(desc);
        EXPECT_TRUE(exp_dir);

        ASSERT_TRUE(cli_parse_sort_spec("status:desc", &field, &desc, &exp_dir));
        EXPECT_EQ(field, SB_SORT_STATUS);
        EXPECT_TRUE(desc);
        EXPECT_TRUE(exp_dir);

        ASSERT_TRUE(cli_parse_sort_spec("none", &field, &desc, &exp_dir));
        EXPECT_EQ(field, SB_SORT_NONE);
        EXPECT_FALSE(desc);

        EXPECT_FALSE(cli_parse_sort_spec("invalid_key", &field, &desc, nullptr));
        EXPECT_FALSE(cli_parse_sort_spec("path:sideways", &field, &desc, nullptr));
        EXPECT_FALSE(cli_parse_sort_spec(nullptr, &field, &desc, nullptr));
        EXPECT_FALSE(cli_parse_sort_spec("", &field, &desc, nullptr));
    }

} // namespace cli_parse_sort_spec_test

namespace cli_parse_status_mask_test {

    TEST(cli_parse_status_mask, ParsesSingleCombinedWildcardAndRejectsInvalid) {
        int mask = -1;
        ASSERT_TRUE(cli_parse_status_mask("all", &mask));
        EXPECT_EQ(mask, 0);
        ASSERT_TRUE(cli_parse_status_mask("*", &mask));
        EXPECT_EQ(mask, 0);
        ASSERT_TRUE(cli_parse_status_mask("", &mask));
        EXPECT_EQ(mask, 0);

        ASSERT_TRUE(cli_parse_status_mask("new,modify|d,c", &mask));
        EXPECT_EQ(mask, (1 << SB_PENDING_NEW) | (1 << SB_PENDING_MODIFY) |
                        (1 << SB_PENDING_DELETE) | (1 << SB_PENDING_CONFLICT));

        EXPECT_FALSE(cli_parse_status_mask("bogus", &mask));
        EXPECT_FALSE(cli_parse_status_mask(nullptr, &mask));
        EXPECT_FALSE(cli_parse_status_mask("new", nullptr));
    }

} // namespace cli_parse_status_mask_test

namespace cli_format_status_mask_test {

    TEST(cli_format_status_mask, FormatsAllSingleAndCombinedMasks) {
        char buf[64];
        cli_format_status_mask(0, buf, sizeof(buf));
        EXPECT_STREQ(buf, "all");

        cli_format_status_mask(1 << SB_PENDING_DELETE, buf, sizeof(buf));
        EXPECT_STREQ(buf, "delete");

        cli_format_status_mask((1 << SB_PENDING_NEW) | (1 << SB_PENDING_CONFLICT), buf, sizeof(buf));
        EXPECT_STREQ(buf, "new,conflict");
    }

} // namespace cli_format_status_mask_test

namespace cli_parse_pending_opts_test {

    TEST(cli_parse_pending_opts, ParsesAllFlagsEqualsFormAndRemainder) {
        PendingViewState vs{};
        char rem[256] = {};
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

        // In non-commit commands, -r sets descending sort; in commit commands, -r stays in remainder (--replace)
        PendingViewState vs_status{};
        ASSERT_TRUE(cli_parse_pending_opts("-r", &vs_status, rem, sizeof(rem), false));
        EXPECT_TRUE(vs_status.sort_desc);
        EXPECT_EQ(vs_status.sort_by, SB_SORT_PATH);
        EXPECT_STREQ(rem, "");

        PendingViewState vs_commit{};
        ASSERT_TRUE(cli_parse_pending_opts("-r", &vs_commit, rem, sizeof(rem), true));
        EXPECT_FALSE(vs_commit.sort_desc);
        EXPECT_STREQ(rem, "-r");
    }

    TEST(cli_parse_pending_opts, RejectsMissingValuesAndInvalidRegex) {
        PendingViewState vs{};
        char rem[128] = {};
        EXPECT_FALSE(cli_parse_pending_opts("--path", &vs, rem, sizeof(rem), true));
        EXPECT_FALSE(cli_parse_pending_opts("--name", &vs, rem, sizeof(rem), true));
        EXPECT_FALSE(cli_parse_pending_opts("--pattern", &vs, rem, sizeof(rem), true));
        EXPECT_FALSE(cli_parse_pending_opts("--pattern '/[unterminated/'", &vs, rem, sizeof(rem), true));
        EXPECT_FALSE(cli_parse_pending_opts("--status bad", &vs, rem, sizeof(rem), true));
        EXPECT_FALSE(cli_parse_pending_opts("--sort bad", &vs, rem, sizeof(rem), true));
    }

} // namespace cli_parse_pending_opts_test

namespace cli_handle_interactive_filter_sort_test {

    TEST(cli_handle_interactive_filter_sort, DistinguishesFilterClearSortErrorAndNone) {
        PendingViewState vs{};

        EXPECT_EQ(cli_handle_interactive_filter_sort("fp /home", &vs), CLI_FS_FILTERED);
        EXPECT_STREQ(vs.path_filter, "/home");

        EXPECT_EQ(cli_handle_interactive_filter_sort("fn *.conf", &vs), CLI_FS_FILTERED);
        EXPECT_STREQ(vs.name_filter, "*.conf");

        EXPECT_EQ(cli_handle_interactive_filter_sort("fg *.log", &vs), CLI_FS_FILTERED);
        EXPECT_STREQ(vs.pattern_filter, "*.log");

        EXPECT_EQ(cli_handle_interactive_filter_sort("/httpd.*\\.conf$/", &vs), CLI_FS_FILTERED);
        EXPECT_STREQ(vs.pattern_filter, "/httpd.*\\.conf$/");

        EXPECT_EQ(cli_handle_interactive_filter_sort("fs delete", &vs), CLI_FS_FILTERED);
        EXPECT_EQ(vs.status_mask, 1 << SB_PENDING_DELETE);

        EXPECT_EQ(cli_handle_interactive_filter_sort("s name asc", &vs), CLI_FS_SORTED);
        EXPECT_EQ(vs.sort_by, SB_SORT_NAME);
        EXPECT_FALSE(vs.sort_desc);

        // Repeating same sort key without direction toggles asc <-> desc
        EXPECT_EQ(cli_handle_interactive_filter_sort("s name", &vs), CLI_FS_SORTED);
        EXPECT_TRUE(vs.sort_desc);

        EXPECT_EQ(cli_handle_interactive_filter_sort("fc", &vs), CLI_FS_CLEARED);
        EXPECT_FALSE(cli_view_state_is_filtered(&vs));

        EXPECT_EQ(cli_handle_interactive_filter_sort("fg /[invalid/", &vs), CLI_FS_ERROR);
        EXPECT_EQ(cli_handle_interactive_filter_sort("fs bogus", &vs), CLI_FS_ERROR);
        EXPECT_EQ(cli_handle_interactive_filter_sort("s invalid", &vs), CLI_FS_ERROR);

        EXPECT_EQ(cli_handle_interactive_filter_sort("1-3", &vs), CLI_FS_NONE);
        EXPECT_EQ(cli_handle_interactive_filter_sort(nullptr, &vs), CLI_FS_NONE);
        EXPECT_EQ(cli_handle_interactive_filter_sort("fp /x", nullptr), CLI_FS_NONE);
    }

} // namespace cli_handle_interactive_filter_sort_test
