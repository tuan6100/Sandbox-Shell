#include "autocomplete.h"
#include <gtest/gtest.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <optional>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {

    class ScopedPathEnv {
    public:
        explicit ScopedPathEnv(const std::string &new_path) {
            if (const char *existing = std::getenv("PATH"); existing != nullptr) {
                saved_ = existing;
            }
            setenv("PATH", new_path.c_str(), 1);
        }

        ~ScopedPathEnv() {
            if (saved_.has_value()) {
                setenv("PATH", saved_->c_str(), 1);
            } else {
                unsetenv("PATH");
            }
        }

    private:
        std::optional<std::string> saved_;
    };

    std::vector<std::string> QueryAll(Autocomplete *ac, const std::string &prefix) {
        int count = 0;
        char **raw = Autocomplete_query(ac, prefix.c_str(), &count);
        std::vector<std::string> results;
        if (raw != nullptr) {
            results.reserve(static_cast<size_t>(count));
            for (int i = 0; i < count; ++i) {
                results.emplace_back(raw[i]);
            }
            Autocomplete_free_results(raw, count);
        }
        return results;
    }

    class IsolatedAutocompleteFixture : public testing::Test {
    protected:
        void SetUp() override {
            path_guard_.emplace("/nonexistent_sandboxshell_test_path");
            ac_ = Autocomplete_create();
            ASSERT_NE(ac_, nullptr);
        }

        void TearDown() override {
            Autocomplete_destroy(ac_);
            ac_ = nullptr;
            path_guard_.reset();
        }

        std::optional<ScopedPathEnv> path_guard_;
        Autocomplete *ac_ = nullptr;
    };

} // namespace

namespace Autocomplete_create_test {

    TEST(Autocomplete_create, AllocatesValidHandleAndSeedsFromPath) {
        char tmp_dir[] = "/tmp/sb_ac_path_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);
        const std::string fake_bin = std::string(tmp_dir) + "/sbx_custom_path_tool";
        {
            std::ofstream out(fake_bin);
            out << "#!/bin/sh\n";
        }
        ASSERT_EQ(chmod(fake_bin.c_str(), 0755), 0);

        {
            ScopedPathEnv guard(tmp_dir);
            Autocomplete *ac = Autocomplete_create();
            ASSERT_NE(ac, nullptr);
            std::vector<std::string> matches = QueryAll(ac, "sbx_custom_path_");
            ASSERT_EQ(matches.size(), 1U);
            EXPECT_EQ(matches[0], "sbx_custom_path_tool");
            Autocomplete_destroy(ac);
        }

        unlink(fake_bin.c_str());
        rmdir(tmp_dir);
    }

} // namespace Autocomplete_create_test

namespace Autocomplete_add_test {

    class Autocomplete_add : public IsolatedAutocompleteFixture {};

    TEST_F(Autocomplete_add, InsertsSingleWordAndDeduplicatesRepeats) {
        ::Autocomplete_add(ac_, "dup_test_word");
        ::Autocomplete_add(ac_, "dup_test_word");
        std::vector<std::string> results = QueryAll(ac_, "dup_test_word");
        ASSERT_EQ(results.size(), 1U);
        EXPECT_EQ(results[0], "dup_test_word");
    }

    TEST_F(Autocomplete_add, HandlesLargeAndUtf8WordInsertions) {
        char word[64];
        for (int i = 0; i < 500; ++i) {
            std::snprintf(word, sizeof(word), "lrg_%04d", i);
            ::Autocomplete_add(ac_, word);
        }
        EXPECT_EQ(QueryAll(ac_, "lrg_").size(), 500U);
        EXPECT_EQ(QueryAll(ac_, "lrg_0000").size(), 1U);
        EXPECT_EQ(QueryAll(ac_, "lrg_0499").size(), 1U);

        ::Autocomplete_add(ac_, "ti\xc3\xaa\xcc\x81ng_vi\xe1\xbb\x87t");
        EXPECT_EQ(QueryAll(ac_, "ti\xc3\xaa").size(), 1U);
    }

    TEST_F(Autocomplete_add, IgnoresNullAndEmptyInputsSafely) {
        ::Autocomplete_add(nullptr, "word");
        ::Autocomplete_add(ac_, nullptr);
        ::Autocomplete_add(ac_, "");
        EXPECT_TRUE(QueryAll(ac_, "").empty());
    }

} // namespace Autocomplete_add_test

namespace Autocomplete_query_test {

class Autocomplete_query : public IsolatedAutocompleteFixture {};

    TEST_F(Autocomplete_query, MatchesExactSharedEmptyAndAbsentPrefixes) {
        Autocomplete_add(ac_, "zzz_alpha");
        Autocomplete_add(ac_, "zzz_beta");
        Autocomplete_add(ac_, "zzz_gamma");

        std::vector<std::string> exact = QueryAll(ac_, "zzz_alpha");
        ASSERT_EQ(exact.size(), 1U);
        EXPECT_EQ(exact[0], "zzz_alpha");

        EXPECT_EQ(QueryAll(ac_, "zzz_").size(), 3U);

        std::vector<std::string> all = QueryAll(ac_, "");
        EXPECT_EQ(all.size(), 3U);
        EXPECT_NE(std::find(all.begin(), all.end(), "zzz_beta"), all.end());

        int count = 42;
        char **absent = ::Autocomplete_query(ac_, "no_such_prefix_9999", &count);
        EXPECT_EQ(count, 0);
        EXPECT_EQ(absent, nullptr);
        Autocomplete_free_results(absent, count);
    }

    TEST_F(Autocomplete_query, HandlesLongPrefixAndNullArgumentsSafely) {
        std::string long_prefix(4999, 'a');
        Autocomplete_add(ac_, long_prefix.c_str());
        std::vector<std::string> results = QueryAll(ac_, long_prefix);
        ASSERT_EQ(results.size(), 1U);
        EXPECT_EQ(results[0], long_prefix);

        int count = 99;
        EXPECT_EQ(::Autocomplete_query(nullptr, "a", &count), nullptr);
        EXPECT_EQ(count, 0);
        EXPECT_EQ(::Autocomplete_query(ac_, nullptr, &count), nullptr);
        EXPECT_EQ(count, 0);
        EXPECT_EQ(::Autocomplete_query(ac_, "a", nullptr), nullptr);
    }

} // namespace Autocomplete_query_test

namespace Autocomplete_free_results_test {

    class Autocomplete_free_results : public IsolatedAutocompleteFixture {};

    TEST_F(Autocomplete_free_results, SafelyFreesNullAndPopulatedArrays) {
        ::Autocomplete_free_results(nullptr, 0);
        ::Autocomplete_free_results(nullptr, 10);

        Autocomplete_add(ac_, "one");
        Autocomplete_add(ac_, "two");
        int count = 0;
        char **raw = Autocomplete_query(ac_, "", &count);
        ASSERT_NE(raw, nullptr);
        ASSERT_EQ(count, 2);
        ::Autocomplete_free_results(raw, count);
        SUCCEED();
    }

} // namespace Autocomplete_free_results_test

namespace Autocomplete_complete_sb_command_test {

    TEST(Autocomplete_complete_sb_command, CompletesSubcommandsFlagsValuesAndIgnoresNonSbxLines) {
        const char *cands[32] = {nullptr};

        // Non-sbx or invalid arguments return -1 so caller uses normal completion
        EXPECT_EQ(Autocomplete_complete_sb_command(nullptr, "", cands, 32), -1);
        EXPECT_EQ(Autocomplete_complete_sb_command("sbx ", "", nullptr, 32), -1);
        EXPECT_EQ(Autocomplete_complete_sb_command("sbx ", "", cands, 0), -1);
        EXPECT_EQ(Autocomplete_complete_sb_command("", "sb", cands, 32), -1);
        EXPECT_EQ(Autocomplete_complete_sb_command("ls ", "-l", cands, 32), -1);

        // Subcommand completion right after `sbx `
        EXPECT_EQ(Autocomplete_complete_sb_command("sbx ", "", cands, 32), 7);
        EXPECT_EQ(Autocomplete_complete_sb_command("sbx ", "st", cands, 32), 1);
        EXPECT_STREQ(cands[0], "status");
        EXPECT_EQ(Autocomplete_complete_sb_command("sbx ", "sn", cands, 32), 1);
        EXPECT_STREQ(cands[0], "snapshot");
        EXPECT_EQ(Autocomplete_complete_sb_command("  echo hi; sbx ", "co", cands, 32), 1);
        EXPECT_STREQ(cands[0], "commit");
        EXPECT_EQ(Autocomplete_complete_sb_command("sbx ", "zzz", cands, 32), 0);

        // Subcommand-specific flags & arguments
        EXPECT_EQ(Autocomplete_complete_sb_command("sbx commit ", "--m", cands, 32), 1);
        EXPECT_STREQ(cands[0], "--markers");
        EXPECT_EQ(Autocomplete_complete_sb_command("sbx status --sort ", "sz", cands, 32), 0);
        EXPECT_EQ(Autocomplete_complete_sb_command("sbx status --sort ", "si", cands, 32), 3);
        EXPECT_STREQ(cands[0], "size");
        EXPECT_EQ(Autocomplete_complete_sb_command("sbx commit --status ", "co", cands, 32), 1);
        EXPECT_STREQ(cands[0], "conflict");
        EXPECT_EQ(Autocomplete_complete_sb_command("sbx snapshot ", "ref", cands, 32), 1);
        EXPECT_STREQ(cands[0], "refresh");
        EXPECT_EQ(Autocomplete_complete_sb_command("sbx auto-commit ", "", cands, 32), 4);
        EXPECT_EQ(Autocomplete_complete_sb_command("sbx help ", "sn", cands, 32), 1);
        EXPECT_STREQ(cands[0], "snapshot");
        EXPECT_EQ(Autocomplete_complete_sb_command("sbx rollback ", "-f", cands, 32), 1);
        EXPECT_STREQ(cands[0], "-f");
    }

} // namespace Autocomplete_complete_sb_command_test

namespace Autocomplete_destroy_test {

    TEST(Autocomplete_destroy, HandlesNullAndPopulatedTriesSafely) {
        Autocomplete_destroy(nullptr);

        ScopedPathEnv guard("/nonexistent_sandboxshell_test_path");
        Autocomplete *ac = Autocomplete_create();
        ASSERT_NE(ac, nullptr);
        Autocomplete_add(ac, "alpha");
        Autocomplete_add(ac, "alphabet");
        Autocomplete_destroy(ac);
        SUCCEED();
    }

} // namespace Autocomplete_destroy_test
