#include <gtest/gtest.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <string>
#include <vector>
#include "autocomplete.h"

namespace {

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

class AutocompleteTest : public ::testing::Test {
protected:
    void SetUp() override {
        /* Isolate PATH so unit tests are fast and deterministic regardless of host PATH */
        const char *existing = std::getenv("PATH");
        if (existing != nullptr) {
            saved_path_ = existing;
        }
        setenv("PATH", "/nonexistent_sandboxshell_test_path", 1);

        ac_ = Autocomplete_create();
        ASSERT_NE(ac_, nullptr);
    }

    void TearDown() override {
        Autocomplete_destroy(ac_);
        ac_ = nullptr;

        if (saved_path_.has_value()) {
            setenv("PATH", saved_path_->c_str(), 1);
        } else {
            unsetenv("PATH");
        }
    }

    Autocomplete *ac_ = nullptr;
    std::optional<std::string> saved_path_;
};

TEST_F(AutocompleteTest, ExactMatchReturnsSingleWord) {
    Autocomplete_add(ac_, "xyzzy_sandbox_test_cmd");

    std::vector<std::string> results = QueryAll(ac_, "xyzzy_sandbox_test_cmd");
    ASSERT_EQ(results.size(), 1U);
    EXPECT_EQ(results[0], "xyzzy_sandbox_test_cmd");
}

TEST_F(AutocompleteTest, PrefixMatchReturnsAllSharedPrefixWords) {
    Autocomplete_add(ac_, "zzz_alpha");
    Autocomplete_add(ac_, "zzz_beta");
    Autocomplete_add(ac_, "zzz_gamma");

    std::vector<std::string> results = QueryAll(ac_, "zzz_");
    EXPECT_EQ(results.size(), 3U);
}

TEST_F(AutocompleteTest, AbsentPrefixReturnsEmptyAndNull) {
    int count = 42;
    char **raw = Autocomplete_query(ac_, "ZZZZ_no_such_cmd_9999", &count);
    EXPECT_EQ(count, 0);
    EXPECT_EQ(raw, nullptr);
    Autocomplete_free_results(raw, count);
}

TEST_F(AutocompleteTest, BestReturnsLongestCommonPrefixForMultipleMatches) {
    Autocomplete_add(ac_, "qqq_grep");
    Autocomplete_add(ac_, "qqq_greet");
    Autocomplete_add(ac_, "qqq_grill");

    char *best = Autocomplete_best(ac_, "qqq_g");
    ASSERT_NE(best, nullptr);
    EXPECT_STREQ(best, "qqq_gr");
    std::free(best);
}

TEST_F(AutocompleteTest, BestReturnsExactWordForSingleMatch) {
    Autocomplete_add(ac_, "unique_word_abc123");

    char *best = Autocomplete_best(ac_, "unique_word_abc123");
    ASSERT_NE(best, nullptr);
    EXPECT_STREQ(best, "unique_word_abc123");
    std::free(best);
}

TEST_F(AutocompleteTest, EmptyPrefixReturnsAllInsertedWords) {
    Autocomplete_add(ac_, "ppp_word1");
    Autocomplete_add(ac_, "ppp_word2");
    Autocomplete_add(ac_, "ppp_word3");

    std::vector<std::string> results = QueryAll(ac_, "");
    EXPECT_EQ(results.size(), 3U);
    EXPECT_NE(std::find(results.begin(), results.end(), "ppp_word1"), results.end());
    EXPECT_NE(std::find(results.begin(), results.end(), "ppp_word2"), results.end());
    EXPECT_NE(std::find(results.begin(), results.end(), "ppp_word3"), results.end());
}

TEST_F(AutocompleteTest, HandlesLargeWordInsertions) {
    char word[64];
    for (int i = 0; i < 500; ++i) {
        std::snprintf(word, sizeof(word), "lrg_%04d", i);
        Autocomplete_add(ac_, word);
    }

    EXPECT_EQ(QueryAll(ac_, "lrg_").size(), 500U);
    EXPECT_EQ(QueryAll(ac_, "lrg_0000").size(), 1U);
    EXPECT_EQ(QueryAll(ac_, "lrg_0499").size(), 1U);
}

TEST_F(AutocompleteTest, HandlesNullInputsWithoutCrashing) {
    Autocomplete_add(nullptr, "word");

    int count = 99;
    EXPECT_EQ(Autocomplete_query(nullptr, "word", &count), nullptr);
    EXPECT_EQ(count, 0);
    EXPECT_EQ(Autocomplete_best(nullptr, "word"), nullptr);

    Autocomplete_add(ac_, nullptr);
    Autocomplete_destroy(nullptr);
    SUCCEED();
}

TEST_F(AutocompleteTest, DeduplicatesRepeatedInsertions) {
    Autocomplete_add(ac_, "dup_test_word");
    Autocomplete_add(ac_, "dup_test_word");

    std::vector<std::string> results = QueryAll(ac_, "dup_test_word");
    EXPECT_EQ(results.size(), 1U);
}

TEST_F(AutocompleteTest, SupportsUtf8UnicodeWordsAndPrefixes) {
    Autocomplete_add(ac_, "tiếng_việt_1");
    Autocomplete_add(ac_, "tiếng_việt_2");
    Autocomplete_add(ac_, "café_au_lait");

    EXPECT_EQ(QueryAll(ac_, "tiếng_việt").size(), 2U);

    char *best = Autocomplete_best(ac_, "tiếng_");
    ASSERT_NE(best, nullptr);
    EXPECT_STREQ(best, "tiếng_việt_");
    std::free(best);
}

TEST_F(AutocompleteTest, HandlesLongPrefixWithoutBufferOverflow) {
    std::string long_prefix(4999, 'a');
    Autocomplete_add(ac_, long_prefix.c_str());

    std::vector<std::string> results = QueryAll(ac_, long_prefix);
    ASSERT_EQ(results.size(), 1U);
    EXPECT_EQ(results[0], long_prefix);
}

} // namespace
