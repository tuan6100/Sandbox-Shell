#include <gtest/gtest.h>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <unistd.h>
#include "transaction.h"

namespace {

class TransactionLogTest : public testing::Test {
protected:
    void SetUp() override {
        log_ = TransactionLog_create(100);
        ASSERT_NE(log_, nullptr);
    }

    void TearDown() override {
        TransactionLog_destroy(log_);
        log_ = nullptr;
    }

    TransactionLog *log_ = nullptr;
};

TEST_F(TransactionLogTest, StartsWithZeroPendingOperations) {
    EXPECT_EQ(TransactionLog_pending_count(log_), 0);
}

TEST_F(TransactionLogTest, RecordsMultipleOperationTypes) {
    EXPECT_EQ(TransactionLog_record(log_, TRANSACTION_OP_CREATE, "/tmp/file1.txt", "/sandbox/file1.txt"), 0);
    EXPECT_EQ(TransactionLog_record(log_, TRANSACTION_OP_MODIFY, "/tmp/file2.txt", "/sandbox/file2.txt"), 0);
    EXPECT_EQ(TransactionLog_record(log_, TRANSACTION_OP_DELETE, "/tmp/file3.txt", "/sandbox/file3.txt"), 0);
    EXPECT_EQ(TransactionLog_record(log_, TRANSACTION_OP_RENAME, "/tmp/oldname.txt", "/sandbox/newname.txt"), 0);
    EXPECT_EQ(TransactionLog_pending_count(log_), 4);
}

TEST(TransactionLogStaticTest, TranslatesOperationTypesToStrings) {
    EXPECT_STREQ(TransactionLog_op_type_str(TRANSACTION_OP_CREATE), "CREATE");
    EXPECT_STREQ(TransactionLog_op_type_str(TRANSACTION_OP_MODIFY), "MODIFY");
    EXPECT_STREQ(TransactionLog_op_type_str(TRANSACTION_OP_DELETE), "DELETE");
    EXPECT_STREQ(TransactionLog_op_type_str(TRANSACTION_OP_RENAME), "RENAME");
}

TEST_F(TransactionLogTest, TogglesAutoCommitFlag) {
    EXPECT_EQ(TransactionLog_is_auto_commit(log_), 0);

    TransactionLog_set_auto_commit(log_, 1);
    EXPECT_EQ(TransactionLog_is_auto_commit(log_), 1);

    TransactionLog_set_auto_commit(log_, 0);
    EXPECT_EQ(TransactionLog_is_auto_commit(log_), 0);
}

TEST_F(TransactionLogTest, RollbackDiscardsAllPendingOperations) {
    ASSERT_EQ(TransactionLog_record(log_, TRANSACTION_OP_CREATE, "/tmp/file1.txt", "/sandbox/file1.txt"), 0);
    ASSERT_EQ(TransactionLog_record(log_, TRANSACTION_OP_MODIFY, "/tmp/file2.txt", "/sandbox/file2.txt"), 0);
    EXPECT_EQ(TransactionLog_pending_count(log_), 2);

    TransactionLog_rollback(log_);
    EXPECT_EQ(TransactionLog_pending_count(log_), 0);
}

TEST(TransactionLogCapacityTest, EnforcesMaxCapacityAndRejectsInvalidSizes) {
    EXPECT_EQ(TransactionLog_create(0), nullptr);
    EXPECT_EQ(TransactionLog_create(-10), nullptr);

    TransactionLog *bounded = TransactionLog_create(3);
    ASSERT_NE(bounded, nullptr);
    EXPECT_EQ(TransactionLog_record(bounded, TRANSACTION_OP_CREATE, "/tmp/file1.txt", "/sandbox/file1.txt"), 0);
    EXPECT_EQ(TransactionLog_record(bounded, TRANSACTION_OP_MODIFY, "/tmp/file2.txt", "/sandbox/file2.txt"), 0);
    EXPECT_EQ(TransactionLog_record(bounded, TRANSACTION_OP_DELETE, "/tmp/file3.txt", "/sandbox/file3.txt"), 0);
    EXPECT_EQ(TransactionLog_record(bounded, TRANSACTION_OP_CREATE, "/tmp/file4.txt", "/sandbox/file4.txt"), -1);
    EXPECT_EQ(TransactionLog_pending_count(bounded), 3);

    TransactionLog_destroy(bounded);
}

TEST_F(TransactionLogTest, RejectsNullArgumentsSafely) {
    EXPECT_EQ(TransactionLog_record(nullptr, TRANSACTION_OP_CREATE, "/tmp/file.txt", "/sandbox/file.txt"), -1);
    EXPECT_EQ(TransactionLog_record(log_, TRANSACTION_OP_CREATE, nullptr, "/sandbox/file.txt"), -1);
    EXPECT_EQ(TransactionLog_record(log_, TRANSACTION_OP_CREATE, "/tmp/file.txt", nullptr), -1);
    EXPECT_EQ(TransactionLog_pending_count(log_), 0);
    EXPECT_EQ(TransactionLog_savepoint(nullptr), -1);
    TransactionLog_rollback_to(nullptr, 0);
}

TEST_F(TransactionLogTest, SavepointAllowsPartialRollback) {
    EXPECT_EQ(TransactionLog_savepoint(log_), 0);
    ASSERT_EQ(TransactionLog_record(log_, TRANSACTION_OP_CREATE, "/tmp/a.txt", "/sb/a.txt"), 0);
    ASSERT_EQ(TransactionLog_record(log_, TRANSACTION_OP_MODIFY, "/tmp/b.txt", "/sb/b.txt"), 0);

    int sp = TransactionLog_savepoint(log_);
    EXPECT_EQ(sp, 2);
    ASSERT_EQ(TransactionLog_record(log_, TRANSACTION_OP_CREATE, "/tmp/c.txt", "/sb/c.txt"), 0);
    ASSERT_EQ(TransactionLog_record(log_, TRANSACTION_OP_DELETE, "/tmp/d.txt", "/sb/d.txt"), 0);
    ASSERT_EQ(TransactionLog_record(log_, TRANSACTION_OP_MODIFY, "/tmp/e.txt", "/sb/e.txt"), 0);
    EXPECT_EQ(TransactionLog_pending_count(log_), 5);

    TransactionLog_rollback_to(log_, sp);
    EXPECT_EQ(TransactionLog_pending_count(log_), 2);
}

TEST_F(TransactionLogTest, CommitOperationIsAtomicAndRefusesSymlinkDest) {
    char tmp_dir[] = "/tmp/tx_atomic_XXXXXX";
    ASSERT_NE(mkdtemp(tmp_dir), nullptr);

    const std::string src = std::string(tmp_dir) + "/src.txt";
    const std::string dst = std::string(tmp_dir) + "/dst.txt";
    const std::string victim = std::string(tmp_dir) + "/victim.txt";
    const std::string sym = std::string(tmp_dir) + "/sym.txt";

    {
        std::ofstream f(src, std::ios::binary);
        f << "atomic_payload";
    }
    {
        std::ofstream f(victim, std::ios::binary);
        f << "keep_victim";
    }
    ASSERT_EQ(symlink(victim.c_str(), sym.c_str()), 0);
    ASSERT_EQ(TransactionLog_record(log_, TRANSACTION_OP_CREATE, dst.c_str(), src.c_str()), 0);
    EXPECT_EQ(TransactionLog_commit_operation(log_, 0), 0);

    std::ifstream in(dst, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    EXPECT_EQ(ss.str(), "atomic_payload");
    ASSERT_EQ(TransactionLog_record(log_, TRANSACTION_OP_MODIFY, sym.c_str(), src.c_str()), 0);
    EXPECT_EQ(TransactionLog_commit_operation(log_, 1), -1);

    std::ifstream vin(victim, std::ios::binary);
    std::ostringstream vss;
    vss << vin.rdbuf();
    EXPECT_EQ(vss.str(), "keep_victim");

    unlink(src.c_str());
    unlink(dst.c_str());
    unlink(sym.c_str());
    unlink(victim.c_str());
    rmdir(tmp_dir);
}

} // namespace
