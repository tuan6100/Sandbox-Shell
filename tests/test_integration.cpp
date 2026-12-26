#include <gtest/gtest.h>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utime.h>
#include "sandbox.h"
#include "transaction.h"

namespace {

void writeFile(const std::string &path, const std::string &content) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    ASSERT_TRUE(out.is_open()) << "Failed to write file: " << path;
    out << content;
}

std::string readFile(const std::string &path) {
    std::ifstream in(path, std::ios::binary);
    EXPECT_TRUE(in.is_open()) << "Failed to read file: " << path;
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

bool PathExists(const std::string &path) {
    struct stat st{};
    return stat(path.c_str(), &st) == 0;
}

class IntegrationTest : public testing::Test {
protected:
    void SetUp() override {
        sandbox_ = Sandbox_create();
        ASSERT_NE(sandbox_, nullptr);
        ASSERT_NE(Sandbox_get_root(sandbox_), nullptr);
    }

    void TearDown() override {
        if (sandbox_ != nullptr) {
            Sandbox_destroy(sandbox_);
            sandbox_ = nullptr;
        }
    }

    Sandbox *sandbox_ = nullptr;
};

TEST_F(IntegrationTest, SandboxWritesStayIsolatedFromHostRoot) {
    const std::string sandbox_dir = std::string(Sandbox_get_root(sandbox_)) + "/integ_test_dir";
    ASSERT_EQ(mkdir(sandbox_dir.c_str(), 0755), 0);

    const std::string sandbox_file = sandbox_dir + "/isolated.txt";
    writeFile(sandbox_file, "sandbox-only content\n");

    EXPECT_TRUE(PathExists(sandbox_file));
    EXPECT_FALSE(PathExists("/integ_test_dir/isolated.txt"));
}

TEST_F(IntegrationTest, DetectsPendingFilesInsideSandboxMirror) {
    const std::string root = Sandbox_get_root(sandbox_);
    const std::string tmp_dir = root + "/tmp";
    const std::string mock_dir = tmp_dir + "/integ_mock";
    ASSERT_EQ(mkdir(tmp_dir.c_str(), 0755), 0);
    ASSERT_EQ(mkdir(mock_dir.c_str(), 0755), 0);

    const std::string file_a = mock_dir + "/original.txt";
    writeFile(file_a, "original\n");
    utimbuf old_times = {.actime = 946684800, .modtime = 946684800};
    ASSERT_EQ(utime(file_a.c_str(), &old_times), 0);

    const std::string file_b = mock_dir + "/newfile.txt";
    writeFile(file_b, "brand new\n");

    Sandbox_print_pending(sandbox_);
    EXPECT_TRUE(PathExists(file_b));
}

TEST_F(IntegrationTest, TransactionLogSavepointAndRollbackFlow) {
    TransactionLog *log = TransactionLog_create(256);
    ASSERT_NE(log, nullptr);

    ASSERT_EQ(TransactionLog_record(log, TRANSACTION_OP_CREATE, "/tmp/integ_a.txt", "/sb/integ_a.txt"), 0);
    ASSERT_EQ(TransactionLog_record(log, TRANSACTION_OP_MODIFY, "/tmp/integ_b.txt", "/sb/integ_b.txt"), 0);
    ASSERT_EQ(TransactionLog_record(log, TRANSACTION_OP_CREATE, "/tmp/integ_c.txt", "/sb/integ_c.txt"), 0);
    EXPECT_EQ(TransactionLog_pending_count(log), 3);

    int sp = TransactionLog_savepoint(log);
    EXPECT_EQ(sp, 3);

    ASSERT_EQ(TransactionLog_record(log, TRANSACTION_OP_DELETE, "/tmp/integ_d.txt", "/sb/integ_d.txt"), 0);
    ASSERT_EQ(TransactionLog_record(log, TRANSACTION_OP_MODIFY, "/tmp/integ_e.txt", "/sb/integ_e.txt"), 0);
    EXPECT_EQ(TransactionLog_pending_count(log), 5);

    TransactionLog_rollback_to(log, sp);
    EXPECT_EQ(TransactionLog_pending_count(log), 3);

    TransactionLog_rollback(log);
    EXPECT_EQ(TransactionLog_pending_count(log), 0);

    TransactionLog_destroy(log);
}

TEST_F(IntegrationTest, ChildProcessExecutesAndWritesInsideSandbox) {
    const std::string root = Sandbox_get_root(sandbox_);
    const std::string out_path = root + "/child_output.txt";

    pid_t pid = fork();
    ASSERT_GE(pid, 0);

    if (pid == 0) {
        if (chdir(root.c_str()) != 0) {
            _exit(EXIT_FAILURE);
        }
        int fd = open(out_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            dup2(fd, STDOUT_FILENO);
            close(fd);
        }
        char prog[] = "echo";
        char arg[] = "hello_from_sandbox";
        char *argv[] = {prog, arg, nullptr};
        execvp(argv[0], argv);
        _exit(EXIT_FAILURE);
    }

    int status = 0;
    ASSERT_GT(waitpid(pid, &status, 0), 0);
    ASSERT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 0);
    EXPECT_EQ(readFile(out_path), "hello_from_sandbox\n");
}

TEST_F(IntegrationTest, SupportsUnicodeFilenamesAndContent) {
    const std::string out_path = std::string(Sandbox_get_root(sandbox_)) + "/file_thử_nghiệm.txt";
    const std::string unicode_text = "Xin chào thế giới.\n";

    writeFile(out_path, unicode_text);
    EXPECT_TRUE(PathExists(out_path));
    EXPECT_EQ(readFile(out_path), unicode_text);
}

} // namespace
