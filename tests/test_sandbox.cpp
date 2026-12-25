#include <gtest/gtest.h>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include "sandbox.h"

namespace {

void WriteFile(const std::string &path, const std::string &content) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    ASSERT_TRUE(out.is_open()) << "Failed to open file for writing: " << path;
    out << content;
}

std::string ReadFile(const std::string &path) {
    std::ifstream in(path, std::ios::binary);
    EXPECT_TRUE(in.is_open()) << "Failed to open file for reading: " << path;
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

bool PathExists(const std::string &path) {
    struct stat st{};
    return stat(path.c_str(), &st) == 0;
}

class SandboxTest : public ::testing::Test {
protected:
    void SetUp() override {
        sandbox_ = Sandbox_create();
        ASSERT_NE(sandbox_, nullptr);
    }

    void TearDown() override {
        if (sandbox_ != nullptr) {
            Sandbox_destroy(sandbox_);
            sandbox_ = nullptr;
        }
    }

    Sandbox *sandbox_ = nullptr;
};

TEST_F(SandboxTest, CreatesValidRootDirectory) {
    const char *root = Sandbox_get_root(sandbox_);
    ASSERT_NE(root, nullptr);
    EXPECT_TRUE(PathExists(root));
}

TEST_F(SandboxTest, DestroyCleansUpSandboxDirectory) {
    std::string root = Sandbox_get_root(sandbox_);
    ASSERT_TRUE(PathExists(root));

    EXPECT_EQ(Sandbox_destroy(sandbox_), SANDBOX_SUCCESS);
    sandbox_ = nullptr;
    EXPECT_FALSE(PathExists(root));
}

TEST_F(SandboxTest, AllowsAndDeniesConfiguredWritePaths) {
    EXPECT_EQ(Sandbox_allow_write(sandbox_, "/tmp"), SANDBOX_SUCCESS);
    EXPECT_EQ(Sandbox_allow_write(sandbox_, "/home/user"), SANDBOX_SUCCESS);
    EXPECT_EQ(Sandbox_allow_write(sandbox_, "/var/log"), SANDBOX_SUCCESS);

    EXPECT_EQ(Sandbox_can_write(sandbox_, "/tmp/file.txt"), 1);
    EXPECT_EQ(Sandbox_can_write(sandbox_, "/home/user/docs/file.txt"), 1);
    EXPECT_EQ(Sandbox_can_write(sandbox_, "/var/log/app.log"), 1);

    EXPECT_EQ(Sandbox_can_write(sandbox_, "/etc/config.txt"), 0);
    EXPECT_EQ(Sandbox_can_write(sandbox_, "/root/secret.txt"), 0);
}

TEST_F(SandboxTest, CopiesHostFileIntoSandbox) {
    const std::string src_file = "/tmp/sandbox_gtest_source.txt";
    WriteFile(src_file, "Test content\n");

    EXPECT_EQ(Sandbox_copy_file(sandbox_, src_file.c_str(), "/test_copied.txt"), SANDBOX_SUCCESS);

    const std::string copied_path = std::string(Sandbox_get_root(sandbox_)) + "/test_copied.txt";
    EXPECT_TRUE(PathExists(copied_path));
    EXPECT_EQ(ReadFile(copied_path), "Test content\n");

    unlink(src_file.c_str());
}

TEST_F(SandboxTest, ExecutesCommandInsideSandbox) {
    const std::string test_dir = std::string(Sandbox_get_root(sandbox_)) + "/testdir";
    ASSERT_EQ(mkdir(test_dir.c_str(), 0755), 0);

    std::string cmd = "ls";
    std::string arg = Sandbox_get_root(sandbox_);
    char *argv[] = {cmd.data(), arg.data(), nullptr};

    EXPECT_EQ(Sandbox_execute(sandbox_, argv), SANDBOX_SUCCESS);
}

TEST(SandboxErrorTest, ReturnsNonNullErrorDescriptions) {
    EXPECT_NE(Sandbox_strerror(SANDBOX_SUCCESS), nullptr);
    EXPECT_NE(Sandbox_strerror(SANDBOX_ERROR_CREATE), nullptr);
    EXPECT_NE(Sandbox_strerror(SANDBOX_ERROR_COPY), nullptr);
    EXPECT_NE(Sandbox_strerror(SANDBOX_ERROR_CHROOT), nullptr);
    EXPECT_NE(Sandbox_strerror(SANDBOX_ERROR_EXECUTE), nullptr);
    EXPECT_NE(Sandbox_strerror(SANDBOX_ERROR_CLEANUP), nullptr);
    EXPECT_NE(Sandbox_strerror(SANDBOX_ERROR_INVALID_PATH), nullptr);
}

TEST(SandboxConflictMergeTest, AppliesAllMergeStrategiesCorrectly) {
    const std::string dst = "/tmp/test_gtest_conflict_real.txt";
    const std::string src = "/tmp/test_gtest_conflict_sb.txt";

    /* Prepend sandbox content to top */
    WriteFile(dst, "line 1\nline 2\n");
    WriteFile(src, "TOP_HEADER\n");
    EXPECT_EQ(Sandbox_apply_conflict_merge(src.c_str(), dst.c_str(), SB_CONFLICT_TOP), 0);
    EXPECT_EQ(ReadFile(dst), "TOP_HEADER\nline 1\nline 2\n");

    /* Append sandbox content to end */
    WriteFile(dst, "line 1\nline 2\n");
    WriteFile(src, "END_FOOTER\n");
    EXPECT_EQ(Sandbox_apply_conflict_merge(src.c_str(), dst.c_str(), SB_CONFLICT_END), 0);
    EXPECT_EQ(ReadFile(dst), "line 1\nline 2\nEND_FOOTER\n");

    /* Merge differing words */
    WriteFile(dst, "the quick brown fox\n");
    WriteFile(src, "the fast brown wolf\n");
    EXPECT_EQ(Sandbox_apply_conflict_merge(src.c_str(), dst.c_str(), SB_CONFLICT_WORDS), 0);
    EXPECT_EQ(ReadFile(dst), "the fast brown wolf\n");

    /* Replace entire file */
    WriteFile(dst, "original content\n");
    WriteFile(src, "completely replaced\n");
    EXPECT_EQ(Sandbox_apply_conflict_merge(src.c_str(), dst.c_str(), SB_CONFLICT_REPLACE), 0);
    EXPECT_EQ(ReadFile(dst), "completely replaced\n");

    unlink(dst.c_str());
    unlink(src.c_str());
}

TEST(SandboxAuthTest, RejectsInvalidCredentials) {
    EXPECT_EQ(Sandbox_verify_password(nullptr, "password"), 0);
    EXPECT_EQ(Sandbox_verify_password("root", nullptr), 0);
    EXPECT_EQ(Sandbox_verify_password("nonexistent_user_99999", "password"), 0);

    const char *curr_user = std::getenv("USER");
    if (curr_user == nullptr) {
        curr_user = "root";
    }
    EXPECT_EQ(Sandbox_verify_password(curr_user, "incorrect_passwd_12345"), 0);
}

TEST_F(SandboxTest, RejectsAllowWritePrefixConfusionAndPathTraversal) {
    ASSERT_EQ(Sandbox_allow_write(sandbox_, "/tmp"), SANDBOX_SUCCESS);

    EXPECT_EQ(Sandbox_can_write(sandbox_, "/tmp_evil/file.txt"), 0);
    EXPECT_EQ(Sandbox_can_write(sandbox_, "/tmp/../etc/passwd"), 0);
    EXPECT_EQ(Sandbox_can_write(sandbox_, "/tmp/sub/../ok.txt"), 1);
}

TEST_F(SandboxTest, RejectsSavepointCommandInjectionAndPathTraversal) {
    const std::string pwn_marker = "/tmp/sandbox_gtest_injection_pwned";
    unlink(pwn_marker.c_str());

    char id_buf[64] = {0};
    EXPECT_EQ(Sandbox_savepoint_create(sandbox_, "bad'; touch /tmp/sandbox_gtest_injection_pwned #", id_buf, sizeof(id_buf)), -1);
    EXPECT_FALSE(PathExists(pwn_marker));

    EXPECT_EQ(Sandbox_savepoint_create(sandbox_, "../escape", id_buf, sizeof(id_buf)), -1);
    EXPECT_EQ(Sandbox_savepoint_create(sandbox_, "valid_sp-1.0", id_buf, sizeof(id_buf)), 0);
    EXPECT_STREQ(id_buf, "valid_sp-1.0");
}

TEST_F(SandboxTest, DestroyDoesNotFollowSymlinksOutsideSandbox) {
    const std::string host_target = "/tmp/sandbox_gtest_symlink_victim.txt";
    WriteFile(host_target, "secret\n");
    ASSERT_EQ(chmod(host_target.c_str(), 0600), 0);

    const std::string sb_link = std::string(Sandbox_get_root(sandbox_)) + "/evil_link";
    ASSERT_EQ(symlink(host_target.c_str(), sb_link.c_str()), 0);

    EXPECT_EQ(Sandbox_destroy(sandbox_), SANDBOX_SUCCESS);
    sandbox_ = nullptr;

    struct stat victim_st{};
    ASSERT_EQ(stat(host_target.c_str(), &victim_st), 0);
    EXPECT_EQ(victim_st.st_mode & 0777, 0600);

    unlink(host_target.c_str());
}

TEST_F(SandboxTest, CreatesRootOutsideTmpWhenVarTmpIsWritable) {
    const std::string root = Sandbox_get_root(sandbox_);
    if (access("/var/tmp", W_OK | X_OK) == 0) {
        char resolved[4096] = {0};
        if (realpath("/var/tmp", resolved) != nullptr &&
            std::string(resolved) != "/tmp" &&
            std::string(resolved).rfind("/tmp/", 0) != 0) {
            EXPECT_EQ(root.rfind("/tmp/", 0), std::string::npos)
                << "Expected sandbox_root outside /tmp, got: " << root;
        }
    }
}

TEST_F(SandboxTest, SavepointCapturesAndRestoresNonMntMirrorDirectories) {
    const std::string root = Sandbox_get_root(sandbox_);
    const std::string media_dir = root + "/media";
    const std::string usb_dir = media_dir + "/usb";
    ASSERT_EQ(mkdir(media_dir.c_str(), 0755), 0);
    ASSERT_EQ(mkdir(usb_dir.c_str(), 0755), 0);

    const std::string note_file = usb_dir + "/note.txt";
    const std::string extra_file = usb_dir + "/extra.txt";
    WriteFile(note_file, "v1\n");

    char sp_id[64] = {0};
    ASSERT_EQ(Sandbox_savepoint_create(sandbox_, "media_sp", sp_id, sizeof(sp_id)), 0);

    WriteFile(note_file, "v2\n");
    WriteFile(extra_file, "extra\n");
    ASSERT_TRUE(PathExists(extra_file));

    ASSERT_EQ(Sandbox_rollback_to_savepoint(sandbox_, "media_sp"), 0);
    EXPECT_EQ(ReadFile(note_file), "v1\n");
    EXPECT_FALSE(PathExists(extra_file));

    ASSERT_EQ(Sandbox_rollback_all(sandbox_), 0);
    EXPECT_FALSE(PathExists(media_dir));
}

TEST_F(SandboxTest, DestroyRemovesZeroPermissionOverlayWorkdirs) {
    const std::string root = Sandbox_get_root(sandbox_);
    const std::string work_parent = root + "/.work";
    const std::string work_sub = work_parent + "/12345";
    const std::string work_dir = work_sub + "/work";
    const std::string nested_dir = work_dir + "/nested";
    ASSERT_EQ(mkdir(work_parent.c_str(), 0755), 0);
    ASSERT_EQ(mkdir(work_sub.c_str(), 0755), 0);
    ASSERT_EQ(mkdir(work_dir.c_str(), 0755), 0);
    ASSERT_EQ(mkdir(nested_dir.c_str(), 0755), 0);
    WriteFile(nested_dir + "/stub.txt", "x");
    ASSERT_EQ(chmod(nested_dir.c_str(), 0000), 0);
    ASSERT_EQ(chmod(work_dir.c_str(), 0000), 0);

    EXPECT_EQ(Sandbox_destroy(sandbox_), SANDBOX_SUCCESS);
    sandbox_ = nullptr;
    EXPECT_FALSE(PathExists(root));
}

} // namespace
