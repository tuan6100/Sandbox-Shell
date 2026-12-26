#include <gtest/gtest.h>
#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "sandbox.h"

namespace {

void writeFile(const std::string &path, const std::string &content) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    ASSERT_TRUE(out.is_open()) << "Failed to open file for writing: " << path;
    out << content;
}

std::string readFile(const std::string &path) {
    std::ifstream in(path, std::ios::binary);
    EXPECT_TRUE(in.is_open()) << "Failed to open file for reading: " << path;
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

bool pathExists(const std::string &path) {
    struct stat st{};
    return stat(path.c_str(), &st) == 0;
}

class SandboxTest : public testing::Test {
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
    EXPECT_TRUE(pathExists(root));
}

TEST_F(SandboxTest, DestroyCleansUpSandboxDirectory) {
    std::string root = Sandbox_get_root(sandbox_);
    ASSERT_TRUE(pathExists(root));
    EXPECT_EQ(Sandbox_destroy(sandbox_), SANDBOX_SUCCESS);
    sandbox_ = nullptr;
    EXPECT_FALSE(pathExists(root));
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
    writeFile(src_file, "Test content\n");

    EXPECT_EQ(Sandbox_copy_file(sandbox_, src_file.c_str(), "/test_copied.txt"), SANDBOX_SUCCESS);

    const std::string copied_path = std::string(Sandbox_get_root(sandbox_)) + "/test_copied.txt";
    EXPECT_TRUE(pathExists(copied_path));
    EXPECT_EQ(readFile(copied_path), "Test content\n");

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

    // Prepend sandbox content to top
    writeFile(dst, "line 1\nline 2\n");
    writeFile(src, "TOP_HEADER\n");
    EXPECT_EQ(Sandbox_apply_conflict_merge(src.c_str(), dst.c_str(), SB_CONFLICT_TOP), 0);
    EXPECT_EQ(readFile(dst), "TOP_HEADER\nline 1\nline 2\n");

    // Append sandbox content to end
    writeFile(dst, "line 1\nline 2\n");
    writeFile(src, "END_FOOTER\n");
    EXPECT_EQ(Sandbox_apply_conflict_merge(src.c_str(), dst.c_str(), SB_CONFLICT_END), 0);
    EXPECT_EQ(readFile(dst), "line 1\nline 2\nEND_FOOTER\n");

    // Merge differing words
    writeFile(dst, "the quick brown fox\n");
    writeFile(src, "the fast brown wolf\n");
    EXPECT_EQ(Sandbox_apply_conflict_merge(src.c_str(), dst.c_str(), SB_CONFLICT_WORDS), 0);
    EXPECT_EQ(readFile(dst), "the fast brown wolf\n");

    // Replace entire file
    writeFile(dst, "original content\n");
    writeFile(src, "completely replaced\n");
    EXPECT_EQ(Sandbox_apply_conflict_merge(src.c_str(), dst.c_str(), SB_CONFLICT_REPLACE), 0);
    EXPECT_EQ(readFile(dst), "completely replaced\n");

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
    EXPECT_FALSE(pathExists(pwn_marker));
    EXPECT_EQ(Sandbox_savepoint_create(sandbox_, "../escape", id_buf, sizeof(id_buf)), -1);
    EXPECT_EQ(Sandbox_savepoint_create(sandbox_, "valid_sp-1.0", id_buf, sizeof(id_buf)), 0);
    EXPECT_STREQ(id_buf, "valid_sp-1.0");
}

TEST_F(SandboxTest, DestroyDoesNotFollowSymlinksOutsideSandbox) {
    const std::string host_target = "/tmp/sandbox_gtest_symlink_victim.txt";
    writeFile(host_target, "secret\n");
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
        char resolved[4096] = {};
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
    writeFile(note_file, "v1\n");

    char sp_id[64] = {0};
    ASSERT_EQ(Sandbox_savepoint_create(sandbox_, "media_sp", sp_id, sizeof(sp_id)), 0);

    writeFile(note_file, "v2\n");
    writeFile(extra_file, "extra\n");
    ASSERT_TRUE(pathExists(extra_file));
    ASSERT_EQ(Sandbox_rollback_to_savepoint(sandbox_, "media_sp"), 0);
    EXPECT_EQ(readFile(note_file), "v1\n");
    EXPECT_FALSE(pathExists(extra_file));
    ASSERT_EQ(Sandbox_rollback_all(sandbox_), 0);
    EXPECT_FALSE(pathExists(media_dir));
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
    writeFile(nested_dir + "/stub.txt", "x");
    ASSERT_EQ(chmod(nested_dir.c_str(), 0000), 0);
    ASSERT_EQ(chmod(work_dir.c_str(), 0000), 0);

    EXPECT_EQ(Sandbox_destroy(sandbox_), SANDBOX_SUCCESS);
    sandbox_ = nullptr;
    EXPECT_FALSE(pathExists(root));
}

TEST_F(SandboxTest, CommitLockSerializesConcurrentSessionsWithoutDeadlock) {
    int lock_fd = Sandbox_acquire_commit_lock(sandbox_, 1000);
    ASSERT_GE(lock_fd, 0);

    /* While parent holds the commit lock, a concurrent session must time out
     * cleanly with EBUSY rather than deadlocking indefinitely. */
    pid_t pid = fork();
    ASSERT_GE(pid, 0);
    if (pid == 0) {
        int fd2 = Sandbox_acquire_commit_lock(sandbox_, 80);
        if (fd2 >= 0) {
            Sandbox_release_commit_lock(fd2);
            _exit(2);
        }
        _exit(errno == EBUSY ? 0 : 3);
    }

    int status = 0;
    ASSERT_EQ(waitpid(pid, &status, 0), pid);
    ASSERT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 0);

    Sandbox_release_commit_lock(lock_fd);

    // Once released, another session must acquire immediately.
    pid_t pid2 = fork();
    ASSERT_GE(pid2, 0);
    if (pid2 == 0) {
        int fd3 = Sandbox_acquire_commit_lock(sandbox_, 500);
        if (fd3 < 0) {
            _exit(4);
        }
        Sandbox_release_commit_lock(fd3);
        _exit(0);
    }
    ASSERT_EQ(waitpid(pid2, &status, 0), pid2);
    ASSERT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 0);
}

TEST_F(SandboxTest, DetectsOverlayConcurrentModifyAndDeleteConflicts) {
    char tmp_dir[] = "/tmp/sb_conflict_XXXXXX";
    ASSERT_NE(mkdtemp(tmp_dir), nullptr);

    const std::string host_mod = std::string(tmp_dir) + "/mod.txt";
    const std::string host_del = std::string(tmp_dir) + "/del.txt";
    writeFile(host_mod, "initial\n");
    writeFile(host_del, "to-be-deleted\n");

    /* Create a fresh sandbox after host files exist, then advance host mtime
     * past the sandbox baseline to simulate another session committing first. */
    Sandbox *sb = Sandbox_create();
    ASSERT_NE(sb, nullptr);

    const std::string root = Sandbox_get_root(sb);
    const std::string upper_dir = root + "/upper" + tmp_dir;
    ASSERT_EQ(mkdir((root + "/upper").c_str(), 0755), 0);
    ASSERT_EQ(mkdir((root + "/upper/tmp").c_str(), 0755), 0);
    ASSERT_EQ(mkdir(upper_dir.c_str(), 0755), 0);

    /* Simulate concurrent host edits after sb->baseline (t+2s) and an even
     * newer edit in sandbox upper (t+5s): old mtime-only check missed this! */
    writeFile(host_mod, "host_concurrent_edit\n");
    writeFile(host_del, "host_updated_before_delete\n");
    timespec host_ts[2];
    host_ts[0].tv_sec = static_cast<time_t>(sb->baseline_sec + 2);
    host_ts[0].tv_nsec = 0;
    host_ts[1] = host_ts[0];
    ASSERT_EQ(utimensat(AT_FDCWD, host_mod.c_str(), host_ts, 0), 0);
    ASSERT_EQ(utimensat(AT_FDCWD, host_del.c_str(), host_ts, 0), 0);

    const std::string upper_mod = upper_dir + "/mod.txt";
    writeFile(upper_mod, "sandbox_edit_later\n");
    timespec upper_ts[2];
    upper_ts[0].tv_sec = static_cast<time_t>(sb->baseline_sec + 5);
    upper_ts[0].tv_nsec = 0;
    upper_ts[1] = upper_ts[0];
    ASSERT_EQ(utimensat(AT_FDCWD, upper_mod.c_str(), upper_ts, 0), 0);

    // Stage OverlayFS whiteout for host_del
    const std::string wh_del = upper_dir + "/.wh.del.txt";
    writeFile(wh_del, "");

    PendingList *pl = Sandbox_collect_pending(sb);
    ASSERT_NE(pl, nullptr);
    bool saw_mod_conflict = false;
    bool saw_del_conflict = false;
    for (int i = 0; i < PendingList_count(pl); ++i) {
        const PendingEntry *e = PendingList_get(pl, i);
        ASSERT_NE(e, nullptr);
        if (host_mod == e->real_path) {
            EXPECT_EQ(e->kind, SB_PENDING_CONFLICT);
            EXPECT_EQ(e->host_existed, 1);
            saw_mod_conflict = true;
        } else if (host_del == e->real_path) {
            EXPECT_EQ(e->kind, SB_PENDING_CONFLICT);
            EXPECT_EQ(e->is_delete_conflict, 1);
            EXPECT_STREQ(e->whiteout_path, wh_del.c_str());
            saw_del_conflict = true;
        }
    }
    EXPECT_TRUE(saw_mod_conflict);
    EXPECT_TRUE(saw_del_conflict);

    PendingList_destroy(pl);
    Sandbox_destroy(sb);
    unlink(host_mod.c_str());
    unlink(host_del.c_str());
    rmdir(tmp_dir);
}

TEST_F(SandboxTest, AtomicMergeRefusesSymlinkDestinationAndPreservesContent) {
    char tmp_dir[] = "/tmp/sb_atomic_XXXXXX";
    ASSERT_NE(mkdtemp(tmp_dir), nullptr);

    const std::string src = std::string(tmp_dir) + "/src.txt";
    const std::string dst = std::string(tmp_dir) + "/dst.txt";
    const std::string victim = std::string(tmp_dir) + "/victim.txt";
    const std::string sym = std::string(tmp_dir) + "/sym.txt";

    writeFile(src, "sandbox_line\n");
    writeFile(dst, "host_line\n");
    writeFile(victim, "untouched_victim\n");
    ASSERT_EQ(symlink(victim.c_str(), sym.c_str()), 0);

    EXPECT_EQ(Sandbox_apply_conflict_merge(src.c_str(), dst.c_str(), SB_CONFLICT_END), 0);
    EXPECT_EQ(readFile(dst), "host_line\nsandbox_line\n");

    // Atomic commit must refuse overwriting a destination symlink
    EXPECT_NE(Sandbox_apply_conflict_merge(src.c_str(), sym.c_str(), SB_CONFLICT_REPLACE), 0);
    EXPECT_EQ(readFile(victim), "untouched_victim\n");

    unlink(src.c_str());
    unlink(dst.c_str());
    unlink(sym.c_str());
    unlink(victim.c_str());
    rmdir(tmp_dir);
}

TEST_F(SandboxTest, SavepointCountersAreIsolatedPerSandboxInstance) {
    Sandbox *other = Sandbox_create();
    ASSERT_NE(other, nullptr);

    char id1[64] = {0};
    char id2[64] = {0};
    ASSERT_EQ(Sandbox_savepoint_create(sandbox_, nullptr, id1, sizeof(id1)), 0);
    ASSERT_EQ(Sandbox_savepoint_create(other, nullptr, id2, sizeof(id2)), 0);
    EXPECT_STREQ(id1, "1");
    EXPECT_STREQ(id2, "1");

    Sandbox_destroy(other);
}

} // namespace
