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
#include "transaction.h"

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

TEST_F(SandboxTest, NormalizesAndValidatesAllowWritePaths) {
    EXPECT_EQ(Sandbox_allow_write(sandbox_, "/tmp"), SANDBOX_SUCCESS);
    EXPECT_EQ(Sandbox_allow_write(sandbox_, "/tmp/sub/../ok/"), SANDBOX_SUCCESS);
    EXPECT_EQ(Sandbox_allow_write(sandbox_, "relative/path"), SANDBOX_SUCCESS);
    EXPECT_EQ(Sandbox_allow_write(sandbox_, ""), SANDBOX_ERROR_INVALID_PATH);
    EXPECT_EQ(Sandbox_allow_write(sandbox_, nullptr), SANDBOX_ERROR_INVALID_PATH);
    ASSERT_EQ(sandbox_->allowed_write_count, 3);
    EXPECT_STREQ(sandbox_->allowed_writes[0], "/tmp");
    EXPECT_STREQ(sandbox_->allowed_writes[1], "/tmp/ok");
    const std::string resolved_rel = sandbox_->allowed_writes[2];
    EXPECT_FALSE(resolved_rel.empty());
    EXPECT_EQ(resolved_rel.front(), '/');
    EXPECT_NE(resolved_rel.find("/relative/path"), std::string::npos);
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

TEST_F(SandboxTest, ConflictMergeAppliesAllStrategiesViaCommitHelper) {
    char tmp_dir[] = "/tmp/sb_merge_XXXXXX";
    ASSERT_NE(mkdtemp(tmp_dir), nullptr);

    const std::string root = Sandbox_get_root(sandbox_);
    const std::string dst = std::string(tmp_dir) + "/real.txt";
    const std::string src = std::string(tmp_dir) + "/sb.txt";

    auto commitMerge = [&](SbConflictResolution res) -> int {
        struct ManifestHeader {
            uint32_t magic;
            uint32_t version;
            uid_t orig_uid;
            gid_t orig_gid;
            int64_t baseline_sec;
            int64_t baseline_nsec;
            int verify_toctou;
            int count;
        };
        const std::string work_dir = root + "/.work";
        mkdir(work_dir.c_str(), 0700);
        const std::string man_path = work_dir + "/test_merge_man";
        const std::string res_path = man_path + ".res";
        unlink(man_path.c_str());
        unlink(res_path.c_str());

        ManifestHeader hdr{};
        hdr.magic = 0x5342434DU;
        hdr.version = 1U;
        hdr.orig_uid = getuid();
        hdr.orig_gid = getgid();
        hdr.count = 1;

        PendingEntry entry{};
        entry.kind = SB_PENDING_CONFLICT;
        entry.conflict_resolution = res;
        snprintf(entry.real_path, sizeof(entry.real_path), "%s", dst.c_str());
        snprintf(entry.src_path, sizeof(entry.src_path), "%s", src.c_str());

        int mfd = open(man_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        EXPECT_GE(mfd, 0);
        if (mfd >= 0) {
            EXPECT_EQ(write(mfd, &hdr, sizeof(hdr)), static_cast<ssize_t>(sizeof(hdr)));
            EXPECT_EQ(write(mfd, &entry, sizeof(entry)), static_cast<ssize_t>(sizeof(entry)));
            close(mfd);
        }
        int rfd = open(res_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (rfd >= 0) {
            close(rfd);
        }

        (void)Sandbox_run_commit_helper(root.c_str(), man_path.c_str());

        int out = SB_COMMIT_ERR_IO;
        int rd = open(res_path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (rd >= 0) {
            int val = SB_COMMIT_ERR_IO;
            if (read(rd, &val, sizeof(val)) == static_cast<ssize_t>(sizeof(val))) {
                out = val;
            }
            close(rd);
        }
        unlink(man_path.c_str());
        unlink(res_path.c_str());
        return out;
    };

    // Prepend sandbox content to top
    writeFile(dst, "line 1\nline 2\n");
    writeFile(src, "TOP_HEADER\n");
    EXPECT_EQ(commitMerge(SB_CONFLICT_TOP), 1);
    EXPECT_EQ(readFile(dst), "TOP_HEADER\nline 1\nline 2\n");

    // Append sandbox content to end
    writeFile(dst, "line 1\nline 2\n");
    writeFile(src, "END_FOOTER\n");
    EXPECT_EQ(commitMerge(SB_CONFLICT_END), 1);
    EXPECT_EQ(readFile(dst), "line 1\nline 2\nEND_FOOTER\n");

    // Merge differing words
    writeFile(dst, "the quick brown fox\n");
    writeFile(src, "the fast brown wolf\n");
    EXPECT_EQ(commitMerge(SB_CONFLICT_WORDS), 1);
    EXPECT_EQ(readFile(dst), "the fast brown wolf\n");

    // Replace entire file
    writeFile(dst, "original content\n");
    writeFile(src, "completely replaced\n");
    EXPECT_EQ(commitMerge(SB_CONFLICT_REPLACE), 1);
    EXPECT_EQ(readFile(dst), "completely replaced\n");

    unlink(dst.c_str());
    unlink(src.c_str());
    rmdir(tmp_dir);
}

TEST(SandboxAuthTest, RejectsInvalidCredentialsAndChecksPasswordlessAccounts) {
    EXPECT_EQ(Sandbox_verify_password(nullptr, "password"), 0);
    EXPECT_EQ(Sandbox_verify_password("root", nullptr), 0);
    EXPECT_EQ(Sandbox_verify_password("nonexistent_user_99999", "password"), 0);
    EXPECT_EQ(Sandbox_verify_password("nonexistent_user_99999", ""), 0);
    EXPECT_EQ(Sandbox_user_has_no_password(nullptr), 0);
    EXPECT_EQ(Sandbox_user_has_no_password(""), 0);
    EXPECT_EQ(Sandbox_user_has_no_password("nonexistent_user_99999"), 0);

    const char *curr_user = std::getenv("USER");
    if (curr_user == nullptr) {
        curr_user = "root";
    }
    // Wrong non-empty password must always be rejected (even for passwordless accounts)
    EXPECT_EQ(Sandbox_verify_password(curr_user, "incorrect_passwd_12345"), 0);
    // Empty password succeeds if and only if the current user account has no password set
    EXPECT_EQ(Sandbox_verify_password(curr_user, ""), Sandbox_user_has_no_password(curr_user));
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

    const std::string root = Sandbox_get_root(sandbox_);
    const std::string src = std::string(tmp_dir) + "/src.txt";
    const std::string dst = std::string(tmp_dir) + "/dst.txt";
    const std::string victim = std::string(tmp_dir) + "/victim.txt";
    const std::string sym = std::string(tmp_dir) + "/sym.txt";

    writeFile(src, "sandbox_line\n");
    writeFile(dst, "host_line\n");
    writeFile(victim, "untouched_victim\n");
    ASSERT_EQ(symlink(victim.c_str(), sym.c_str()), 0);

    auto commitSingle = [&](const std::string &target, SbConflictResolution res) -> int {
        struct ManifestHeader {
            uint32_t magic;
            uint32_t version;
            uid_t orig_uid;
            gid_t orig_gid;
            int64_t baseline_sec;
            int64_t baseline_nsec;
            int verify_toctou;
            int count;
        };
        const std::string work_dir = root + "/.work";
        mkdir(work_dir.c_str(), 0700);
        const std::string man_path = work_dir + "/test_atomic_man";
        const std::string res_path = man_path + ".res";
        unlink(man_path.c_str());
        unlink(res_path.c_str());

        ManifestHeader hdr{};
        hdr.magic = 0x5342434DU;
        hdr.version = 1U;
        hdr.orig_uid = getuid();
        hdr.orig_gid = getgid();
        hdr.count = 1;

        PendingEntry entry{};
        entry.kind = SB_PENDING_CONFLICT;
        entry.conflict_resolution = res;
        snprintf(entry.real_path, sizeof(entry.real_path), "%s", target.c_str());
        snprintf(entry.src_path, sizeof(entry.src_path), "%s", src.c_str());

        int mfd = open(man_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (mfd >= 0) {
            EXPECT_EQ(write(mfd, &hdr, sizeof(hdr)), static_cast<ssize_t>(sizeof(hdr)));
            EXPECT_EQ(write(mfd, &entry, sizeof(entry)), static_cast<ssize_t>(sizeof(entry)));
            close(mfd);
        }
        int rfd = open(res_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (rfd >= 0) {
            close(rfd);
        }

        (void)Sandbox_run_commit_helper(root.c_str(), man_path.c_str());

        int out = SB_COMMIT_ERR_IO;
        int rd = open(res_path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (rd >= 0) {
            int val = SB_COMMIT_ERR_IO;
            if (read(rd, &val, sizeof(val)) == static_cast<ssize_t>(sizeof(val))) {
                out = val;
            }
            close(rd);
        }
        unlink(man_path.c_str());
        unlink(res_path.c_str());
        return out;
    };

    EXPECT_EQ(commitSingle(dst, SB_CONFLICT_END), 1);
    EXPECT_EQ(readFile(dst), "host_line\nsandbox_line\n");

    // Atomic commit must refuse overwriting a destination symlink
    EXPECT_EQ(commitSingle(sym, SB_CONFLICT_REPLACE), SB_COMMIT_ERR_IO);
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

TEST_F(SandboxTest, CommitHelperRejectsInvalidManifestPaths) {
    const std::string root = Sandbox_get_root(sandbox_);
    EXPECT_NE(Sandbox_run_commit_helper(nullptr, "/tmp/bad"), 0);
    EXPECT_NE(Sandbox_run_commit_helper(root.c_str(), "/tmp/outside_work"), 0);
    EXPECT_NE(Sandbox_run_commit_helper(root.c_str(), (root + "/.work/../escape").c_str()), 0);
    EXPECT_NE(Sandbox_run_commit_helper(root.c_str(), (root + "/.work/nonexistent").c_str()), 0);
}

TEST_F(SandboxTest, SelectiveRollbackRevertsOnlySelectedOverlayAndMirrorEntries) {
    char tmp_dir[] = "/tmp/sb_sel_rb_XXXXXX";
    ASSERT_NE(mkdtemp(tmp_dir), nullptr);

    /* Host baseline files */
    const std::string host_ovl_mod = std::string(tmp_dir) + "/ovl_mod.txt";
    const std::string host_ovl_del = std::string(tmp_dir) + "/ovl_del.txt";
    const std::string host_ovl_keep = std::string(tmp_dir) + "/ovl_keep.txt";
    const std::string host_mir_mod = std::string(tmp_dir) + "/mir_mod.txt";
    const std::string host_mir_keep = std::string(tmp_dir) + "/mir_keep.txt";
    writeFile(host_ovl_mod, "host_ovl_orig\n");
    writeFile(host_ovl_del, "host_ovl_del_orig\n");
    writeFile(host_ovl_keep, "host_ovl_keep_orig\n");
    writeFile(host_mir_mod, "host_mir_orig\n");
    writeFile(host_mir_keep, "host_mir_keep_orig\n");

    const std::string root = Sandbox_get_root(sandbox_);

    /* Stage OverlayFS upperdir changes: NEW, MODIFY, DELETE whiteout, and a kept MODIFY */
    const std::string upper_dir = root + "/upper" + tmp_dir;
    ASSERT_EQ(mkdir((root + "/upper").c_str(), 0755), 0);
    ASSERT_EQ(mkdir((root + "/upper/tmp").c_str(), 0755), 0);
    ASSERT_EQ(mkdir(upper_dir.c_str(), 0755), 0);

    const std::string host_ovl_new = std::string(tmp_dir) + "/ovl_new.txt";
    const std::string up_new = upper_dir + "/ovl_new.txt";
    const std::string up_mod = upper_dir + "/ovl_mod.txt";
    const std::string up_wh_del = upper_dir + "/.wh.ovl_del.txt";
    const std::string up_keep = upper_dir + "/ovl_keep.txt";
    writeFile(up_new, "brand_new\n");
    writeFile(up_mod, "edited_ovl\n");
    writeFile(up_wh_del, "");
    writeFile(up_keep, "keep_this_ovl_edit\n");

    /* Stage Mirror changes: NEW, MODIFY (with sidecar), and a kept MODIFY */
    const std::string mir_dir = root + tmp_dir;
    ASSERT_EQ(mkdir((root + "/tmp").c_str(), 0755), 0);
    ASSERT_EQ(mkdir(mir_dir.c_str(), 0755), 0);

    const std::string host_mir_new = std::string(tmp_dir) + "/mir_new.txt";
    const std::string mir_new = mir_dir + "/mir_new.txt";
    const std::string mir_mod = mir_dir + "/mir_mod.txt";
    const std::string mir_keep = mir_dir + "/mir_keep.txt";
    Sandbox_write_mirror_hash(sandbox_, host_mir_mod.c_str());
    Sandbox_write_mirror_hash(sandbox_, host_mir_keep.c_str());
    writeFile(mir_new, "mir_brand_new\n");
    writeFile(mir_mod, "mir_edited\n");
    writeFile(mir_keep, "keep_this_mir_edit\n");

    PendingList *pl = Sandbox_collect_pending(sandbox_);
    ASSERT_NE(pl, nullptr);
    ASSERT_GE(PendingList_count(pl), 7);

    /* Select ONLY ovl_new, ovl_mod, ovl_del, mir_new, mir_mod for rollback;
     * leave ovl_keep and mir_keep untouched! */
    int sel_idx[16];
    int n_sel = 0;
    for (int i = 0; i < PendingList_count(pl); ++i) {
        const PendingEntry *e = PendingList_get(pl, i);
        ASSERT_NE(e, nullptr);
        const std::string rp = e->real_path;
        if (rp == host_ovl_new || rp == host_ovl_mod || rp == host_ovl_del ||
            rp == host_mir_new || rp == host_mir_mod) {
            sel_idx[n_sel++] = i;
        }
    }
    ASSERT_EQ(n_sel, 5);

    EXPECT_EQ(Sandbox_rollback_selected(sandbox_, pl, sel_idx, n_sel), 5);
    PendingList_destroy(pl);

    /* Rolled-back OverlayFS entries must be gone from upperdir */
    EXPECT_FALSE(pathExists(up_new));
    EXPECT_FALSE(pathExists(up_mod));
    EXPECT_FALSE(pathExists(up_wh_del));
    /* Unselected OverlayFS entry must remain intact */
    EXPECT_TRUE(pathExists(up_keep));
    EXPECT_EQ(readFile(up_keep), "keep_this_ovl_edit\n");

    /* Rolled-back Mirror NEW must be removed; Mirror MODIFY restored to host original */
    EXPECT_FALSE(pathExists(mir_new));
    EXPECT_TRUE(pathExists(mir_mod));
    EXPECT_EQ(readFile(mir_mod), "host_mir_orig\n");
    /* Unselected Mirror entry must remain intact */
    EXPECT_EQ(readFile(mir_keep), "keep_this_mir_edit\n");

    /* Remaining pending list must contain ONLY the 2 unselected entries */
    PendingList *after = Sandbox_collect_pending(sandbox_);
    ASSERT_NE(after, nullptr);
    EXPECT_EQ(PendingList_count(after), 2);
    PendingList_destroy(after);

    unlink(host_ovl_mod.c_str());
    unlink(host_ovl_del.c_str());
    unlink(host_ovl_keep.c_str());
    unlink(host_mir_mod.c_str());
    unlink(host_mir_keep.c_str());
    rmdir(tmp_dir);
}

TEST_F(SandboxTest, PendingFilterByPathNameStatusAndSortOrders) {
    char tmp_dir[] = "/tmp/sb_filt_sort_XXXXXX";
    ASSERT_NE(mkdtemp(tmp_dir), nullptr);

    const std::string sub_a = std::string(tmp_dir) + "/alpha";
    const std::string sub_b = std::string(tmp_dir) + "/beta";
    ASSERT_EQ(mkdir(sub_a.c_str(), 0755), 0);
    ASSERT_EQ(mkdir(sub_b.c_str(), 0755), 0);

    /* Host baseline files for MODIFY and DELETE (backdate mtime before Sandbox_create
     * so fine-grained filesystems never misclassify them as concurrent host conflicts). */
    const std::string host_mod = sub_a + "/config.ini";
    const std::string host_del = sub_b + "/old.log";
    writeFile(host_mod, "1234567890\n"); /* 11 bytes */
    writeFile(host_del, "delete_me_1234567890\n"); /* 21 bytes */
    timespec past[2] = {{time(nullptr) - 10, 0}, {time(nullptr) - 10, 0}};
    utimensat(AT_FDCWD, host_mod.c_str(), past, 0);
    utimensat(AT_FDCWD, host_del.c_str(), past, 0);

    const std::string root = Sandbox_get_root(sandbox_);
    const std::string up_tmp = root + "/upper" + tmp_dir;
    const std::string up_a = up_tmp + "/alpha";
    const std::string up_b = up_tmp + "/beta";
    ASSERT_EQ(mkdir((root + "/upper").c_str(), 0755), 0);
    ASSERT_EQ(mkdir((root + "/upper/tmp").c_str(), 0755), 0);
    ASSERT_EQ(mkdir(up_tmp.c_str(), 0755), 0);
    ASSERT_EQ(mkdir(up_a.c_str(), 0755), 0);
    ASSERT_EQ(mkdir(up_b.c_str(), 0755), 0);

    /* Stage 4 entries with distinct paths, names, sizes, and kinds:
     * 1) alpha/zebra.txt    NEW     +5 bytes
     * 2) alpha/config.ini   MODIFY  +100 bytes (111 - 11)
     * 3) beta/app.log       NEW     +40 bytes
     * 4) beta/old.log       DELETE  -21 bytes
     */
    const std::string host_z = sub_a + "/zebra.txt";
    const std::string host_log = sub_b + "/app.log";
    writeFile(up_a + "/zebra.txt", "hello");
    writeFile(up_a + "/config.ini", std::string(111, 'x'));
    writeFile(up_b + "/app.log", std::string(40, 'a'));
    writeFile(up_b + "/.wh.old.log", "");

    PendingList *pl = Sandbox_collect_pending(sandbox_);
    ASSERT_NE(pl, nullptr);
    const int total = PendingList_count(pl);
    ASSERT_EQ(total, 4);

    int view[8] = {0};

    /* 1. Filter by path substring ("/beta") */
    PendingFilterSort opts{};
    opts.path_filter = "/beta";
    opts.sort_by = SB_SORT_NAME;
    opts.sort_desc = 0;
    int vn = PendingList_build_view(pl, &opts, view);
    ASSERT_EQ(vn, 2);
    EXPECT_STREQ(PendingList_get(pl, view[0])->real_path, host_log.c_str());
    EXPECT_STREQ(PendingList_get(pl, view[1])->real_path, host_del.c_str());

    /* 2. Filter by filename glob ("*.log") + sort by size descending */
    opts = {};
    opts.name_filter = "*.log";
    opts.sort_by = SB_SORT_SIZE;
    opts.sort_desc = 1;
    vn = PendingList_build_view(pl, &opts, view);
    ASSERT_EQ(vn, 2);
    EXPECT_STREQ(PendingList_get(pl, view[0])->real_path, host_log.c_str());
    EXPECT_GT(PendingList_get(pl, view[0])->size_delta, 0);
    EXPECT_STREQ(PendingList_get(pl, view[1])->real_path, host_del.c_str());
    EXPECT_LT(PendingList_get(pl, view[1])->size_delta, 0);

    /* 3. Filter by path glob + name substring + status mask */
    opts = {};
    opts.path_filter = "*/alpha/*";
    opts.name_filter = "config";
    opts.status_mask = (1 << SB_PENDING_MODIFY);
    vn = PendingList_build_view(pl, &opts, view);
    ASSERT_EQ(vn, 1);
    EXPECT_STREQ(PendingList_get(pl, view[0])->real_path, host_mod.c_str());

    /* 4. Sort all by size ascending: -21 (old.log), +5 (zebra.txt), +40 (app.log), +100 (config.ini) */
    opts = {};
    opts.sort_by = SB_SORT_SIZE;
    opts.sort_desc = 0;
    vn = PendingList_build_view(pl, &opts, view);
    ASSERT_EQ(vn, 4);
    EXPECT_STREQ(PendingList_get(pl, view[0])->real_path, host_del.c_str());
    EXPECT_STREQ(PendingList_get(pl, view[1])->real_path, host_z.c_str());
    EXPECT_STREQ(PendingList_get(pl, view[2])->real_path, host_log.c_str());
    EXPECT_STREQ(PendingList_get(pl, view[3])->real_path, host_mod.c_str());

    /* 5. Sort all by basename ascending: app.log, config.ini, old.log, zebra.txt */
    opts = {};
    opts.sort_by = SB_SORT_NAME;
    opts.sort_desc = 0;
    vn = PendingList_build_view(pl, &opts, view);
    ASSERT_EQ(vn, 4);
    EXPECT_STREQ(PendingList_get(pl, view[0])->real_path, host_log.c_str());
    EXPECT_STREQ(PendingList_get(pl, view[1])->real_path, host_mod.c_str());
    EXPECT_STREQ(PendingList_get(pl, view[2])->real_path, host_del.c_str());
    EXPECT_STREQ(PendingList_get(pl, view[3])->real_path, host_z.c_str());

    /* 6. Sort all by status priority: NEW (app.log, zebra.txt) -> MODIFY (config.ini) -> DELETE (old.log) */
    opts = {};
    opts.sort_by = SB_SORT_STATUS;
    opts.sort_desc = 0;
    vn = PendingList_build_view(pl, &opts, view);
    ASSERT_EQ(vn, 4);
    EXPECT_EQ(PendingList_get(pl, view[0])->kind, SB_PENDING_NEW);
    EXPECT_EQ(PendingList_get(pl, view[1])->kind, SB_PENDING_NEW);
    EXPECT_EQ(PendingList_get(pl, view[2])->kind, SB_PENDING_MODIFY);
    EXPECT_EQ(PendingList_get(pl, view[3])->kind, SB_PENDING_DELETE);

    /* 7. Pattern filter: glob, regex (/.../, re:...), and negation (!) */
    opts = {};
    opts.pattern_filter = "*.log";
    vn = PendingList_build_view(pl, &opts, view);
    ASSERT_EQ(vn, 2);

    opts = {};
    opts.pattern_filter = "!*.log";
    vn = PendingList_build_view(pl, &opts, view);
    ASSERT_EQ(vn, 2);

    opts = {};
    opts.pattern_filter = "/\\.(ini|txt)$/";
    opts.sort_by = SB_SORT_NAME;
    vn = PendingList_build_view(pl, &opts, view);
    ASSERT_EQ(vn, 2);
    EXPECT_STREQ(PendingList_get(pl, view[0])->real_path, host_mod.c_str());
    EXPECT_STREQ(PendingList_get(pl, view[1])->real_path, host_z.c_str());

    opts = {};
    opts.pattern_filter = "re:/alpha/zebra\\.txt$";
    vn = PendingList_build_view(pl, &opts, view);
    ASSERT_EQ(vn, 1);
    EXPECT_STREQ(PendingList_get(pl, view[0])->real_path, host_z.c_str());

    /* 8. Non-mutating guarantee: PendingList still has all 4 entries */
    EXPECT_EQ(PendingList_count(pl), 4);

    PendingList_destroy(pl);
    unlink(host_mod.c_str());
    unlink(host_del.c_str());
    rmdir(sub_a.c_str());
    rmdir(sub_b.c_str());
    rmdir(tmp_dir);
}

TEST_F(SandboxTest, CommitDeletesNonEmptyDirectoryAndRollsBackAtomicallyOnFailure) {
    char tmp_dir[] = "/tmp/sb_dir_del_XXXXXX";
    ASSERT_NE(mkdtemp(tmp_dir), nullptr);

    /* Create a non-empty host directory with nested subdirectory and file */
    const std::string victim_dir = std::string(tmp_dir) + "/victim_dir";
    const std::string nested_dir = victim_dir + "/sub";
    const std::string nested_file = nested_dir + "/data.txt";
    ASSERT_EQ(mkdir(victim_dir.c_str(), 0755), 0);
    ASSERT_EQ(mkdir(nested_dir.c_str(), 0755), 0);
    writeFile(nested_file, "important_nested_data\n");

    timespec past[2] = {{time(nullptr) - 10, 0}, {time(nullptr) - 10, 0}};
    utimensat(AT_FDCWD, nested_file.c_str(), past, 0);
    utimensat(AT_FDCWD, nested_dir.c_str(), past, 0);
    utimensat(AT_FDCWD, victim_dir.c_str(), past, 0);

    /* Stage an OverlayFS whiteout for victim_dir */
    const std::string root = Sandbox_get_root(sandbox_);
    const std::string up_tmp = root + "/upper" + tmp_dir;
    ASSERT_EQ(mkdir((root + "/upper").c_str(), 0755), 0);
    ASSERT_EQ(mkdir((root + "/upper/tmp").c_str(), 0755), 0);
    ASSERT_EQ(mkdir(up_tmp.c_str(), 0755), 0);
    const std::string wh_victim = up_tmp + "/.wh.victim_dir";
    writeFile(wh_victim, "");

    /* Also stage a symlink destination trap to verify atomic rollback restores victim_dir on error */
    const std::string trap_target = std::string(tmp_dir) + "/trap_target.txt";
    const std::string trap_link = std::string(tmp_dir) + "/trap_link.txt";
    writeFile(trap_target, "host_target\n");
    ASSERT_EQ(symlink(trap_target.c_str(), trap_link.c_str()), 0);
    utimensat(AT_FDCWD, trap_link.c_str(), past, AT_SYMLINK_NOFOLLOW);
    const std::string up_trap = up_tmp + "/trap_link.txt";
    writeFile(up_trap, "should_fail_symlink_dest\n");

    auto runCommitViaHelper = [&](PendingList *pl, const int *sel, int n_sel, const char *tag) -> int {
        struct ManifestHeader {
            uint32_t magic;
            uint32_t version;
            uid_t orig_uid;
            gid_t orig_gid;
            int64_t baseline_sec;
            int64_t baseline_nsec;
            int verify_toctou;
            int count;
        };
        const std::string work_dir = root + "/.work";
        mkdir(work_dir.c_str(), 0700);
        const std::string man_path = work_dir + "/test_commit_" + tag;
        const std::string res_path = man_path + ".res";
        unlink(man_path.c_str());
        unlink(res_path.c_str());

        ManifestHeader hdr{};
        hdr.magic = 0x5342434DU;
        hdr.version = 1U;
        hdr.orig_uid = getuid();
        hdr.orig_gid = getgid();
        hdr.baseline_sec = 0;
        hdr.baseline_nsec = 0;
        hdr.verify_toctou = 0;
        hdr.count = n_sel;

        int mfd = open(man_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        EXPECT_GE(mfd, 0);
        if (mfd >= 0) {
            EXPECT_EQ(write(mfd, &hdr, sizeof(hdr)), static_cast<ssize_t>(sizeof(hdr)));
            for (int i = 0; i < n_sel; ++i) {
                const PendingEntry *e = PendingList_get(pl, sel[i]);
                EXPECT_NE(e, nullptr);
                EXPECT_EQ(write(mfd, e, sizeof(PendingEntry)), static_cast<ssize_t>(sizeof(PendingEntry)));
            }
            close(mfd);
        }
        int rfd = open(res_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        EXPECT_GE(rfd, 0);
        if (rfd >= 0) {
            close(rfd);
        }

        (void)Sandbox_run_commit_helper(root.c_str(), man_path.c_str());

        int out = SB_COMMIT_ERR_IO;
        int rd = open(res_path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (rd >= 0) {
            int val = SB_COMMIT_ERR_IO;
            if (read(rd, &val, sizeof(val)) == static_cast<ssize_t>(sizeof(val))) {
                out = val;
            }
            close(rd);
        }
        unlink(man_path.c_str());
        unlink(res_path.c_str());
        return out;
    };

    /* 1) Batch containing victim_dir delete + failing symlink overwrite must roll back victim_dir intact */
    PendingList *pl_fail = Sandbox_collect_pending(sandbox_);
    ASSERT_NE(pl_fail, nullptr);
    ASSERT_EQ(PendingList_count(pl_fail), 2);
    int idx_del = -1;
    int idx_trap = -1;
    for (int i = 0; i < PendingList_count(pl_fail); ++i) {
        const PendingEntry *e = PendingList_get(pl_fail, i);
        if (std::string(e->real_path) == victim_dir) {
            idx_del = i;
        } else if (std::string(e->real_path) == trap_link) {
            idx_trap = i;
        }
    }
    ASSERT_GE(idx_del, 0);
    ASSERT_GE(idx_trap, 0);
    int fail_sel[2] = {idx_del, idx_trap};
    EXPECT_EQ(runCommitViaHelper(pl_fail, fail_sel, 2, "fail"), SB_COMMIT_ERR_IO);
    PendingList_destroy(pl_fail);

    /* victim_dir and its nested file must have been atomically restored */
    EXPECT_TRUE(pathExists(victim_dir));
    EXPECT_TRUE(pathExists(nested_file));
    EXPECT_EQ(readFile(nested_file), "important_nested_data\n");

    /* 2) Now commit ONLY the directory deletion -> must delete non-empty directory cleanly */
    unlink(up_trap.c_str());
    PendingList *pl_ok = Sandbox_collect_pending(sandbox_);
    ASSERT_NE(pl_ok, nullptr);
    ASSERT_EQ(PendingList_count(pl_ok), 1);
    EXPECT_EQ(PendingList_get(pl_ok, 0)->kind, SB_PENDING_DELETE);
    int ok_sel[1] = {0};
    EXPECT_EQ(runCommitViaHelper(pl_ok, ok_sel, 1, "ok"), 1);
    PendingList_destroy(pl_ok);

    EXPECT_FALSE(pathExists(victim_dir));
    EXPECT_FALSE(pathExists(wh_victim));

    unlink(trap_link.c_str());
    unlink(trap_target.c_str());
    rmdir(tmp_dir);
}

TEST_F(SandboxTest, ResolveSelfExeReturnsValidAbsoluteExecutablePath) {
    char exe[4096] = {0};
    ASSERT_TRUE(sb_resolve_self_exe(exe, sizeof(exe)));
    EXPECT_EQ(exe[0], '/');
    EXPECT_EQ(std::string(exe).find(" (deleted)"), std::string::npos);
    EXPECT_EQ(access(exe, X_OK), 0);

    EXPECT_FALSE(sb_resolve_self_exe(nullptr, sizeof(exe)));
    EXPECT_FALSE(sb_resolve_self_exe(exe, 1));
}

} // namespace
