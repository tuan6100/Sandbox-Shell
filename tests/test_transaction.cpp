#include <gtest/gtest.h>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>
#include <vector>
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

    bool pathExists(const std::string &path) {
        struct stat st{};
        return lstat(path.c_str(), &st) == 0;
    }

    struct TestManifestHeader {
        uint32_t magic;
        uint32_t version;
        uid_t orig_uid;
        gid_t orig_gid;
        int64_t baseline_sec;
        int64_t baseline_nsec;
        int verify_toctou;
        int count;
    };

    int runCommitHelperEntries(const std::string &root, const std::vector<PendingEntry> &entries,
                               const std::string &tag, int verify_toctou = 0) {
        const std::string work_dir = root + "/.work";
        mkdir(work_dir.c_str(), 0700);
        const std::string man_path = work_dir + "/test_man_" + tag;
        const std::string res_path = man_path + ".res";
        unlink(man_path.c_str());
        unlink(res_path.c_str());

        TestManifestHeader hdr{};
        hdr.magic = 0x5342434DU;
        hdr.version = 1U;
        hdr.orig_uid = getuid();
        hdr.orig_gid = getgid();
        hdr.verify_toctou = verify_toctou;
        hdr.count = static_cast<int>(entries.size());

        int mfd = open(man_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        EXPECT_GE(mfd, 0);
        if (mfd >= 0) {
            EXPECT_EQ(write(mfd, &hdr, sizeof(hdr)), static_cast<ssize_t>(sizeof(hdr)));
            for (const PendingEntry &e : entries) {
                EXPECT_EQ(write(mfd, &e, sizeof(PendingEntry)), static_cast<ssize_t>(sizeof(PendingEntry)));
            }
            close(mfd);
        }
        int rfd = open(res_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (rfd >= 0) {
            close(rfd);
        }

        Sandbox_run_commit_helper(root.c_str(), man_path.c_str());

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
    }

    class TransactionFixture : public testing::Test {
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

} // namespace

namespace Sandbox_get_isolation_level_test {

    class Sandbox_get_isolation_level : public TransactionFixture {};

    TEST_F(Sandbox_get_isolation_level, DefaultsToReadCommittedAndHandlesNull) {
        EXPECT_EQ(::Sandbox_get_isolation_level(nullptr), SB_ISOLATION_READ_COMMITTED);
        EXPECT_EQ(::Sandbox_get_isolation_level(sandbox_), SB_ISOLATION_READ_COMMITTED);
    }

} // namespace Sandbox_get_isolation_level_test

namespace Sandbox_set_isolation_level_test {

    class Sandbox_set_isolation_level : public TransactionFixture {};

    TEST_F(Sandbox_set_isolation_level, UpdatesEnumLevelAndHandlesNullSafely) {
        ::Sandbox_set_isolation_level(nullptr, SB_ISOLATION_SERIALIZABLE);

        ::Sandbox_set_isolation_level(sandbox_, SB_ISOLATION_REPEATABLE_READ);
        EXPECT_EQ(Sandbox_get_isolation_level(sandbox_), SB_ISOLATION_REPEATABLE_READ);

        ::Sandbox_set_isolation_level(sandbox_, SB_ISOLATION_SERIALIZABLE);
        EXPECT_EQ(Sandbox_get_isolation_level(sandbox_), SB_ISOLATION_SERIALIZABLE);

        ::Sandbox_set_isolation_level(sandbox_, SB_ISOLATION_READ_COMMITTED);
        EXPECT_EQ(Sandbox_get_isolation_level(sandbox_), SB_ISOLATION_READ_COMMITTED);
    }

} // namespace Sandbox_set_isolation_level_test

namespace Sandbox_create_snapshot_test {

    class Sandbox_create_snapshot : public TransactionFixture {};

    TEST_F(Sandbox_create_snapshot, CapturesTreePreservesSymlinksAndEnforcesLimitAndGuards) {
        EXPECT_EQ(::Sandbox_create_snapshot(nullptr, "/tmp", 0), SANDBOX_ERROR_INVALID_PATH);
        EXPECT_EQ(::Sandbox_create_snapshot(sandbox_, nullptr, 0), SANDBOX_ERROR_INVALID_PATH);
        EXPECT_EQ(::Sandbox_create_snapshot(sandbox_, "", 0), SANDBOX_ERROR_INVALID_PATH);
        EXPECT_EQ(::Sandbox_create_snapshot(sandbox_, "/", 0), SANDBOX_ERROR_INVALID_PATH);
        EXPECT_EQ(::Sandbox_create_snapshot(sandbox_, Sandbox_get_root(sandbox_), 0), SANDBOX_ERROR_INVALID_PATH);

        char tmp_dir[] = "/tmp/sb_snap_create_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);
        const std::string sub = std::string(tmp_dir) + "/sub";
        ASSERT_EQ(mkdir(sub.c_str(), 0755), 0);
        writeFile(std::string(tmp_dir) + "/a.txt", "hello_snapshot\n");
        writeFile(sub + "/b.txt", "nested_content\n");
        ASSERT_EQ(symlink("a.txt", (std::string(tmp_dir) + "/link_a").c_str()), 0);

        // Non-directory path must be rejected
        EXPECT_EQ(::Sandbox_create_snapshot(sandbox_, (std::string(tmp_dir) + "/a.txt").c_str(), 0),
                  SANDBOX_ERROR_INVALID_PATH);

        // Byte limit enforcement (when filesystem does not reflink; on reflink FS 0 physical bytes are copied)
        Sandbox *limited_sb = Sandbox_create();
        ASSERT_NE(limited_sb, nullptr);
        SandboxError lim_rc = ::Sandbox_create_snapshot(limited_sb, tmp_dir, 4);
        EXPECT_TRUE(lim_rc == SANDBOX_ERROR_SNAPSHOT_LIMIT ||
                    (lim_rc == SANDBOX_SUCCESS && limited_sb->tx_isolation != nullptr &&
                     limited_sb->tx_isolation->snapshot_used_reflink == 1));
        Sandbox_destroy(limited_sb);

        // Normal full snapshot capture
        ASSERT_EQ(::Sandbox_create_snapshot(sandbox_, tmp_dir, 0), SANDBOX_SUCCESS);
        EXPECT_EQ(Sandbox_get_isolation_level(sandbox_), SB_ISOLATION_REPEATABLE_READ);
        ASSERT_NE(sandbox_->tx_isolation, nullptr);
        EXPECT_EQ(sandbox_->tx_isolation->snapshot_root_count, 1);
        EXPECT_GT(sandbox_->tx_isolation->snapshot_epoch_sec, 0);

        // Idempotent when called again on same dir or subdir
        EXPECT_EQ(::Sandbox_create_snapshot(sandbox_, tmp_dir, 0), SANDBOX_SUCCESS);
        EXPECT_EQ(::Sandbox_create_snapshot(sandbox_, sub.c_str(), 0), SANDBOX_SUCCESS);
        EXPECT_EQ(sandbox_->tx_isolation->snapshot_root_count, 1);

        const std::string snap_root = std::string(Sandbox_get_root(sandbox_)) + "/lower_snap" + tmp_dir;
        EXPECT_EQ(readFile(snap_root + "/a.txt"), "hello_snapshot\n");
        EXPECT_EQ(readFile(snap_root + "/sub/b.txt"), "nested_content\n");

        char lbuf[64] = {};
        ssize_t rl = readlink((snap_root + "/link_a").c_str(), lbuf, sizeof(lbuf) - 1);
        ASSERT_GT(rl, 0);
        lbuf[rl] = '\0';
        EXPECT_STREQ(lbuf, "a.txt");

        sb_rm_rf_safe(tmp_dir);
    }

} // namespace Sandbox_create_snapshot_test

namespace Sandbox_path_in_snapshot_test {

    class Sandbox_path_in_snapshot : public TransactionFixture {};

    TEST_F(Sandbox_path_in_snapshot, MatchesDirectoryBoundariesAndFormatsBasePath) {
        char base[4096] = {};
        EXPECT_FALSE(::Sandbox_path_in_snapshot(nullptr, "/tmp/x", base, sizeof(base)));
        EXPECT_FALSE(::Sandbox_path_in_snapshot(sandbox_, nullptr, base, sizeof(base)));
        EXPECT_FALSE(::Sandbox_path_in_snapshot(sandbox_, "/tmp/x", base, sizeof(base)));

        char tmp_dir[] = "/tmp/sb_snap_match_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);
        ASSERT_EQ(Sandbox_create_snapshot(sandbox_, tmp_dir, 0), SANDBOX_SUCCESS);

        const std::string inside = std::string(tmp_dir) + "/dir/file.txt";
        const std::string sibling = std::string(tmp_dir) + "2/file.txt";

        EXPECT_TRUE(::Sandbox_path_in_snapshot(sandbox_, tmp_dir, base, sizeof(base)));
        EXPECT_STREQ(base, (std::string(Sandbox_get_root(sandbox_)) + "/lower_snap" + tmp_dir).c_str());

        EXPECT_TRUE(::Sandbox_path_in_snapshot(sandbox_, inside.c_str(), base, sizeof(base)));
        EXPECT_STREQ(base, (std::string(Sandbox_get_root(sandbox_)) + "/lower_snap" + inside).c_str());

        // Sibling prefix sharing name characters must NOT match
        EXPECT_FALSE(::Sandbox_path_in_snapshot(sandbox_, sibling.c_str(), base, sizeof(base)));

        sb_rm_rf_safe(tmp_dir);
    }

} // namespace Sandbox_path_in_snapshot_test

namespace Sandbox_refresh_snapshots_test {

    class Sandbox_refresh_snapshots : public TransactionFixture {};

    TEST_F(Sandbox_refresh_snapshots, RefreshesSnapshotAtomicallyAndPreservesPreviousOnLimitFailure) {
        EXPECT_EQ(::Sandbox_refresh_snapshots(nullptr, 0), -1);
        EXPECT_EQ(::Sandbox_refresh_snapshots(sandbox_, 0), 0); // no snapshot roots registered yet

        char tmp_dir[] = "/tmp/sb_snap_ref_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);
        const std::string f = std::string(tmp_dir) + "/data.txt";
        writeFile(f, "version_1\n");

        ASSERT_EQ(Sandbox_create_snapshot(sandbox_, tmp_dir, 0), SANDBOX_SUCCESS);
        const std::string snap_f = std::string(Sandbox_get_root(sandbox_)) + "/lower_snap" + f;
        ASSERT_EQ(readFile(snap_f), "version_1\n");

        // Mutate host file and add a new file
        writeFile(f, "version_2_updated_content\n");
        writeFile(std::string(tmp_dir) + "/added.txt", "new_host_file\n");

        // Snapshot still holds version_1 before refresh
        EXPECT_EQ(readFile(snap_f), "version_1\n");

        // If refresh fails due to byte limit (non-reflink FS), old snapshot stays intact
        ASSERT_NE(sandbox_->tx_isolation, nullptr);
        if (!sandbox_->tx_isolation->snapshot_used_reflink) {
            EXPECT_EQ(::Sandbox_refresh_snapshots(sandbox_, 4), -1);
            EXPECT_EQ(readFile(snap_f), "version_1\n");
        }

        // Full refresh atomically brings in version_2 and added.txt
        ASSERT_EQ(::Sandbox_refresh_snapshots(sandbox_, 0), 0);
        EXPECT_EQ(readFile(snap_f), "version_2_updated_content\n");
        EXPECT_EQ(readFile(std::string(Sandbox_get_root(sandbox_)) + "/lower_snap" + tmp_dir + "/added.txt"),
                  "new_host_file\n");

        sb_rm_rf_safe(tmp_dir);
    }

} // namespace Sandbox_refresh_snapshots_test

namespace Sandbox_clear_snapshots_test {

    class Sandbox_clear_snapshots : public TransactionFixture {};

    TEST_F(Sandbox_clear_snapshots, RemovesLowerSnapAndRevertsToReadCommitted) {
        ::Sandbox_clear_snapshots(nullptr);

        char tmp_dir[] = "/tmp/sb_snap_clr_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);
        writeFile(std::string(tmp_dir) + "/f.txt", "hello\n");

        ASSERT_EQ(Sandbox_create_snapshot(sandbox_, tmp_dir, 0), SANDBOX_SUCCESS);
        ASSERT_EQ(Sandbox_get_isolation_level(sandbox_), SB_ISOLATION_REPEATABLE_READ);
        ASSERT_NE(sandbox_->tx_isolation, nullptr);
        const std::string lower_snap = std::string(Sandbox_get_root(sandbox_)) + "/lower_snap";
        ASSERT_TRUE(pathExists(lower_snap));

        ::Sandbox_clear_snapshots(sandbox_);
        EXPECT_EQ(Sandbox_get_isolation_level(sandbox_), SB_ISOLATION_READ_COMMITTED);
        EXPECT_EQ(sandbox_->tx_isolation, nullptr);
        EXPECT_FALSE(pathExists(lower_snap));

        sb_rm_rf_safe(tmp_dir);
    }

} // namespace Sandbox_clear_snapshots_test

namespace Sandbox_acquire_session_lock_test {

    class Sandbox_acquire_session_lock : public TransactionFixture {};

    TEST_F(Sandbox_acquire_session_lock, EnforcesSharedAndExclusiveSessionConcurrencyAcrossProcesses) {
        EXPECT_EQ(::Sandbox_acquire_session_lock(nullptr, false, nullptr), -1);

        // Compute expected session lock path next to sandbox_root
        std::string root = Sandbox_get_root(sandbox_);
        size_t sl = root.find_last_of('/');
        std::string lock_parent = (sl != std::string::npos && sl > 0) ? root.substr(0, sl) : "/tmp";
        std::string session_lock_path =
            lock_parent + "/sandboxshell_session_" + std::to_string(getuid()) + ".lock";

        // 1. Shared + Shared must succeed concurrently; releasing one must keep lock file while other runs
        int sh_fd = ::Sandbox_acquire_session_lock(sandbox_, false, nullptr);
        ASSERT_GE(sh_fd, 0);
        EXPECT_EQ(access(session_lock_path.c_str(), F_OK), 0);

        pid_t p_sh = fork();
        ASSERT_GE(p_sh, 0);
        if (p_sh == 0) {
            int fd2 = ::Sandbox_acquire_session_lock(sandbox_, false, nullptr);
            if (fd2 < 0) {
                _exit(2);
            }
            Sandbox_release_session_lock(fd2);
            _exit(0);
        }
        int st = 0;
        ASSERT_EQ(waitpid(p_sh, &st, 0), p_sh);
        ASSERT_TRUE(WIFEXITED(st));
        EXPECT_EQ(WEXITSTATUS(st), 0);
        EXPECT_EQ(access(session_lock_path.c_str(), F_OK), 0)
            << "Lock file must remain while another shared session is still active";

        // 2. Shared active -> Exclusive must be rejected with EBUSY
        pid_t p_ex_blocked = fork();
        ASSERT_GE(p_ex_blocked, 0);
        if (p_ex_blocked == 0) {
            int fd2 = ::Sandbox_acquire_session_lock(sandbox_, true, nullptr);
            if (fd2 >= 0) {
                Sandbox_release_session_lock(fd2);
                _exit(2);
            }
            _exit(errno == EBUSY ? 0 : 3);
        }
        ASSERT_EQ(waitpid(p_ex_blocked, &st, 0), p_ex_blocked);
        ASSERT_TRUE(WIFEXITED(st));
        EXPECT_EQ(WEXITSTATUS(st), 0);

        Sandbox_release_session_lock(sh_fd);
        EXPECT_NE(access(session_lock_path.c_str(), F_OK), 0)
            << "Lock file should be removed automatically when last shared session exits";

        // 3. Exclusive active -> Shared must be rejected with EBUSY + holder PID
        int ex_fd = ::Sandbox_acquire_session_lock(sandbox_, true, nullptr);
        ASSERT_GE(ex_fd, 0);
        EXPECT_EQ(access(session_lock_path.c_str(), F_OK), 0);
        pid_t expected_holder = getpid();

        pid_t p_sh_blocked = fork();
        ASSERT_GE(p_sh_blocked, 0);
        if (p_sh_blocked == 0) {
            pid_t holder = 0;
            int fd2 = ::Sandbox_acquire_session_lock(sandbox_, false, &holder);
            if (fd2 >= 0) {
                Sandbox_release_session_lock(fd2);
                _exit(2);
            }
            if (errno != EBUSY) {
                _exit(3);
            }
            if (holder != expected_holder) {
                _exit(4);
            }
            _exit(0);
        }
        ASSERT_EQ(waitpid(p_sh_blocked, &st, 0), p_sh_blocked);
        ASSERT_TRUE(WIFEXITED(st));
        EXPECT_EQ(WEXITSTATUS(st), 0);

        Sandbox_release_session_lock(ex_fd);
        EXPECT_NE(access(session_lock_path.c_str(), F_OK), 0)
            << "Lock file should be removed automatically when exclusive session exits";
    }

} // namespace Sandbox_acquire_session_lock_test

namespace Sandbox_release_session_lock_test {

    TEST(Sandbox_release_session_lock, IgnoresNegativeDescriptorSafely) {
        Sandbox_release_session_lock(-1);
        Sandbox_release_session_lock(-99);
        SUCCEED();
    }

} // namespace Sandbox_release_session_lock_test

namespace Sandbox_collect_pending_test {

    class Sandbox_collect_pending : public TransactionFixture {};

    TEST_F(Sandbox_collect_pending, ReturnsNullForNullSandboxAndEmptyForCleanSandbox) {
        EXPECT_EQ(::Sandbox_collect_pending(nullptr), nullptr);

        PendingList *pl = ::Sandbox_collect_pending(sandbox_);
        ASSERT_NE(pl, nullptr);
        EXPECT_EQ(PendingList_count(pl), 0);
        PendingList_destroy(pl);
    }

    TEST_F(Sandbox_collect_pending, DetectsOverlayNewModifyDeleteConflictsAndSkipsShadowPaths) {
        char tmp_dir[] = "/tmp/sb_tx_col_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);

        const std::string host_mod = std::string(tmp_dir) + "/mod.txt";
        const std::string host_del = std::string(tmp_dir) + "/del.txt";
        writeFile(host_mod, "initial\n");
        writeFile(host_del, "to-be-deleted\n");

        Sandbox *sb = Sandbox_create();
        ASSERT_NE(sb, nullptr);
        const std::string root = Sandbox_get_root(sb);

        // Stage protected shadow stub under upper/etc/shadow (must be excluded)
        ASSERT_EQ(sb_mkdir_p_local((root + "/upper/etc").c_str()), 0);
        writeFile(root + "/upper/etc/shadow", "root:*:19000::::::\n");

        // Stage concurrent host edits past baseline
        const std::string upper_dir = root + "/upper" + tmp_dir;
        ASSERT_EQ(sb_mkdir_p_local(upper_dir.c_str()), 0);
        writeFile(host_mod, "host_concurrent_edit\n");
        writeFile(host_del, "host_updated_before_delete\n");
        timespec host_ts[2] = {{static_cast<time_t>(sb->baseline_sec + 2), 0},
                               {static_cast<time_t>(sb->baseline_sec + 2), 0}};
        ASSERT_EQ(utimensat(AT_FDCWD, host_mod.c_str(), host_ts, 0), 0);
        ASSERT_EQ(utimensat(AT_FDCWD, host_del.c_str(), host_ts, 0), 0);

        const std::string upper_mod = upper_dir + "/mod.txt";
        writeFile(upper_mod, "sandbox_edit_later\n");
        timespec upper_ts[2] = {{static_cast<time_t>(sb->baseline_sec + 5), 0},
                                {static_cast<time_t>(sb->baseline_sec + 5), 0}};
        ASSERT_EQ(utimensat(AT_FDCWD, upper_mod.c_str(), upper_ts, 0), 0);

        const std::string wh_del = upper_dir + "/.wh.del.txt";
        writeFile(wh_del, "");
        const std::string host_new = std::string(tmp_dir) + "/brand_new.txt";
        writeFile(upper_dir + "/brand_new.txt", "hello\n");

        PendingList *pl = ::Sandbox_collect_pending(sb);
        ASSERT_NE(pl, nullptr);
        bool saw_new = false, saw_mod_conflict = false, saw_del_conflict = false, saw_shadow = false;
        for (int i = 0; i < PendingList_count(pl); ++i) {
            const PendingEntry *e = PendingList_get(pl, i);
            ASSERT_NE(e, nullptr);
            if (host_new == e->real_path) {
                EXPECT_EQ(e->kind, SB_PENDING_NEW);
                saw_new = true;
            } else if (host_mod == e->real_path) {
                EXPECT_EQ(e->kind, SB_PENDING_CONFLICT);
                EXPECT_EQ(e->host_existed, 1);
                saw_mod_conflict = true;
            } else if (host_del == e->real_path) {
                EXPECT_EQ(e->kind, SB_PENDING_CONFLICT);
                EXPECT_EQ(e->is_delete_conflict, 1);
                EXPECT_STREQ(e->whiteout_path, wh_del.c_str());
                saw_del_conflict = true;
            } else if (std::string("/etc/shadow") == e->real_path) {
                saw_shadow = true;
            }
        }
        EXPECT_TRUE(saw_new);
        EXPECT_TRUE(saw_mod_conflict);
        EXPECT_TRUE(saw_del_conflict);
        EXPECT_FALSE(saw_shadow);

        PendingList_destroy(pl);
        Sandbox_destroy(sb);
        unlink(host_mod.c_str());
        unlink(host_del.c_str());
        rmdir(tmp_dir);
    }

    TEST_F(Sandbox_collect_pending, DetectsMirrorNewFiles) {
        const std::string root = Sandbox_get_root(sandbox_);
        ASSERT_EQ(sb_mkdir_p_local((root + "/tmp/tx_mirror_mock").c_str()), 0);
        writeFile(root + "/tmp/tx_mirror_mock/newfile.txt", "mirror_content\n");

        PendingList *pl = ::Sandbox_collect_pending(sandbox_);
        ASSERT_NE(pl, nullptr);
        bool found = false;
        for (int i = 0; i < PendingList_count(pl); ++i) {
            const PendingEntry *e = PendingList_get(pl, i);
            if (e != nullptr && std::string(e->real_path) == "/tmp/tx_mirror_mock/newfile.txt") {
                EXPECT_EQ(e->kind, SB_PENDING_NEW);
                found = true;
            }
        }
        EXPECT_TRUE(found);
        PendingList_destroy(pl);
    }

    TEST_F(Sandbox_collect_pending, DetectsSnapshotBaseConflictsIgnoringMtimeAndModifyDeleteAndAddAdd) {
        char tmp_dir[] = "/tmp/sb_tx_snap_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);

        const std::string f_mtime = std::string(tmp_dir) + "/same_mtime.txt";
        const std::string f_clean = std::string(tmp_dir) + "/clean_mod.txt";
        const std::string f_moddel = std::string(tmp_dir) + "/mod_del.txt";
        const std::string f_addadd = std::string(tmp_dir) + "/add_add.txt";
        const std::string f_delmod = std::string(tmp_dir) + "/del_mod.txt";

        writeFile(f_mtime, "base_v0\n");
        writeFile(f_clean, "clean_v0\n");
        writeFile(f_moddel, "moddel_v0\n");
        writeFile(f_delmod, "delmod_v0\n");

        timespec past[2] = {{time(nullptr) - 60, 0}, {time(nullptr) - 60, 0}};
        utimensat(AT_FDCWD, f_mtime.c_str(), past, 0);
        utimensat(AT_FDCWD, f_clean.c_str(), past, 0);
        utimensat(AT_FDCWD, f_moddel.c_str(), past, 0);
        utimensat(AT_FDCWD, f_delmod.c_str(), past, 0);

        ASSERT_EQ(Sandbox_create_snapshot(sandbox_, tmp_dir, 0), SANDBOX_SUCCESS);
        const std::string root = Sandbox_get_root(sandbox_);

        // Clean snapshot must report 0 pending entries (lower_snap must never appear as mirror files)
        PendingList *clean_pl = ::Sandbox_collect_pending(sandbox_);
        ASSERT_NE(clean_pl, nullptr);
        EXPECT_EQ(PendingList_count(clean_pl), 0);
        PendingList_destroy(clean_pl);

        // Stage edits in upper/
        const std::string up_dir = root + "/upper" + tmp_dir;
        ASSERT_EQ(sb_mkdir_p_local(up_dir.c_str()), 0);
        writeFile(up_dir + "/same_mtime.txt", "sandbox_edit\n");
        writeFile(up_dir + "/clean_mod.txt", "sandbox_clean_edit\n");
        writeFile(up_dir + "/mod_del.txt", "sandbox_edited_deleted_host\n");
        writeFile(up_dir + "/add_add.txt", "sandbox_created\n");
        writeFile(up_dir + "/.wh.del_mod.txt", "");

        // Mutate host AFTER T0:
        // 1. Overwrite f_mtime but backdate its mtime to the original past timestamp!
        writeFile(f_mtime, "host_changed_same_mtime\n");
        utimensat(AT_FDCWD, f_mtime.c_str(), past, 0);
        // 2. Touch f_clean without changing content (must still be MODIFY, not false-positive CONFLICT!)
        timespec future[2] = {{time(nullptr) + 10, 0}, {time(nullptr) + 10, 0}};
        utimensat(AT_FDCWD, f_clean.c_str(), future, 0);
        // 3. Delete f_moddel on host (Modify/Delete conflict)
        unlink(f_moddel.c_str());
        // 4. Create f_addadd with different content on host (Add/Add conflict)
        writeFile(f_addadd, "host_created\n");
        // 5. Modify f_delmod on host with preserved past mtime (Delete/Modify conflict)
        writeFile(f_delmod, "host_edited_before_delete\n");
        utimensat(AT_FDCWD, f_delmod.c_str(), past, 0);

        PendingList *pl = ::Sandbox_collect_pending(sandbox_);
        ASSERT_NE(pl, nullptr);

        int saw_mtime = 0, saw_clean = 0, saw_moddel = 0, saw_addadd = 0, saw_delmod = 0;
        for (int i = 0; i < PendingList_count(pl); ++i) {
            const PendingEntry *e = PendingList_get(pl, i);
            ASSERT_NE(e, nullptr);
            EXPECT_EQ(e->has_base, 1);
            EXPECT_NE(e->base_path[0], '\0');
            if (f_mtime == e->real_path) {
                EXPECT_EQ(e->kind, SB_PENDING_CONFLICT);
                saw_mtime = 1;
            } else if (f_clean == e->real_path) {
                EXPECT_EQ(e->kind, SB_PENDING_MODIFY);
                saw_clean = 1;
            } else if (f_moddel == e->real_path) {
                EXPECT_EQ(e->kind, SB_PENDING_CONFLICT);
                saw_moddel = 1;
            } else if (f_addadd == e->real_path) {
                EXPECT_EQ(e->kind, SB_PENDING_CONFLICT);
                saw_addadd = 1;
            } else if (f_delmod == e->real_path) {
                EXPECT_EQ(e->kind, SB_PENDING_CONFLICT);
                EXPECT_EQ(e->is_delete_conflict, 1);
                saw_delmod = 1;
            }
        }
        EXPECT_EQ(saw_mtime, 1);
        EXPECT_EQ(saw_clean, 1);
        EXPECT_EQ(saw_moddel, 1);
        EXPECT_EQ(saw_addadd, 1);
        EXPECT_EQ(saw_delmod, 1);

        PendingList_destroy(pl);
        sb_rm_rf_safe(tmp_dir);
    }

} // namespace Sandbox_collect_pending_test

namespace PendingList_count_test {

    class PendingList_count : public TransactionFixture {};

    TEST_F(PendingList_count, ReturnsZeroForNullAndMatchesCollectedEntries) {
        EXPECT_EQ(::PendingList_count(nullptr), 0);

        const std::string root = Sandbox_get_root(sandbox_);
        ASSERT_EQ(sb_mkdir_p_local((root + "/upper/tmp/pl_cnt").c_str()), 0);
        writeFile(root + "/upper/tmp/pl_cnt/a.txt", "a");
        writeFile(root + "/upper/tmp/pl_cnt/b.txt", "b");

        PendingList *pl = Sandbox_collect_pending(sandbox_);
        ASSERT_NE(pl, nullptr);
        EXPECT_EQ(::PendingList_count(pl), 2);
        PendingList_destroy(pl);
    }

} // namespace PendingList_count_test

namespace PendingList_get_test {

    class PendingList_get : public TransactionFixture {};

    TEST_F(PendingList_get, ReturnsEntryInBoundsAndNullOutOfBounds) {
        EXPECT_EQ(::PendingList_get(nullptr, 0), nullptr);

        const std::string root = Sandbox_get_root(sandbox_);
        ASSERT_EQ(sb_mkdir_p_local((root + "/upper/tmp/pl_get").c_str()), 0);
        writeFile(root + "/upper/tmp/pl_get/only.txt", "x");

        PendingList *pl = Sandbox_collect_pending(sandbox_);
        ASSERT_NE(pl, nullptr);
        ASSERT_EQ(PendingList_count(pl), 1);
        EXPECT_NE(::PendingList_get(pl, 0), nullptr);
        EXPECT_EQ(::PendingList_get(pl, -1), nullptr);
        EXPECT_EQ(::PendingList_get(pl, 1), nullptr);
        PendingList_destroy(pl);
    }

} // namespace PendingList_get_test

namespace PendingList_set_resolution_test {

    class PendingList_set_resolution : public TransactionFixture {};

    TEST_F(PendingList_set_resolution, UpdatesTargetEntryAndIgnoresInvalidIndices) {
        ::PendingList_set_resolution(nullptr, 0, SB_CONFLICT_TOP);

        const std::string root = Sandbox_get_root(sandbox_);
        ASSERT_EQ(sb_mkdir_p_local((root + "/upper/tmp/pl_res").c_str()), 0);
        writeFile(root + "/upper/tmp/pl_res/a.txt", "a");
        writeFile(root + "/upper/tmp/pl_res/b.txt", "b");

        PendingList *pl = Sandbox_collect_pending(sandbox_);
        ASSERT_NE(pl, nullptr);
        ASSERT_EQ(PendingList_count(pl), 2);

        ::PendingList_set_resolution(pl, 0, SB_CONFLICT_END);
        ::PendingList_set_resolution(pl, -1, SB_CONFLICT_TOP);
        ::PendingList_set_resolution(pl, 99, SB_CONFLICT_TOP);

        EXPECT_EQ(PendingList_get(pl, 0)->conflict_resolution, SB_CONFLICT_END);
        EXPECT_EQ(PendingList_get(pl, 1)->conflict_resolution, SB_CONFLICT_REPLACE);
        PendingList_destroy(pl);
    }

} // namespace PendingList_set_resolution_test

namespace PendingList_set_all_resolution_test {

    class PendingList_set_all_resolution : public TransactionFixture {};

    TEST_F(PendingList_set_all_resolution, AppliesStrategyToEveryEntryAndHandlesNull) {
        ::PendingList_set_all_resolution(nullptr, SB_CONFLICT_MARKERS);

        const std::string root = Sandbox_get_root(sandbox_);
        ASSERT_EQ(sb_mkdir_p_local((root + "/upper/tmp/pl_allres").c_str()), 0);
        writeFile(root + "/upper/tmp/pl_allres/a.txt", "a");
        writeFile(root + "/upper/tmp/pl_allres/b.txt", "b");

        PendingList *pl = Sandbox_collect_pending(sandbox_);
        ASSERT_NE(pl, nullptr);
        ASSERT_EQ(PendingList_count(pl), 2);

        ::PendingList_set_all_resolution(pl, SB_CONFLICT_WORDS);
        EXPECT_EQ(PendingList_get(pl, 0)->conflict_resolution, SB_CONFLICT_WORDS);
        EXPECT_EQ(PendingList_get(pl, 1)->conflict_resolution, SB_CONFLICT_WORDS);
        PendingList_destroy(pl);
    }

} // namespace PendingList_set_all_resolution_test

namespace PendingList_build_view_test {

class PendingList_build_view : public TransactionFixture {};

    TEST_F(PendingList_build_view, FiltersByPathNamePatternStatusAndSortsAllKeys) {
        char tmp_dir[] = "/tmp/sb_filt_sort_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);

        const std::string sub_a = std::string(tmp_dir) + "/alpha";
        const std::string sub_b = std::string(tmp_dir) + "/beta";
        ASSERT_EQ(mkdir(sub_a.c_str(), 0755), 0);
        ASSERT_EQ(mkdir(sub_b.c_str(), 0755), 0);

        const std::string host_mod = sub_a + "/config.ini";
        const std::string host_del = sub_b + "/old.log";
        writeFile(host_mod, "0123456789\n");
        writeFile(host_del, "delete_me_1234567890\n");
        timespec past[2] = {{time(nullptr) - 10, 0}, {time(nullptr) - 10, 0}};
        utimensat(AT_FDCWD, host_mod.c_str(), past, 0);
        utimensat(AT_FDCWD, host_del.c_str(), past, 0);

        const std::string root = Sandbox_get_root(sandbox_);
        const std::string up_a = root + "/upper" + sub_a;
        const std::string up_b = root + "/upper" + sub_b;
        ASSERT_EQ(sb_mkdir_p_local(up_a.c_str()), 0);
        ASSERT_EQ(sb_mkdir_p_local(up_b.c_str()), 0);

        const std::string host_z = sub_a + "/zebra.txt";
        const std::string host_log = sub_b + "/app.log";
        writeFile(up_a + "/zebra.txt", "hello");
        writeFile(up_a + "/config.ini", std::string(111, 'x'));
        writeFile(up_b + "/app.log", std::string(40, 'a'));
        writeFile(up_b + "/.wh.old.log", "");

        PendingList *pl = Sandbox_collect_pending(sandbox_);
        ASSERT_NE(pl, nullptr);
        ASSERT_EQ(PendingList_count(pl), 4);

        int view[8] = {};
        EXPECT_EQ(::PendingList_build_view(nullptr, nullptr, view), 0);
        EXPECT_EQ(::PendingList_build_view(pl, nullptr, nullptr), 0);
        EXPECT_EQ(::PendingList_build_view(pl, nullptr, view), 4);

        PendingFilterSort opts{};
        opts.path_filter = "*/alpha/*";
        opts.name_filter = "config";
        opts.status_mask = 1 << SB_PENDING_MODIFY;
        ASSERT_EQ(::PendingList_build_view(pl, &opts, view), 1);
        EXPECT_STREQ(PendingList_get(pl, view[0])->real_path, host_mod.c_str());

        // Pattern filter: glob, negation, /regex/, re:regex
        opts = {};
        opts.pattern_filter = "*.log";
        EXPECT_EQ(::PendingList_build_view(pl, &opts, view), 2);

        opts = {};
        opts.pattern_filter = "!*.log";
        EXPECT_EQ(::PendingList_build_view(pl, &opts, view), 2);

        opts = {};
        opts.pattern_filter = "/\\.(ini|txt)$/";
        opts.sort_by = SB_SORT_NAME;
        ASSERT_EQ(::PendingList_build_view(pl, &opts, view), 2);
        EXPECT_STREQ(PendingList_get(pl, view[0])->real_path, host_mod.c_str());
        EXPECT_STREQ(PendingList_get(pl, view[1])->real_path, host_z.c_str());

        opts = {};
        opts.pattern_filter = "re:/alpha/zebra\\.txt$";
        ASSERT_EQ(::PendingList_build_view(pl, &opts, view), 1);
        EXPECT_STREQ(PendingList_get(pl, view[0])->real_path, host_z.c_str());

        // Sort by size ascending & descending
        opts = {};
        opts.sort_by = SB_SORT_SIZE;
        opts.sort_desc = 0;
        ASSERT_EQ(::PendingList_build_view(pl, &opts, view), 4);
        EXPECT_STREQ(PendingList_get(pl, view[0])->real_path, host_del.c_str());
        EXPECT_STREQ(PendingList_get(pl, view[3])->real_path, host_mod.c_str());

        opts.sort_desc = 1;
        ASSERT_EQ(::PendingList_build_view(pl, &opts, view), 4);
        EXPECT_STREQ(PendingList_get(pl, view[0])->real_path, host_mod.c_str());
        EXPECT_STREQ(PendingList_get(pl, view[3])->real_path, host_del.c_str());

        // Sort by status priority
        opts = {};
        opts.sort_by = SB_SORT_STATUS;
        ASSERT_EQ(::PendingList_build_view(pl, &opts, view), 4);
        EXPECT_EQ(PendingList_get(pl, view[0])->kind, SB_PENDING_NEW);
        EXPECT_EQ(PendingList_get(pl, view[2])->kind, SB_PENDING_MODIFY);
        EXPECT_EQ(PendingList_get(pl, view[3])->kind, SB_PENDING_DELETE);

        EXPECT_EQ(PendingList_count(pl), 4);

        PendingList_destroy(pl);
        unlink(host_mod.c_str());
        unlink(host_del.c_str());
        rmdir(sub_a.c_str());
        rmdir(sub_b.c_str());
        rmdir(tmp_dir);
    }

} // namespace PendingList_build_view_test

namespace PendingList_destroy_test {

    TEST(PendingList_destroy, HandlesNullGracefully) {
        PendingList_destroy(nullptr);
        SUCCEED();
    }

} // namespace PendingList_destroy_test

namespace Sandbox_print_entry_diff_test {

    TEST(Sandbox_print_entry_diff, RendersNewModifyDeleteAndHandlesNull) {
        Sandbox_print_entry_diff(nullptr);

        char tmp_dir[] = "/tmp/sb_diff_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);
        const std::string host_f = std::string(tmp_dir) + "/host.txt";
        const std::string sb_f = std::string(tmp_dir) + "/sb.txt";
        writeFile(host_f, "old_line\n");
        writeFile(sb_f, "new_line\n");

        PendingEntry e{};
        e.kind = SB_PENDING_NEW;
        snprintf(e.real_path, sizeof(e.real_path), "%s/created.txt", tmp_dir);
        snprintf(e.src_path, sizeof(e.src_path), "%s", sb_f.c_str());
        testing::internal::CaptureStdout();
        Sandbox_print_entry_diff(&e);
        std::string out_new = testing::internal::GetCapturedStdout();
        EXPECT_NE(out_new.find("new_line"), std::string::npos);

        e.kind = SB_PENDING_MODIFY;
        snprintf(e.real_path, sizeof(e.real_path), "%s", host_f.c_str());
        testing::internal::CaptureStdout();
        Sandbox_print_entry_diff(&e);
        std::string out_mod = testing::internal::GetCapturedStdout();
        EXPECT_NE(out_mod.find("old_line"), std::string::npos);
        EXPECT_NE(out_mod.find("new_line"), std::string::npos);

        e.kind = SB_PENDING_DELETE;
        e.src_path[0] = '\0';
        testing::internal::CaptureStdout();
        Sandbox_print_entry_diff(&e);
        std::string out_del = testing::internal::GetCapturedStdout();
        EXPECT_NE(out_del.find("old_line"), std::string::npos);

        unlink(host_f.c_str());
        unlink(sb_f.c_str());
        rmdir(tmp_dir);
    }

} // namespace Sandbox_print_entry_diff_test

namespace Sandbox_write_conflict_markers_file_test {

    TEST(Sandbox_write_conflict_markers_file, GeneratesLcsMarkersWithoutDuplicatingSharedLinesAndRejectsInvalidInputs) {
        EXPECT_EQ(Sandbox_write_conflict_markers_file(nullptr, "/tmp/a", "/tmp/b"), -1);
        EXPECT_EQ(Sandbox_write_conflict_markers_file("/tmp/a", nullptr, "/tmp/b"), -1);
        EXPECT_EQ(Sandbox_write_conflict_markers_file("/tmp/a", "/tmp/b", nullptr), -1);
        EXPECT_EQ(Sandbox_write_conflict_markers_file("", "/tmp/a", "/tmp/b"), -1);

        char tmp_dir[] = "/tmp/sb_mkfile_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);

        const std::string host_f = std::string(tmp_dir) + "/host.txt";
        const std::string sb_f = std::string(tmp_dir) + "/sb.txt";
        const std::string out_f = std::string(tmp_dir) + "/merged.txt";
        const std::string victim_f = std::string(tmp_dir) + "/victim.txt";
        const std::string sym_out = std::string(tmp_dir) + "/sym_out.txt";

        writeFile(host_f, "common 1\ncommon 2\nhost_only\n");
        writeFile(sb_f, "common 1\ncommon 2\nsandbox_only\n");
        writeFile(victim_f, "keep_untouched\n");
        ASSERT_EQ(symlink(victim_f.c_str(), sym_out.c_str()), 0);

        EXPECT_EQ(Sandbox_write_conflict_markers_file(sb_f.c_str(), host_f.c_str(), out_f.c_str()), 0);
        EXPECT_EQ(readFile(out_f),
                  "common 1\ncommon 2\n<<<<<<< REAL (HOST)\nhost_only\n=======\nsandbox_only\n>>>>>>> SANDBOX\n");

        // Must refuse to overwrite a symlink destination (O_NOFOLLOW)
        EXPECT_EQ(Sandbox_write_conflict_markers_file(sb_f.c_str(), host_f.c_str(), sym_out.c_str()), -1);
        EXPECT_EQ(readFile(victim_f), "keep_untouched\n");

        // Missing source file must fail cleanly
        EXPECT_EQ(Sandbox_write_conflict_markers_file((std::string(tmp_dir) + "/missing").c_str(),
                                                      host_f.c_str(), out_f.c_str()),
                  -1);

        unlink(host_f.c_str());
        unlink(sb_f.c_str());
        unlink(out_f.c_str());
        unlink(sym_out.c_str());
        unlink(victim_f.c_str());
        rmdir(tmp_dir);
    }

} // namespace Sandbox_write_conflict_markers_file_test

namespace Sandbox_acquire_commit_lock_test {

class Sandbox_acquire_commit_lock : public TransactionFixture {};

    TEST_F(Sandbox_acquire_commit_lock, SerializesConcurrentSessionsAndTimesOutWithoutDeadlock) {
        int lock_fd = ::Sandbox_acquire_commit_lock(sandbox_, 1000);
        ASSERT_GE(lock_fd, 0);

        pid_t pid = fork();
        ASSERT_GE(pid, 0);
        if (pid == 0) {
            int fd2 = ::Sandbox_acquire_commit_lock(sandbox_, 80);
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

        pid_t pid2 = fork();
        ASSERT_GE(pid2, 0);
        if (pid2 == 0) {
            int fd3 = ::Sandbox_acquire_commit_lock(sandbox_, 500);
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

} // namespace Sandbox_acquire_commit_lock_test

namespace Sandbox_release_commit_lock_test {

    TEST(Sandbox_release_commit_lock, IgnoresNegativeDescriptorSafely) {
        Sandbox_release_commit_lock(-1);
        SUCCEED();
    }

} // namespace Sandbox_release_commit_lock_test

namespace Sandbox_set_max_auth_attempts_test {

    class Sandbox_set_max_auth_attempts : public TransactionFixture {};

    TEST_F(Sandbox_set_max_auth_attempts, ConfiguresPositiveThresholdAndIgnoresInvalidValues) {
        ::Sandbox_set_max_auth_attempts(nullptr, 3);
        EXPECT_EQ(Sandbox_get_max_auth_attempts(sandbox_), SB_DEFAULT_MAX_AUTH_ATTEMPTS);

        ::Sandbox_set_max_auth_attempts(sandbox_, 3);
        EXPECT_EQ(Sandbox_get_max_auth_attempts(sandbox_), 3);

        ::Sandbox_set_max_auth_attempts(sandbox_, 0);
        ::Sandbox_set_max_auth_attempts(sandbox_, -5);
        EXPECT_EQ(Sandbox_get_max_auth_attempts(sandbox_), 3);

        ::Sandbox_set_max_auth_attempts(sandbox_, 1);
        EXPECT_EQ(Sandbox_get_max_auth_attempts(sandbox_), 1);
    }

} // namespace Sandbox_set_max_auth_attempts_test

namespace Sandbox_get_max_auth_attempts_test {

    class Sandbox_get_max_auth_attempts : public TransactionFixture {};

    TEST_F(Sandbox_get_max_auth_attempts, ReturnsDefaultFiveForNullAndFreshSandbox) {
        EXPECT_EQ(::Sandbox_get_max_auth_attempts(nullptr), SB_DEFAULT_MAX_AUTH_ATTEMPTS);
        EXPECT_EQ(::Sandbox_get_max_auth_attempts(sandbox_), 5);
    }

} // namespace Sandbox_get_max_auth_attempts_test

namespace Sandbox_get_auth_failures_test {

    class Sandbox_get_auth_failures : public TransactionFixture {};

    TEST_F(Sandbox_get_auth_failures, StartsAtZeroAndHandlesNull) {
        EXPECT_EQ(::Sandbox_get_auth_failures(nullptr), 0);
        EXPECT_EQ(::Sandbox_get_auth_failures(sandbox_), 0);
    }

} // namespace Sandbox_get_auth_failures_test

namespace Sandbox_commit_selected_test {

    class Sandbox_commit_selected : public TransactionFixture {};

    TEST_F(Sandbox_commit_selected, RejectsNullArgumentsBadPasswordAndOutOfBoundsIndices) {
        int idx[1] = {0};
        PendingList *pl = Sandbox_collect_pending(sandbox_);
        ASSERT_NE(pl, nullptr);

        EXPECT_EQ(::Sandbox_commit_selected(nullptr, "root", "pw", pl, idx, 1), SB_COMMIT_ERR_AUTH);
        EXPECT_EQ(::Sandbox_commit_selected(sandbox_, nullptr, "pw", pl, idx, 1), SB_COMMIT_ERR_AUTH);
        EXPECT_EQ(::Sandbox_commit_selected(sandbox_, "root", nullptr, pl, idx, 1), SB_COMMIT_ERR_AUTH);
        EXPECT_EQ(::Sandbox_commit_selected(sandbox_, "root", "pw", nullptr, idx, 1), SB_COMMIT_ERR_AUTH);
        EXPECT_EQ(::Sandbox_commit_selected(sandbox_, "root", "pw", pl, nullptr, 1), SB_COMMIT_ERR_AUTH);
        EXPECT_EQ(::Sandbox_commit_selected(sandbox_, "root", "pw", pl, idx, 0), SB_COMMIT_ERR_AUTH);
        EXPECT_EQ(::Sandbox_commit_selected(sandbox_, "nonexistent_user_99999", "wrong", pl, idx, 1), SB_COMMIT_ERR_AUTH);

        PendingList_destroy(pl);
    }

    TEST_F(Sandbox_commit_selected, AutoRollsBackAllStagedChangesWhenMaxAuthAttemptsExceeded) {
        char tmp_dir[] = "/tmp/sb_auth_rb_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);

        const std::string root = Sandbox_get_root(sandbox_);
        const std::string staged_dir = root + "/upper" + tmp_dir;
        const std::string staged_file = staged_dir + "/secret.txt";
        ASSERT_EQ(sb_mkdir_p_local(staged_dir.c_str()), 0);
        writeFile(staged_file, "uncommitted data\n");

        PendingList *pl = Sandbox_collect_pending(sandbox_);
        ASSERT_NE(pl, nullptr);
        ASSERT_EQ(PendingList_count(pl), 1);
        int idx[1] = {0};

        Sandbox_set_max_auth_attempts(sandbox_, 3);
        EXPECT_EQ(Sandbox_get_auth_failures(sandbox_), 0);

        // Attempt 1 & 2: fail auth, staged file must remain intact
        EXPECT_EQ(::Sandbox_commit_selected(sandbox_, "nonexistent_user_99999", "wrong1", pl, idx, 1), SB_COMMIT_ERR_AUTH);
        EXPECT_EQ(Sandbox_get_auth_failures(sandbox_), 1);
        EXPECT_EQ(access(staged_file.c_str(), F_OK), 0);

        EXPECT_EQ(::Sandbox_commit_selected(sandbox_, "nonexistent_user_99999", "wrong2", pl, idx, 1), SB_COMMIT_ERR_AUTH);
        EXPECT_EQ(Sandbox_get_auth_failures(sandbox_), 2);
        EXPECT_EQ(access(staged_file.c_str(), F_OK), 0);

        // Attempt 3 (reaches configured threshold 3): must auto-rollback all staged changes and reset counter
        EXPECT_EQ(::Sandbox_commit_selected(sandbox_, "nonexistent_user_99999", "wrong3", pl, idx, 1), SB_COMMIT_ERR_AUTH_ROLLBACK);
        EXPECT_EQ(Sandbox_get_auth_failures(sandbox_), 0);
        EXPECT_NE(access(staged_file.c_str(), F_OK), 0);

        PendingList *pl_after = Sandbox_collect_pending(sandbox_);
        ASSERT_NE(pl_after, nullptr);
        EXPECT_EQ(PendingList_count(pl_after), 0);
        PendingList_destroy(pl_after);
        PendingList_destroy(pl);

        rmdir(tmp_dir);
    }

} // namespace Sandbox_commit_selected_test

namespace Sandbox_run_commit_helper_test {

    class Sandbox_run_commit_helper : public TransactionFixture {};

    TEST_F(Sandbox_run_commit_helper, RejectsInvalidOrEscapingManifestPaths) {
        const std::string root = Sandbox_get_root(sandbox_);
        EXPECT_NE(::Sandbox_run_commit_helper(nullptr, "/tmp/bad"), 0);
        EXPECT_NE(::Sandbox_run_commit_helper(root.c_str(), nullptr), 0);
        EXPECT_NE(::Sandbox_run_commit_helper(root.c_str(), "/tmp/outside_work"), 0);
        EXPECT_NE(::Sandbox_run_commit_helper(root.c_str(), (root + "/.work/../escape").c_str()), 0);
        EXPECT_NE(::Sandbox_run_commit_helper(root.c_str(), (root + "/.work/nonexistent").c_str()), 0);
    }

    TEST_F(Sandbox_run_commit_helper, AppliesAllConflictMergeStrategiesWithoutDuplicatingSharedLines) {
        char tmp_dir[] = "/tmp/sb_merge_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);

        const std::string root = Sandbox_get_root(sandbox_);
        const std::string dst = std::string(tmp_dir) + "/real.txt";
        const std::string src = std::string(tmp_dir) + "/sb.txt";

        auto mergeOne = [&](SbConflictResolution res) {
            PendingEntry e{};
            e.kind = SB_PENDING_CONFLICT;
            e.conflict_resolution = res;
            snprintf(e.real_path, sizeof(e.real_path), "%s", dst.c_str());
            snprintf(e.src_path, sizeof(e.src_path), "%s", src.c_str());
            return runCommitHelperEntries(root, {e}, "merge");
        };

        // Disjoint TOP & END
        writeFile(dst, "line 1\nline 2\n");
        writeFile(src, "TOP_HEADER\n");
        EXPECT_EQ(mergeOne(SB_CONFLICT_TOP), 1);
        EXPECT_EQ(readFile(dst), "TOP_HEADER\nline 1\nline 2\n");

        writeFile(dst, "line 1\nline 2\n");
        writeFile(src, "END_FOOTER\n");
        EXPECT_EQ(mergeOne(SB_CONFLICT_END), 1);
        EXPECT_EQ(readFile(dst), "line 1\nline 2\nEND_FOOTER\n");

        // Shared base lines must NOT be duplicated
        writeFile(dst, "base 1\nbase 2\nfrom_sb1\n");
        writeFile(src, "base 1\nbase 2\nfrom_sb2\n");
        EXPECT_EQ(mergeOne(SB_CONFLICT_TOP), 1);
        EXPECT_EQ(readFile(dst), "base 1\nbase 2\nfrom_sb2\nfrom_sb1\n");

        writeFile(dst, "base 1\nbase 2\nfrom_sb1\n");
        writeFile(src, "base 1\nbase 2\nfrom_sb2\n");
        EXPECT_EQ(mergeOne(SB_CONFLICT_END), 1);
        EXPECT_EQ(readFile(dst), "base 1\nbase 2\nfrom_sb1\nfrom_sb2\n");

        writeFile(dst, "base 1\nbase 2\nfrom_sb1\n");
        writeFile(src, "base 1\nbase 2\nfrom_sb2\n");
        EXPECT_EQ(mergeOne(SB_CONFLICT_MARKERS), 1);
        EXPECT_EQ(readFile(dst),
                  "base 1\nbase 2\n<<<<<<< REAL (HOST)\nfrom_sb1\n=======\nfrom_sb2\n>>>>>>> SANDBOX\n");

        // Word diff, replace, and skip
        writeFile(dst, "the quick brown fox\n");
        writeFile(src, "the fast brown wolf\n");
        EXPECT_EQ(mergeOne(SB_CONFLICT_WORDS), 1);
        EXPECT_EQ(readFile(dst), "the fast brown wolf\n");

        writeFile(dst, "original\n");
        writeFile(src, "replaced\n");
        EXPECT_EQ(mergeOne(SB_CONFLICT_REPLACE), 1);
        EXPECT_EQ(readFile(dst), "replaced\n");

        writeFile(dst, "keep_host\n");
        writeFile(src, "ignored_sb\n");
        EXPECT_EQ(mergeOne(SB_CONFLICT_SKIP), 0);
        EXPECT_EQ(readFile(dst), "keep_host\n");

        unlink(dst.c_str());
        unlink(src.c_str());
        rmdir(tmp_dir);
    }

    TEST_F(Sandbox_run_commit_helper, RefusesSymlinkDestAndRollsBackNonEmptyDirDeleteAtomically) {
        char tmp_dir[] = "/tmp/sb_dir_del_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);

        const std::string victim_dir = std::string(tmp_dir) + "/victim_dir";
        const std::string nested_dir = victim_dir + "/sub";
        const std::string nested_file = nested_dir + "/data.txt";
        ASSERT_EQ(mkdir(victim_dir.c_str(), 0755), 0);
        ASSERT_EQ(mkdir(nested_dir.c_str(), 0755), 0);
        writeFile(nested_file, "important_nested_data\n");

        const std::string trap_target = std::string(tmp_dir) + "/trap_target.txt";
        const std::string trap_link = std::string(tmp_dir) + "/trap_link.txt";
        writeFile(trap_target, "host_target\n");
        ASSERT_EQ(symlink(trap_target.c_str(), trap_link.c_str()), 0);

        timespec past[2] = {{time(nullptr) - 10, 0}, {time(nullptr) - 10, 0}};
        utimensat(AT_FDCWD, nested_file.c_str(), past, 0);
        utimensat(AT_FDCWD, nested_dir.c_str(), past, 0);
        utimensat(AT_FDCWD, victim_dir.c_str(), past, 0);
        utimensat(AT_FDCWD, trap_link.c_str(), past, AT_SYMLINK_NOFOLLOW);

        const std::string root = Sandbox_get_root(sandbox_);
        const std::string up_tmp = root + "/upper" + tmp_dir;
        ASSERT_EQ(sb_mkdir_p_local(up_tmp.c_str()), 0);
        writeFile(up_tmp + "/.wh.victim_dir", "");
        writeFile(up_tmp + "/trap_link.txt", "should_fail_symlink_dest\n");

        PendingList *pl = Sandbox_collect_pending(sandbox_);
        ASSERT_NE(pl, nullptr);

        PendingEntry dir_entry{};
        PendingEntry trap_entry{};
        bool found_dir = false, found_trap = false;
        for (int i = 0; i < PendingList_count(pl); ++i) {
            const PendingEntry *e = PendingList_get(pl, i);
            if (e != nullptr && victim_dir == e->real_path) {
                dir_entry = *e;
                found_dir = true;
            } else if (e != nullptr && trap_link == e->real_path) {
                trap_entry = *e;
                found_trap = true;
            }
        }
        ASSERT_TRUE(found_dir);
        ASSERT_TRUE(found_trap);

        // Batch with failing symlink trap must atomically restore victim_dir
        EXPECT_EQ(runCommitHelperEntries(root, {dir_entry, trap_entry}, "fail"), SB_COMMIT_ERR_IO);
        EXPECT_TRUE(pathExists(victim_dir));
        EXPECT_EQ(readFile(nested_file), "important_nested_data\n");
        EXPECT_EQ(readFile(trap_target), "host_target\n");

        // Committing victim_dir alone succeeds and removes the non-empty directory tree
        EXPECT_EQ(runCommitHelperEntries(root, {dir_entry}, "ok"), 1);
        EXPECT_FALSE(pathExists(victim_dir));

        PendingList_destroy(pl);
        unlink(trap_link.c_str());
        unlink(trap_target.c_str());
        rmdir(tmp_dir);
    }

    TEST_F(Sandbox_run_commit_helper, AppendsInsteadOfTruncatingWhenAppendOnlyXattrPresent) {
        char tmp_dir[] = "/tmp/sb_applog_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);

        const std::string root = Sandbox_get_root(sandbox_);
        const std::string dst = std::string(tmp_dir) + "/term.log";
        const std::string src = std::string(tmp_dir) + "/sb_term.log";
        writeFile(dst, "old log line\n");
        writeFile(src, "new log line\n");

        if (setxattr(src.c_str(), "user.sandbox.append_only", "1", 1, 0) == 0) {
            PendingEntry e{};
            e.kind = SB_PENDING_MODIFY;
            e.conflict_resolution = SB_CONFLICT_REPLACE;
            snprintf(e.real_path, sizeof(e.real_path), "%s", dst.c_str());
            snprintf(e.src_path, sizeof(e.src_path), "%s", src.c_str());

            EXPECT_EQ(runCommitHelperEntries(root, {e}, "applog"), 1);
            EXPECT_EQ(readFile(dst), "old log line\nnew log line\n");
        }

        unlink(dst.c_str());
        unlink(src.c_str());
        rmdir(tmp_dir);
    }

    TEST_F(Sandbox_run_commit_helper, CommitsNewReplacedAndDeletedSymlinksAtomically) {
        char tmp_dir[] = "/tmp/sb_sym_com_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);

        const std::string root = Sandbox_get_root(sandbox_);
        const std::string up_tmp = root + "/upper" + tmp_dir;
        ASSERT_EQ(sb_mkdir_p_local(up_tmp.c_str()), 0);

        const std::string host_link = std::string(tmp_dir) + "/my_link";
        const std::string up_link = up_tmp + "/my_link";

        // 1. Commit a NEW symlink
        ASSERT_EQ(symlink("target_a", up_link.c_str()), 0);
        PendingList *pl1 = Sandbox_collect_pending(sandbox_);
        ASSERT_NE(pl1, nullptr);
        PendingEntry e1{};
        bool found1 = false;
        for (int i = 0; i < PendingList_count(pl1); ++i) {
            const PendingEntry *e = PendingList_get(pl1, i);
            if (e != nullptr && host_link == e->real_path) {
                e1 = *e;
                found1 = true;
            }
        }
        ASSERT_TRUE(found1);
        EXPECT_EQ(e1.is_symlink, 1);
        EXPECT_EQ(runCommitHelperEntries(root, {e1}, "sym_new"), 1);
        PendingList_destroy(pl1);

        char link_buf[256] = {};
        ssize_t rl = readlink(host_link.c_str(), link_buf, sizeof(link_buf) - 1);
        ASSERT_GT(rl, 0);
        link_buf[rl] = '\0';
        EXPECT_STREQ(link_buf, "target_a");

        // 2. Replace the existing symlink with a new target
        unlink(up_link.c_str());
        ASSERT_EQ(symlink("target_b", up_link.c_str()), 0);
        timespec past[2] = {{time(nullptr) - 10, 0}, {time(nullptr) - 10, 0}};
        utimensat(AT_FDCWD, host_link.c_str(), past, AT_SYMLINK_NOFOLLOW);

        PendingList *pl2 = Sandbox_collect_pending(sandbox_);
        ASSERT_NE(pl2, nullptr);
        PendingEntry e2{};
        bool found2 = false;
        for (int i = 0; i < PendingList_count(pl2); ++i) {
            const PendingEntry *e = PendingList_get(pl2, i);
            if (e != nullptr && host_link == e->real_path) {
                e2 = *e;
                found2 = true;
            }
        }
        ASSERT_TRUE(found2);
        EXPECT_EQ(e2.is_symlink, 1);
        EXPECT_EQ(runCommitHelperEntries(root, {e2}, "sym_rep"), 1);
        PendingList_destroy(pl2);

        rl = readlink(host_link.c_str(), link_buf, sizeof(link_buf) - 1);
        ASSERT_GT(rl, 0);
        link_buf[rl] = '\0';
        EXPECT_STREQ(link_buf, "target_b");

        // 3. Delete the symlink via whiteout
        unlink(up_link.c_str());
        writeFile(up_tmp + "/.wh.my_link", "");
        PendingList *pl3 = Sandbox_collect_pending(sandbox_);
        ASSERT_NE(pl3, nullptr);
        PendingEntry e3{};
        bool found3 = false;
        for (int i = 0; i < PendingList_count(pl3); ++i) {
            const PendingEntry *e = PendingList_get(pl3, i);
            if (e != nullptr && host_link == e->real_path) {
                e3 = *e;
                found3 = true;
            }
        }
        ASSERT_TRUE(found3);
        EXPECT_EQ(runCommitHelperEntries(root, {e3}, "sym_del"), 1);
        PendingList_destroy(pl3);
        EXPECT_FALSE(pathExists(host_link));

        rmdir(tmp_dir);
    }

    TEST_F(Sandbox_run_commit_helper, DetectsToctouHostChangesWhenVerifyEnabled) {
        char tmp_dir[] = "/tmp/sb_toctou_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);

        const std::string root = Sandbox_get_root(sandbox_);
        const std::string up_tmp = root + "/upper" + tmp_dir;
        ASSERT_EQ(sb_mkdir_p_local(up_tmp.c_str()), 0);

        // Case 1: Existing host file modified concurrently after collect
        const std::string host_mod = std::string(tmp_dir) + "/mod.txt";
        writeFile(host_mod, "v1_original\n");
        timespec past[2] = {{time(nullptr) - 20, 0}, {time(nullptr) - 20, 0}};
        utimensat(AT_FDCWD, host_mod.c_str(), past, 0);
        writeFile(up_tmp + "/mod.txt", "sandbox_v2\n");

        // Case 2: New sandbox file whose destination is created concurrently on host
        const std::string host_new = std::string(tmp_dir) + "/new.txt";
        writeFile(up_tmp + "/new.txt", "sandbox_new\n");

        // Case 3: Existing host file deleted concurrently after collect
        const std::string host_vanish = std::string(tmp_dir) + "/vanish.txt";
        writeFile(host_vanish, "vanishing\n");
        utimensat(AT_FDCWD, host_vanish.c_str(), past, 0);
        writeFile(up_tmp + "/vanish.txt", "sandbox_edit\n");

        PendingList *pl = Sandbox_collect_pending(sandbox_);
        ASSERT_NE(pl, nullptr);
        PendingEntry e_mod{}, e_new{}, e_vanish{};
        bool f_mod = false, f_new = false, f_vanish = false;
        for (int i = 0; i < PendingList_count(pl); ++i) {
            const PendingEntry *e = PendingList_get(pl, i);
            if (e == nullptr) {
                continue;
            }
            if (host_mod == e->real_path) {
                e_mod = *e;
                f_mod = true;
            } else if (host_new == e->real_path) {
                e_new = *e;
                f_new = true;
            } else if (host_vanish == e->real_path) {
                e_vanish = *e;
                f_vanish = true;
            }
        }
        ASSERT_TRUE(f_mod && f_new && f_vanish);
        PendingList_destroy(pl);

        // Mutate host AFTER collect (simulating concurrent external writer)
        writeFile(host_mod, "concurrent_host_v3_longer\n");
        writeFile(host_new, "concurrent_host_created\n");
        unlink(host_vanish.c_str());

        EXPECT_EQ(runCommitHelperEntries(root, {e_mod}, "toctou_mod", 1), SB_COMMIT_ERR_CONFLICT);
        EXPECT_EQ(readFile(host_mod), "concurrent_host_v3_longer\n");

        EXPECT_EQ(runCommitHelperEntries(root, {e_new}, "toctou_new", 1), SB_COMMIT_ERR_CONFLICT);
        EXPECT_EQ(readFile(host_new), "concurrent_host_created\n");

        EXPECT_EQ(runCommitHelperEntries(root, {e_vanish}, "toctou_van", 1), SB_COMMIT_ERR_CONFLICT);
        EXPECT_FALSE(pathExists(host_vanish));

        unlink(host_mod.c_str());
        unlink(host_new.c_str());
        rmdir(tmp_dir);
    }

    TEST_F(Sandbox_run_commit_helper, SyncsSnapshotLowerBaseAfterCommit) {
        char tmp_dir[] = "/tmp/sb_snap_sync_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);

        const std::string f_mod = std::string(tmp_dir) + "/mod.txt";
        const std::string f_del = std::string(tmp_dir) + "/del.txt";
        const std::string f_uncommitted = std::string(tmp_dir) + "/keep_t0.txt";
        writeFile(f_mod, "v0\n");
        writeFile(f_del, "delete_me\n");
        writeFile(f_uncommitted, "t0_frozen\n");

        ASSERT_EQ(Sandbox_create_snapshot(sandbox_, tmp_dir, 0), SANDBOX_SUCCESS);
        const std::string root = Sandbox_get_root(sandbox_);
        const std::string up_dir = root + "/upper" + tmp_dir;
        ASSERT_EQ(sb_mkdir_p_local(up_dir.c_str()), 0);

        writeFile(up_dir + "/mod.txt", "v1_committed\n");
        writeFile(up_dir + "/.wh.del.txt", "");
        // Mutate uncommitted file on host to verify partial commit does NOT overwrite its T0 lower_snap
        writeFile(f_uncommitted, "host_changed_other\n");

        PendingList *pl = Sandbox_collect_pending(sandbox_);
        ASSERT_NE(pl, nullptr);
        std::vector<PendingEntry> batch;
        for (int i = 0; i < PendingList_count(pl); ++i) {
            const PendingEntry *e = PendingList_get(pl, i);
            if (e != nullptr && (f_mod == e->real_path || f_del == e->real_path)) {
                batch.push_back(*e);
            }
        }
        ASSERT_EQ(batch.size(), 2U);
        PendingList_destroy(pl);

        EXPECT_EQ(runCommitHelperEntries(root, batch, "snap_sync"), 2);

        const std::string snap_dir = root + "/lower_snap" + tmp_dir;
        EXPECT_EQ(readFile(f_mod), "v1_committed\n");
        EXPECT_EQ(readFile(snap_dir + "/mod.txt"), "v1_committed\n");
        EXPECT_FALSE(pathExists(f_del));
        EXPECT_FALSE(pathExists(snap_dir + "/del.txt"));
        EXPECT_EQ(readFile(snap_dir + "/keep_t0.txt"), "t0_frozen\n");

        sb_rm_rf_safe(tmp_dir);
    }

} // namespace Sandbox_run_commit_helper_test

namespace Sandbox_savepoint_create_test {

    class Sandbox_savepoint_create : public TransactionFixture {};

    TEST_F(Sandbox_savepoint_create, AutoIncrementsPerInstanceAndRejectsUnsafeNames) {
        const std::string pwn_marker = "/tmp/sandbox_gtest_injection_pwned";
        unlink(pwn_marker.c_str());

        char id_buf[64] = {};
        EXPECT_EQ(::Sandbox_savepoint_create(nullptr, "sp", id_buf, sizeof(id_buf)), -1);
        EXPECT_EQ(::Sandbox_savepoint_create(sandbox_, "bad'; touch /tmp/sandbox_gtest_injection_pwned #", id_buf, sizeof(id_buf)), -1);
        EXPECT_FALSE(pathExists(pwn_marker));
        EXPECT_EQ(::Sandbox_savepoint_create(sandbox_, "../escape", id_buf, sizeof(id_buf)), -1);
        EXPECT_EQ(::Sandbox_savepoint_create(sandbox_, "-leading_dash", id_buf, sizeof(id_buf)), -1);

        EXPECT_EQ(::Sandbox_savepoint_create(sandbox_, "valid_sp-1.0", id_buf, sizeof(id_buf)), 0);
        EXPECT_STREQ(id_buf, "valid_sp-1.0");

        Sandbox *other = Sandbox_create();
        ASSERT_NE(other, nullptr);
        char id1[64] = {}, id2[64] = {};
        ASSERT_EQ(::Sandbox_savepoint_create(sandbox_, nullptr, id1, sizeof(id1)), 0);
        ASSERT_EQ(::Sandbox_savepoint_create(other, nullptr, id2, sizeof(id2)), 0);
        EXPECT_STREQ(id1, "1");
        EXPECT_STREQ(id2, "1");
        Sandbox_destroy(other);
    }

} // namespace Sandbox_savepoint_create_test

namespace Sandbox_checkpoint_history_test {

    class Sandbox_checkpoint_history : public TransactionFixture {};

    TEST_F(Sandbox_checkpoint_history, IncrementsHistoryCounterAndRejectsNull) {
        EXPECT_EQ(::Sandbox_checkpoint_history(nullptr, "ls"), -1);
        EXPECT_EQ(::Sandbox_checkpoint_history(sandbox_, "echo 1"), 1);
        EXPECT_EQ(::Sandbox_checkpoint_history(sandbox_, "echo 2"), 2);
    }

} // namespace Sandbox_checkpoint_history_test

namespace Sandbox_rollback_all_test {

    class Sandbox_rollback_all : public TransactionFixture {};

    TEST_F(Sandbox_rollback_all, DiscardsAllStagedOverlayAndMirrorChanges) {
        EXPECT_EQ(::Sandbox_rollback_all(nullptr), -1);

        const std::string root = Sandbox_get_root(sandbox_);
        const std::string media_file = root + "/media/usb/note.txt";
        const std::string upper_file = root + "/upper/tmp/rb_all.txt";
        ASSERT_EQ(sb_mkdir_p_local((root + "/media/usb").c_str()), 0);
        ASSERT_EQ(sb_mkdir_p_local((root + "/upper/tmp").c_str()), 0);
        writeFile(media_file, "v1\n");
        writeFile(upper_file, "staged\n");

        ASSERT_EQ(::Sandbox_rollback_all(sandbox_), 0);
        EXPECT_FALSE(pathExists(media_file));
        EXPECT_FALSE(pathExists(upper_file));

        PendingList *pl = Sandbox_collect_pending(sandbox_);
        ASSERT_NE(pl, nullptr);
        EXPECT_EQ(PendingList_count(pl), 0);
        PendingList_destroy(pl);
    }

} // namespace Sandbox_rollback_all_test

namespace Sandbox_rollback_selected_test {

    class Sandbox_rollback_selected : public TransactionFixture {};

    TEST_F(Sandbox_rollback_selected, RevertsOnlySelectedOverlayAndMirrorEntries) {
        int dummy[1] = {0};
        EXPECT_EQ(::Sandbox_rollback_selected(nullptr, nullptr, dummy, 1), -1);

        char tmp_dir[] = "/tmp/sb_sel_rb_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);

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
        const std::string upper_dir = root + "/upper" + tmp_dir;
        const std::string mir_dir = root + tmp_dir;
        ASSERT_EQ(sb_mkdir_p_local(upper_dir.c_str()), 0);
        ASSERT_EQ(sb_mkdir_p_local(mir_dir.c_str()), 0);

        const std::string host_ovl_new = std::string(tmp_dir) + "/ovl_new.txt";
        const std::string host_mir_new = std::string(tmp_dir) + "/mir_new.txt";
        writeFile(upper_dir + "/ovl_new.txt", "brand_new\n");
        writeFile(upper_dir + "/ovl_mod.txt", "edited_ovl\n");
        writeFile(upper_dir + "/.wh.ovl_del.txt", "");
        writeFile(upper_dir + "/ovl_keep.txt", "keep_this_ovl_edit\n");

        Sandbox_write_mirror_hash(sandbox_, host_mir_mod.c_str());
        Sandbox_write_mirror_hash(sandbox_, host_mir_keep.c_str());
        writeFile(mir_dir + "/mir_new.txt", "mir_brand_new\n");
        writeFile(mir_dir + "/mir_mod.txt", "mir_edited\n");
        writeFile(mir_dir + "/mir_keep.txt", "keep_this_mir_edit\n");

        PendingList *pl = Sandbox_collect_pending(sandbox_);
        ASSERT_NE(pl, nullptr);
        ASSERT_GE(PendingList_count(pl), 7);

        int sel_idx[16];
        int n_sel = 0;
        for (int i = 0; i < PendingList_count(pl); ++i) {
            const PendingEntry *e = PendingList_get(pl, i);
            const std::string rp = e->real_path;
            if (rp == host_ovl_new || rp == host_ovl_mod || rp == host_ovl_del ||
                rp == host_mir_new || rp == host_mir_mod) {
                sel_idx[n_sel++] = i;
                }
        }
        ASSERT_EQ(n_sel, 5);
        EXPECT_EQ(::Sandbox_rollback_selected(sandbox_, pl, sel_idx, n_sel), 5);
        PendingList_destroy(pl);

        EXPECT_FALSE(pathExists(upper_dir + "/ovl_new.txt"));
        EXPECT_FALSE(pathExists(upper_dir + "/ovl_mod.txt"));
        EXPECT_FALSE(pathExists(upper_dir + "/.wh.ovl_del.txt"));
        EXPECT_EQ(readFile(upper_dir + "/ovl_keep.txt"), "keep_this_ovl_edit\n");

        EXPECT_FALSE(pathExists(mir_dir + "/mir_new.txt"));
        EXPECT_EQ(readFile(mir_dir + "/mir_mod.txt"), "host_mir_orig\n");
        EXPECT_EQ(readFile(mir_dir + "/mir_keep.txt"), "keep_this_mir_edit\n");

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

    TEST_F(Sandbox_rollback_selected, RestoresMirrorBackedSymlinkOnSelectiveRollback) {
        char tmp_dir[] = "/tmp/sb_sym_rb_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);

        const std::string host_link = std::string(tmp_dir) + "/cfg_link";
        ASSERT_EQ(symlink("orig_target", host_link.c_str()), 0);

        const std::string root = Sandbox_get_root(sandbox_);
        const std::string mir_dir = root + tmp_dir;
        ASSERT_EQ(sb_mkdir_p_local(mir_dir.c_str()), 0);
        const std::string mir_link = mir_dir + "/cfg_link";
        ASSERT_EQ(symlink("modified_target", mir_link.c_str()), 0);

        PendingEntry entry{};
        entry.kind = SB_PENDING_MODIFY;
        entry.is_symlink = 1;
        snprintf(entry.real_path, sizeof(entry.real_path), "%s", host_link.c_str());
        snprintf(entry.src_path, sizeof(entry.src_path), "%s", mir_link.c_str());

        PendingList list;
        list.items = &entry;
        list.count = 1;
        list.capacity = 1;

        int sel[1] = {0};
        EXPECT_EQ(::Sandbox_rollback_selected(sandbox_, &list, sel, 1), 1);

        char link_buf[256] = {};
        ssize_t rl = readlink(mir_link.c_str(), link_buf, sizeof(link_buf) - 1);
        ASSERT_GT(rl, 0);
        link_buf[rl] = '\0';
        EXPECT_STREQ(link_buf, "orig_target");

        unlink(host_link.c_str());
        rmdir(tmp_dir);
    }

} // namespace Sandbox_rollback_selected_test

namespace Sandbox_rollback_to_savepoint_test {

    class Sandbox_rollback_to_savepoint : public TransactionFixture {};

    TEST_F(Sandbox_rollback_to_savepoint, RestoresCapturedStateAndRejectsUnknownNames) {
        EXPECT_EQ(::Sandbox_rollback_to_savepoint(nullptr, "sp"), -1);
        EXPECT_EQ(::Sandbox_rollback_to_savepoint(sandbox_, "nonexistent_sp"), -1);
        EXPECT_EQ(::Sandbox_rollback_to_savepoint(sandbox_, "../escape"), -1);

        const std::string root = Sandbox_get_root(sandbox_);
        const std::string usb_dir = root + "/media/usb";
        ASSERT_EQ(sb_mkdir_p_local(usb_dir.c_str()), 0);
        const std::string note = usb_dir + "/note.txt";
        const std::string extra = usb_dir + "/extra.txt";
        writeFile(note, "v1\n");

        char sp_id[64] = {};
        ASSERT_EQ(Sandbox_savepoint_create(sandbox_, "media_sp", sp_id, sizeof(sp_id)), 0);

        writeFile(note, "v2\n");
        writeFile(extra, "extra\n");
        ASSERT_EQ(::Sandbox_rollback_to_savepoint(sandbox_, "media_sp"), 0);
        EXPECT_EQ(readFile(note), "v1\n");
        EXPECT_FALSE(pathExists(extra));
    }

} // namespace Sandbox_rollback_to_savepoint_test

namespace Sandbox_rollback_history_test {

    class Sandbox_rollback_history : public TransactionFixture {};

    TEST_F(Sandbox_rollback_history, RewindsByStepsAndRejectsInvalidStepCounts) {
        EXPECT_EQ(::Sandbox_rollback_history(nullptr, 1), -1);
        EXPECT_EQ(::Sandbox_rollback_history(sandbox_, 0), -1);
        EXPECT_EQ(::Sandbox_rollback_history(sandbox_, -3), -1);

        const std::string root = Sandbox_get_root(sandbox_);
        const std::string up_dir = root + "/upper/tmp/hist_rb";
        ASSERT_EQ(sb_mkdir_p_local(up_dir.c_str()), 0);

        // Checkpoint 1 (before cmd 1): empty
        ASSERT_EQ(Sandbox_checkpoint_history(sandbox_, "cmd1"), 1);
        writeFile(up_dir + "/f1.txt", "step1\n");

        // Checkpoint 2 (before cmd 2): has f1.txt
        ASSERT_EQ(Sandbox_checkpoint_history(sandbox_, "cmd2"), 2);
        writeFile(up_dir + "/f2.txt", "step2\n");

        // Rewind 1 command -> restores state before cmd2 (f1 exists, f2 gone)
        ASSERT_EQ(::Sandbox_rollback_history(sandbox_, 1), 0);
        EXPECT_TRUE(pathExists(up_dir + "/f1.txt"));
        EXPECT_FALSE(pathExists(up_dir + "/f2.txt"));

        // Steps exceeding available history fall back to full clean rollback
        ASSERT_EQ(::Sandbox_rollback_history(sandbox_, 99), 0);
        EXPECT_FALSE(pathExists(up_dir + "/f1.txt"));
    }

} // namespace Sandbox_rollback_history_test
