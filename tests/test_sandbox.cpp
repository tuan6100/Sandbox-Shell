#include <gtest/gtest.h>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include "sandbox.h"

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

class SandboxFixture : public testing::Test {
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

namespace Sandbox_create_test {

    TEST(Sandbox_create, CreatesValidActiveRootOutsideTmpWhenVarTmpWritable) {
        Sandbox *sb = Sandbox_create();
        ASSERT_NE(sb, nullptr);
        EXPECT_EQ(sb->is_active, 1);
        EXPECT_GT(sb->baseline_sec, 0);
        EXPECT_EQ(sb->allowed_write_count, 0);

        const std::string root = Sandbox_get_root(sb);
        EXPECT_TRUE(pathExists(root));

        if (access("/var/tmp", W_OK | X_OK) == 0) {
            char resolved[4096] = {};
            if (realpath("/var/tmp", resolved) != nullptr &&
                std::string(resolved) != "/tmp" &&
                std::string(resolved).rfind("/tmp/", 0) != 0) {
                EXPECT_EQ(root.rfind("/tmp/", 0), std::string::npos)
                    << "Expected sandbox root outside /tmp, got: " << root;
                }
        }

        EXPECT_EQ(Sandbox_destroy(sb), SANDBOX_SUCCESS);
    }

} // namespace Sandbox_create_test

namespace Sandbox_allow_write_test {

    class Sandbox_allow_write : public SandboxFixture {};

    TEST_F(Sandbox_allow_write, NormalizesValidPathsAndRejectsInvalidOnes) {
        EXPECT_EQ(::Sandbox_allow_write(sandbox_, "/tmp"), SANDBOX_SUCCESS);
        EXPECT_EQ(::Sandbox_allow_write(sandbox_, "/tmp/sub/../ok/"), SANDBOX_SUCCESS);
        EXPECT_EQ(::Sandbox_allow_write(sandbox_, "relative/path"), SANDBOX_SUCCESS);
        EXPECT_EQ(::Sandbox_allow_write(sandbox_, ""), SANDBOX_ERROR_INVALID_PATH);
        EXPECT_EQ(::Sandbox_allow_write(sandbox_, nullptr), SANDBOX_ERROR_INVALID_PATH);
        EXPECT_EQ(::Sandbox_allow_write(nullptr, "/tmp"), SANDBOX_ERROR_INVALID_PATH);

        ASSERT_EQ(sandbox_->allowed_write_count, 3);
        EXPECT_STREQ(sandbox_->allowed_writes[0], "/tmp");
        EXPECT_STREQ(sandbox_->allowed_writes[1], "/tmp/ok");

        const std::string resolved_rel = sandbox_->allowed_writes[2];
        EXPECT_FALSE(resolved_rel.empty());
        EXPECT_EQ(resolved_rel.front(), '/');
        EXPECT_NE(resolved_rel.find("/relative/path"), std::string::npos);
    }

} // namespace Sandbox_allow_write_test

namespace Sandbox_get_root_test {

    class Sandbox_get_root : public SandboxFixture {};

    TEST_F(Sandbox_get_root, ReturnsRootPathAndHandlesNull) {
        const char *root = ::Sandbox_get_root(sandbox_);
        ASSERT_NE(root, nullptr);
        EXPECT_EQ(root[0], '/');
        EXPECT_TRUE(pathExists(root));
        EXPECT_EQ(::Sandbox_get_root(nullptr), nullptr);
    }

} // namespace Sandbox_get_root_test

namespace Sandbox_destroy_test {

    class Sandbox_destroy : public SandboxFixture {};

    TEST_F(Sandbox_destroy, RemovesSandboxDirectoryAndZeroPermissionWorkdirs) {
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

        EXPECT_EQ(::Sandbox_destroy(sandbox_), SANDBOX_SUCCESS);
        sandbox_ = nullptr;
        EXPECT_FALSE(pathExists(root));
        EXPECT_EQ(::Sandbox_destroy(nullptr), SANDBOX_SUCCESS);
    }

    TEST_F(Sandbox_destroy, DoesNotFollowSymlinksOutsideSandbox) {
        const std::string host_target = "/tmp/sandbox_gtest_symlink_victim.txt";
        writeFile(host_target, "secret\n");
        ASSERT_EQ(chmod(host_target.c_str(), 0600), 0);

        const std::string sb_link = std::string(Sandbox_get_root(sandbox_)) + "/evil_link";
        ASSERT_EQ(symlink(host_target.c_str(), sb_link.c_str()), 0);

        EXPECT_EQ(::Sandbox_destroy(sandbox_), SANDBOX_SUCCESS);
        sandbox_ = nullptr;

        struct stat victim_st{};
        ASSERT_EQ(stat(host_target.c_str(), &victim_st), 0);
        EXPECT_EQ(victim_st.st_mode & 0777, 0600);
        EXPECT_EQ(readFile(host_target), "secret\n");

        unlink(host_target.c_str());
    }

} // namespace Sandbox_destroy_test

namespace Sandbox_strerror_test {

    TEST(Sandbox_strerror, ReturnsNonEmptyDescriptionsForAllErrorCodes) {
        EXPECT_STRNE(Sandbox_strerror(SANDBOX_SUCCESS), "");
        EXPECT_STRNE(Sandbox_strerror(SANDBOX_ERROR_CREATE), "");
        EXPECT_STRNE(Sandbox_strerror(SANDBOX_ERROR_COPY), "");
        EXPECT_STRNE(Sandbox_strerror(SANDBOX_ERROR_CHROOT), "");
        EXPECT_STRNE(Sandbox_strerror(SANDBOX_ERROR_EXECUTE), "");
        EXPECT_STRNE(Sandbox_strerror(SANDBOX_ERROR_CLEANUP), "");
        EXPECT_STRNE(Sandbox_strerror(SANDBOX_ERROR_INVALID_PATH), "");
        EXPECT_STRNE(Sandbox_strerror(SANDBOX_ERROR_SNAPSHOT_LIMIT), "");
        EXPECT_STRNE(Sandbox_strerror(static_cast<SandboxError>(999)), "");
    }

} // namespace Sandbox_strerror_test

namespace Sandbox_verify_password_test {

    TEST(Sandbox_verify_password, RejectsInvalidAndWrongCredentials) {
        EXPECT_EQ(Sandbox_verify_password(nullptr, "password"), 0);
        EXPECT_EQ(Sandbox_verify_password("root", nullptr), 0);
        EXPECT_EQ(Sandbox_verify_password("nonexistent_user_99999", "password"), 0);
        EXPECT_EQ(Sandbox_verify_password("nonexistent_user_99999", ""), 0);

        const char *curr_user = std::getenv("USER");
        if (curr_user == nullptr) {
            curr_user = "root";
        }
        EXPECT_EQ(Sandbox_verify_password(curr_user, "incorrect_passwd_12345"), 0);
        EXPECT_EQ(Sandbox_verify_password(curr_user, ""), Sandbox_user_has_no_password(curr_user));
    }

} // namespace Sandbox_verify_password_test

namespace Sandbox_user_has_no_password_test {

    TEST(Sandbox_user_has_no_password, HandlesInvalidAndValidUsernames) {
        EXPECT_EQ(Sandbox_user_has_no_password(nullptr), 0);
        EXPECT_EQ(Sandbox_user_has_no_password(""), 0);
        EXPECT_EQ(Sandbox_user_has_no_password("nonexistent_user_99999"), 0);

        const char *curr_user = std::getenv("USER");
        if (curr_user == nullptr) {
            curr_user = "root";
        }
        int r = Sandbox_user_has_no_password(curr_user);
        EXPECT_TRUE(r == 0 || r == 1);
    }

} // namespace Sandbox_user_has_no_password_test

namespace Sandbox_calc_crc_test {

    TEST(Sandbox_calc_crc, ComputesStandardIeeeCrc32AndHandlesEdgeCases) {
        char tmp_dir[] = "/tmp/sb_crc_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);

        const std::string check_file = std::string(tmp_dir) + "/check.txt";
        const std::string empty_file = std::string(tmp_dir) + "/empty.txt";
        writeFile(check_file, "123456789");
        writeFile(empty_file, "");

        EXPECT_EQ(Sandbox_calc_crc(check_file.c_str()), 0xCBF43926U);
        EXPECT_EQ(Sandbox_calc_crc(empty_file.c_str()), 0U);
        EXPECT_EQ(Sandbox_calc_crc((std::string(tmp_dir) + "/missing.txt").c_str()), 0U);
        EXPECT_EQ(Sandbox_calc_crc(nullptr), 0U);

        unlink(check_file.c_str());
        unlink(empty_file.c_str());
        rmdir(tmp_dir);
    }

} // namespace Sandbox_calc_crc_test

namespace Sandbox_write_mirror_hash_test {

class Sandbox_write_mirror_hash : public SandboxFixture {};

    TEST_F(Sandbox_write_mirror_hash, WritesSidecarWithExpectedCrcAndHandlesNull) {
        char tmp_dir[] = "/tmp/sb_wmh_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);
        const std::string f = std::string(tmp_dir) + "/a.txt";
        writeFile(f, "123456789");

        ::Sandbox_write_mirror_hash(nullptr, f.c_str());
        ::Sandbox_write_mirror_hash(sandbox_, nullptr);
        ::Sandbox_write_mirror_hash(sandbox_, f.c_str());

        EXPECT_EQ(Sandbox_has_sidecar(sandbox_, f.c_str()), 1);
        EXPECT_EQ(Sandbox_read_sidecar_crc(sandbox_, f.c_str()), 0xCBF43926U);

        unlink(f.c_str());
        rmdir(tmp_dir);
    }

} // namespace Sandbox_write_mirror_hash_test

namespace Sandbox_has_sidecar_test {

    class Sandbox_has_sidecar : public SandboxFixture {};

    TEST_F(Sandbox_has_sidecar, ReportsSidecarPresenceAccurately) {
        EXPECT_EQ(::Sandbox_has_sidecar(nullptr, "/tmp/x"), 0);
        EXPECT_EQ(::Sandbox_has_sidecar(sandbox_, nullptr), 0);
        EXPECT_EQ(::Sandbox_has_sidecar(sandbox_, "/tmp/nonexistent_sidecar_test"), 0);

        sb_write_sidecar_crc(Sandbox_get_root(sandbox_), "/tmp/present_sidecar_test", 0x12345678U);
        EXPECT_EQ(::Sandbox_has_sidecar(sandbox_, "/tmp/present_sidecar_test"), 1);
    }

} // namespace Sandbox_has_sidecar_test

namespace Sandbox_read_sidecar_crc_test {

class Sandbox_read_sidecar_crc : public SandboxFixture {};

    TEST_F(Sandbox_read_sidecar_crc, ReadsStoredChecksumAndZeroWhenAbsent) {
        EXPECT_EQ(::Sandbox_read_sidecar_crc(nullptr, "/tmp/x"), 0U);
        EXPECT_EQ(::Sandbox_read_sidecar_crc(sandbox_, nullptr), 0U);
        EXPECT_EQ(::Sandbox_read_sidecar_crc(sandbox_, "/tmp/missing_sc"), 0U);

        sb_write_sidecar_crc(Sandbox_get_root(sandbox_), "/tmp/read_sc", 0xDEADBEEFU);
        EXPECT_EQ(::Sandbox_read_sidecar_crc(sandbox_, "/tmp/read_sc"), 0xDEADBEEFU);
    }

} // namespace Sandbox_read_sidecar_crc_test

namespace Sandbox_remove_sidecar_test {

class Sandbox_remove_sidecar : public SandboxFixture {};

    TEST_F(Sandbox_remove_sidecar, RemovesExistingSidecarAndIgnoresNull) {
        ::Sandbox_remove_sidecar(nullptr, "/tmp/x");
        ::Sandbox_remove_sidecar(sandbox_, nullptr);

        sb_write_sidecar_crc(Sandbox_get_root(sandbox_), "/tmp/rem_sc", 0xCAFEBABEU);
        ASSERT_EQ(Sandbox_has_sidecar(sandbox_, "/tmp/rem_sc"), 1);
        ::Sandbox_remove_sidecar(sandbox_, "/tmp/rem_sc");
        EXPECT_EQ(Sandbox_has_sidecar(sandbox_, "/tmp/rem_sc"), 0);
    }

} // namespace Sandbox_remove_sidecar_test

namespace sb_refresh_baseline_test {

    class sb_refresh_baseline : public SandboxFixture {};

    TEST_F(sb_refresh_baseline, UpdatesBaselineTimestampAndHandlesNull) {
        ::sb_refresh_baseline(nullptr);
        sandbox_->baseline_sec = 0;
        sandbox_->baseline_nsec = 0;
        ::sb_refresh_baseline(sandbox_);
        EXPECT_GT(sandbox_->baseline_sec, 0);
    }

} // namespace sb_refresh_baseline_test

namespace sb_mkdir_p_local_test {

    TEST(sb_mkdir_p_local, CreatesNestedDirectoriesIdempotentlyAndRejectsInvalid) {
        char tmp_dir[] = "/tmp/sb_mkdirp_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);

        const std::string nested = std::string(tmp_dir) + "/a/b/c";
        EXPECT_EQ(sb_mkdir_p_local(nested.c_str()), 0);
        EXPECT_TRUE(pathExists(nested));
        EXPECT_EQ(sb_mkdir_p_local(nested.c_str()), 0);
        EXPECT_EQ(sb_mkdir_p_local(nullptr), -1);
        EXPECT_EQ(sb_mkdir_p_local(""), -1);
        EXPECT_EQ(sb_rm_rf_safe(tmp_dir), 0);
    }

} // namespace sb_mkdir_p_local_test

namespace sb_rm_rf_safe_test {

    TEST(sb_rm_rf_safe, RemovesTreesWithZeroPermDirsPreservesSymlinkTargetsAndRefusesRoot) {
        EXPECT_EQ(sb_rm_rf_safe(nullptr), -1);
        EXPECT_EQ(sb_rm_rf_safe(""), -1);
        EXPECT_EQ(sb_rm_rf_safe("/"), -1);
        EXPECT_EQ(sb_rm_rf_safe("/tmp/nonexistent_sb_rm_rf_999999"), 0);

        char tmp_dir[] = "/tmp/sb_rmrf_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);

        const std::string outside = std::string(tmp_dir) + "_outside.txt";
        writeFile(outside, "keep_me\n");

        const std::string locked = std::string(tmp_dir) + "/locked";
        ASSERT_EQ(mkdir(locked.c_str(), 0755), 0);
        writeFile(locked + "/inner.txt", "bye");
        ASSERT_EQ(symlink(outside.c_str(), (std::string(tmp_dir) + "/link_out").c_str()), 0);
        ASSERT_EQ(chmod(locked.c_str(), 0000), 0);

        EXPECT_EQ(sb_rm_rf_safe(tmp_dir), 0);
        EXPECT_FALSE(pathExists(tmp_dir));
        EXPECT_TRUE(pathExists(outside));
        EXPECT_EQ(readFile(outside), "keep_me\n");

        unlink(outside.c_str());
    }

} // namespace sb_rm_rf_safe_test

namespace sb_read_entire_file_test {

    TEST(sb_read_entire_file, ReadsRegularEmptyAndBinaryFilesAndHandlesErrors) {
        char tmp_dir[] = "/tmp/sb_readf_XXXXXX";
        ASSERT_NE(mkdtemp(tmp_dir), nullptr);

        const std::string f = std::string(tmp_dir) + "/data.bin";
        const std::string payload = std::string("ab\0cd", 5);
        writeFile(f, payload);

        size_t len = 0;
        char *buf = sb_read_entire_file(f.c_str(), &len);
        ASSERT_NE(buf, nullptr);
        EXPECT_EQ(len, 5U);
        EXPECT_EQ(std::memcmp(buf, payload.data(), 5), 0);
        EXPECT_EQ(buf[5], '\0');
        std::free(buf);

        const std::string empty_f = std::string(tmp_dir) + "/empty.txt";
        writeFile(empty_f, "");
        char *ebuf = sb_read_entire_file(empty_f.c_str(), &len);
        ASSERT_NE(ebuf, nullptr);
        EXPECT_EQ(len, 0U);
        EXPECT_EQ(ebuf[0], '\0');
        std::free(ebuf);

        EXPECT_EQ(sb_read_entire_file(nullptr, &len), nullptr);
        EXPECT_EQ(sb_read_entire_file((std::string(tmp_dir) + "/missing").c_str(), &len), nullptr);

        unlink(f.c_str());
        unlink(empty_f.c_str());
        rmdir(tmp_dir);
    }

} // namespace sb_read_entire_file_test

namespace sb_sidecar_path_test {

    TEST(sb_sidecar_path, FormatsExpectedMetadataPath) {
        char out[256] = {};
        sb_sidecar_path("/var/tmp/sandbox_abc", "/etc/hosts", out, sizeof(out));
        EXPECT_STREQ(out, "/var/tmp/sandbox_abc/.sandbox_meta/etc/hosts.crc32");
    }

} // namespace sb_sidecar_path_test

namespace sb_write_sidecar_crc_test {

class sb_write_sidecar_crc : public SandboxFixture {};

    TEST_F(sb_write_sidecar_crc, CreatesParentDirectoriesAndStoresHexChecksum) {
        const char *root = Sandbox_get_root(sandbox_);
        ::sb_write_sidecar_crc(root, "/deep/nested/file.conf", 0x00ABCDEFU);
        EXPECT_TRUE(sb_sidecar_exists(root, "/deep/nested/file.conf"));
        EXPECT_EQ(sb_read_sidecar_crc(root, "/deep/nested/file.conf"), 0x00ABCDEFU);
    }

} // namespace sb_write_sidecar_crc_test

namespace sb_read_sidecar_crc_test {

    class sb_read_sidecar_crc : public SandboxFixture {};

    TEST_F(sb_read_sidecar_crc, ReturnsZeroWhenMissingAndValueWhenPresent) {
        const char *root = Sandbox_get_root(sandbox_);
        EXPECT_EQ(::sb_read_sidecar_crc(root, "/missing/file"), 0U);
        sb_write_sidecar_crc(root, "/present/file", 0x11223344U);
        EXPECT_EQ(::sb_read_sidecar_crc(root, "/present/file"), 0x11223344U);
    }

} // namespace sb_read_sidecar_crc_test

namespace sb_sidecar_exists_test {

    class sb_sidecar_exists : public SandboxFixture {};

    TEST_F(sb_sidecar_exists, DistinguishesAbsentFromZeroCrcSidecar) {
        const char *root = Sandbox_get_root(sandbox_);
        EXPECT_FALSE(::sb_sidecar_exists(root, "/empty/file"));
        sb_write_sidecar_crc(root, "/empty/file", 0U);
        EXPECT_TRUE(::sb_sidecar_exists(root, "/empty/file"));
        EXPECT_EQ(sb_read_sidecar_crc(root, "/empty/file"), 0U);
    }

} // namespace sb_sidecar_exists_test

namespace sb_is_protected_shadow_path_test {

    TEST(sb_is_protected_shadow_path, MatchesAllProtectedShadowFilesAndRejectsOthers) {
        EXPECT_TRUE(sb_is_protected_shadow_path("/etc/shadow"));
        EXPECT_TRUE(sb_is_protected_shadow_path("/etc/gshadow"));
        EXPECT_TRUE(sb_is_protected_shadow_path("/etc/shadow-"));
        EXPECT_TRUE(sb_is_protected_shadow_path("/etc/gshadow-"));
        EXPECT_TRUE(sb_is_protected_shadow_path("/etc/.pwd.lock"));

        EXPECT_FALSE(sb_is_protected_shadow_path("/etc/passwd"));
        EXPECT_FALSE(sb_is_protected_shadow_path("/etc/hosts"));
        EXPECT_FALSE(sb_is_protected_shadow_path(""));
        EXPECT_FALSE(sb_is_protected_shadow_path(nullptr));
    }

} // namespace sb_is_protected_shadow_path_test

namespace sb_resolve_self_exe_test {

    TEST(sb_resolve_self_exe, ReturnsValidAbsoluteExecutableAndRejectsInvalidBuffers) {
        char exe[4096] = {};
        ASSERT_TRUE(sb_resolve_self_exe(exe, sizeof(exe)));
        EXPECT_EQ(exe[0], '/');
        EXPECT_EQ(std::string(exe).find(" (deleted)"), std::string::npos);
        EXPECT_EQ(access(exe, X_OK), 0);

        EXPECT_FALSE(sb_resolve_self_exe(nullptr, sizeof(exe)));
        EXPECT_FALSE(sb_resolve_self_exe(exe, 1));
        EXPECT_FALSE(sb_resolve_self_exe(exe, 0));
    }

} // namespace sb_resolve_self_exe_test
