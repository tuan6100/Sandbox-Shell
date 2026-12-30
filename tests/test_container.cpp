#include "container.h"
#include "sandbox.h"
#include "transaction.h"
#include <gtest/gtest.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sched.h>
#include <string>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

namespace Container_create_test {

    TEST(Container_create, ReturnsValidHandle) {
        Container *c = Container_create("/tmp");
        ASSERT_NE(c, nullptr);
        Container_destroy(c);
    }

    TEST(Container_create, StoresSandboxRoot) {
        Container *c = Container_create("/tmp/test_root");
        ASSERT_NE(c, nullptr);
        EXPECT_STREQ(c->sandbox_root, "/tmp/test_root");
        Container_destroy(c);
    }

    TEST(Container_create, HandlesNullAndEmptyRootGracefully) {
        Container *c_null = Container_create(nullptr);
        ASSERT_NE(c_null, nullptr);
        EXPECT_EQ(c_null->sandbox_root[0], '\0');
        Container_destroy(c_null);

        Container *c_empty = Container_create("");
        ASSERT_NE(c_empty, nullptr);
        EXPECT_EQ(c_empty->sandbox_root[0], '\0');
        Container_destroy(c_empty);
    }

    TEST(Container_create, TruncatesOverlongRootSafely) {
        const std::string long_path(5000, 'a');
        Container *c = Container_create(long_path.c_str());
        ASSERT_NE(c, nullptr);
        EXPECT_LT(std::strlen(c->sandbox_root), sizeof(c->sandbox_root));
        EXPECT_EQ(c->sandbox_root[sizeof(c->sandbox_root) - 1], '\0');
        Container_destroy(c);
    }

    TEST(Container_create, InitializesCapabilityFlagsAndDefaults) {
        Container *c = Container_create("/tmp");
        ASSERT_NE(c, nullptr);
        EXPECT_TRUE(c->can_newuser == 0 || c->can_newuser == 1);
        EXPECT_TRUE(c->can_newns == 0 || c->can_newns == 1);
        EXPECT_TRUE(c->can_newuts == 0 || c->can_newuts == 1);
        EXPECT_TRUE(c->can_newnet == 0 || c->can_newnet == 1);
        EXPECT_TRUE(c->can_newipc == 0 || c->can_newipc == 1);
        EXPECT_TRUE(c->can_newpid == 0 || c->can_newpid == 1);
        EXPECT_TRUE(c->apparmor_userns_restricted == 0 || c->apparmor_userns_restricted == 1);
        EXPECT_EQ(c->strict_mode, 0);
        EXPECT_EQ(c->allowed_write_count, 0);
        Container_destroy(c);
    }

} // namespace Container_create_test

namespace Container_add_allow_write_test {

    TEST(Container_add_allow_write, NullContainerAndNullOrEmptyPathAreSafeNoOps) {
        Container_add_allow_write(nullptr, "/tmp");
        Container_add_allow_write(nullptr, nullptr);
        Container *c = Container_create("/tmp");
        ASSERT_NE(c, nullptr);
        Container_add_allow_write(c, nullptr);
        Container_add_allow_write(c, "");
        EXPECT_EQ(c->allowed_write_count, 0);
        Container_destroy(c);
    }

    TEST(Container_add_allow_write, StoresPathsAndRespectsCapacityLimit) {
        Container *c = Container_create("/tmp");
        ASSERT_NE(c, nullptr);

        for (int i = 0; i < 270; ++i) {
            std::string p = "/tmp/allow_dir_" + std::to_string(i);
            Container_add_allow_write(c, p.c_str());
        }
        EXPECT_EQ(c->allowed_write_count, 256);
        EXPECT_STREQ(c->allowed_writes[0], "/tmp/allow_dir_0");
        EXPECT_STREQ(c->allowed_writes[255], "/tmp/allow_dir_255");

        Container_destroy(c);
    }

    TEST(Container_add_allow_write, BypassesOverlayForRegisteredPath) {
        Sandbox *sandbox = Sandbox_create();
        ASSERT_NE(sandbox, nullptr);

        Container *container = ::Container_create(Sandbox_get_root(sandbox));
        ASSERT_NE(container, nullptr);
        if (!container->can_newns) {
            Container_destroy(container);
            Sandbox_destroy(sandbox);
            GTEST_SKIP() << "Mount namespace unavailable in this environment";
        }

        char tmpl[] = "/tmp/sb_gtest_aw_XXXXXX";
        char *base = mkdtemp(tmpl);
        ASSERT_NE(base, nullptr);
        const std::string allowed_dir = std::string(base) + "/direct";
        const std::string isolated_dir = std::string(base) + "/isolated";
        ASSERT_EQ(mkdir(allowed_dir.c_str(), 0755), 0);
        ASSERT_EQ(mkdir(isolated_dir.c_str(), 0755), 0);

        Container_add_allow_write(container, allowed_dir.c_str());
        const std::string direct_file = allowed_dir + "/live.txt";
        const std::string staged_file = isolated_dir + "/staged.txt";
        pid_t pid = fork();
        ASSERT_GE(pid, 0);
        if (pid == 0) {
            if (chdir(base) != 0) {
                _exit(9);
            }
            if (Container_enter(container) != 0) {
                _exit(10);
            }
            std::ofstream f1(direct_file, std::ios::binary | std::ios::trunc);
            if (!f1.is_open()) {
                _exit(11);
            }
            f1 << "direct_ok\n";
            f1.close();

            std::ofstream f2(staged_file, std::ios::binary | std::ios::trunc);
            if (!f2.is_open()) {
                _exit(12);
            }
            f2 << "staged_only\n";
            f2.close();
            _exit(0);
        }

        int status = 0;
        ASSERT_EQ(waitpid(pid, &status, 0), pid);
        ASSERT_TRUE(WIFEXITED(status));
        EXPECT_EQ(WEXITSTATUS(status), 0);

        struct stat st{};
        EXPECT_EQ(stat(direct_file.c_str(), &st), 0)
            << "Allowed write path did not pass through to host";
        EXPECT_NE(stat(staged_file.c_str(), &st), 0)
            << "Non-allowed sibling path leaked to host";

        unlink(direct_file.c_str());
        unlink(staged_file.c_str());
        rmdir(allowed_dir.c_str());
        rmdir(isolated_dir.c_str());
        rmdir(base);
        Container_destroy(container);
        Sandbox_destroy(sandbox);
    }

} // namespace Container_add_allow_write_test

namespace Container_add_snapshot_root_test {

    TEST(Container_add_snapshot_root, NullAndInvalidPathsAreIgnoredAndDeduplicatedUpToCapacity) {
        Container_add_snapshot_root(nullptr, "/tmp");

        Container *c = Container_create("/tmp");
        ASSERT_NE(c, nullptr);
        Container_add_snapshot_root(c, nullptr);
        Container_add_snapshot_root(c, "");
        Container_add_snapshot_root(c, "relative/dir");
        EXPECT_EQ(c->snapshot_root_count, 0);

        Container_add_snapshot_root(c, "/tmp/snap_dup");
        Container_add_snapshot_root(c, "/tmp/snap_dup");
        EXPECT_EQ(c->snapshot_root_count, 1);

        for (int i = 0; i < 40; ++i) {
            std::string p = "/tmp/snap_cap_" + std::to_string(i);
            Container_add_snapshot_root(c, p.c_str());
        }
        EXPECT_EQ(c->snapshot_root_count, 32);
        Container_destroy(c);
    }

    TEST(Container_add_snapshot_root, IsolatesReadsFromHostEditsDeletesAndPhantomFiles) {
        Sandbox *sandbox = Sandbox_create();
        ASSERT_NE(sandbox, nullptr);

        Container *container = Container_create(Sandbox_get_root(sandbox));
        ASSERT_NE(container, nullptr);
        if (!container->can_newns) {
            Container_destroy(container);
            Sandbox_destroy(sandbox);
            GTEST_SKIP() << "Mount namespace unavailable in this environment";
        }

        char tmpl[] = "/tmp/sb_gtest_snap_XXXXXX";
        char *ws_raw = mkdtemp(tmpl);
        ASSERT_NE(ws_raw, nullptr);
        const std::string ws = ws_raw;
        const std::string keep_f = ws + "/keep.txt";
        const std::string gone_f = ws + "/gone.txt";
        const std::string phantom_f = ws + "/phantom.txt";
        const std::string child_new_f = ws + "/child_new.txt";

        {
            std::ofstream f1(keep_f, std::ios::binary | std::ios::trunc);
            f1 << "v0_snapshot\n";
            std::ofstream f2(gone_f, std::ios::binary | std::ios::trunc);
            f2 << "still_here_at_t0\n";
        }

        ASSERT_EQ(Sandbox_create_snapshot(sandbox, ws.c_str(), 0), SANDBOX_SUCCESS);
        ASSERT_NE(sandbox->tx_isolation, nullptr);
        Container_add_snapshot_root(container, sandbox->tx_isolation->snapshot_roots[0]);

        // Mutate the REAL HOST after snapshot capture (simulating host ops or tx1 commit)
        {
            std::ofstream f1(keep_f, std::ios::binary | std::ios::trunc);
            f1 << "host_v1_mutated\n";
            std::ofstream f3(phantom_f, std::ios::binary | std::ios::trunc);
            f3 << "host_phantom_file\n";
        }
        ASSERT_EQ(unlink(gone_f.c_str()), 0);

        pid_t pid = fork();
        ASSERT_GE(pid, 0);
        if (pid == 0) {
            if (chdir(ws.c_str()) != 0) {
                _exit(9);
            }
            if (Container_enter(container) != 0) {
                _exit(10);
            }
            // Verify SANDBOXSHELL_ISOLATION=snapshot
            const char *iso = std::getenv("SANDBOXSHELL_ISOLATION");
            if (!iso || std::strcmp(iso, "snapshot") != 0) {
                _exit(11);
            }
            // 1. Repeatable read: keep.txt must still contain T0 content
            std::ifstream in1(keep_f);
            std::string s1((std::istreambuf_iterator<char>(in1)), std::istreambuf_iterator<char>());
            if (s1 != "v0_snapshot\n") {
                _exit(12);
            }
            // 2. Host deletion must NOT disappear inside snapshot sandbox
            std::ifstream in2(gone_f);
            std::string s2((std::istreambuf_iterator<char>(in2)), std::istreambuf_iterator<char>());
            if (s2 != "still_here_at_t0\n") {
                _exit(13);
            }
            // 3. Phantom host creation must NOT appear inside snapshot sandbox
            struct stat pst{};
            if (stat(phantom_f.c_str(), &pst) == 0) {
                _exit(14);
            }
            // 4. Writes inside snapshot overlay must work and stay isolated in upperdir
            std::ofstream out(child_new_f, std::ios::binary | std::ios::trunc);
            if (!out.is_open()) {
                _exit(15);
            }
            out << "sandbox_written\n";
            out.close();
            _exit(0);
        }

        int status = 0;
        ASSERT_EQ(waitpid(pid, &status, 0), pid);
        ASSERT_TRUE(WIFEXITED(status));
        EXPECT_EQ(WEXITSTATUS(status), 0);

        // Child write must not leak to host, and host mutations remain untouched
        struct stat st{};
        EXPECT_NE(stat(child_new_f.c_str(), &st), 0);
        EXPECT_EQ(stat(phantom_f.c_str(), &st), 0);

        sb_rm_rf_safe(ws.c_str());
        Container_destroy(container);
        Sandbox_destroy(sandbox);
    }

} // namespace Container_add_snapshot_root_test

namespace Container_set_strict_test {

    TEST(Container_set_strict, NullContainerIsSafeNoOp) {
        Container_set_strict(nullptr, 1);
        Container_set_strict(nullptr, 0);
        SUCCEED();
    }

    TEST(Container_set_strict, TogglesStrictModeFlag) {
        Container *c = Container_create("/tmp");
        ASSERT_NE(c, nullptr);
        EXPECT_EQ(c->strict_mode, 0);

        Container_set_strict(c, 1);
        EXPECT_EQ(c->strict_mode, 1);

        Container_set_strict(c, 42);
        EXPECT_EQ(c->strict_mode, 1);

        Container_set_strict(c, 0);
        EXPECT_EQ(c->strict_mode, 0);

        Container_destroy(c);
    }

    TEST(Container_set_strict, EnforcesPidSeccompMasksAndEnvScrub) {
        Sandbox *sandbox = Sandbox_create();
        ASSERT_NE(sandbox, nullptr);

        const std::string root = Sandbox_get_root(sandbox);
        Container *container = Container_create(root.c_str());
        ASSERT_NE(container, nullptr);
        if (!container->can_newns) {
            Container_destroy(container);
            Sandbox_destroy(sandbox);
            GTEST_SKIP() << "Mount namespace unavailable in this environment";
        }
        Container_set_strict(container, 1);
        EXPECT_EQ(container->strict_mode, 1);

        const std::string fname = "sandbox_gtest_strict_" + std::to_string(getpid()) + ".txt";
        const std::string host_tmp = "/tmp/" + fname;
        const std::string upper_tmp = root + "/upper/tmp/" + fname;
        unlink(host_tmp.c_str());
        pid_t pid = fork();
        ASSERT_GE(pid, 0);
        if (pid == 0) {
            setenv("DISPLAY", ":0", 1);
            setenv("SSH_AUTH_SOCK", "/tmp/fake-agent.sock", 1);
            if (Container_enter(container) != 0) {
                _exit(10);
            }
            if (std::getenv("DISPLAY") != nullptr || std::getenv("SSH_AUTH_SOCK") != nullptr) {
                _exit(11);
            }
            const char *strict_env = std::getenv("SANDBOXSHELL_STRICT");
            if (strict_env == nullptr || std::strcmp(strict_env, "1") != 0) {
                _exit(12);
            }
            if (container->can_newpid && getpid() != 1) {
                _exit(13);
            }
            if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) {
                _exit(14);
            }

            // Seccomp must deny ptrace and nested unshare with EPERM
            errno = 0;
            if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) == 0 || errno != EPERM) {
                _exit(15);
            }
            errno = 0;
            if (unshare(CLONE_NEWUSER) == 0 || errno != EPERM) {
                _exit(16);
            }
#ifdef SYS_fsopen
            errno = 0;
            if (syscall(SYS_fsopen, "tmpfs", 0) >= 0 || errno != EPERM) {
                _exit(20);
            }
#endif
            // All effective/permitted/bounding capabilities must be dropped to 0
            {
                std::ifstream st_in("/proc/self/status");
                std::string line;
                bool saw_capeff_zero = false;
                bool saw_capbnd_zero = false;
                while (std::getline(st_in, line)) {
                    if (line.rfind("CapEff:\t0000000000000000", 0) == 0) {
                        saw_capeff_zero = true;
                    }
                    if (line.rfind("CapBnd:\t0000000000000000", 0) == 0) {
                        saw_capbnd_zero = true;
                    }
                }
                if (!saw_capeff_zero || !saw_capbnd_zero) {
                    _exit(21);
                }
            }
            // sandbox_root under /var/tmp must be hidden from child
            struct stat st{};
            if (root.rfind("/var/tmp/", 0) == 0 && stat(root.c_str(), &st) == 0) {
                _exit(17);
            }
            // /tmp/.X11-unix must NOT be exposed in strict mode
            if (stat("/tmp/.X11-unix", &st) == 0) {
                _exit(18);
            }
            // /tmp writes must still work and land in isolated upperdir
            std::ofstream out(host_tmp, std::ios::binary | std::ios::trunc);
            if (!out.is_open()) {
                _exit(19);
            }
            out << "strict isolated\n";
            out.close();
            _exit(0);
        }

        int status = 0;
        ASSERT_EQ(waitpid(pid, &status, 0), pid);
        ASSERT_TRUE(WIFEXITED(status));
        EXPECT_EQ(WEXITSTATUS(status), 0);

        struct stat st{};
        EXPECT_NE(stat(host_tmp.c_str(), &st), 0);
        if (root.rfind("/tmp/", 0) != 0) {
            EXPECT_EQ(stat(upper_tmp.c_str(), &st), 0);
        }

        unlink(host_tmp.c_str());
        Container_destroy(container);
        Sandbox_destroy(sandbox);
    }

} // namespace Container_set_strict_test

namespace Container_enter_test {

    TEST(Container_enter, NullContainerIsNoOp) {
        EXPECT_EQ(Container_enter(nullptr), 0);
    }

    TEST(Container_enter, NoCapabilitiesSetsActiveEnvVar) {
        Container container{};
        std::memset(&container, 0, sizeof(container));

        EXPECT_EQ(::Container_enter(&container), 0);
        const char *env = std::getenv("SANDBOXSHELL_ACTIVE");
        ASSERT_NE(env, nullptr);
        EXPECT_STREQ(env, "1");
        unsetenv("SANDBOXSHELL_ACTIVE");
    }

    TEST(Container_enter, IsolatesTmpWritesWhenSandboxRootIsOutsideTmp) {
        Sandbox *sandbox = Sandbox_create();
        ASSERT_NE(sandbox, nullptr);

        const std::string root = Sandbox_get_root(sandbox);
        if (root.rfind("/tmp/", 0) == 0) {
            Sandbox_destroy(sandbox);
            GTEST_SKIP() << "sandbox_root fell back to /tmp (" << root << ")";
        }

        Container *container = Container_create(root.c_str());
        ASSERT_NE(container, nullptr);
        if (!container->can_newns) {
            Container_destroy(container);
            Sandbox_destroy(sandbox);
            GTEST_SKIP() << "Mount namespace unavailable in this environment";
        }

        const std::string filename = "sandbox_gtest_tmp_iso_" + std::to_string(getpid()) + ".txt";
        const std::string host_path = "/tmp/" + filename;
        const std::string upper_path = root + "/upper/tmp/" + filename;
        unlink(host_path.c_str());
        pid_t pid = fork();
        ASSERT_GE(pid, 0);
        if (pid == 0) {
            if (Container_enter(container) != 0) {
                _exit(2);
            }
            struct stat tmp_st{};
            if (stat("/tmp", &tmp_st) != 0 || (tmp_st.st_mode & 01777) != 01777) {
                _exit(3);
            }
            std::ofstream out(host_path, std::ios::binary | std::ios::trunc);
            if (!out.is_open()) {
                _exit(4);
            }
            out << "isolated tmp write\n";
            out.close();
            _exit(0);
        }

        int status = 0;
        ASSERT_EQ(waitpid(pid, &status, 0), pid);
        ASSERT_TRUE(WIFEXITED(status));
        EXPECT_EQ(WEXITSTATUS(status), 0);

        struct stat st{};
        EXPECT_NE(stat(host_path.c_str(), &st), 0)
            << "Write to /tmp leaked onto host: " << host_path;
        EXPECT_EQ(stat(upper_path.c_str(), &st), 0)
            << "Expected isolated write in overlay upperdir: " << upper_path;

        unlink(host_path.c_str());
        Container_destroy(container);
        Sandbox_destroy(sandbox);
    }

    TEST(Container_enter, DistroAgnosticCopyUpAndUnmappedChown) {
        Sandbox *sandbox = Sandbox_create();
        ASSERT_NE(sandbox, nullptr);

        Container *container = Container_create(Sandbox_get_root(sandbox));
        ASSERT_NE(container, nullptr);
        if (!container->can_newns || !container->can_newuser) {
            Container_destroy(container);
            Sandbox_destroy(sandbox);
            GTEST_SKIP() << "User/mount namespaces unavailable in this environment";
        }

        const std::string root = Sandbox_get_root(sandbox);
        char resolved_hosts[4096] = {};
        const std::string host_real = realpath("/etc/hosts", resolved_hosts) != nullptr
                                          ? std::string(resolved_hosts)
                                          : std::string("/etc/hosts");
        const std::string upper_hosts = root + "/upper" + host_real;
        pid_t pid = fork();
        ASSERT_GE(pid, 0);
        if (pid == 0) {
            if (Container_enter(container) != 0) {
                _exit(10);
            }
            execlp("sh", "sh", "-c",
                   "set -e; "
                   "test -w /etc/hosts; "
                   "printf '\\n# sandbox_copyup_marker\\n' >> /etc/hosts; "
                   "grep -q sandbox_copyup_marker /etc/hosts; "
                   "touch /tmp/sb_chown_test; "
                   "chown 105:108 /tmp/sb_chown_test",
                   static_cast<char *>(nullptr));
            _exit(127);
        }

        int status = 0;
        ASSERT_EQ(waitpid(pid, &status, 0), pid);
        ASSERT_TRUE(WIFEXITED(status));
        EXPECT_EQ(WEXITSTATUS(status), 0);

        std::ifstream host_in("/etc/hosts");
        ASSERT_TRUE(host_in.is_open());
        std::string host_content((std::istreambuf_iterator(host_in)),
                                 std::istreambuf_iterator<char>());
        EXPECT_EQ(host_content.find("sandbox_copyup_marker"), std::string::npos);

        std::ifstream upper_in(upper_hosts);
        ASSERT_TRUE(upper_in.is_open());
        std::string upper_content((std::istreambuf_iterator(upper_in)),
                                  std::istreambuf_iterator<char>());
        EXPECT_NE(upper_content.find("sandbox_copyup_marker"), std::string::npos);

        Container_destroy(container);
        Sandbox_destroy(sandbox);
    }

    TEST(Container_enter, DoesNotTrapUserAsNobodyWhenMountNsUnavailable) {
        Container container{};
        std::memset(&container, 0, sizeof(container));
        container.can_newuser = 1;
        container.can_newns = 0;
        container.can_newuts = 1;
        container.strict_mode = 0;

        uid_t orig_uid = getuid();
        pid_t pid = fork();
        ASSERT_GE(pid, 0);
        if (pid == 0) {
            if (Container_enter(&container) != 0) {
                _exit(2);
            }
            if (getuid() != orig_uid) {
                _exit(3);
            }
            _exit(0);
        }

        int status = 0;
        ASSERT_EQ(waitpid(pid, &status, 0), pid);
        ASSERT_TRUE(WIFEXITED(status));
        EXPECT_EQ(WEXITSTATUS(status), 0);

        // In strict mode, missing mount namespace capability must fail closed
        container.strict_mode = 1;
        pid_t strict_pid = fork();
        ASSERT_GE(strict_pid, 0);
        if (strict_pid == 0) {
            Container_enter(&container);
            _exit(0);
        }
        int strict_status = 0;
        ASSERT_EQ(waitpid(strict_pid, &strict_status, 0), strict_pid);
        ASSERT_TRUE(WIFEXITED(strict_status));
        EXPECT_NE(WEXITSTATUS(strict_status), 0);
    }

} // namespace Container_enter_test

namespace Container_destroy_test {

    TEST(Container_destroy, NullPointerIsSafeNoOp) {
        Container_destroy(nullptr);
        SUCCEED();
    }

    TEST(Container_destroy, FreesAllocatedAllowWriteEntriesWithoutLeak) {
        Container *c = Container_create("/tmp");
        ASSERT_NE(c, nullptr);
        Container_add_allow_write(c, "/tmp/dir_a");
        Container_add_allow_write(c, "/tmp/dir_b");
        Container_add_allow_write(c, "/var/tmp/dir_c");
        EXPECT_EQ(c->allowed_write_count, 3);
        Container_destroy(c);
        SUCCEED();
    }

} // namespace Container_destroy_test
