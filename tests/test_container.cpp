#include <gtest/gtest.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sched.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#endif
#include "container.h"
#include "sandbox.h"

namespace {

TEST(ContainerTest, CreateReturnsValidHandle) {
    Container *container = Container_create("/tmp");
    ASSERT_NE(container, nullptr);
    Container_destroy(container);
}

TEST(ContainerTest, CreateStoresSandboxRoot) {
    Container *container = Container_create("/tmp/test_root");
    ASSERT_NE(container, nullptr);
    EXPECT_STREQ(container->sandbox_root, "/tmp/test_root");
    Container_destroy(container);
}

TEST(ContainerTest, CreateHandlesNullRootGracefully) {
    Container *container = Container_create(nullptr);
    ASSERT_NE(container, nullptr);
    EXPECT_EQ(container->sandbox_root[0], '\0');
    Container_destroy(container);
}

TEST(ContainerTest, CapabilityFlagsAreBoolean) {
    Container *container = Container_create("/tmp");
    ASSERT_NE(container, nullptr);
    EXPECT_TRUE(container->can_newuser == 0 || container->can_newuser == 1);
    EXPECT_TRUE(container->can_newns == 0 || container->can_newns == 1);
    EXPECT_TRUE(container->can_newuts == 0 || container->can_newuts == 1);
    Container_destroy(container);
}

TEST(ContainerTest, EnterWithNullIsNoOp) {
    EXPECT_EQ(Container_enter(nullptr), 0);
}

TEST(ContainerTest, EnterWithNoCapabilitiesSetsActiveEnvVar) {
    Container container{};
    std::memset(&container, 0, sizeof(container));

    EXPECT_EQ(Container_enter(&container), 0);
    const char *env = std::getenv("SANDBOXSHELL_ACTIVE");
    ASSERT_NE(env, nullptr);
    EXPECT_STREQ(env, "1");
    unsetenv("SANDBOXSHELL_ACTIVE");
}

TEST(ContainerTest, DestroyWithNullIsNoOp) {
    Container_destroy(nullptr);
    SUCCEED();
}

TEST(ContainerTest, IsolatesTmpWritesWhenSandboxRootIsOutsideTmp) {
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

#ifdef __linux__
TEST(ContainerTest, StrictModeEnforcesPidSeccompMasksAndEnvScrub) {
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
        // /tmp/.X11-unix must NOT be exposed in strict mode */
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

TEST(ContainerTest, DistroAgnosticCopyUpAndUnmappedChown) {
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
    char resolved_hosts[4096] = {0};
    const std::string host_real = (realpath("/etc/hosts", resolved_hosts) != nullptr)
                                      ? std::string(resolved_hosts)
                                      : std::string("/etc/hosts");
    const std::string upper_hosts = root + "/upper" + host_real;

    pid_t pid = fork();
    ASSERT_GE(pid, 0);
    if (pid == 0) {
        if (Container_enter(container) != 0) {
            _exit(10);
        }
        /* Exec a child shell so both seccomp_unotify (bare-metal Linux) and
         * the automatic LD_PRELOAD fallback (WSL2 / nested containers) apply. */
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

    // Verify host /etc/hosts was NOT modified
    std::ifstream host_in("/etc/hosts");
    ASSERT_TRUE(host_in.is_open());
    std::string host_content((std::istreambuf_iterator(host_in)), std::istreambuf_iterator<char>());
    EXPECT_EQ(host_content.find("sandbox_copyup_marker"), std::string::npos);

    // Verify the copied-up modification landed strictly inside upper/etc/hosts
    std::ifstream upper_in(upper_hosts);
    ASSERT_TRUE(upper_in.is_open());
    std::string upper_content((std::istreambuf_iterator<char>(upper_in)),
                              std::istreambuf_iterator<char>());
    EXPECT_NE(upper_content.find("sandbox_copyup_marker"), std::string::npos);

    Container_destroy(container);
    Sandbox_destroy(sandbox);
}

TEST(ContainerTest, AllowWriteBypassesOverlayForRegisteredPath) {
    Sandbox *sandbox = Sandbox_create();
    ASSERT_NE(sandbox, nullptr);

    Container *container = Container_create(Sandbox_get_root(sandbox));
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
    EXPECT_EQ(stat(direct_file.c_str(), &st), 0) << "Allowed write path did not pass through to host";
    EXPECT_NE(stat(staged_file.c_str(), &st), 0) << "Non-allowed sibling path leaked to host";

    unlink(direct_file.c_str());
    unlink(staged_file.c_str());
    rmdir(allowed_dir.c_str());
    rmdir(isolated_dir.c_str());
    rmdir(base);
    Container_destroy(container);
    Sandbox_destroy(sandbox);
}
TEST(ContainerTest, EnterDoesNotTrapUserAsNobodyWhenMountNsUnavailable) {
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
#endif

} // namespace
