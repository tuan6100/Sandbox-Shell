#include "unotify.h"
#include <gtest/gtest.h>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sched.h>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace unotify_install_supervisor_test {

    static bool write_proc_file(const char *path, const std::string &content) {
        int fd = open(path, O_WRONLY);
        if (fd < 0) {
            return false;
        }
        ssize_t n = write(fd, content.data(), content.size());
        close(fd);
        return n == static_cast<ssize_t>(content.size());
    }

    TEST(unotify_install_supervisor, ReturnsValidStatusWithoutCrashingInChild) {
        pid_t pid = fork();
        ASSERT_GE(pid, 0);
        if (pid == 0) {
            int rc = ::unotify_install_supervisor();
            if (rc != 0 && rc != -1) {
                _exit(2);
            }
            // Basic syscalls must remain functional regardless of whether
            // seccomp_unotify succeeded (bare-metal Linux) or returned -1 (WSL2).
            struct stat st{};
            if (stat("/etc/hosts", &st) != 0) {
                _exit(3);
            }
            _exit(0);
        }

        int status = 0;
        ASSERT_EQ(waitpid(pid, &status, 0), pid);
        ASSERT_TRUE(WIFEXITED(status));
        EXPECT_EQ(WEXITSTATUS(status), 0);
    }

    TEST(unotify_install_supervisor, WorksOrDegradesGracefullyInsideUserAndMountNamespace) {
        uid_t outer_uid = getuid();
        gid_t outer_gid = getgid();

        pid_t pid = fork();
        ASSERT_GE(pid, 0);
        if (pid == 0) {
            if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0) {
                // Unprivileged namespaces disabled in this kernel -> signal skip
                _exit(77);
            }
            (void)write_proc_file("/proc/self/setgroups", "deny");
            (void)write_proc_file("/proc/self/uid_map",
                                  "0 " + std::to_string(outer_uid) + " 1\n");
            (void)write_proc_file("/proc/self/gid_map",
                                  "0 " + std::to_string(outer_gid) + " 1\n");

            int rc = ::unotify_install_supervisor();
            if (rc != 0 && rc != -1) {
                _exit(10);
            }

            // Verify file creation, metadata stat, and cleanup succeed under supervisor
            char tmpl[] = "/tmp/sb_unotify_gtest_XXXXXX";
            int fd = mkstemp(tmpl);
            if (fd < 0) {
                _exit(11);
            }
            const char *msg = "unotify_ok\n";
            if (write(fd, msg, std::strlen(msg)) != static_cast<ssize_t>(std::strlen(msg))) {
                close(fd);
                unlink(tmpl);
                _exit(12);
            }
            close(fd);
            struct stat st{};
            if (stat(tmpl, &st) != 0) {
                unlink(tmpl);
                _exit(13);
            }
            unlink(tmpl);
            _exit(0);
        }

        int status = 0;
        ASSERT_EQ(waitpid(pid, &status, 0), pid);
        ASSERT_TRUE(WIFEXITED(status));
        if (WEXITSTATUS(status) == 77) {
            GTEST_SKIP() << "Unprivileged user/mount namespaces unavailable in this environment";
        }
        EXPECT_EQ(WEXITSTATUS(status), 0);
    }

} // namespace unotify_install_supervisor_test
