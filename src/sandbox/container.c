#define _GNU_SOURCE
#include "container.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/**
 * Probe whether a given unshare flag is available by attempting it in a
 * throw-away child process.  Returns 1 if permitted, 0 otherwise.
 */
static int probe_unshare(int flag) {
    pid_t pid = fork();
    if (pid < 0) return 0;
    if (pid == 0) {
        /* Child: try to unshare, then exit 0=success / 1=fail */
        int rc = unshare(flag);
        _exit(rc == 0 ? 0 : 1);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/**
 * Write a string to a /proc pseudo-file.  Returns 0 on success, -1 on error.
 */
static int write_proc_file(const char *path, const char *content) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -1;
    ssize_t len = (ssize_t)strlen(content);
    ssize_t n = write(fd, content, (size_t)len);
    close(fd);
    return (n == len) ? 0 : -1;
}

/**
 * Set up uid_map and gid_map so the calling process appears as UID/GID 0
 * inside its user namespace, mapped from the real uid/gid outside.
 *
 * Protocol (see user_namespaces(7)):
 *   1. Write "deny" to /proc/self/setgroups   (required on Linux >= 3.19)
 *   2. Write "0 <real_uid> 1" to /proc/self/uid_map
 *   3. Write "0 <real_gid> 1" to /proc/self/gid_map
 */
/**
 * uid and gid MUST be the pre-namespace values captured before unshare().
 * After CLONE_NEWUSER is applied, getuid()/getgid() return 65534 (overflow)
 * until uid_map/gid_map are written — so we cannot call getuid() here.
 */
static void setup_id_maps(uid_t uid, gid_t gid) {
    write_proc_file("/proc/self/setgroups", "deny");

    char buf[64];
    snprintf(buf, sizeof(buf), "0 %u 1\n", (unsigned)uid);
    write_proc_file("/proc/self/uid_map", buf);

    snprintf(buf, sizeof(buf), "0 %u 1\n", (unsigned)gid);
    write_proc_file("/proc/self/gid_map", buf);
}

/**
 * Bind-mount <sandbox_root><real_dir> over <real_dir> so the child sees
 * the sandbox version of that directory.  The bind mount only exists in
 * the child's private mount namespace (CLONE_NEWNS).
 *
 * Steps:
 *   1. Build src = <sandbox_root><real_dir>  (ensure it exists)
 *   2. MS_BIND | MS_REC  mount src → dst
 *
 * Returns 0 on success, -1 on error.
 */
static void ovl_mkdir_p(const char *path);

static int bind_mount_sandbox(const char *sandbox_root, const char *real_dir) {
    if (!sandbox_root || !real_dir) return -1;

    char src[8192];
    snprintf(src, sizeof(src), "%s%s", sandbox_root, real_dir);

    /* Ensure the sandbox mirror directory exists */
    struct stat st;
    if (stat(src, &st) != 0) {
        ovl_mkdir_p(src);
    }

    /* Perform the bind mount */
    if (mount(src, real_dir, NULL, MS_BIND | MS_REC, NULL) != 0)
        return -1;

    return 0;
}

Container *Container_create(const char *sandbox_root) {
    Container *c = calloc(1, sizeof(Container));
    if (!c) {
        perror("calloc");
        return NULL;
    }

    if (sandbox_root) {
        strncpy(c->sandbox_root, sandbox_root, sizeof(c->sandbox_root) - 1);
        c->sandbox_root[sizeof(c->sandbox_root) - 1] = '\0';
    }

    /* Probe available namespaces.
     * NOTE: CLONE_NEWNET is intentionally NOT probed or used.
     *       Children inherit the real network stack so that all
     *       networking commands (curl, git, wget, ping, …) work normally. */
    c->can_newuser = probe_unshare(CLONE_NEWUSER);
    /* NEWNS and NEWUTS often require NEWUSER first on unprivileged systems */
    if (c->can_newuser) {
        c->can_newns = probe_unshare(CLONE_NEWUSER | CLONE_NEWNS);
        c->can_newuts = probe_unshare(CLONE_NEWUSER | CLONE_NEWUTS);
    } else {
        /* Try with CAP_SYS_ADMIN (root or privileged) */
        c->can_newns = probe_unshare(CLONE_NEWNS);
        c->can_newuts = probe_unshare(CLONE_NEWUTS);
    }
    return c;
}

/**
 * Recursively create directories along path (mkdir -p semantics).
 * Silently ignores EEXIST at each level.
 */
static void ovl_mkdir_p(const char *path) {
    char tmp[8192];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    if (len == 0) return;
    if (tmp[len - 1] == '/') tmp[len - 1] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
    mkdir(tmp, 0755);
}

/**
 * Recursively pre-create directory stubs into the upper overlay layer
 * up to `depth` levels deep with 0777 permissions, ensuring write access
 * inside unprivileged user namespaces. Regular files are copied on-demand
 * by OverlayFS copy-up semantics.
 */
static void pre_populate_upper_dirs(const char *real_dir, const char *upper_dir, int depth) {
    if (depth <= 0) return;
    DIR *dp = opendir(real_dir);
    if (!dp) return;
    struct dirent *ent;
    while ((ent = readdir(dp)) != NULL) {
        if (ent->d_name[0] == '.' &&
            (ent->d_name[1] == '\0' ||
             (ent->d_name[1] == '.' && ent->d_name[2] == '\0')))
            continue;
        char src[8192], dst[8192];
        snprintf(src, sizeof(src), "%s/%s", real_dir, ent->d_name);
        snprintf(dst, sizeof(dst), "%s/%s", upper_dir, ent->d_name);
        struct stat st;
        if (lstat(src, &st) != 0) continue;

        if (S_ISDIR(st.st_mode)) {
            /* Directory: create stub and recurse */
            if (mkdir(dst, 0777) != 0 && errno != EEXIST) continue;
            chmod(dst, 0777);
            pre_populate_upper_dirs(src, dst, depth - 1);
        }
    }
    closedir(dp);
}

/**
 * Mount an overlayfs over `real_dir`.  Pre-populates the upper layer
 * directory tree before mounting to prevent copy-up permission failures.
 * Returns 0 on success, -1 on failure.
 */
static int mount_overlay(const char *sandbox_root, const char *real_dir) {
    struct stat st;
    if (stat(real_dir, &st) != 0 || !S_ISDIR(st.st_mode)) return -1;

    char upper[8192], work[8192];
    snprintf(upper, sizeof(upper), "%s/upper%s", sandbox_root, real_dir);
    snprintf(work, sizeof(work), "%s/.work%s", sandbox_root, real_dir);

    ovl_mkdir_p(upper);
    ovl_mkdir_p(work);

    /* Pre-create upper dirs BEFORE mount so copy-up is never triggered
     * on directories owned by host-root.                                 */
    pre_populate_upper_dirs(real_dir, upper, 3);

    char opts[20480];
    /* userxattr is required for unprivileged user-namespace overlay (>=5.11) */
    snprintf(opts, sizeof(opts), "lowerdir=%s,upperdir=%s,workdir=%s,userxattr", real_dir, upper, work);
    if (mount("overlay", real_dir, "overlay", 0, opts) == 0) return 0;

    /* Fallback: without userxattr (root or older kernel) */
    snprintf(opts, sizeof(opts), "lowerdir=%s,upperdir=%s,workdir=%s", real_dir, upper, work);
    return mount("overlay", real_dir, "overlay", 0, opts);
}

/**
 * Mount a tmpfs at `path`.  Writes land in memory, never on the real FS.
 * Used for purely volatile paths (/var/log, /var/cache, /run, /tmp).
 */
static int mount_tmpfs(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISDIR(st.st_mode)) return -1;
    return mount("tmpfs", path, "tmpfs", MS_NOSUID | MS_NODEV, "size=256m,mode=0755");
}

/**
 * Returns 1 if `cwd` resides on a Windows DrvFS mount (under /mnt/) and
 * therefore cannot use overlayfs.  These paths need the legacy bind-mount
 * approach.  All other paths are handled by overlay mounts.
 */
static int cwd_needs_bind_mount(const char *cwd) {
    return strncmp(cwd, "/mnt/", 5) == 0;
}

/**
 * Write a minimal POSIX-shell sudo wrapper into {sandbox_root}/.sandbox_bin/
 * and prepend that directory to PATH so every subprocess inherits the fake
 * sudo regardless of whether the /usr overlayfs mount succeeded.
 *
 * Inside the user namespace the child process is already mapped to UID 0.
 * Calling the real /usr/bin/sudo fails because:
 *   a) The setuid bit is ignored by the kernel in user namespaces.
 *   b) sudo tries setresuid(-1, 1, -1) which is invalid in our uid_map.
 *
 * The wrapper:
 *   - strips common flags (-E, -n, -H, -k, -K)
 *   - skips -u/-g arguments (user/group — ignored; we are already UID 0)
 *   - handles -i/-s by launching $SHELL
 *   - exec's the remaining command directly
 */
static void install_fake_sudo(const char *sandbox_root) {
    static const char FAKE_SUDO[] =
        "#!/bin/sh\n"
        "# sandboxshell fake sudo\n"
        "# Inside the user namespace we are already UID 0.\n"
        "# Strip common flags and exec the real command.\n"
        "while [ $# -gt 0 ]; do\n"
        "    case \"$1\" in\n"
        "        -E|-n|-H|-k|-K) shift ;;\n"
        "        -u|-g|-r|-t|-p|-c|-h|-P) shift; shift 2>/dev/null || shift ;;\n"
        "        -i|-s) shift; exec \"${SHELL:-/bin/sh}\" \"$@\" ;;\n"
        "        --) shift; break ;;\n"
        "        -*) shift ;;\n"
        "        *) break ;;\n"
        "    esac\n"
        "done\n"
        "exec \"$@\"\n";

    /* Place the wrapper in a hidden infrastructure directory that is
     * excluded from commit walks (see sandbox_walk_cb skip list). */
    char bin_dir[8192];
    snprintf(bin_dir, sizeof(bin_dir), "%s/.sandbox_bin", sandbox_root);
    ovl_mkdir_p(bin_dir);

    char dest[8192];
    snprintf(dest, sizeof(dest), "%s/sudo", bin_dir);

    int fd = open(dest, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0) return;
    write(fd, FAKE_SUDO, sizeof(FAKE_SUDO) - 1);
    close(fd);

    /* Prepend .sandbox_bin to PATH so every subprocess finds it first */
    const char *cur_path = getenv("PATH");
    char new_path[8192];
    snprintf(new_path, sizeof(new_path), "%s:%s", bin_dir, cur_path ? cur_path : "/usr/local/bin:/usr/bin:/bin");
    setenv("PATH", new_path, 1 /* overwrite */);
}

int Container_enter(Container *c) {
    if (!c) return 0;

    /* Capture real UID/GID before unshare */
    uid_t real_uid = getuid();
    gid_t real_gid = getgid();

    int flags = 0;
    if (c->can_newuser) flags |= CLONE_NEWUSER;
    if (c->can_newns) flags |= CLONE_NEWNS;
    if (c->can_newuts) flags |= CLONE_NEWUTS;

    if (flags == 0) {
        setenv("SANDBOXSHELL_ACTIVE", "1", 1);
        return 0;
    }

    if (unshare(flags) != 0) {
        setenv("SANDBOXSHELL_ACTIVE", "1", 1);
        return -1;
    }

    /* Remap UID/GID in user namespace */
    if (c->can_newuser)
        setup_id_maps(real_uid, real_gid);

    /* Set up mount namespace overlayfs */
    if (c->can_newns && c->sandbox_root[0] != '\0') {
        /* Make mounts private to prevent host mount event leakage/propagation */
        mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);

        install_fake_sudo(c->sandbox_root);

        const char *home = getenv("HOME");
        if (home && home[0] == '/') {
            mount_overlay(c->sandbox_root, home);
        }

        if (mount_overlay(c->sandbox_root, "/usr") != 0) {
            mount_overlay(c->sandbox_root, "/usr/local");
        }

        mount_overlay(c->sandbox_root, "/opt");
        mount_overlay(c->sandbox_root, "/etc");
        mount_overlay(c->sandbox_root, "/var/lib");

        static const char *var_tmpfs[] = {
            "/var/log",
            "/var/cache",
            "/run",
            NULL
        };
        for (int i = 0; var_tmpfs[i]; i++) {
            mount_tmpfs(var_tmpfs[i]);
        }
        /* NOTE: Do NOT mount tmpfs over /tmp or /var/tmp because c->sandbox_root
         * resides in /tmp (e.g. /tmp/sandbox_XXXXXX). Mounting tmpfs over /tmp
         * would hide the sandbox root and break mirror and overlay access. */
    }

    /* Bind-mount for Windows DrvFS paths or CWD handling */
    if (c->can_newns && c->sandbox_root[0] != '\0') {
        char cwd[4096];
        if (getcwd(cwd, sizeof(cwd)) != NULL) {
            if (cwd_needs_bind_mount(cwd)) {
                if (bind_mount_sandbox(c->sandbox_root, cwd) == 0) {
                    chdir(cwd);
                } else {
                    /* Fallback to direct chdir into mirror directory */
                    char mirror_cwd[8192];
                    snprintf(mirror_cwd, sizeof(mirror_cwd), "%s%s", c->sandbox_root, cwd);
                    chdir(mirror_cwd);
                }
            } else {
                /* Non-DrvFS path: if cwd is not already under /tmp, ensure it's overlayed */
                if (strncmp(cwd, "/tmp", 4) != 0) {
                    mount_overlay(c->sandbox_root, cwd);
                }
                /* Re-enter cwd so current->fs->pwd moves into the mounted layer */
                chdir(cwd);
            }
        }
    } else if (c->sandbox_root[0] != '\0') {
        /* No mount namespace available: fallback to direct mirror chdir */
        char cwd[4096];
        if (getcwd(cwd, sizeof(cwd)) != NULL) {
            char mirror_cwd[8192];
            snprintf(mirror_cwd, sizeof(mirror_cwd), "%s%s", c->sandbox_root, cwd);
            chdir(mirror_cwd);
        }
    }

    if (c->can_newuts)
        sethostname("sandbox", 7);

    setenv("SANDBOXSHELL_ACTIVE", "1", 1);

    return 0;
}

void Container_destroy(Container *c) {
    free(c);
}
