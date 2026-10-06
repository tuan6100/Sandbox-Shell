#ifndef CONTAINER_H
#define CONTAINER_H

/**
 * Linux namespace-based process container for SandboxShell.
 * Provides filesystem isolation using user, mount, and UTS namespaces.
 */

typedef struct {
    char sandbox_root[4096]; /* path to sandbox root directory      */
    int can_newuser;         /* 1 = CLONE_NEWUSER is permitted       */
    int can_newns;           /* 1 = CLONE_NEWNS  is permitted        */
    int can_newuts;          /* 1 = CLONE_NEWUTS is permitted        */
} Container;

/**
 * Probe available namespaces and return an initialized Container.
 *
 * @param sandbox_root  Absolute path to the sandbox mirror root (the same
 *                      root used by the filesystem sandbox).
 * @return              Heap-allocated Container (never NULL — always
 *                      succeeds with whatever namespaces are available).
 */
Container *Container_create(const char *sandbox_root);

/**
 * Enter the container.  Must be called in the child process after fork(),
 * before execvp().
 *
 * Actions performed (each only if the corresponding capability is set):
 *
 *   1. unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWUTS)
 *   2. [NEWUSER] Write uid_map / setgroups / gid_map so the child's
 *      real UID maps to UID 0 inside the user namespace.
 *   3. [NEWNS]   Bind-mount <sandbox_root><cwd> over <cwd> so apps
 *                see the sandboxed version of the current directory.
 *   4. [NEWUTS]  Set hostname to "sandbox".
 *   5. Set SANDBOXSHELL_ACTIVE=1 in the environment.
 *   6. Network: real network stack is inherited — all networking commands
 *      work normally (no CLONE_NEWNET is applied).
 *   7. GUI: DISPLAY and WAYLAND_DISPLAY are left intact (inherited).
 *
 * @return 0 on success, -1 if a critical namespace operation failed
 *         (the child should still execvp — degraded isolation is better
 *          than no execution).
 */
int Container_enter(Container *c);

/**
 * Free the Container struct.  No-op if c is NULL.
 * The container itself is purely per-child; destroying the parent-side
 * struct does not affect any running child processes.
 */
void Container_destroy(Container *c);

#endif /* CONTAINER_H */
