#ifndef UNOTIFY_H
#define UNOTIFY_H

/**
 * @file unotify.h
 * @brief Seccomp User-Notification Supervisor for SandboxShell
 *
 * Provides a distro-agnostic kernel syscall supervisor (SECCOMP_RET_USER_NOTIF)
 * for unprivileged user-namespace OverlayFS sandboxes, enabling transparent
 * copy-up of host-root lowerdir files and virtualized chown/fchown handling.
 */

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Install a distro-agnostic seccomp_unotify supervisor for the current
 * unprivileged user-namespace process tree.
 *
 * The supervisor runs in a detached helper process sharing the same mount and
 * user namespaces. It intercepts write-mode opens and metadata/ownership
 * syscalls on unmapped host-root (overflow UID) lowerdir files inside
 * OverlayFS, performing on-demand atomic copy-up and virtualizing unmapped
 * chown/fchown calls so package managers and build tools work identically
 * across Linux distributions without distro-specific path lists.
 *
 * The supervisor terminates automatically on POLLHUP as soon as the calling
 * process and all of its descendants exit.
 *
 * @return 0 on success
 * @return -1 if seccomp_unotify is unavailable on this kernel or could not be installed (non-fatal).
 */
int unotify_install_supervisor();

#ifdef __cplusplus
}
#endif

#endif /* UNOTIFY_H */
