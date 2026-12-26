#ifndef UNOTIFY_H
#define UNOTIFY_H

/**
 * @brief Install a distro-agnostic seccomp_unotify supervisor for the current
 *        unprivileged user-namespace process tree.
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
 * @return 0 on success, -1 if seccomp_unotify is unavailable on this kernel
 *         or could not be installed (non-fatal).
 */
int unotify_install_supervisor();

#endif /* UNOTIFY_H */
