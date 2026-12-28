#ifndef SANDBOX_H
#define SANDBOX_H

/**
 * Core Filesystem Sandbox Lifecycle, Configuration & Auth API for SandboxShell
 *
 * This header defines the core Sandbox handle and lifecycle primitives:
 *   - Ephemeral Sandbox Root Management (/var/tmp/sandbox_XXXXXX)
 *   - Explicit Allow-Write Path Registration & Canonicalization
 *   - Multi-Tier OS Credential Verification (PAM / Shadow / unix_chkpwd / Passwordless)
 *   - CRC-32 Content Checksums & Mirror Metadata Sidecars
 *
 * For staging, diff inspection, atomic commit, commit isolation locking,
 * savepoints, and rollback APIs, see transaction.h.
 */

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @enum SandboxError
 * @brief Error classification codes returned by Sandbox lifecycle operations.
 */
typedef enum {
    SANDBOX_SUCCESS = 0, // Operation completed successfully
    SANDBOX_ERROR_CREATE = 1, // Failed to create sandbox directory or mirror
    SANDBOX_ERROR_COPY = 2, // Failed to mirror or copy file into sandbox
    SANDBOX_ERROR_CHROOT = 3, // Chroot or namespace transition failed
    SANDBOX_ERROR_EXECUTE = 4, // Fork or exec failure during command execution
    SANDBOX_ERROR_CLEANUP = 5, // Failed to unmount or remove sandbox tree
    SANDBOX_ERROR_INVALID_PATH = 6, // Provided path is invalid or non-existent
} SandboxError;

/**
 * @struct Sandbox
 * @brief Represents an active filesystem sandbox instance.
 *
 * @var Sandbox::sandbox_root
 *   Absolute path on the host filesystem where sandbox mirror files, overlay
 *   upperdirs, metadata sidecars, and checkpoints reside.
 * @var Sandbox::allowed_writes
 *   Array of real host paths explicitly permitted for direct, unsandboxed writes.
 * @var Sandbox::allowed_write_count
 *   Number of entries currently stored in allowed_writes.
 * @var Sandbox::is_active
 *   Flag indicating whether the sandbox environment is active (1) or closed (0).
 * @var Sandbox::sandbox_pid
 *   PID of active child process inside the sandbox, or -1.
 */
typedef struct {
    char sandbox_root[4096]; // Path to sandbox root directory (PATH_MAX)
    char *allowed_writes[256]; // Paths allowed to be written to directly
    int allowed_write_count; // Count of active allowed_writes paths
    int is_active; // 1 = active; 0 = inactive / destroyed
    pid_t sandbox_pid; // Process ID of sandboxed child
    int savepoint_counter; // Per-instance savepoint auto-increment counter
    int hist_counter; // Per-instance command history checkpoint counter
    int64_t baseline_sec; // Session baseline timestamp (CLOCK_REALTIME sec)
    int64_t baseline_nsec; // Session baseline timestamp (CLOCK_REALTIME nsec)
} Sandbox;

/**
 * @brief Create and initialize a new filesystem sandbox environment.
 * @return Pointer to Sandbox, or NULL on error.
 */
Sandbox *Sandbox_create();

/**
 * @brief Register a real host filesystem path for direct (unsandboxed) writes.
 * @param sandbox Active sandbox.
 * @param path Absolute or relative path on host (canonicalized internally).
 * @return SANDBOX_SUCCESS, or SANDBOX_ERROR_INVALID_PATH.
 */
SandboxError Sandbox_allow_write(Sandbox *sandbox, const char *path);

/**
 * @brief Get absolute root directory path of the sandbox.
 * @param sandbox Active sandbox.
 * @return String pointer to sandbox root path.
 */
const char *Sandbox_get_root(Sandbox *sandbox);

/**
 * @brief Clean up and destroy the sandbox environment.
 * @param sandbox Active sandbox.
 * @return SANDBOX_SUCCESS on success.
 */
SandboxError Sandbox_destroy(Sandbox *sandbox);

/**
 * @brief Get human-readable description for SandboxError enum.
 * @param error Error enum value.
 * @return Constant string description.
 */
const char *Sandbox_strerror(SandboxError error);

/**
 * @brief Verify host operating system credentials.
 *
 * Multi-Tier Authentication Protocol:
 *   0. Empty password on a passwordless/unset account (NP / L / LK / empty shadow).
 *   1. /etc/shadow via getspnam(3) and crypt(3) (if caller has shadow group access).
 *   2. unix_chkpwd setuid helper pipe (works for unprivileged users on PAM systems).
 *   3. /etc/passwd crypt(3) hash fallback (for non-shadow legacy Unix systems).
 *
 * @param username Host OS username.
 * @param password Login password to authenticate.
 * @return 1 if valid, 0 if invalid or denied.
 */
int Sandbox_verify_password(const char *username, const char *password);

/**
 * @brief Check whether a local OS user account has no password set
 *        (empty password in /etc/passwd or /etc/shadow, or locked cloud/WSL
 *        account with no password hash such as "!", "!!", "*", "!*").
 * @param username Host OS username.
 * @return 1 if the user has no password set, 0 otherwise (fail-closed).
 */
int Sandbox_user_has_no_password(const char *username);

/**
 * @brief Record baseline CRC-32 checksum for a mirrored host file into a sidecar.
 * @param sandbox Active sandbox.
 * @param real_path Absolute host path of mirrored file.
 */
void Sandbox_write_mirror_hash(Sandbox *sandbox, const char *real_path);

/**
 * @brief Check if a baseline sidecar CRC file exists for real_path.
 * @param sandbox Active sandbox.
 * @param real_path Absolute host path.
 * @return 1 if sidecar exists, 0 otherwise.
 */
int Sandbox_has_sidecar(Sandbox *sandbox, const char *real_path);

/**
 * @brief Read baseline CRC-32 value from sidecar file.
 * @param sandbox Active sandbox.
 * @param real_path Absolute host path.
 * @return Baseline CRC-32 scalar, or 0 if absent.
 */
uint32_t Sandbox_read_sidecar_crc(Sandbox *sandbox, const char *real_path);

/**
 * @brief Calculate IEEE 802.3 CRC-32 checksum of a file.
 * @param path File path to hash.
 * @return Computed CRC-32 value.
 */
uint32_t Sandbox_calc_crc(const char *path);

/**
 * @brief Remove baseline CRC sidecar for a given path.
 * @param sandbox Active sandbox.
 * @param real_path Absolute host path.
 */
void Sandbox_remove_sidecar(Sandbox *sandbox, const char *real_path);

/* ============================================================================
 * Low-Level Sandbox FS, Baseline & Sidecar Helpers (shared with transaction.c)
 * ============================================================================ */

/**
 * @brief Advance the sandbox session baseline timestamp to current CLOCK_REALTIME.
 *
 * Called at sandbox creation, after a successful commit, and after a full
 * rollback so OverlayFS conflict detection only flags host file modifications
 * occurring after the latest synchronized baseline.
 *
 * @param sandbox Active sandbox instance (no-op if NULL).
 */
void sb_refresh_baseline(Sandbox *sandbox);

/**
 * @brief Recursively create a directory path and all missing parent components
 *        with mode 0755 (equivalent to `mkdir -p`, ignoring EEXIST).
 *
 * @param path Directory path to create (must be non-empty and < 8192 bytes).
 * @return 0 on success, -1 on invalid path or mkdir failure.
 */
int sb_mkdir_p_local(const char *path);

/**
 * @brief Safely and recursively delete a file, symlink, or directory tree.
 *
 * Security & edge-case guarantees:
 *   - Uses fd-relative *at() syscalls (openat/fstatat/unlinkat with O_NOFOLLOW
 *     and AT_SYMLINK_NOFOLLOW) to eliminate path-based TOCTOU races and prevent
 *     following symlinks outside the target tree.
 *   - Never invokes a shell. Refuses NULL, empty paths, and root ("/").
 *   - Automatically restores owner rwx (0700) on mode-0000 OverlayFS workdirs
 *     before descending so cleanup never leaves orphaned work directories.
 *   - Treats missing paths (ENOENT) as already removed (returns 0).
 *
 * @param path Target path to remove.
 * @return 0 on success, -1 if removal failed or path was rejected.
 */
int sb_rm_rf_safe(const char *path);

/**
 * @brief Read an entire file into a heap-allocated, NUL-terminated buffer.
 *
 * Enforces an upper size cap (64 MiB) to guard against unbounded memory usage
 * during diff rendering or conflict merging.
 *
 * @param path    Path to the file to read.
 * @param out_len Optional output receiving the exact number of bytes read.
 * @return Heap-allocated buffer (caller must free()), or NULL on I/O, size-limit,
 *         or allocation failure.
 */
char *sb_read_entire_file(const char *path, size_t *out_len);

/**
 * @brief Format the baseline CRC-32 sidecar path for a host file.
 *
 * Produces `<sandbox_root>/.sandbox_meta<real_path>.crc32`.
 *
 * @param sandbox_root Sandbox root directory path.
 * @param real_path    Absolute real-filesystem path.
 * @param out          Destination buffer for formatted sidecar path.
 * @param out_size     Size of destination buffer in bytes.
 */
void sb_sidecar_path(const char *sandbox_root, const char *real_path, char *out, size_t out_size);

/**
 * @brief Persist a baseline CRC-32 checksum into a file's metadata sidecar.
 *
 * Automatically creates missing intermediate directories under
 * `<sandbox_root>/.sandbox_meta` and writes the checksum as 8-digit lowercase hex.
 *
 * @param sandbox_root Sandbox root directory path.
 * @param real_path    Absolute real-filesystem path.
 * @param crc          IEEE 802.3 CRC-32 checksum to store.
 */
void sb_write_sidecar_crc(const char *sandbox_root, const char *real_path, uint32_t crc);

/**
 * @brief Read the baseline CRC-32 checksum stored in a metadata sidecar.
 *
 * @note Returns 0 both when the sidecar does not exist and when the stored
 *       checksum is genuinely 0 (empty file). Use sb_sidecar_exists() to
 *       distinguish these two cases.
 *
 * @param sandbox_root Sandbox root directory path.
 * @param real_path    Absolute real-filesystem path.
 * @return Stored CRC-32 value, or 0 if absent/unreadable.
 */
uint32_t sb_read_sidecar_crc(const char *sandbox_root, const char *real_path);

/**
 * @brief Check whether a baseline CRC-32 sidecar file exists for real_path.
 *
 * @param sandbox_root Sandbox root directory path.
 * @param real_path    Absolute real-filesystem path.
 * @return true if the sidecar file exists, false otherwise.
 */
bool sb_sidecar_exists(const char *sandbox_root, const char *real_path);

/**
 * @brief Check whether a host path is a protected shadow/password lock file.
 *
 * Matches `/etc/shadow`, `/etc/gshadow`, `/etc/shadow-`, `/etc/gshadow-`, and
 * `/etc/.pwd.lock`. Container setup synthesizes writable locked-password stubs
 * for these paths inside the overlay so package scriptlets (e.g. `groupadd`)
 * succeed without root shadow access; pending collection and commit strictly
 * ignore them so host authentication databases are never overwritten.
 *
 * @param real_path Absolute real-filesystem path to test.
 * @return true if the path must be excluded from staging and commit, false otherwise.
 */
bool sb_is_protected_shadow_path(const char *real_path);

/**
 * @brief Resolve the absolute path of the current executable via `/proc/self/exe`.
 *
 * If the executable was replaced/reinstalled while running (e.g. via
 * `sudo cmake --install` or a package upgrade), Linux appends `" (deleted)"`
 * to `/proc/self/exe`. This helper strips that suffix so subsequent `sudo`
 * elevation and preload library discovery continue to find the installed path.
 *
 * @param out      Destination buffer for the resolved executable path.
 * @param out_size Size of destination buffer in bytes.
 * @return true on success with an absolute path written to `out`, false otherwise.
 */
bool sb_resolve_self_exe(char *out, size_t out_size);

#ifdef __cplusplus
}
#endif

#endif /* SANDBOX_H */
