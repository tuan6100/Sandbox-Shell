#ifndef SANDBOX_CLI_ARGS_H_
#define SANDBOX_CLI_ARGS_H_

#include "transaction.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @file cli_args.h
 * @brief Command-Line Argument Parser for SandboxShell
 *
 * Supported Startup Switches:
 *   --allow-write, -aw <path>     Allow direct writes to a real host path.
 *   --auto-commit, -ac            Authenticate once; `sbx commit` applies without prompts.
 *   --workspace, -ws <path>       Set initial startup working directory.
 *   --strict, -st                 Enable hardened mode for untrusted code.
 *   --isolation, -i <level>       Select isolation level: read-committed (default) | repeatable-read | serializable.
 *   --exclusive, -ex              Allow only one sandbox session at a time (per user).
 *   --snapshot-path, -sp <dir>    Add an extra directory to snapshot (implies -i repeatable-read).
 *   --snapshot-budget, -sb <MiB>  Max snapshot disk copy budget in MiB (default: 512, 0 = unlimited).
 *   --max-auth-attempts, -ma <N>  Max wrong commit password attempts before auto-rollback (default: 5).
 *   --version, -v, -V             Display version information and exit.
 *   --help, -h                    Display help usage banner and exit.
 */

/** Maximum number of --allow-write paths accepted on the CLI. */
#define CLI_MAX_ALLOW_WRITE 256
/** Maximum number of --snapshot-path directories accepted on the CLI. */
#define CLI_MAX_SNAPSHOT_PATHS 32
/** Default maximum physical copy budget (MiB) for snapshots (0 = unlimited). */
#define CLI_DEFAULT_SNAPSHOT_MAX_MB 512
/** Default maximum failed commit password attempts before automatic rollback. */
#define CLI_DEFAULT_MAX_AUTH_ATTEMPTS SB_DEFAULT_MAX_AUTH_ATTEMPTS

/**
 * @struct CliArgs
 * @brief Parsed startup CLI options passed to the `sandboxshell` executable.
 */
typedef struct {
    char *allowed_write_paths[CLI_MAX_ALLOW_WRITE]; ///< Direct-write host paths registered via --allow-write/-aw
    int allowed_write_count; ///< Number of valid entries in allowed_write_paths
    int auto_commit; ///< 1 if --auto-commit/-ac was passed, 0 otherwise
    char *workspace_path; ///< Initial working directory from --workspace/-ws, or NULL
    int strict_mode; ///< 1 if --strict/-st was passed, 0 otherwise
    SbIsolationLevel isolation; ///< Requested transaction isolation level (default: SB_ISOLATION_READ_COMMITTED)
    int exclusive_session; ///< 1 if only a single sandbox session is allowed at a time (--exclusive/-ex or serializable)
    char *snapshot_paths[CLI_MAX_SNAPSHOT_PATHS]; ///< Extra directories requested via --snapshot-path/-sp
    int snapshot_path_count; ///< Number of valid entries in snapshot_paths
    int snapshot_max_mb; ///< Max snapshot copy budget in MiB via --snapshot-budget/-sb (0 = unlimited)
    int max_auth_attempts; ///< Max failed commit password attempts via --max-auth-attempts/-ma (default: 5)
    int show_help; ///< 1 if --help/-h was passed, 0 otherwise
    int show_version; ///< 1 if --version/-v/-V was passed, 0 otherwise
    int has_error; ///< 1 if an unknown option or missing option value was encountered, 0 otherwise
} CliArgs;

/**
 * @enum SbBuiltinKind
 * @brief Subcommands dispatched under the unified `sbx` sandbox built-in.
 */
typedef enum {
    SB_CMD_NONE = 0, ///< Not an `sbx` command
    SB_CMD_HELP = 1, ///< sbx, sbx help [cmd], sbx -h, sbx --help
    SB_CMD_STATUS = 2, ///< sbx status [opts | <#|file>]
    SB_CMD_COMMIT = 3, ///< sbx commit [opts]
    SB_CMD_ROLLBACK = 4, ///< sbx rollback [sp | ~N | -i | -f <file>]
    SB_CMD_SAVEPOINT = 5, ///< sbx savepoint [name]
    SB_CMD_AUTOCOMMIT = 6, ///< sbx auto-commit [on|off|status]
    SB_CMD_SNAPSHOT = 7, ///< sbx snapshot [status|refresh]
    SB_CMD_UNKNOWN = 8 ///< sbx <unrecognized subcommand>
} SbBuiltinKind;

/**
 * @struct SbCommand
 * @brief Parsed representation of an in-shell `sbx <subcommand> [args]` invocation.
 */
typedef struct {
    SbBuiltinKind kind; ///< Classified `sbx` subcommand kind (SB_CMD_NONE if not an `sbx` command)
    char subcmd[64]; ///< Raw subcommand token following `sbx` (empty if bare `sbx`)
    const char *args; ///< Trimmed remainder pointing into the original input string
} SbCommand;

/**
 * @struct PendingViewState
 * @brief Active filter and sort state shared by `sbx status`, `sbx commit`, and `sbx rollback`.
 */
typedef struct {
    char path_filter[256]; ///< Substring or glob (*, ?) filter matched against full real_path
    char name_filter[256]; ///< Substring or glob (*, ?) filter matched against file basename
    char pattern_filter[256]; ///< Glob, /regex/, re:<regex>, or substring (optional '!' negation)
    int status_mask; ///< 0 = all statuses; otherwise bitmask of (1 << SbPendingKind)
    SbSortField sort_by; ///< Active sort field (SB_SORT_NONE keeps discovery order)
    bool sort_desc; ///< true for descending sort order, false for ascending
} PendingViewState;

/**
 * @enum CliFilterSortResult
 * @brief Outcome returned by cli_handle_interactive_filter_sort().
 */
typedef enum {
    CLI_FS_ERROR = -1, ///< Invalid filter/sort syntax or regex
    CLI_FS_NONE = 0, ///< Input is not a filter/sort command
    CLI_FS_SORTED = 1, ///< Sort order changed (selection preserved)
    CLI_FS_FILTERED = 2, ///< Active filter applied/updated (auto-select matching view)
    CLI_FS_CLEARED = 3 ///< All filters cleared (selection preserved)
} CliFilterSortResult;

/**
 * @brief Parse startup command-line arguments passed to main().
 *        Unknown options or missing option values print an error with a `--help`
 *        hint to stderr and set `has_error = 1`.
 * @param argc Argument count from main().
 * @param argv Argument vector from main() (borrowed pointers stored in returned CliArgs).
 * @return Populated CliArgs structure with parsed flags, paths, and error state.
 */
CliArgs cli_args_parse(int argc, char **argv);

/**
 * @brief Print project metadata, CLI usage options, and `sbx` built-in summary to stdout.
 * @param prog Program name (e.g. argv[0]); defaults to "sandboxshell" if NULL.
 */
void cli_args_print_usage(const char *prog);

/**
 * @brief Print the CMake-configured project version string to stdout.
 */
void cli_args_print_version();

/**
 * @brief Parse an interactive shell input line to detect and classify an `sbx` built-in command.
 * @param input Raw command line entered by the user (may be NULL or have leading whitespace).
 * @return Parsed SbCommand with kind == SB_CMD_NONE if input is not an `sbx` command.
 */
SbCommand cli_parse_sb_command(const char *input);

/**
 * @brief Check whether a command's argument string requests help (`-h` or `--help`).
 * @param args Trimmed argument string (e.g. SbCommand::args; may be NULL).
 * @return true if `-h` or `--help` appears as a token, false otherwise.
 */
bool cli_args_want_help(const char *args);

/**
 * @brief Print the `sbx` built-in help overview or detailed help for a specific subcommand.
 * @param topic Subcommand name (e.g. "status", "commit", "rollback", "savepoint", "auto-commit"),
 * or NULL / empty string for the full overview.
 */
void cli_print_sb_help(const char *topic);

/**
 * @brief Convert a mutable PendingViewState into a PendingFilterSort struct for PendingList_build_view().
 * @param vs Source view state (if NULL, `out` is zero-initialized).
 * @param out Destination PendingFilterSort struct to populate (must be non-NULL).
 */
void cli_view_state_to_opts(const PendingViewState *vs, PendingFilterSort *out);

/**
 * @brief Check whether any filter criterion (path, name, pattern, or status mask) is active.
 * @param vs Pointer to PendingViewState (returns false if NULL).
 * @return true if at least one filter is active, false otherwise.
 */
bool cli_view_state_is_filtered(const PendingViewState *vs);

/**
 * @brief Check whether any filter OR non-default sort order is active in the view state.
 * @param vs Pointer to PendingViewState (returns false if NULL).
 * @return true if filtered or sorted (sort_by != SB_SORT_NONE), false otherwise.
 */
bool cli_view_state_is_active(const PendingViewState *vs);

/**
 * @brief Return the canonical lowercase name for an SbSortField enum value.
 * @param field Sort field enum value.
 * @return Constant string ("path", "name", "size", "status", or "none").
 */
const char *cli_sort_field_name(SbSortField field);

/**
 * @brief Parse a sort specification string (e.g. "size", "-size", "+path", "name:desc", "none").
 * @param spec Sort specification token.
 * @param out_field Output pointer receiving the parsed SbSortField.
 * @param out_desc Output pointer set to true for descending, false for ascending.
 * @param out_explicit_dir Optional output set to true if direction (+/- or :asc/:desc) was explicitly given.
 * @return true if `spec` is valid, false on syntax error or invalid pointers.
 */
bool cli_parse_sort_spec(const char *spec, SbSortField *out_field, bool *out_desc, bool *out_explicit_dir);

/**
 * @brief Parse a comma/pipe-separated status filter string (e.g. "new,modify", "c|d", "all", "*").
 * @param spec Status list specification (empty, "all", or "*" yields mask 0).
 * @param out_mask Output pointer receiving bitmask of (1 << SbPendingKind), or 0 for all.
 * @return true if `spec` is valid, false on unrecognized status name or NULL pointers.
 */
bool cli_parse_status_mask(const char *spec, int *out_mask);

/**
 * @brief Format a status filter bitmask as a human-readable comma-separated string (or "all" for 0).
 * @param mask Bitmask of (1 << SbPendingKind), or 0 for all.
 * @param buf Destination string buffer.
 * @param sz Size of destination buffer in bytes.
 */
void cli_format_status_mask(int mask, char *buf, size_t sz);

/**
 * @brief Parse `--path`, `--name`, `--pattern`, `--status`, `--sort`, `--asc`, and `--desc` options
 * from a pending-view command line (`sbx status`, `sbx commit`, `sbx rollback -i`).
 * @param arg Raw argument string following the subcommand (may be NULL or empty).
 * @param vs Destination PendingViewState (zero-initialized before parsing).
 * @param remainder_out Optional buffer receiving non-filter/sort tokens (e.g. conflict flags or filenames).
 * @param rem_sz Capacity of remainder_out in bytes.
 * @param is_commit_cmd When true, `-r` is passed through to remainder_out (means `--replace` in `sbx commit`)
 * instead of being treated as `--desc`.
 * @return true on success, false if an option is missing its value or contains an invalid status/sort/regex.
 */
bool cli_parse_pending_opts(const char *arg, PendingViewState *vs,
                            char *remainder_out, size_t rem_sz,
                            bool is_commit_cmd);

/**
 * @brief Parse and apply an interactive filter or sort command (`fp`, `fn`, `fg`, `fs`, `fc`,
 * `/regex/`, `!/regex/`, `f <expr>`, `s <key> [asc|desc]`) to a PendingViewState.
 * @param p  Trimmed user input line entered at an interactive prompt.
 * @param vs Mutable PendingViewState updated in place when a valid filter/sort command is recognized.
 * @return One of CliFilterSortResult (CLI_FS_ERROR, CLI_FS_NONE, CLI_FS_SORTED, CLI_FS_FILTERED, CLI_FS_CLEARED).
 */
int cli_handle_interactive_filter_sort(const char *p, PendingViewState *vs);

#ifdef __cplusplus
}
#endif

#endif /* SANDBOX_CLI_ARGS_H_ */
