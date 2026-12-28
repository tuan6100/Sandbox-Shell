#ifndef SANDBOX_CLI_ARGS_H_
#define SANDBOX_CLI_ARGS_H_

#include "transaction.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CLI_MAX_ALLOW_WRITE 256

/**
 * Command-Line Argument Parser for SandboxShell
 * Supported Startup Switches:
 *   --allow-write, -aw <path>  Allow direct writes to a real host path.
 *   --auto-commit, -ac         Authenticate once; `sb commit` applies without prompts.
 *   --workspace, -ws <path>    Set initial startup working directory.
 *   --strict, --untrusted, -s  Enable hardened mode for untrusted code.
 *   --version, -v, -V          Display version information and exit.
 *   --help, -h                 Display help usage banner and exit.
 */
typedef struct {
    char *allowed_write_paths[CLI_MAX_ALLOW_WRITE];
    int allowed_write_count;
    int auto_commit;
    char *workspace_path;
    int strict_mode;
    int show_help;
    int show_version;
} CliArgs;

/**
 * @enum SbBuiltinKind
 * @brief Subcommands dispatched under the unified `sb` sandbox built-in.
 */
typedef enum {
    SB_CMD_NONE = 0, // Not an `sb` command
    SB_CMD_HELP = 1, // sb, sb help [cmd], sb -h, sb --help
    SB_CMD_STATUS = 2, // sb status [opts | <#|file>]
    SB_CMD_COMMIT = 3, // sb commit [opts]
    SB_CMD_ROLLBACK = 4, // sb rollback [sp | ~N | -i | -f <file>]
    SB_CMD_SAVEPOINT = 5, // sb savepoint [name]
    SB_CMD_AUTOCOMMIT = 6, // sb auto-commit [on|off|status]
    SB_CMD_UNKNOWN = 7 // sb <unrecognized subcommand>
} SbBuiltinKind;

/**
 * @struct SbCommand
 * @brief Parsed representation of an in-shell `sb <subcommand> [args]` invocation.
 */
typedef struct {
    SbBuiltinKind kind;
    char subcmd[64];
    const char *args; // Trimmed remainder pointing into the original input string
} SbCommand;

/**
 * @struct PendingViewState
 * @brief Active filter and sort state shared by `sb status`, `sb commit`, and `sb rollback`.
 */
typedef struct {
    char path_filter[256];
    char name_filter[256];
    char pattern_filter[256];
    int status_mask;
    SbSortField sort_by;
    bool sort_desc;
} PendingViewState;

/**
 * @enum CliFilterSortResult
 * @brief Outcome returned by cli_handle_interactive_filter_sort().
 */
typedef enum {
    CLI_FS_ERROR = -1,   // Invalid filter/sort syntax or regex
    CLI_FS_NONE = 0,     // Input is not a filter/sort command
    CLI_FS_SORTED = 1,   // Sort order changed (selection preserved)
    CLI_FS_FILTERED = 2, // Active filter applied/updated (auto-select matching view)
    CLI_FS_CLEARED = 3   // All filters cleared (selection preserved)
} CliFilterSortResult;

CliArgs cli_args_parse(int argc, char **argv);
void cli_args_print_usage(const char *prog);
void cli_args_print_version();

SbCommand cli_parse_sb_command(const char *input);
bool cli_args_want_help(const char *args);
void cli_print_sb_help(const char *topic);

void cli_view_state_to_opts(const PendingViewState *vs, PendingFilterSort *out);
bool cli_view_state_is_filtered(const PendingViewState *vs);
bool cli_view_state_is_active(const PendingViewState *vs);
const char *cli_sort_field_name(SbSortField field);
bool cli_parse_sort_spec(const char *spec, SbSortField *out_field, bool *out_desc, bool *out_explicit_dir);
bool cli_parse_status_mask(const char *spec, int *out_mask);
void cli_format_status_mask(int mask, char *buf, size_t sz);
bool cli_parse_pending_opts(const char *arg, PendingViewState *vs,
                            char *remainder_out, size_t rem_sz,
                            bool is_commit_cmd);
int cli_handle_interactive_filter_sort(const char *p, PendingViewState *vs);

#ifdef __cplusplus
}
#endif

#endif /* SANDBOX_CLI_ARGS_H_ */
