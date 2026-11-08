#ifndef SANDBOX_CLI_ARGS_H_
#define SANDBOX_CLI_ARGS_H_

/**
 * ============================================================================
 * Command-Line Argument Parser for SandboxShell
 * ============================================================================
 *
 * This header defines the configuration structures and parsing functions
 * for command-line arguments passed when invoking SandboxShell.
 *
 * Supported Command-Line Switches:
 *   --allow-write, -aw <path>  Allow direct writes to a real host path.
 *   --auto-commit, -ac         Commit mutations immediately without prompts.
 *   --workspace, -ws <path>    Set initial startup working directory.
 *   --help, -h                 Display help usage banner and exit.
 * ============================================================================
 */

/** Maximum number of allowed write paths accepted from command-line */
#define CLI_MAX_ALLOW_WRITE 256

/**
 * @struct CliArgs
 * @brief Structured representation of parsed command-line flags.
 *
 * @var CliArgs::allowed_write_paths
 *   Array of string pointers pointing to paths permitted for direct host writes.
 * @var CliArgs::allowed_write_count
 *   Number of valid paths in allowed_write_paths.
 * @var CliArgs::auto_commit
 *   Boolean flag (1 = enable auto-commit mode; 0 = manual commit mode).
 * @var CliArgs::workspace_path
 *   Path to initial startup workspace directory, or NULL to inherit CWD.
 * @var CliArgs::show_help
 *   Boolean flag (1 = print help banner; 0 = normal shell execution).
 */
typedef struct {
    char *allowed_write_paths[CLI_MAX_ALLOW_WRITE];
    int allowed_write_count;
    int auto_commit;
    char *workspace_path;
    int show_help;
} CliArgs;

/**
 * @brief Parse command-line argument vector (argc, argv) into CliArgs struct.
 *
 * Algorithm:
 *   1. Initializes default values (counters to 0, pointers to NULL).
 *   2. Iterates over argv elements from index 1 to argc - 1:
 *      - Matches `--allow-write` or `-aw`: consumes next argument as target path
 *        and stores in `allowed_write_paths`.
 *      - Matches `--auto-commit` or `-ac`: sets `auto_commit = 1`.
 *      - Matches `--workspace` or `-ws`: consumes next argument as `workspace_path`.
 *      - Matches `--help` or `-h`: sets `show_help = 1`.
 *      - Silently ignores unrecognized flags.
 *   3. Returns populated CliArgs struct by value.
 *
 * Invariant:
 *   Path pointers point directly to argv memory; argv must remain valid during execution.
 *
 * @param argc Count of command-line arguments.
 * @param argv Array of argument strings.
 * @return Parsed CliArgs struct.
 */
CliArgs cli_args_parse(int argc, char **argv);

/**
 * @brief Print usage manual and available options to stdout.
 *
 * Algorithm:
 *   1. Formats banner with program invocation name (`prog` or default "sandbox").
 *   2. Displays command-line options and short-hand flags.
 *   3. Displays available shell built-in commands (cd, commit, status, rollback, savepoint, exit).
 *
 * @param prog Program binary name from argv[0].
 */
void cli_args_print_usage(const char *prog);

#endif /* SANDBOX_CLI_ARGS_H_ */
