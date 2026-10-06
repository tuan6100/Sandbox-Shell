#ifndef SANDBOX_CLI_ARGS_H_
#define SANDBOX_CLI_ARGS_H_

/**
 * Command-line argument parser for SandboxShell.
 *
 * Supported flags:
 *   --allow-write, -aw <path>  Allow direct writes to real filesystem path.
 *   --auto-commit, -ac         Auto-commit changes on command completion.
 *   --workspace, -ws <path>    Set starting working directory.
 *   --help, -h                 Print usage and exit.
 */

#define CLI_MAX_ALLOW_WRITE 256

typedef struct {
    /** Paths passed via --allow-write / -aw. */
    char *allowed_write_paths[CLI_MAX_ALLOW_WRITE];
    int allowed_write_count;

    /** Set to 1 when --auto-commit / -ac is present. */
    int auto_commit;

    /** Starting working directory set via --workspace / -ws. NULL = use CWD. */
    char *workspace_path;

    /** Set to 1 when --help / -h is present. */
    int show_help;
} CliArgs;

/**
 * Parse argc/argv into a CliArgs struct.
 * Unknown flags are silently ignored.
 * Paths for --allow-write / -aw are *not* duplicated; they point directly
 * into the argv array, so argv must outlive the returned CliArgs.
 */
CliArgs cli_args_parse(int argc, char **argv);

/**
 * Print usage information to stdout.
 * @param prog  argv[0], i.e. the program name.
 */
void cli_args_print_usage(const char *prog);

#endif /* SANDBOX_CLI_ARGS_H_ */
