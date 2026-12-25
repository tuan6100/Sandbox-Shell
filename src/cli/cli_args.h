#ifndef SANDBOX_CLI_ARGS_H_
#define SANDBOX_CLI_ARGS_H_

#ifdef __cplusplus
extern "C" {
#endif

#define CLI_MAX_ALLOW_WRITE 256

/**
 * Command-Line Argument Parser for SandboxShell
 * Supported Command-Line Switches:
 *   --allow-write, -aw <path>  Allow direct writes to a real host path.
 *   --auto-commit, -ac         Commit mutations immediately without prompts.
 *   --workspace, -ws <path>    Set initial startup working directory.
 *   --strict, --untrusted, -s  Enable hardened mode for untrusted code.
 *   --help, -h                 Display help usage banner and exit.
 */
typedef struct {
    char *allowed_write_paths[CLI_MAX_ALLOW_WRITE];
    int allowed_write_count;
    int auto_commit;
    char *workspace_path;
    int strict_mode;
    int show_help;
} CliArgs;

CliArgs cli_args_parse(int argc, char **argv);

void cli_args_print_usage(const char *prog);

#ifdef __cplusplus
}
#endif

#endif /* SANDBOX_CLI_ARGS_H_ */
