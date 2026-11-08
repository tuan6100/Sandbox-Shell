/**
 * ============================================================================
 * Command-Line Argument Parser Implementation
 * ============================================================================
 *
 * Implements flag extraction and user help formatting for SandboxShell.
 * ============================================================================
 */

#include "cli_args.h"

/*
 * ----------------------------------------------------------------------------
 * System & Standard Header Dependencies
 * ----------------------------------------------------------------------------
 */
#include <stdio.h>  /* printf, fprintf: formatted console output */
#include <string.h> /* strcmp: flag token comparison             */

CliArgs cli_args_parse(int argc, char **argv) {
    CliArgs args;
    args.allowed_write_count = 0;
    args.auto_commit = 0;
    args.workspace_path = NULL;
    args.show_help = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--allow-write") == 0 || strcmp(argv[i], "-aw") == 0) {
            /* Next token is the path */
            if (i + 1 < argc && args.allowed_write_count < CLI_MAX_ALLOW_WRITE) {
                args.allowed_write_paths[args.allowed_write_count++] = argv[++i];
            } else {
                fprintf(stderr, "sandbox: %s requires a path argument\n", argv[i]);
            }
        } else if (strcmp(argv[i], "--auto-commit") == 0 || strcmp(argv[i], "-ac") == 0) {
            args.auto_commit = 1;
        } else if (strcmp(argv[i], "--workspace") == 0 || strcmp(argv[i], "-ws") == 0) {
            /* Next token is the workspace directory */
            if (i + 1 < argc) {
                args.workspace_path = argv[++i];
            } else {
                fprintf(stderr, "sandbox: %s requires a directory argument\n", argv[i]);
            }
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            args.show_help = 1;
        }
        /* Unknown flags are silently ignored */
    }

    return args;
}

void cli_args_print_usage(const char *prog) {
    printf("Usage: %s [OPTIONS]\n\n", prog ? prog : "sandbox");
    printf("Sandbox Shell\n\n");
    printf("Options:\n");
    printf("  --allow-write <path>  (-aw <path>)\n");
    printf("      Allow the sandbox to write directly to the specified\n");
    printf("      real-filesystem path. May be repeated for multiple paths.\n\n");
    printf("  --auto-commit         (-ac)\n");
    printf("      Automatically commit sandbox changes to the real filesystem.\n");
    printf("      Equivalent to running `commit` after every command.\n\n");
    printf("  --workspace <path>    (-ws <path>)\n");
    printf("      Set the starting working directory for the sandbox shell.\n");
    printf("      Defaults to the current directory.\n\n");
    printf("  --help                (-h)\n");
    printf("      Print this help and exit.\n\n");
    printf("Built-in shell commands:\n");
    printf("  cd [<dir>]            Change working directory (default: $HOME).\n");
    printf("  commit                Commit pending sandbox changes.\n");
    printf("  status                Show pending sandbox changes.\n");
    printf("  rollback              Discard all pending sandbox changes.\n");
    printf("  savepoint             Create a named rollback point.\n");
    printf("  exit                  Exit the shell.\n");
}
