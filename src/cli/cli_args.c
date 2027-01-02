#define _POSIX_C_SOURCE 200809L

#include "cli_args.h"
#include "parser.h"
#include "config.h"
#include <ctype.h>
#include <regex.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

static void cli_copy_trunc(char *dst, size_t dst_sz, const char *src) {
    if (!dst || dst_sz == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strnlen(src, dst_sz - 1);
    if (n > 0) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

static bool cli_parse_isolation_value(const char *val, SbIsolationLevel *out) {
    if (!val || !out) {
        return false;
    }
    if (strcasecmp(val, "serializable") == 0 || strcasecmp(val, "ser") == 0) {
        *out = SB_ISOLATION_SERIALIZABLE;
        return true;
    }
    if (strcasecmp(val, "repeatable-read") == 0 || strcasecmp(val, "repeatable_read") == 0 ||
        strcasecmp(val, "rr") == 0) {
        *out = SB_ISOLATION_REPEATABLE_READ;
        return true;
    }
    if (strcasecmp(val, "read-committed") == 0 || strcasecmp(val, "read_committed") == 0 ||
        strcasecmp(val, "rc") == 0) {
        *out = SB_ISOLATION_READ_COMMITTED;
        return true;
    }
    return false;
}

static bool cli_parse_nonneg_int_strict(const char *s, int *out) {
    if (!s || s[0] == '\0' || !out) {
        return false;
    }
    for (const char *p = s; *p; ++p) {
        if (!isdigit((unsigned char)*p)) {
            return false;
        }
    }
    int v = parser_parse_int_safe(s, -1);
    if (v < 0) {
        return false;
    }
    *out = v;
    return true;
}

CliArgs cli_args_parse(int argc, char **argv) {
    CliArgs args;
    memset(&args, 0, sizeof(args));
    args.isolation = SB_ISOLATION_READ_COMMITTED;
    args.snapshot_max_mb = CLI_DEFAULT_SNAPSHOT_MAX_MB;
    args.max_auth_attempts = CLI_DEFAULT_MAX_AUTH_ATTEMPTS;

    const char *prog = (argc > 0 && argv && argv[0] && argv[0][0] != '\0') ? argv[0] : "sandboxshell";

    for (int i = 1; i < argc; ++i) {
        if (!argv || !argv[i]) {
            continue;
        }
        if (strcmp(argv[i], "--allow-write") == 0 || strcmp(argv[i], "-aw") == 0) {
            if (i + 1 < argc && args.allowed_write_count < CLI_MAX_ALLOW_WRITE) {
                args.allowed_write_paths[args.allowed_write_count++] = argv[++i];
            } else {
                fprintf(stderr, "%s: %s requires a path argument\n", prog, argv[i]);
                fprintf(stderr, "Try '%s --help' for more information.\n", prog);
                args.has_error = 1;
                break;
            }
        } else if (strcmp(argv[i], "--auto-commit") == 0 || strcmp(argv[i], "-ac") == 0) {
            args.auto_commit = 1;
        } else if (strcmp(argv[i], "--workspace") == 0 || strcmp(argv[i], "-ws") == 0) {
            if (i + 1 < argc) {
                args.workspace_path = argv[++i];
            } else {
                fprintf(stderr, "%s: %s requires a directory argument\n", prog, argv[i]);
                fprintf(stderr, "Try '%s --help' for more information.\n", prog);
                args.has_error = 1;
                break;
            }
        } else if (strcmp(argv[i], "--strict") == 0 || strcmp(argv[i], "-st") == 0) {
            args.strict_mode = 1;
        } else if (strcmp(argv[i], "--exclusive") == 0 || strcmp(argv[i], "-ex") == 0) {
            args.exclusive_session = 1;
        } else if (strcmp(argv[i], "--isolation") == 0 || strcmp(argv[i], "-i") == 0) {
            if (i + 1 >= argc || !cli_parse_isolation_value(argv[i + 1], &args.isolation)) {
                fprintf(stderr, "%s: %s requires 'read-committed', 'repeatable-read', or 'serializable'\n", prog, argv[i]);
                fprintf(stderr, "Try '%s --help' for more information.\n", prog);
                args.has_error = 1;
                break;
            }
            if (args.isolation == SB_ISOLATION_SERIALIZABLE) {
                args.exclusive_session = 1;
            }
            ++i;
        } else if (strncmp(argv[i], "--isolation=", 12) == 0) {
            if (!cli_parse_isolation_value(argv[i] + 12, &args.isolation)) {
                fprintf(stderr, "%s: invalid isolation level '%s' (use 'read-committed', 'repeatable-read', or 'serializable')\n",
                        prog, argv[i] + 12);
                fprintf(stderr, "Try '%s --help' for more information.\n", prog);
                args.has_error = 1;
                break;
            }
            if (args.isolation == SB_ISOLATION_SERIALIZABLE) {
                args.exclusive_session = 1;
            }
        } else if (strcmp(argv[i], "--snapshot-path") == 0 || strcmp(argv[i], "-sp") == 0) {
            if (i + 1 < argc && args.snapshot_path_count < CLI_MAX_SNAPSHOT_PATHS) {
                args.snapshot_paths[args.snapshot_path_count++] = argv[++i];
                if (args.isolation == SB_ISOLATION_READ_COMMITTED) {
                    args.isolation = SB_ISOLATION_REPEATABLE_READ;
                }
            } else {
                fprintf(stderr, "%s: %s requires a directory argument\n", prog, argv[i]);
                fprintf(stderr, "Try '%s --help' for more information.\n", prog);
                args.has_error = 1;
                break;
            }
        } else if (strcmp(argv[i], "--snapshot-budget") == 0 || strcmp(argv[i], "-sb") == 0) {
            if (i + 1 >= argc || !cli_parse_nonneg_int_strict(argv[i + 1], &args.snapshot_max_mb)) {
                fprintf(stderr, "%s: %s requires a non-negative integer (MiB)\n", prog, argv[i]);
                fprintf(stderr, "Try '%s --help' for more information.\n", prog);
                args.has_error = 1;
                break;
            }
            ++i;
        } else if (strncmp(argv[i], "--snapshot-budget=", 18) == 0) {
            if (!cli_parse_nonneg_int_strict(argv[i] + 18, &args.snapshot_max_mb)) {
                fprintf(stderr, "%s: invalid --snapshot-budget value '%s'\n", prog, argv[i] + 18);
                fprintf(stderr, "Try '%s --help' for more information.\n", prog);
                args.has_error = 1;
                break;
            }
        } else if (strcmp(argv[i], "--max-auth-attempts") == 0 || strcmp(argv[i], "-ma") == 0) {
            int parsed_attempts = 0;
            if (i + 1 >= argc || !cli_parse_nonneg_int_strict(argv[i + 1], &parsed_attempts) || parsed_attempts < 1) {
                fprintf(stderr, "%s: %s requires a positive integer (>= 1)\n", prog, argv[i]);
                fprintf(stderr, "Try '%s --help' for more information.\n", prog);
                args.has_error = 1;
                break;
            }
            args.max_auth_attempts = parsed_attempts;
            ++i;
        } else if (strncmp(argv[i], "--max-auth-attempts=", 20) == 0) {
            int parsed_attempts = 0;
            if (!cli_parse_nonneg_int_strict(argv[i] + 20, &parsed_attempts) || parsed_attempts < 1) {
                fprintf(stderr, "%s: invalid --max-auth-attempts value '%s' (must be >= 1)\n", prog, argv[i] + 20);
                fprintf(stderr, "Try '%s --help' for more information.\n", prog);
                args.has_error = 1;
                break;
            }
            args.max_auth_attempts = parsed_attempts;
        } else if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "-V") == 0) {
            args.show_version = 1;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            args.show_help = 1;
        } else {
            fprintf(stderr, "%s: Unknown option '%s'\n", prog, argv[i]);
            fprintf(stderr, "Try '%s --help' for more information.\n", prog);
            args.has_error = 1;
            break;
        }
    }
    return args;
}

void cli_args_print_version() {
    printf("%s\n", SANDBOX_PROJECT_VERSION);
}

void cli_args_print_usage(const char *prog) {
    printf("%s — %s\n\n",
           SANDBOX_PROJECT_NAME,
           SANDBOX_PROJECT_DESCRIPTION);
    printf("Usage: %s [OPTIONS]\n\n", prog ? prog : "sandboxshell");
    printf("Options:\n");
    printf("  --workspace <path>      (-ws <path>)\n");
    printf("      Start the sandbox shell inside the given directory instead of\n");
    printf("      the current directory.\n\n");
    printf("  --allow-write <path>    (-aw <path>)\n");
    printf("      Let changes to the given file or folder take effect directly on\n");
    printf("      your real system without staging. May be repeated.\n\n");
    printf("  --auto-commit           (-ac)\n");
    printf("      Sign in once at startup so `sbx commit` applies your changes\n");
    printf("      without asking for confirmation or a password each time.\n");
    printf("      Commands still stay isolated until you run `sbx commit`; toggle\n");
    printf("      anytime with `sbx auto-commit on` / `sbx auto-commit off`.\n\n");
    printf("  --strict                (-st)\n");
    printf("      Safe mode for running untrusted code: blocks all internet and\n");
    printf("      local network access, hides other running apps and personal\n");
    printf("      credentials (~/.ssh, ~/.gnupg, cloud/git tokens), blocks\n");
    printf("      privilege escalation, and stops any leftover background tasks\n");
    printf("      when you exit. Cannot be used with --auto-commit or --allow-write.\n\n");
    printf("  --isolation <level>     (-i <level>)\n");
    printf("      Choose how isolated your view of files is from outside changes\n");
    printf("      and from other running sandboxes (default: read-committed):\n");
    printf("        read-committed   Starts immediately with no extra disk copy.\n");
    printf("                         You see files saved outside the sandbox (such\n");
    printf("                         as from your editor) and committed changes from\n");
    printf("                         other sandboxes right away.\n");
    printf("        repeatable-read  Freezes a consistent view of your workspace at\n");
    printf("                         startup. Edits, deletions, or commits happening\n");
    printf("                         outside will not disturb your session until you\n");
    printf("                         explicitly run `sbx snapshot refresh`.\n");
    printf("        serializable     Gives you full repeatable-read stability and\n");
    printf("                         also ensures only one sandbox can run at a time,\n");
    printf("                         completely preventing conflicts between sessions.\n\n");
    printf("  --exclusive             (-ex)\n");
    printf("      Allow only one sandbox session at a time for your user. Refuses\n");
    printf("      to start if another sandbox is already open, and blocks new ones\n");
    printf("      until this session closes.\n\n");
    printf("  --snapshot-path <dir>   (-sp <dir>)\n");
    printf("      Also freeze an additional folder in your startup snapshot\n");
    printf("      (automatically selects repeatable-read if using the default).\n");
    printf("      May be repeated up to 32 times.\n\n");
    printf("  --snapshot-budget <MiB> (-sb <MiB>)\n");
    printf("      Maximum disk space in MiB allowed when copying snapshot files\n");
    printf("      (default: 512, 0 = unlimited). If the workspace exceeds this\n");
    printf("      limit, the session warns and falls back to read-committed.\n\n");
    printf("  --max-auth-attempts <N> (-ma <N>)\n");
    printf("      Maximum number of wrong password attempts allowed during `sbx commit`\n");
    printf("      before all staged sandbox changes are automatically rolled back\n");
    printf("      (default: 5).\n\n");
    printf("  --version               (-v, -V)\n");
    printf("      Print the version number and exit.\n\n");
    printf("  --help                  (-h)\n");
    printf("      Print this help message and exit.\n\n");
    printf("Sandbox built-in commands (inside shell):\n");
    printf("  sbx status      [opts | <#|file>]   Inspect staged changes and file diffs.\n");
    printf("  sbx commit      [opts]              Commit staged changes to the real host.\n");
    printf("  sbx rollback    [sp|~N|-i|-f <f>]   Discard staged changes or rewind state.\n");
    printf("  sbx savepoint   [name]              Create a named rollback checkpoint.\n");
    printf("  sbx snapshot    [status|refresh]    Check or refresh your frozen snapshot.\n");
    printf("  sbx auto-commit [on|off|status]     Toggle prompt-free commit mode.\n");
    printf("  sbx help        [command]           Show detailed help for built-in commands.\n");
}

SbCommand cli_parse_sb_command(const char *input) {
    SbCommand res = {
        .kind = SB_CMD_NONE,
        .subcmd = {0},
        .args = ""
    };
    if (!input) {
        return res;
    }

    const char *p = input;
    while (*p && isspace((unsigned char)*p)) {
        ++p;
    }
    if (strncmp(p, "sbx", 3) != 0 || (p[3] != '\0' && !isspace((unsigned char)p[3]))) {
        return res;
    }

    p += 3;
    while (*p && isspace((unsigned char)*p)) {
        ++p;
    }
    if (*p == '\0') {
        res.kind = SB_CMD_HELP;
        res.args = "";
        return res;
    }

    const char *sub_start = p;
    while (*p && !isspace((unsigned char)*p)) {
        ++p;
    }
    size_t sub_len = (size_t)(p - sub_start);
    if (sub_len >= sizeof(res.subcmd)) {
        sub_len = sizeof(res.subcmd) - 1;
    }
    memcpy(res.subcmd, sub_start, sub_len);
    res.subcmd[sub_len] = '\0';

    while (*p && isspace((unsigned char)*p)) {
        ++p;
    }
    res.args = p;

    if (strcmp(res.subcmd, "help") == 0 || strcmp(res.subcmd, "-h") == 0 || strcmp(res.subcmd, "--help") == 0) {
        res.kind = SB_CMD_HELP;
    } else if (strcmp(res.subcmd, "status") == 0) {
        res.kind = SB_CMD_STATUS;
    } else if (strcmp(res.subcmd, "commit") == 0) {
        res.kind = SB_CMD_COMMIT;
    } else if (strcmp(res.subcmd, "rollback") == 0) {
        res.kind = SB_CMD_ROLLBACK;
    } else if (strcmp(res.subcmd, "savepoint") == 0) {
        res.kind = SB_CMD_SAVEPOINT;
    } else if (strcmp(res.subcmd, "snapshot") == 0 || strcmp(res.subcmd, "snap") == 0) {
        res.kind = SB_CMD_SNAPSHOT;
    } else if (strcmp(res.subcmd, "auto-commit") == 0 || strcmp(res.subcmd, "autocommit") == 0 ||
               strcmp(res.subcmd, "--auto-commit") == 0 || strcmp(res.subcmd, "-ac") == 0) {
        res.kind = SB_CMD_AUTOCOMMIT;
    } else {
        res.kind = SB_CMD_UNKNOWN;
    }
    return res;
}

bool cli_args_want_help(const char *args) {
    if (!args || *args == '\0') {
        return false;
    }
    const char *cur = args;
    char tok[64];
    while (parser_next_token(&cur, tok, sizeof(tok))) {
        if (strcmp(tok, "-h") == 0 || strcmp(tok, "--help") == 0) {
            return true;
        }
    }
    return false;
}

void cli_print_sb_help(const char *topic) {
    char cmd[64] = {0};
    if (topic && *topic != '\0') {
        const char *cur = topic;
        parser_next_token(&cur, cmd, sizeof(cmd));
    }

    if (cmd[0] == '\0') {
        printf("\n\033[1m%s %s — Built-in Commands (sbx)\033[0m\n",
               SANDBOX_PROJECT_NAME, SANDBOX_PROJECT_VERSION);
        printf("%s\n", SANDBOX_PROJECT_DESCRIPTION);
        printf("All sandbox controls are grouped under `sbx` to avoid colliding with system commands.\n\n");
        printf("  \033[36msbx status\033[0m      [options | <#|file>]\n");
        printf("      List staged changes (NEW/MODIFY/DELETE/CONFLICT) with disk size delta,\n");
        printf("      filter/sort results, and inspect colorized diffs interactively.\n\n");
        printf("  \033[36msbx commit\033[0m      [options]\n");
        printf("      Atomically apply staged changes to the real host filesystem with\n");
        printf("      interactive file selection, conflict merge, and OS authentication.\n\n");
        printf("  \033[36msbx rollback\033[0m    [savepoint | ~N | -i [opts] | -f <file>]\n");
        printf("      Discard all staged changes, rewind to a savepoint or N commands back,\n");
        printf("      or selectively revert individual files.\n\n");
        printf("  \033[36msbx savepoint\033[0m   [name]\n");
        printf("      Capture a deduplicated snapshot checkpoint of the current sandbox state.\n\n");
        printf("  \033[36msbx snapshot\033[0m    [status | refresh]\n");
        printf("      View or refresh your frozen workspace snapshot (repeatable-read / serializable).\n\n");
        printf("  \033[36msbx auto-commit\033[0m [on | off | status]\n");
        printf("      Toggle prompt-free `sbx commit` mode (authenticate once, commit without\n");
        printf("      re-prompting; turning off wipes the cached password from memory).\n\n");
        printf("  \033[36msbx help\033[0m        [status | commit | rollback | savepoint | snapshot | auto-commit]\n");
        printf("      Show this overview or detailed usage and examples for a specific command.\n\n");
        printf("Standard shell built-ins: cd, pwd, export, unset, exit\n\n");
        return;
    }

    if (strcmp(cmd, "status") == 0) {
        printf("\n\033[1mUsage:\033[0m sbx status [FILTER/SORT OPTIONS] [<#|filename>]\n\n");
        printf("Inspect pending sandbox modifications and view colorized line-by-line diffs.\n\n");
        printf("Options:\n");
        printf("  --path, -p <expr>       Filter by real path substring or glob (*, ?)\n");
        printf("  --name, -n <expr>       Filter by filename substring or glob (e.g. '*.log')\n");
        printf("  --pattern, -g <expr>    Filter by glob, /regex/, re:<regex>, or !negated pattern\n");
        printf("  --status <kinds>        Filter by status: new, modify, delete, conflict (comma-separated)\n");
        printf("  --sort, -o <key[:dir]>  Sort by path, name, size, status, or none (asc|desc)\n");
        printf("  --asc / --desc (-r)     Sort direction\n\n");
        printf("Interactive inspect prompt keys:\n");
        printf("  <1-N> | <name>          Open scrollable diff viewer (arrows / PgUp / PgDn / q)\n");
        printf("  fp/fn/fg/fs <expr> | fc Filter by path/name/pattern/status or clear filters\n");
        printf("  s <key> [asc|desc]      Sort table live\n");
        printf("  0 | q                   Reprint list or quit inspect mode\n\n");
        printf("Examples:\n");
        printf("  sbx status\n");
        printf("  sbx status --path /etc --sort size:desc\n");
        printf("  sbx status --name '*.conf' --status modify,conflict\n");
        printf("  sbx status 1\n\n");
        return;
    }

    if (strcmp(cmd, "commit") == 0) {
        printf("\n\033[1mUsage:\033[0m sbx commit [FILTER/SORT OPTIONS] [CONFLICT STRATEGY]\n\n");
        printf("Commit staged sandbox changes atomically to the real host filesystem.\n");
        printf("If any entry fails, all already-written changes in the batch are rolled back.\n");
        printf("System paths outside user-writable directories automatically elevate via `sudo`.\n\n");
        printf("Filter & Sort Options:\n");
        printf("  --path, -p <expr>       Pre-filter and select matching paths\n");
        printf("  --name, -n <expr>       Pre-filter and select matching filenames\n");
        printf("  --pattern, -g <expr>    Pre-filter by glob, /regex/, re:<regex>, or !negated pattern\n");
        printf("  --status <kinds>        Pre-filter by new, modify, delete, conflict\n");
        printf("  --sort, -o <key[:dir]>  Sort display order (path, name, size, status)\n\n");
        printf("Conflict Resolution Flags:\n");
        printf("  --replace, -r           Overwrite host file with sandbox version\n");
        printf("  --top, -t               Merge differing sandbox hunks above host hunks\n");
        printf("  --end, -e               Merge differing sandbox hunks below host hunks\n");
        printf("  --words, -w             Merge differing words via LCS word diff\n");
        printf("  --markers, -m           Write git-style <<<<<<< / ======= / >>>>>>> markers\n");
        printf("  (interactive)           Use `e <#> [vim|nano]` or option [6] to edit in $VISUAL/$EDITOR\n\n");
        printf("Auto-Commit (Fast-Commit) Mode:\n");
        printf("  When `sbx auto-commit` is ON, `sbx commit` skips interactive selection, y/N,\n");
        printf("  and password prompts. Conflicts still require an explicit merge flag.\n");
        printf("  Exceeding the wrong password limit (--max-auth-attempts, default 5)\n");
        printf("  automatically rolls back all staged sandbox changes.\n\n");
        printf("Examples:\n");
        printf("  sbx commit\n");
        printf("  sbx commit --path /home --sort name\n");
        printf("  sbx commit --markers\n\n");
        return;
    }

    if (strcmp(cmd, "rollback") == 0) {
        printf("\n\033[1mUsage:\033[0m sbx rollback [TARGET | OPTIONS]\n\n");
        printf("Discard staged sandbox changes without touching the real host filesystem.\n\n");
        printf("Modes:\n");
        printf("  sbx rollback                     Discard ALL pending changes (reset to clean)\n");
        printf("  sbx rollback <savepoint>         Rewind sandbox state to a named/numbered savepoint\n");
        printf("  sbx rollback ~<N>                Rewind N commands back in command history\n");
        printf("  sbx rollback -i [filter/sort]    Interactively select individual files to revert\n");
        printf("  sbx rollback [filter/sort opts]  Selective rollback using --path/--name/--pattern/--status/--sort\n");
        printf("  sbx rollback -f <file>           Shortcut to revert a specific file by path/name/index\n\n");
        printf("Examples:\n");
        printf("  sbx rollback\n");
        printf("  sbx rollback sp1\n");
        printf("  sbx rollback ~2\n");
        printf("  sbx rollback --name '*.tmp'\n");
        printf("  sbx rollback -f config.ini\n\n");
        return;
    }

    if (strcmp(cmd, "savepoint") == 0) {
        printf("\n\033[1mUsage:\033[0m sbx savepoint [name]\n\n");
        printf("Create a deduplicated snapshot checkpoint of the current sandbox state.\n");
        printf("If [name] is omitted, an incremental numeric ID (1, 2, ...) is assigned.\n");
        printf("Allowed characters in [name]: [A-Za-z0-9_.-] (no '..' or leading '-').\n\n");
        printf("Examples:\n");
        printf("  sbx savepoint\n");
        printf("  sbx savepoint before_upgrade\n");
        printf("  sbx rollback before_upgrade\n\n");
        return;
    }

    if (strcmp(cmd, "snapshot") == 0 || strcmp(cmd, "snap") == 0) {
        printf("\n\033[1mUsage:\033[0m sbx snapshot [status | refresh]\n\n");
        printf("View or update the frozen workspace view used in repeatable-read or\n");
        printf("serializable sessions (started with `-i repeatable-read` or `-i serializable`).\n\n");
        printf("Subcommands:\n");
        printf("  sbx snapshot status      Show the current isolation level, capture time, and folders\n");
        printf("  sbx snapshot refresh     Update the frozen snapshot with the latest files from your\n");
        printf("                           system (only available when there are no staged changes)\n\n");
        printf("Examples:\n");
        printf("  sbx snapshot\n");
        printf("  sbx snapshot status\n");
        printf("  sbx snapshot refresh\n\n");
        return;
    }

    if (strcmp(cmd, "auto-commit") == 0 || strcmp(cmd, "autocommit") == 0 ||
        strcmp(cmd, "-ac") == 0 || strcmp(cmd, "--auto-commit") == 0) {
        printf("\n\033[1mUsage:\033[0m sbx auto-commit [on | off | status]\n\n");
        printf("Control prompt-free (fast-commit) mode for `sbx commit`.\n");
        printf("Unlike direct host execution, changes remain isolated in the sandbox until\n");
        printf("you explicitly run `sbx commit` — only confirmation and password prompts are\n");
        printf("skipped using your one-time verified credentials.\n\n");
        printf("Subcommands:\n");
        printf("  sbx auto-commit on       Authenticate once and enable prompt-free `sbx commit`\n");
        printf("  sbx auto-commit off      Disable and securely wipe cached credentials from RAM\n");
        printf("  sbx auto-commit status   Display whether auto-commit mode is currently active\n\n");
        printf("Note: Cannot be enabled in --strict mode.\n\n");
        return;
    }

    fprintf(stderr, "sbx help: unknown command '%s'. Run 'sbx help' for the list of commands.\n", cmd);
}

static bool cli_validate_pattern(const char *pattern) {
    if (!pattern || pattern[0] == '\0') {
        return true;
    }
    const char *p = pattern[0] == '!' ? pattern + 1 : pattern;
    size_t plen = strlen(p);
    bool is_slash_regex = plen >= 2 && p[0] == '/' && p[plen - 1] == '/';
    bool is_re_prefix = strncmp(p, "re:", 3) == 0;
    if (!is_slash_regex && !is_re_prefix) {
        return true;
    }
    char expr[256];
    if (is_slash_regex) {
        size_t elen = plen - 2;
        if (elen >= sizeof(expr)) {
            elen = sizeof(expr) - 1;
        }
        memcpy(expr, p + 1, elen);
        expr[elen] = '\0';
    } else {
        cli_copy_trunc(expr, sizeof(expr), p + 3);
    }
    regex_t re;
    int rc = regcomp(&re, expr, REG_EXTENDED | REG_NOSUB);
    if (rc != 0) {
        char errbuf[128];
        regerror(rc, &re, errbuf, sizeof(errbuf));
        fprintf(stderr, "error: invalid regex pattern '%s': %s\n", pattern, errbuf);
        return false;
    }
    regfree(&re);
    return true;
}

void cli_view_state_to_opts(const PendingViewState *vs, PendingFilterSort *out) {
    memset(out, 0, sizeof(*out));
    if (!vs) {
        return;
    }
    out->path_filter = vs->path_filter[0] != '\0' ? vs->path_filter : nullptr;
    out->name_filter = vs->name_filter[0] != '\0' ? vs->name_filter : nullptr;
    out->pattern_filter = vs->pattern_filter[0] != '\0' ? vs->pattern_filter : nullptr;
    out->status_mask = vs->status_mask;
    out->sort_by = vs->sort_by;
    out->sort_desc = vs->sort_desc ? 1 : 0;
}

bool cli_view_state_is_filtered(const PendingViewState *vs) {
    return vs && (vs->path_filter[0] != '\0' || vs->name_filter[0] != '\0' ||
                  vs->pattern_filter[0] != '\0' || vs->status_mask != 0);
}

bool cli_view_state_is_active(const PendingViewState *vs) {
    return cli_view_state_is_filtered(vs) || (vs && vs->sort_by != SB_SORT_NONE);
}

const char *cli_sort_field_name(SbSortField field) {
    switch (field) {
    case SB_SORT_PATH:
        return "path";
    case SB_SORT_NAME:
        return "name";
    case SB_SORT_SIZE:
        return "size";
    case SB_SORT_STATUS:
        return "status";
    case SB_SORT_NONE:
    default:
        return "none";
    }
}

bool cli_parse_sort_spec(const char *spec, SbSortField *out_field, bool *out_desc, bool *out_explicit_dir) {
    if (!spec || *spec == '\0' || !out_field || !out_desc) {
        return false;
    }

    bool desc = false;
    bool explicit_dir = false;
    char buf[64];
    snprintf(buf, sizeof(buf), "%s", spec);

    char *field_s = buf;
    if (field_s[0] == '-') {
        desc = true;
        explicit_dir = true;
        ++field_s;
    } else if (field_s[0] == '+') {
        desc = false;
        explicit_dir = true;
        ++field_s;
    }

    char *colon = strchr(field_s, ':');
    if (colon) {
        *colon = '\0';
        const char *dir = colon + 1;
        if (strcasecmp(dir, "desc") == 0 || strcasecmp(dir, "d") == 0) {
            desc = true;
            explicit_dir = true;
        } else if (strcasecmp(dir, "asc") == 0 || strcasecmp(dir, "a") == 0) {
            desc = false;
            explicit_dir = true;
        } else {
            return false;
        }
    }

    SbSortField f = SB_SORT_NONE;
    if (strcasecmp(field_s, "none") == 0 || strcasecmp(field_s, "default") == 0 ||
        strcasecmp(field_s, "off") == 0 || strcasecmp(field_s, "reset") == 0) {
        f = SB_SORT_NONE;
        desc = false;
    } else if (strcasecmp(field_s, "path") == 0 || strcasecmp(field_s, "p") == 0) {
        f = SB_SORT_PATH;
    } else if (strcasecmp(field_s, "name") == 0 || strcasecmp(field_s, "n") == 0 || strcasecmp(field_s, "file") == 0) {
        f = SB_SORT_NAME;
    } else if (strcasecmp(field_s, "size") == 0 || strcasecmp(field_s, "s") == 0 || strcasecmp(field_s, "delta") == 0) {
        f = SB_SORT_SIZE;
    } else if (strcasecmp(field_s, "status") == 0 || strcasecmp(field_s, "kind") == 0 ||
               strcasecmp(field_s, "k") == 0 || strcasecmp(field_s, "type") == 0) {
        f = SB_SORT_STATUS;
    } else {
        return false;
    }

    *out_field = f;
    *out_desc = desc;
    if (out_explicit_dir) {
        *out_explicit_dir = explicit_dir;
    }
    return true;
}

bool cli_parse_status_mask(const char *spec, int *out_mask) {
    if (!spec || !out_mask) {
        return false;
    }
    if (*spec == '\0' || strcasecmp(spec, "all") == 0 || strcmp(spec, "*") == 0) {
        *out_mask = 0;
        return true;
    }

    char copy[128];
    snprintf(copy, sizeof(copy), "%s", spec);
    int mask = 0;
    bool any = false;
    char *sp = nullptr;
    char *tok = strtok_r(copy, ",|", &sp);
    while (tok) {
        while (*tok == ' ' || *tok == '\t') {
            ++tok;
        }
        size_t len = strlen(tok);
        while (len > 0 && (tok[len - 1] == ' ' || tok[len - 1] == '\t')) {
            tok[--len] = '\0';
        }
        if (strcasecmp(tok, "new") == 0 || strcasecmp(tok, "n") == 0) {
            mask |= 1 << SB_PENDING_NEW;
            any = true;
        } else if (strcasecmp(tok, "modify") == 0 || strcasecmp(tok, "mod") == 0 || strcasecmp(tok, "m") == 0) {
            mask |= 1 << SB_PENDING_MODIFY;
            any = true;
        } else if (strcasecmp(tok, "delete") == 0 || strcasecmp(tok, "del") == 0 || strcasecmp(tok, "d") == 0) {
            mask |= 1 << SB_PENDING_DELETE;
            any = true;
        } else if (strcasecmp(tok, "conflict") == 0 || strcasecmp(tok, "c") == 0) {
            mask |= 1 << SB_PENDING_CONFLICT;
            any = true;
        } else if (strcasecmp(tok, "all") == 0 || strcmp(tok, "*") == 0) {
            *out_mask = 0;
            return true;
        } else {
            return false;
        }
        tok = strtok_r(nullptr, ",|", &sp);
    }
    if (!any) {
        return false;
    }
    *out_mask = mask;
    return true;
}

void cli_format_status_mask(int mask, char *buf, size_t sz) {
    if (mask == 0) {
        snprintf(buf, sz, "all");
        return;
    }
    buf[0] = '\0';
    const struct {
        int bit;
        const char *label;
    } kinds[] = {
        {1 << SB_PENDING_NEW, "new"},
        {1 << SB_PENDING_MODIFY, "modify"},
        {1 << SB_PENDING_DELETE, "delete"},
        {1 << SB_PENDING_CONFLICT, "conflict"},
    };
    size_t used = 0;
    for (size_t i = 0; i < sizeof(kinds) / sizeof(kinds[0]); ++i) {
        if ((mask & kinds[i].bit) != 0) {
            int n = snprintf(buf + used, sz - used, "%s%s", used > 0 ? "," : "", kinds[i].label);
            if (n > 0 && used + (size_t)n < sz) {
                used += (size_t)n;
            }
        }
    }
}

bool cli_parse_pending_opts(const char *arg, PendingViewState *vs,
                            char *remainder_out, size_t rem_sz,
                            bool is_commit_cmd) {
    memset(vs, 0, sizeof(*vs));
    if (remainder_out && rem_sz > 0) {
        remainder_out[0] = '\0';
    }
    if (!arg || *arg == '\0') {
        return true;
    }

    bool desc_flag = false;
    bool asc_flag = false;
    size_t rem_used = 0;
    const char *cur = arg;
    char tok[512];

    while (parser_next_token(&cur, tok, sizeof(tok))) {
        if (strcmp(tok, "--path") == 0 || strcmp(tok, "-p") == 0) {
            char val[256];
            if (!parser_next_token(&cur, val, sizeof(val))) {
                fprintf(stderr, "error: %s requires a path pattern\n", tok);
                return false;
            }
            snprintf(vs->path_filter, sizeof(vs->path_filter), "%s", val);
        } else if (strncmp(tok, "--path=", 7) == 0) {
            cli_copy_trunc(vs->path_filter, sizeof(vs->path_filter), tok + 7);
        } else if (strcmp(tok, "--name") == 0 || strcmp(tok, "-n") == 0) {
            char val[256];
            if (!parser_next_token(&cur, val, sizeof(val))) {
                fprintf(stderr, "error: %s requires a filename pattern\n", tok);
                return false;
            }
            cli_copy_trunc(vs->name_filter, sizeof(vs->name_filter), val);
        } else if (strncmp(tok, "--name=", 7) == 0) {
            cli_copy_trunc(vs->name_filter, sizeof(vs->name_filter), tok + 7);
        } else if (strcmp(tok, "--pattern") == 0 || strcmp(tok, "-g") == 0) {
            char val[256];
            if (!parser_next_token(&cur, val, sizeof(val))) {
                fprintf(stderr, "error: %s requires a glob or /regex/ pattern\n", tok);
                return false;
            }
            if (!cli_validate_pattern(val)) {
                return false;
            }
            cli_copy_trunc(vs->pattern_filter, sizeof(vs->pattern_filter), val);
        } else if (strncmp(tok, "--pattern=", 10) == 0) {
            if (!cli_validate_pattern(tok + 10)) {
                return false;
            }
            cli_copy_trunc(vs->pattern_filter, sizeof(vs->pattern_filter), tok + 10);
        } else if (strcmp(tok, "--status") == 0) {
            char val[128];
            if (!parser_next_token(&cur, val, sizeof(val))) {
                fprintf(stderr, "error: --status requires new|modify|delete|conflict\n");
                return false;
            }
            if (!cli_parse_status_mask(val, &vs->status_mask)) {
                fprintf(stderr, "error: invalid --status '%s' (use new, modify, delete, conflict)\n", val);
                return false;
            }
        } else if (strncmp(tok, "--status=", 9) == 0) {
            if (!cli_parse_status_mask(tok + 9, &vs->status_mask)) {
                fprintf(stderr, "error: invalid --status '%s' (use new, modify, delete, conflict)\n", tok + 9);
                return false;
            }
        } else if (strcmp(tok, "--sort") == 0 || strcmp(tok, "-o") == 0) {
            char val[128];
            if (!parser_next_token(&cur, val, sizeof(val))) {
                fprintf(stderr, "error: %s requires path|name|size|status\n", tok);
                return false;
            }
            if (!cli_parse_sort_spec(val, &vs->sort_by, &vs->sort_desc, nullptr)) {
                fprintf(stderr, "error: invalid sort key '%s' (use path, name, size, status, or none)\n", val);
                return false;
            }
        } else if (strncmp(tok, "--sort=", 7) == 0) {
            if (!cli_parse_sort_spec(tok + 7, &vs->sort_by, &vs->sort_desc, nullptr)) {
                fprintf(stderr, "error: invalid sort key '%s' (use path, name, size, status, or none)\n", tok + 7);
                return false;
            }
        } else if (strcmp(tok, "--desc") == 0 || (!is_commit_cmd && strcmp(tok, "-r") == 0)) {
            desc_flag = true;
            asc_flag = false;
        } else if (strcmp(tok, "--asc") == 0) {
            asc_flag = true;
            desc_flag = false;
        } else if (remainder_out && rem_sz > 0) {
            int n = snprintf(remainder_out + rem_used, rem_sz - rem_used, "%s%s", rem_used > 0 ? " " : "", tok);
            if (n > 0) {
                size_t add = (size_t)n;
                if (rem_used + add < rem_sz) {
                    rem_used += add;
                } else {
                    rem_used = rem_sz - 1;
                }
            }
        }
    }

    if (desc_flag) {
        vs->sort_desc = true;
        if (vs->sort_by == SB_SORT_NONE) {
            vs->sort_by = SB_SORT_PATH;
        }
    } else if (asc_flag) {
        vs->sort_desc = false;
        if (vs->sort_by == SB_SORT_NONE) {
            vs->sort_by = SB_SORT_PATH;
        }
    }
    return true;
}

int cli_handle_interactive_filter_sort(const char *p, PendingViewState *vs) {
    if (!p || !vs) {
        return CLI_FS_NONE;
    }

    if (strcmp(p, "fc") == 0 || strcmp(p, "f clear") == 0 || strcmp(p, "filter clear") == 0 || strcmp(p, "f reset") == 0) {
        vs->path_filter[0] = '\0';
        vs->name_filter[0] = '\0';
        vs->pattern_filter[0] = '\0';
        vs->status_mask = 0;
        return CLI_FS_CLEARED;
    }

    const char *val = nullptr;
    if (strcmp(p, "fp") == 0 || strncmp(p, "fp ", 3) == 0) {
        val = p[2] == ' ' ? p + 3 : "";
    } else if (strcmp(p, "f path") == 0 || strncmp(p, "f path ", 7) == 0) {
        val = p[6] == ' ' ? p + 7 : "";
    } else if (strcmp(p, "filter path") == 0 || strncmp(p, "filter path ", 12) == 0) {
        val = p[11] == ' ' ? p + 12 : "";
    }
    if (val != nullptr) {
        while (*val == ' ' || *val == '\t') {
            ++val;
        }
        cli_copy_trunc(vs->path_filter, sizeof(vs->path_filter), val);
        return cli_view_state_is_filtered(vs) ? CLI_FS_FILTERED : CLI_FS_CLEARED;
    }

    if (strcmp(p, "fn") == 0 || strncmp(p, "fn ", 3) == 0) {
        val = p[2] == ' ' ? p + 3 : "";
    } else if (strcmp(p, "f name") == 0 || strncmp(p, "f name ", 7) == 0) {
        val = p[6] == ' ' ? p + 7 : "";
    } else if (strcmp(p, "filter name") == 0 || strncmp(p, "filter name ", 12) == 0) {
        val = p[11] == ' ' ? p + 12 : "";
    }
    if (val != nullptr) {
        while (*val == ' ' || *val == '\t') {
            ++val;
        }
        cli_copy_trunc(vs->name_filter, sizeof(vs->name_filter), val);
        return cli_view_state_is_filtered(vs) ? CLI_FS_FILTERED : CLI_FS_CLEARED;
    }

    if (strcmp(p, "fg") == 0 || strncmp(p, "fg ", 3) == 0) {
        val = p[2] == ' ' ? p + 3 : "";
    } else if (strcmp(p, "f pattern") == 0 || strncmp(p, "f pattern ", 10) == 0) {
        val = p[9] == ' ' ? p + 10 : "";
    } else if (strcmp(p, "filter pattern") == 0 || strncmp(p, "filter pattern ", 15) == 0) {
        val = p[14] == ' ' ? p + 15 : "";
    }
    if (val != nullptr) {
        while (*val == ' ' || *val == '\t') {
            ++val;
        }
        if (!cli_validate_pattern(val)) {
            return CLI_FS_ERROR;
        }
        cli_copy_trunc(vs->pattern_filter, sizeof(vs->pattern_filter), val);
        return cli_view_state_is_filtered(vs) ? CLI_FS_FILTERED : CLI_FS_CLEARED;
    }

    if (strcmp(p, "fs") == 0 || strncmp(p, "fs ", 3) == 0) {
        val = p[2] == ' ' ? p + 3 : "";
    } else if (strcmp(p, "f status") == 0 || strncmp(p, "f status ", 9) == 0) {
        val = p[8] == ' ' ? p + 9 : "";
    } else if (strcmp(p, "filter status") == 0 || strncmp(p, "filter status ", 14) == 0) {
        val = p[13] == ' ' ? p + 14 : "";
    }
    if (val != nullptr) {
        while (*val == ' ' || *val == '\t') {
            ++val;
        }
        if (!cli_parse_status_mask(val, &vs->status_mask)) {
            printf("  ! Invalid status '%s' (use new, modify, delete, conflict, or all)\n", val);
            return CLI_FS_ERROR;
        }
        return cli_view_state_is_filtered(vs) ? CLI_FS_FILTERED : CLI_FS_CLEARED;
    }

    size_t plen = strlen(p);
    if ((plen >= 3 && p[0] == '/' && p[plen - 1] == '/') ||
        (plen >= 4 && p[0] == '!' && p[1] == '/' && p[plen - 1] == '/')) {
        if (!cli_validate_pattern(p)) {
            return CLI_FS_ERROR;
        }
        cli_copy_trunc(vs->pattern_filter, sizeof(vs->pattern_filter), p);
        return CLI_FS_FILTERED;
    }

    if (strncmp(p, "f ", 2) == 0 || strncmp(p, "filter ", 7) == 0) {
        val = (p[1] == ' ') ? p + 2 : p + 7;
        while (*val == ' ' || *val == '\t') {
            ++val;
        }
        if (*val == '\0' || strcmp(val, "clear") == 0) {
            vs->path_filter[0] = '\0';
            vs->name_filter[0] = '\0';
            vs->pattern_filter[0] = '\0';
            vs->status_mask = 0;
            return CLI_FS_CLEARED;
        }
        if (!cli_validate_pattern(val)) {
            return CLI_FS_ERROR;
        }
        cli_copy_trunc(vs->pattern_filter, sizeof(vs->pattern_filter), val);
        return CLI_FS_FILTERED;
    }

    if (strncmp(p, "s ", 2) == 0 || strncmp(p, "sort ", 5) == 0) {
        const char *arg = (p[1] == ' ') ? p + 2 : p + 5;
        char tok1[64] = {0};
        char tok2[32] = {0};
        const char *cur = arg;
        if (!parser_next_token(&cur, tok1, sizeof(tok1))) {
            printf("  ! Usage: s <path|name|size|status|none> [asc|desc]\n");
            return CLI_FS_ERROR;
        }
        SbSortField field = SB_SORT_NONE;
        bool desc = false;
        bool explicit_dir = false;
        if (!cli_parse_sort_spec(tok1, &field, &desc, &explicit_dir)) {
            printf("  ! Invalid sort key '%s' (use path, name, size, status, or none)\n", tok1);
            return CLI_FS_ERROR;
        }
        if (parser_next_token(&cur, tok2, sizeof(tok2))) {
            if (strcasecmp(tok2, "desc") == 0 || strcasecmp(tok2, "d") == 0) {
                desc = true;
                explicit_dir = true;
            } else if (strcasecmp(tok2, "asc") == 0 || strcasecmp(tok2, "a") == 0) {
                desc = false;
                explicit_dir = true;
            } else {
                printf("  ! Invalid sort direction '%s' (use asc or desc)\n", tok2);
                return CLI_FS_ERROR;
            }
        }
        if (field == SB_SORT_NONE) {
            vs->sort_by = SB_SORT_NONE;
            vs->sort_desc = false;
        } else if (!explicit_dir && vs->sort_by == field) {
            vs->sort_desc = !vs->sort_desc;
        } else {
            vs->sort_by = field;
            vs->sort_desc = desc;
        }
        return CLI_FS_SORTED;
    }

    return CLI_FS_NONE;
}
