/*
 * Originally based on kerang (https://github.com/secona/kerang),
 * licensed under the Apache License, Version 2.0.
 * Modified by Tuan Anh Ho (2026) for SandboxShell.
 */

#include "parser.h"
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/**
 * @brief Allocate and zero-initialize a single Command AST node.
 * @return Pointer to new Command, or nullptr on allocation failure.
 */
static Command *alloc_command() {
    Command *cmd = malloc(sizeof(Command));
    if (!cmd) {
        return nullptr;
    }
    cmd->argc = 0;
    cmd->redir_in = nullptr;
    cmd->redir_out = nullptr;
    cmd->redir_append = nullptr;
    cmd->pipe_to_next = false;
    cmd->next = nullptr;
    memset(cmd->args, 0, sizeof(cmd->args));
    return cmd;
}

Command *parse_commands(Tokenizer *tokenizer) {
    Command *first = alloc_command();
    Command *current = first;
    if (!first) {
        return nullptr;
    }

    while (true) {
        Token tok = Tokenizer_next(tokenizer);
        switch (tok.type) {
        case TOKEN_WORD:
            if (current->argc < 255) {
                current->args[current->argc++] = tok.value;
            } else {
                free(tok.value);
            }
            break;

        case TOKEN_REDIR_OUT: {
            free(tok.value);
            Token filename = Tokenizer_next(tokenizer);
            if (filename.type == TOKEN_WORD) {
                free(current->redir_out);
                current->redir_out = filename.value;
            } else {
                free(filename.value);
            }
            break;
        }

        case TOKEN_REDIR_APPEND: {
            free(tok.value);
            Token filename = Tokenizer_next(tokenizer);
            if (filename.type == TOKEN_WORD) {
                free(current->redir_append);
                current->redir_append = filename.value;
            } else {
                free(filename.value);
            }
            break;
        }

        case TOKEN_REDIR_IN: {
            free(tok.value);
            Token filename = Tokenizer_next(tokenizer);
            if (filename.type == TOKEN_WORD) {
                free(current->redir_in);
                current->redir_in = filename.value;
            } else {
                free(filename.value);
            }
            break;
        }

        case TOKEN_PIPE:
            free(tok.value);
            current->args[current->argc] = nullptr;
            current->pipe_to_next = true;
            current->next = alloc_command();
            current = current->next;
            if (!current) {
                goto done;
            }
            break;

        case TOKEN_SEMICOLON:
        case TOKEN_NEWLINE:
            free(tok.value);
            current->args[current->argc] = nullptr;
            current->pipe_to_next = false;
            current->next = alloc_command();
            current = current->next;
            if (!current) {
                goto done;
            }
            break;

        case TOKEN_EOF:
        case TOKEN_EMPTY:
            free(tok.value);
            current->args[current->argc] = nullptr;
            goto done;
        }
    }

done:
    return first;
}

void free_commands(Command *cmd) {
    while (cmd) {
        Command *next = cmd->next;
        for (int i = 0; i < cmd->argc; ++i) {
            free((void *)cmd->args[i]);
        }
        free(cmd->redir_in);
        free(cmd->redir_out);
        free(cmd->redir_append);
        free(cmd);
        cmd = next;
    }
}

int parser_parse_int_safe(const char *s, int fallback) {
    if (!s || *s == '\0') {
        return fallback;
    }
    errno = 0;
    char *end = nullptr;
    long val = strtol(s, &end, 10);
    if (end == s || errno == ERANGE || val < INT_MIN || val > INT_MAX) {
        return fallback;
    }
    return (int)val;
}

bool parser_next_token(const char **cursor, char *out, size_t out_sz) {
    if (!cursor || !*cursor || !out || out_sz < 2) {
        return false;
    }
    const char *p = *cursor;
    while (*p && isspace((unsigned char)*p)) {
        ++p;
    }
    if (*p == '\0') {
        *cursor = p;
        return false;
    }

    size_t n = 0;
    char quote = '\0';
    while (*p) {
        if (quote != '\0') {
            if (*p == quote) {
                quote = '\0';
                ++p;
                continue;
            }
            if (quote == '"' && *p == '\\' && p[1] != '\0') {
                ++p;
            }
            if (n + 1 < out_sz) {
                out[n++] = *p;
            }
            ++p;
        } else {
            if (isspace((unsigned char)*p)) {
                break;
            }
            if (*p == '\'' || *p == '"') {
                quote = *p;
                ++p;
                continue;
            }
            if (*p == '\\' && p[1] != '\0') {
                ++p;
            }
            if (n + 1 < out_sz) {
                out[n++] = *p;
            }
            ++p;
        }
    }
    out[n] = '\0';
    *cursor = p;
    return true;
}

bool parser_parse_selection_token(const char *tok, int *sel, int n, int *out_mode) {
    if (!tok || *tok == '\0') {
        return false;
    }
    int mode = 0;
    if (*tok == '+') {
        mode = 1;
        ++tok;
    } else if (*tok == '-' || *tok == '!') {
        mode = -1;
        ++tok;
    }
    if (out_mode) {
        *out_mode = mode;
    }
    if (*tok == '\0') {
        return false;
    }

    int target_val = mode == -1 ? 0 : 1;
    int a = 0;
    int b = 0;
    char tail = '\0';
    if (sscanf(tok, "%d-%d%c", &a, &b, &tail) == 2) {
        if (a < 1 || b > n || a > b) {
            return false;
        }
        if (sel) {
            for (int i = a - 1; i < b; ++i) {
                sel[i] = target_val;
            }
        }
        return true;
    }
    if (sscanf(tok, "%d%c", &a, &tail) == 1) {
        if (a < 1 || a > n) {
            return false;
        }
        if (sel) {
            sel[a - 1] = target_val;
        }
        return true;
    }
    return false;
}

bool parser_strip_sudo_prefix(char *input, size_t buf_sz, const char *fallback_shell) {
    if (!input || buf_sz == 0) {
        return false;
    }
    if (strncmp(input, "sudo", 4) != 0 || (input[4] != ' ' && input[4] != '\0')) {
        return input[0] != '\0';
    }

    const char *rest = input + 4;
    while (*rest == ' ') {
        ++rest;
    }

    while (*rest == '-') {
        if ((rest[1] == 'E' || rest[1] == 'n' || rest[1] == 'H') &&
            (rest[2] == '\0' || rest[2] == ' ')) {
            rest += 2;
            while (*rest == ' ') {
                ++rest;
            }
        } else if (rest[1] == 'u') {
            /* Preserve full `sudo -u <user> ...` for fake-sudo shim */
            return true;
        } else if (rest[1] == 'g') {
            rest += 2;
            while (*rest == ' ') {
                ++rest;
            }
            while (*rest && *rest != ' ') {
                ++rest;
            }
            while (*rest == ' ') {
                ++rest;
            }
        } else if ((rest[1] == 'i' || rest[1] == 's') && (rest[2] == '\0' || rest[2] == ' ')) {
            const char *sh = (fallback_shell && fallback_shell[0] != '\0') ? fallback_shell : "/bin/sh";
            snprintf(input, buf_sz, "%s", sh);
            return true;
        } else {
            break;
        }
    }

    if (rest > input) {
        memmove(input, rest, strlen(rest) + 1);
    }
    return input[0] != '\0';
}
