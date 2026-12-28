/*
 * Originally based on kerang (https://github.com/secona/kerang),
 * licensed under the Apache License, Version 2.0.
 * Modified by Tuan Anh Ho (2026) for SandboxShell.
 */

#include "parser.h"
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
