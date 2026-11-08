/**
 * ============================================================================
 * Command Grammar Parser Implementation
 * ============================================================================
 *
 * Constructs linked command execution pipelines with associated standard I/O
 * redirections (<, >, >>) and command sequence separators.
 * ============================================================================
 */

#include "parser.h"

/*
 * ----------------------------------------------------------------------------
 * System & Standard Header Dependencies
 * ----------------------------------------------------------------------------
 */
#include <stdlib.h> /* malloc, free: dynamic AST node allocation */
#include <string.h> /* memset: memory zeroing                    */

/**
 * @brief Allocate and zero-initialize a single Command AST node.
 * @return Pointer to new Command, or NULL on allocation failure.
 */
static Command *alloc_command(void) {
    Command *cmd = malloc(sizeof(Command));
    if (!cmd) return NULL;
    cmd->argc = 0;
    cmd->redir_in = NULL;
    cmd->redir_out = NULL;
    cmd->redir_append = NULL;
    cmd->next = NULL;
    memset(cmd->args, 0, sizeof(cmd->args));
    return cmd;
}

Command *parse_commands(Tokenizer *tokenizer) {
    Command *first = alloc_command();
    Command *current = first;
    if (!first) return NULL;

    while (1) {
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
            current->args[current->argc] = NULL;
            current->next = alloc_command();
            current = current->next;
            if (!current) goto done;
            break;

        case TOKEN_SEMICOLON:
        case TOKEN_NEWLINE:
            free(tok.value);
            current->args[current->argc] = NULL;
            current->next = alloc_command();
            current = current->next;
            if (!current) goto done;
            break;

        case TOKEN_EOF:
        case TOKEN_EMPTY:
            free(tok.value);
            current->args[current->argc] = NULL;
            goto done;
        }
    }

done:
    return first;
}

void free_commands(Command *cmd) {
    while (cmd) {
        Command *next = cmd->next;
        for (int i = 0; i < cmd->argc; i++) {
            free((void *)cmd->args[i]);
        }
        free(cmd->redir_in);
        free(cmd->redir_out);
        free(cmd->redir_append);
        free(cmd);
        cmd = next;
    }
}
