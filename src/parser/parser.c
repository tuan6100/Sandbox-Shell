#include "parser.h"

#include <stdlib.h>
#include <string.h>

static void init_command(Command *cmd) {
    if (cmd) {
        cmd->argc = 0;
        memset(cmd->args, 0, sizeof(cmd->args));
        cmd->next = NULL;
    }
}

Command *parse_commands(Tokenizer *tokenizer) {
    Command *current = malloc(sizeof(Command));
    Command *first = current;
    init_command(current);
    while (1) {
        Token token = Tokenizer_next(tokenizer);
        switch (token.type) {
        case TOKEN_WORD:
            if (current->argc < 255) {
                current->args[current->argc++] = token.value;
            }
            break;
        case TOKEN_REDIR:
            break;
        case TOKEN_PIPE:
        case TOKEN_SEMICOLON:
        case TOKEN_NEWLINE:
        case TOKEN_EOF:
            current->args[current->argc] = NULL;
            current->next = (Command *)malloc(sizeof(Command));
            current = current->next;
            init_command(current);
            break;
        case TOKEN_EMPTY:
            current->args[current->argc] = NULL;
            return first;
        }
    }
}
