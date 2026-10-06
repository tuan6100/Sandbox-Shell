#ifndef SANDBOX_PARSER_PARSER_H_
#define SANDBOX_PARSER_PARSER_H_

#include "tokenizer.h"

/**
 * Represents a single command with its arguments and I/O redirections.
 *
 * Redirections:
 *   redir_in     - filename for stdin  (<  file)    — NULL if none
 *   redir_out    - filename for stdout (>  file)    — NULL if none
 *   redir_append - filename for stdout (>> file)    — NULL if none;
 *                  takes precedence over redir_out when both are set.
 *
 * Pipe chains are expressed as a linked list via 'next'.
 */
typedef struct command {
    const char *args[256]; /* NULL-terminated argument list */
    int argc;

    char *redir_in;     /* stdin  source file,        or NULL */
    char *redir_out;    /* stdout destination file,   or NULL */
    char *redir_append; /* stdout append-to file,     or NULL */

    struct command *next;
} Command;

/**
 * Parse a tokenized input line into a linked list of Commands.
 * The list is terminated by a node with argc == 0.
 * Caller must free the list with free_commands().
 */
Command *parse_commands(Tokenizer *tokenizer);

/**
 * Free a Command list returned by parse_commands().
 */
void free_commands(Command *cmd);

#endif
