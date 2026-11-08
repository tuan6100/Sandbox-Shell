#ifndef SANDBOX_PARSER_PARSER_H_
#define SANDBOX_PARSER_PARSER_H_

/**
 * ============================================================================
 * Command Grammar Parser for SandboxShell
 * ============================================================================
 *
 * This header defines the Command Abstract Syntax Tree (AST) representation
 * and grammar parsing interface for pipeline and redirection execution.
 * ============================================================================
 */

#include "tokenizer.h"

/**
 * @struct command
 * @brief Represents an individual pipeline command node with redirections.
 *
 * @var command::args
 *   NULL-terminated array of argument strings (max 255 arguments + NULL).
 * @var command::argc
 *   Total number of arguments in the args array.
 * @var command::redir_in
 *   Path of input redirection file (`< file`), or NULL if none.
 * @var command::redir_out
 *   Path of output redirection overwrite file (`> file`), or NULL if none.
 * @var command::redir_append
 *   Path of output redirection append file (`>> file`), or NULL if none.
 * @var command::next
 *   Pointer to the next command node in the pipeline chain (`cmd1 | cmd2`).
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
 * @brief Parse tokens from a Tokenizer stream into a linked list of Command nodes.
 *
 * Algorithm:
 *   1. Allocates head `Command` node using `alloc_command()`.
 *   2. Loops processing tokens from `Tokenizer_next()`:
 *      - TOKEN_WORD: Appends string pointer to `current->args[current->argc++]`.
 *      - TOKEN_REDIR_OUT: Next token provides output file path -> `redir_out`.
 *      - TOKEN_REDIR_APPEND: Next token provides append file path -> `redir_append`.
 *      - TOKEN_REDIR_IN: Next token provides input file path -> `redir_in`.
 *      - TOKEN_PIPE: NUL-terminates current argument list; allocates next Command
 *        node chained via `current->next`; advances `current`.
 *      - TOKEN_SEMICOLON / TOKEN_NEWLINE: Allocates empty node (`argc == 0`)
 *        to delimit separate execution sequences.
 *      - TOKEN_EOF / TOKEN_EMPTY: NUL-terminates current args and exits loop.
 *   3. Returns head of Command linked list. Caller must free with `free_commands()`.
 *
 * @param tokenizer Active Tokenizer stream.
 * @return Pointer to head Command node, or NULL on error.
 */
Command *parse_commands(Tokenizer *tokenizer);

/**
 * @brief Free all nodes and heap-allocated redirection strings in a Command list.
 *
 * Algorithm:
 *   1. Iterates through linked list via `cmd = cmd->next`.
 *   2. Frees all argument strings in `args[0..argc-1]`.
 *   3. Frees `redir_in`, `redir_out`, and `redir_append` strings.
 *   4. Frees `Command` struct.
 *
 * @param cmd Head of Command linked list (safely ignored if NULL).
 */
void free_commands(Command *cmd);

#endif /* SANDBOX_PARSER_PARSER_H_ */
