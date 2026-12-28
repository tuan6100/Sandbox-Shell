/*
 * Originally based on kerang (https://github.com/secona/kerang),
 * licensed under the Apache License, Version 2.0.
 * Modified by Tuan Anh Ho (2026) for SandboxShell.
 */

#ifndef SANDBOX_PARSER_PARSER_H_
#define SANDBOX_PARSER_PARSER_H_

/**
 * Command Grammar Parser for SandboxShell
 * This header defines the Command Abstract Syntax Tree (AST) representation
 * and grammar parsing interface for pipeline and redirection execution.
 */

#include "tokenizer.h"

#ifdef __cplusplus
extern "C" {
#endif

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
    const char *args[256]; // NULL-terminated argument list */
    int argc;
    char *redir_in; // stdin  source file
    char *redir_out; // stdout destination file
    char *redir_append; // stdout append-to file
    bool pipe_to_next; // true if connected to next via '|', false if sequential (';' / '\n')
    struct command *next;
} Command;

/**
 * @brief Parse tokens from a Tokenizer stream into a linked list of Command nodes.
 * @param tokenizer Active Tokenizer stream.
 * @return Pointer to head Command node, or NULL on error.
 */
Command *parse_commands(Tokenizer *tokenizer);

/**
 * @brief Free all nodes and heap-allocated redirection strings in a Command list.
 * @param cmd Head of Command linked list (safely ignored if NULL).
 */
void free_commands(Command *cmd);

#ifdef __cplusplus
}
#endif

#endif /* SANDBOX_PARSER_PARSER_H_ */
