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
#include <stddef.h>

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

/**
 * @brief Safely parse a base-10 integer string with overflow and empty checks.
 * @param s        Input string.
 * @param fallback Value returned if parsing fails or overflows int.
 * @return Parsed integer or fallback.
 */
int parser_parse_int_safe(const char *s, int fallback);

/**
 * @brief Extract the next whitespace-delimited, quote-aware token from a CLI string.
 *        Supports single quotes, double quotes, and backslash escaping.
 * @param cursor Pointer to scan cursor (advanced past the extracted token).
 * @param out    Output buffer for the unquoted token.
 * @param out_sz Size of output buffer in bytes (must be >= 2).
 * @return true if a token was extracted, false if end-of-string reached.
 */
bool parser_next_token(const char **cursor, char *out, size_t out_sz);

/**
 * @brief Parse an interactive selection token ("3", "2-5", "+3", "+2-5", "-3", "-2-5", "!3").
 * @param tok      Token string to parse.
 * @param sel      Optional selection bitmask array of length n (1 = selected, 0 = unselected).
 * @param n        Total number of items (1-based inclusive upper bound).
 * @param out_mode Optional output: 0 = direct select, +1 = explicit add (+), -1 = remove (-/!).
 * @return true if tok is valid and within [1..n], false otherwise.
 */
bool parser_parse_selection_token(const char *tok, int *sel, int n, int *out_mode);

/**
 * @brief Strip a leading `sudo` command prefix and common flags (-E/-n/-H/-g/-i/-s)
 *        in-place when running inside a user-namespace sandbox where UID 0 is already active.
 *        Preserves `sudo -u <user> ...` untouched so the fake-sudo shim can switch users.
 * @param input          Mutable command line buffer.
 * @param buf_sz         Capacity of input buffer.
 * @param fallback_shell Shell executable path used when `-i`/`-s` is given (e.g. $SHELL or "/bin/sh").
 * @return true if input still contains an executable command, false if it became empty.
 */
bool parser_strip_sudo_prefix(char *input, size_t buf_sz, const char *fallback_shell);

#ifdef __cplusplus
}
#endif

#endif /* SANDBOX_PARSER_PARSER_H_ */
