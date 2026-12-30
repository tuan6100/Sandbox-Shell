/*
 * Originally based on kerang (https://github.com/secona/kerang),
 * licensed under the Apache License, Version 2.0.
 * Modified by Tuan Anh Ho (2026) for SandboxShell.
 */

#ifndef SANDBOX_PARSER_TOKENIZER_H_
#define SANDBOX_PARSER_TOKENIZER_H_

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Lexical Tokenizer & Expander for SandboxShell
 * This header defines the token representation and lexical scanner interface.
 * The tokenizer scans raw user shell input, performs parameter and command
 * expansions ($VAR, $(cmd), ~), handles quoting rules ('...', "..."), and yields
 * discrete tokens for grammar parsing.
 */

/**
 * @enum TokenType
 * @brief Categorizes tokens produced by the lexical scanner.
 */
typedef enum {
    TOKEN_WORD, // Command name, argument, or literal string
    TOKEN_REDIR_OUT, // Output redirection overwrite ('>')
    TOKEN_REDIR_APPEND, // Output redirection append ('>>')
    TOKEN_REDIR_IN, // Input redirection ('<')
    TOKEN_PIPE, // Pipeline operator ('|')
    TOKEN_EOF, // End of file marker
    TOKEN_EMPTY, // Empty token (end of current input line)
    TOKEN_SEMICOLON, // Sequential command separator (';')
    TOKEN_NEWLINE, // Line terminator ('\n')
} TokenType;

/**
 * @struct Token
 * @brief Discrete lexical unit returned by Tokenizer_next().
 * @var Token::type
 *   Token classification enum.
 * @var Token::value
 *   Heap-allocated string content (caller owns and must free), or NULL.
 */
typedef struct {
    TokenType type;
    char *value;
} Token;

/**
 * @struct Tokenizer
 * @brief State tracker for lexical scanning over an input string buffer.
 * @var Tokenizer::input
 *   Pointer to the start of the entire input string.
 * @var Tokenizer::ptr
 *   Current scan cursor advancing through input.
 */
typedef struct {
    const char *input;
    const char *ptr;
} Tokenizer;

/**
 * @brief Initialize a new Tokenizer instance over an input string.
 * @param input Null-terminated string buffer to tokenize.
 * @return Initialized Tokenizer with cursor positioned at input start.
 */
Tokenizer Tokenizer_new(const char *input);

/**
 * @brief Extract and return the next lexical token from the input stream.
 * @param tokenizer Pointer to active Tokenizer state.
 * @return Extracted Token (caller owns `value` and must free() it if non-NULL).
 */
Token Tokenizer_next(Tokenizer *tokenizer);

#ifdef __cplusplus
}
#endif

#endif /* SANDBOX_PARSER_TOKENIZER_H_ */
