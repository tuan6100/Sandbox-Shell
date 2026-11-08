#ifndef SANDBOX_PARSER_TOKENIZER_H_
#define SANDBOX_PARSER_TOKENIZER_H_

/**
 * ============================================================================
 * Lexical Tokenizer & Expander for SandboxShell
 * ============================================================================
 *
 * This header defines the token representation and lexical scanner interface.
 * The tokenizer scans raw user shell input, performs parameter and command
 * expansions ($VAR, $(cmd), ~), handles quoting rules ('...', "..."), and yields
 * discrete tokens for grammar parsing.
 * ============================================================================
 */

#include <stdlib.h> /* size_t */

/**
 * @enum TokenType
 * @brief Categorizes tokens produced by the lexical scanner.
 */
typedef enum {
    TOKEN_WORD,         /**< Command name, argument, or literal string        */
    TOKEN_REDIR_OUT,    /**< Output redirection overwrite ('>')               */
    TOKEN_REDIR_APPEND, /**< Output redirection append ('>>')                 */
    TOKEN_REDIR_IN,     /**< Input redirection ('<')                          */
    TOKEN_PIPE,         /**< Pipeline operator ('|')                          */
    TOKEN_EOF,          /**< End of file marker                               */
    TOKEN_EMPTY,        /**< Empty token (end of current input line)          */
    TOKEN_SEMICOLON,    /**< Sequential command separator (';')               */
    TOKEN_NEWLINE,      /**< Line terminator ('\n')                           */
    /* Legacy alias kept so existing code using TOKEN_REDIR still compiles */
    TOKEN_REDIR = TOKEN_REDIR_OUT,
} TokenType;

/**
 * @struct Token
 * @brief Discrete lexical unit returned by Tokenizer_next().
 *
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
 *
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
 *
 * @param input Null-terminated string buffer to tokenize.
 * @return Initialized Tokenizer with cursor positioned at input start.
 */
Tokenizer Tokenizer_new(const char *input);

/**
 * @brief Extract and return the next lexical token from the input stream.
 *
 * Algorithm:
 *   1. Skips leading whitespace (' ', '\t').
 *   2. Detects syntax operators:
 *      - '\n' -> TOKEN_NEWLINE
 *      - ';'  -> TOKEN_SEMICOLON
 *      - '|'  -> TOKEN_PIPE
 *      - '>>' -> TOKEN_REDIR_APPEND; '>' -> TOKEN_REDIR_OUT
 *      - '<'  -> TOKEN_REDIR_IN
 *   3. Handles string quotes:
 *      - Single quotes ('...'): extracts verbatim text without expansion.
 *      - Double quotes ("..."): scans content, performing escape resolution
 *        and expanding `$VAR` and `$(cmd)`.
 *   4. Handles unquoted words:
 *      - Expands leading tilde ('~') to $HOME.
 *      - Scans characters until delimiter, expanding embedded `$VAR`, `${VAR}`,
 *        `$(cmd)`, and escaped characters.
 *   5. Returns Token struct with heap-allocated value string.
 *
 * @param tokenizer Pointer to active Tokenizer state.
 * @return Extracted Token.
 */
Token Tokenizer_next(Tokenizer *tokenizer);

#endif /* SANDBOX_PARSER_TOKENIZER_H_ */
