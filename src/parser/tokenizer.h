#ifndef SANDBOX_PARSER_TOKENIZER_H_
#define SANDBOX_PARSER_TOKENIZER_H_

#include <stdlib.h>

typedef enum {
    TOKEN_WORD,
    TOKEN_REDIR_OUT,    /* >   stdout overwrite                  */
    TOKEN_REDIR_APPEND, /* >>  stdout append                     */
    TOKEN_REDIR_IN,     /* <   stdin redirect                    */
    TOKEN_PIPE,
    TOKEN_EOF,
    TOKEN_EMPTY,
    TOKEN_SEMICOLON,
    TOKEN_NEWLINE,
    /* Legacy alias kept so existing code using TOKEN_REDIR still compiles */
    TOKEN_REDIR = TOKEN_REDIR_OUT,
} TokenType;

typedef struct {
    TokenType type;
    char *value;
} Token;

typedef struct {
    const char *input;
    const char *ptr;
} Tokenizer;

Token Tokenizer_next(Tokenizer *tokenizer);
Tokenizer Tokenizer_new(const char *input);

#endif
