/**
 * ============================================================================
 * Lexical Tokenizer & Expander Implementation
 * ============================================================================
 *
 * This module lexes shell command lines, handling quoting, parameter expansion,
 * and POSIX command substitution $() via inter-process pipes.
 * ============================================================================
 */

#define _GNU_SOURCE
#include "tokenizer.h"

/*
 * ----------------------------------------------------------------------------
 * System & Standard Header Dependencies
 * ----------------------------------------------------------------------------
 */
#include <ctype.h>    /* isalpha, isdigit, isalnum: ASCII character testing    */
#include <errno.h>    /* errno: error reporting for system calls               */
#include <stdlib.h>   /* malloc, realloc, free, getenv, strdup: memory & env   */
#include <string.h>   /* memcpy, strlen: raw memory and string manipulation    */
#include <sys/wait.h> /* waitpid: process synchronization and status collection */
#include <unistd.h>   /* pipe, fork, dup2, execl, _exit, read, close: IPC & OS */

Tokenizer Tokenizer_new(const char *input) {
    Tokenizer tokenizer;
    tokenizer.input = input;
    tokenizer.ptr = input;
    return tokenizer;
}

/**
 * @brief Duplicate a character range [start, end) into a heap-allocated NUL-terminated string.
 * @param start Pointer to start of range (inclusive).
 * @param end   Pointer to end of range (exclusive).
 * @return Heap-allocated string, or NULL on allocation error.
 */
static char *dup_range(const char *start, const char *end) {
    size_t len = (size_t)(end - start);
    char *s = malloc(len + 1);
    if (s) {
        memcpy(s, start, len);
        s[len] = '\0';
    }
    return s;
}

/**
 * @brief Execute a command substitution $(cmd) in a child shell and capture stdout.
 *
 * POSIX Algorithm & Kernel Mechanics:
 *   1. Creates an inter-process pipe via pipe(2), allocating descriptors:
 *      - pfd[0]: Read end
 *      - pfd[1]: Write end
 *   2. Forks child process via fork(2):
 *      - Child: Closes read end pfd[0]. Replaces STDOUT_FILENO with write end pfd[1]
 *        using dup2(2). Closes pfd[1]. Executes `/bin/sh -c "<cmd>"` via execl(3).
 *        If execution fails, terminates immediately via _exit(127).
 *      - Parent: Closes write end pfd[1]. Enters loop reading stdout from pfd[0]
 *        into dynamically reallocating memory buffer.
 *   3. Collects child exit status via waitpid(2) to prevent zombie processes.
 *   4. Strips trailing newline characters ('\n') per POSIX $() specification.
 *   5. NUL-terminates and returns captured output string.
 *
 * @param cmd Inner command string to execute.
 * @return Captured stdout output as heap string. Caller must free().
 */
static char *expand_cmd_sub(const char *cmd) {
    if (!cmd || !*cmd) return strdup("");

    int pfd[2];
    if (pipe(pfd) != 0) return strdup("");

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return strdup("");
    }

    if (pid == 0) {
        /* Child: redirect stdout → write end, exec sh */
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        close(pfd[1]);
        execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }

    /* Parent: read from read end */
    close(pfd[1]);

    size_t cap = 4096, len = 0;
    char *buf = malloc(cap);
    if (!buf) {
        close(pfd[0]);
        waitpid(pid, NULL, 0);
        return strdup("");
    }

    ssize_t n;
    while ((n = read(pfd[0], buf + len, cap - len - 1)) > 0) {
        len += (size_t)n;
        if (len + 1 >= cap) {
            cap *= 2;
            char *tmp = realloc(buf, cap);
            if (!tmp) {
                free(buf);
                close(pfd[0]);
                waitpid(pid, NULL, 0);
                return strdup("");
            }
            buf = tmp;
        }
    }
    close(pfd[0]);
    waitpid(pid, NULL, 0);

    /* Strip ALL trailing newlines (POSIX $() behaviour) */
    while (len > 0 && buf[len - 1] == '\n')
        len--;
    buf[len] = '\0';
    return buf;
}

/**
 * @brief Scan nested parentheses in $(...) to extract command string.
 *
 * Algorithm:
 *   1. Maintains nesting depth counter (initialized to 1).
 *   2. Scans forward tracking embedded single-quotes, double-quotes, and escape characters
 *      so that parentheses inside quoted strings are not counted as delimiters.
 *   3. When matching closing ')' brings depth to 0, returns accumulated command string.
 *   4. Advances caller's input pointer `*pp`.
 *
 * @param pp Pointer to cursor within input string.
 * @return Extracted inner command string.
 */
static char *scan_cmd_sub(const char **pp) {
    const char *p = *pp;
    int depth = 1;
    size_t cap = 256;
    char *buf = malloc(cap);
    if (!buf) return strdup("");
    size_t len = 0;

#define CSUB_APPEND(ch)                   \
    do {                                  \
        if (len + 1 >= cap) {             \
            cap *= 2;                     \
            char *_t = realloc(buf, cap); \
            if (!_t) {                    \
                free(buf);                \
                return strdup("");        \
            }                             \
            buf = _t;                     \
        }                                 \
        buf[len++] = (char)(ch);          \
    } while (0)

    while (*p && depth > 0) {
        if (*p == '(') {
            depth++;
            CSUB_APPEND(*p++);
        } else if (*p == ')') {
            depth--;
            if (depth > 0) CSUB_APPEND(*p);
            p++; /* skip the matching ')' */
        } else if (*p == '\'') {
            /* single-quoted region — pass through verbatim */
            CSUB_APPEND(*p++);
            while (*p && *p != '\'')
                CSUB_APPEND(*p++);
            if (*p == '\'') CSUB_APPEND(*p++);
        } else if (*p == '"') {
            /* double-quoted region — pass through verbatim */
            CSUB_APPEND(*p++);
            while (*p && *p != '"') {
                if (*p == '\\' && p[1]) {
                    CSUB_APPEND(*p++);
                }
                CSUB_APPEND(*p++);
            }
            if (*p == '"') CSUB_APPEND(*p++);
        } else if (*p == '\\' && p[1]) {
            CSUB_APPEND(*p++);
            CSUB_APPEND(*p++);
        } else {
            CSUB_APPEND(*p++);
        }
    }

    buf[len] = '\0';
    *pp = p;
    return buf;

#undef CSUB_APPEND
}

/**
 * @brief Scan double-quoted string region and evaluate escapes, variables, and commands.
 *
 * Algorithm:
 *   1. Scans until closing unescaped double-quote ('"').
 *   2. Resolves escape sequences (\", \\, \$, \n, \t).
 *   3. Evaluates `$()` via `scan_cmd_sub()` and `expand_cmd_sub()`.
 *   4. Evaluates `${VAR}` and `$VAR` via getenv(3).
 *   5. Advances `*pp` past closing quote and returns expanded string.
 *
 * @param pp Pointer to cursor within input string.
 * @return Expanded string. Caller must free().
 */
static char *expand_dquote(const char **pp) {
    size_t cap = 256;
    char *buf = malloc(cap);
    if (!buf) return strdup("");
    size_t len = 0;

#define BUF_APPEND(ch)                     \
    do {                                   \
        if (len + 1 >= cap) {              \
            cap *= 2;                      \
            char *tmp = realloc(buf, cap); \
            if (!tmp) {                    \
                free(buf);                 \
                return strdup("");         \
            }                              \
            buf = tmp;                     \
        }                                  \
        buf[len++] = (char)(ch);           \
    } while (0)

#define BUF_APPEND_STR(s)        \
    do {                         \
        const char *_s = (s);    \
        if (_s)                  \
            while (*_s) {        \
                BUF_APPEND(*_s); \
                _s++;            \
            }                    \
    } while (0)

    const char *p = *pp;

    while (*p && *p != '"') {
        if (*p == '\\' && p[1]) {
            /* Escape sequences inside double quotes */
            p++;
            switch (*p) {
            case '"':
                BUF_APPEND('"');
                break;
            case '\\':
                BUF_APPEND('\\');
                break;
            case '$':
                BUF_APPEND('$');
                break;
            case 'n':
                BUF_APPEND('\n');
                break;
            case 't':
                BUF_APPEND('\t');
                break;
            default:
                BUF_APPEND('\\');
                BUF_APPEND(*p);
                break;
            }
            p++;
        } else if (*p == '$') {
            p++; /* skip '$' */
            if (*p == '(') {
                /* $(...) command substitution */
                p++; /* skip '(' */
                char *cmd = scan_cmd_sub(&p);
                char *out = expand_cmd_sub(cmd);
                free(cmd);
                BUF_APPEND_STR(out);
                free(out);
            } else if (*p == '{') {
                p++;
                const char *ns = p;
                while (*p && *p != '}')
                    p++;
                char name[256] = {0};
                size_t nl = (size_t)(p - ns);
                if (nl < sizeof(name)) {
                    memcpy(name, ns, nl);
                    BUF_APPEND_STR(getenv(name));
                }
                if (*p == '}') p++;
            } else if (isalpha((unsigned char)*p) || *p == '_') {
                const char *ns = p;
                while (isalnum((unsigned char)*p) || *p == '_')
                    p++;
                char name[256] = {0};
                size_t nl = (size_t)(p - ns);
                if (nl < sizeof(name)) {
                    memcpy(name, ns, nl);
                    BUF_APPEND_STR(getenv(name));
                }
            } else if (*p == '$') {
                BUF_APPEND('$');
                p++;
            } else if (*p == '?') {
                BUF_APPEND('0');
                p++;
            } else {
                BUF_APPEND('$');
            }
        } else {
            BUF_APPEND(*p++);
        }
    }

    if (*p == '"') p++; /* skip closing '"' */
    *pp = p;

    buf[len] = '\0';
    return buf;

#undef BUF_APPEND
#undef BUF_APPEND_STR
}

Token Tokenizer_next(Tokenizer *tokenizer) {
    Token token;

    /* End of input */
    if (!tokenizer || *tokenizer->ptr == '\0') {
        token.type = TOKEN_EMPTY;
        token.value = NULL;
        return token;
    }

    /* Skip horizontal whitespace (but not newlines) */
    while (*tokenizer->ptr == ' ' || *tokenizer->ptr == '\t')
        tokenizer->ptr++;

    const char *start = tokenizer->ptr;

    /* After re-skipping whitespace we might be at end */
    if (*tokenizer->ptr == '\0') {
        token.type = TOKEN_EMPTY;
        token.value = NULL;
        return token;
    }

    /* Newline */
    if (*tokenizer->ptr == '\n') {
        tokenizer->ptr++;
        token.type = TOKEN_NEWLINE;
        token.value = dup_range(start, tokenizer->ptr);
        return token;
    }

    /* Semicolon */
    if (*tokenizer->ptr == ';') {
        tokenizer->ptr++;
        token.type = TOKEN_SEMICOLON;
        token.value = dup_range(start, tokenizer->ptr);
        return token;
    }

    /* Pipe */
    if (*tokenizer->ptr == '|') {
        tokenizer->ptr++;
        token.type = TOKEN_PIPE;
        token.value = dup_range(start, tokenizer->ptr);
        return token;
    }

    /* Output redirection: N> N>> > >> */
    {
        const char *p = tokenizer->ptr;
        if (isdigit(*p)) p++; /* optional fd digit */
        if (*p == '>') {
            p++;
            if (*p == '>') {
                /* >> append */
                p++;
                token.type = TOKEN_REDIR_APPEND;
            } else {
                token.type = TOKEN_REDIR_OUT;
            }
            token.value = dup_range(start, p);
            tokenizer->ptr = p;
            return token;
        }
    }

    /* Input redirection: N< < */
    {
        const char *p = tokenizer->ptr;
        if (isdigit(*p)) p++;
        if (*p == '<') {
            p++;
            token.type = TOKEN_REDIR_IN;
            token.value = dup_range(start, p);
            tokenizer->ptr = p;
            return token;
        }
    }

    /* Double-quoted string */
    if (*tokenizer->ptr == '"') {
        tokenizer->ptr++;
        token.type = TOKEN_WORD;
        token.value = expand_dquote(&tokenizer->ptr);
        return token;
    }

    /* Single-quoted string */
    if (*tokenizer->ptr == '\'') {
        start = ++tokenizer->ptr;
        while (*tokenizer->ptr != '\'' && *tokenizer->ptr != '\0')
            tokenizer->ptr++;
        token.type = TOKEN_WORD;
        token.value = dup_range(start, tokenizer->ptr);
        if (*tokenizer->ptr == '\'') tokenizer->ptr++;
        return token;
    }

    /* Unquoted word */
    {
        size_t cap2 = 256;
        char *wbuf = malloc(cap2);
        if (!wbuf) {
            token.type = TOKEN_EMPTY;
            token.value = NULL;
            return token;
        }
        size_t wlen = 0;

#define WBUF_APPEND(ch)                     \
    do {                                    \
        if (wlen + 1 >= cap2) {             \
            cap2 *= 2;                      \
            char *_t = realloc(wbuf, cap2); \
            if (!_t) {                      \
                free(wbuf);                 \
                token.type = TOKEN_EMPTY;   \
                token.value = NULL;         \
                return token;               \
            }                               \
            wbuf = _t;                      \
        }                                   \
        wbuf[wlen++] = (char)(ch);          \
    } while (0)

#define WBUF_APPEND_STR(s)        \
    do {                          \
        const char *_s = (s);     \
        if (_s)                   \
            while (*_s) {         \
                WBUF_APPEND(*_s); \
                _s++;             \
            }                     \
    } while (0)

        const char *p = tokenizer->ptr;

        /* Tilde expansion: ~ at the very start of an unquoted word         */
        /* expands to $HOME (POSIX §2.6.1).  ~/ and ~ alone are handled;   */
        /* ~user is not supported.                                          */
        if (*p == '~' && (p[1] == '/' || p[1] == '\0' ||
                          p[1] == ' ' || p[1] == '\t')) {
            const char *home = getenv("HOME");
            if (home) {
                WBUF_APPEND_STR(home);
            }
            p++; /* consume '~' */
        }

        while (*p && *p != ' ' && *p != '\t' && *p != '\n' &&
               *p != '>' && *p != '<' && *p != '|' && *p != ';' &&
               *p != '"' && *p != '\'') {

            if (*p == '$') {
                p++;
                if (*p == '(') {
                    /* $(...) command substitution */
                    p++;
                    char *cmd = scan_cmd_sub(&p);
                    char *out = expand_cmd_sub(cmd);
                    free(cmd);
                    WBUF_APPEND_STR(out);
                    free(out);
                } else if (*p == '{') {
                    p++;
                    const char *ns = p;
                    while (*p && *p != '}')
                        p++;
                    char name[256] = {0};
                    size_t nl = (size_t)(p - ns);
                    if (nl < sizeof(name)) {
                        memcpy(name, ns, nl);
                        WBUF_APPEND_STR(getenv(name));
                    }
                    if (*p == '}') p++;
                } else if (isalpha((unsigned char)*p) || *p == '_') {
                    const char *ns = p;
                    while (isalnum((unsigned char)*p) || *p == '_')
                        p++;
                    char name[256] = {0};
                    size_t nl = (size_t)(p - ns);
                    if (nl < sizeof(name)) {
                        memcpy(name, ns, nl);
                        WBUF_APPEND_STR(getenv(name));
                    }
                } else if (*p == '$') {
                    WBUF_APPEND('$');
                    p++;
                } else if (*p == '?') {
                    WBUF_APPEND('0');
                    p++;
                } else {
                    WBUF_APPEND('$');
                }
            } else if (*p == '\\' && p[1]) {
                p++;
                WBUF_APPEND(*p++);
            } else {
                WBUF_APPEND(*p++);
            }
        }

        tokenizer->ptr = p;
        wbuf[wlen] = '\0';
        token.type = TOKEN_WORD;
        token.value = wbuf;
        return token;

#undef WBUF_APPEND
#undef WBUF_APPEND_STR
    }
}
