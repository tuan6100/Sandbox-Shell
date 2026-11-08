
/**
 * ============================================================================
 * Trie-Based Autocomplete Engine Implementation
 * ============================================================================
 *
 * This module implements a Radix / Prefix Tree (Trie) tailored for fast
 * interactive Tab-completion in SandboxShell.
 *
 * Data Structures & Memory Layout:
 *   - TrieNode: Each node contains an array of 256 child pointers corresponding
 *     to all 8-bit unsigned char values (0..255), natively supporting UTF-8
 *     multibyte character sequences without special branching logic.
 *   - StringVec: A geometrically expanding dynamic array (16 -> 32 -> 64 ...)
 *     accumulating matching word pointers during Depth-First Search traversals.
 * ============================================================================
 */

#include "autocomplete.h"

/*
 * ----------------------------------------------------------------------------
 * System & Standard Header Dependencies
 * ----------------------------------------------------------------------------
 */
#include <dirent.h>   /* opendir, readdir, closedir, struct dirent: directory scanning */
#include <stdio.h>    /* snprintf: formatted string creation                          */
#include <stdlib.h>   /* calloc, malloc, realloc, free, getenv: memory management     */
#include <string.h>   /* strdup, strndup, strlen, strtok_r, memcpy: string parsing    */
#include <sys/stat.h> /* struct stat: file metadata structures                        */
#include <unistd.h>   /* access, X_OK: executable permission testing                  */

/** Alphabet size for 8-bit byte-indexed trie nodes */
#define AC_ALPHA_SIZE 256
#define AC_CHAR_OFFSET 0

/**
 * @struct TrieNode
 * @brief Internal node in the 256-ary prefix trie.
 *
 * @var TrieNode::children
 *   Array of 256 child node pointers indexed directly by unsigned char values.
 * @var TrieNode::is_end
 *   Flag set to 1 if a registered word terminates at this node.
 */
typedef struct TrieNode {
    struct TrieNode *children[AC_ALPHA_SIZE];
    int is_end; /* 1 if a complete word ends here */
} TrieNode;

/**
 * @struct Autocomplete
 * @brief Concrete structure wrapping the trie root node.
 */
struct Autocomplete {
    TrieNode *root;
};

/**
 * @brief Allocate a zero-initialized TrieNode on the heap.
 * @return Pointer to new TrieNode.
 */
static TrieNode *trie_node_create(void) {
    TrieNode *node = calloc(1, sizeof(TrieNode));
    return node; /* children and is_end are zero-initialised by calloc */
}

/**
 * @brief Recursively free a TrieNode and all of its descendants.
 * @param node Root of sub-trie to destroy.
 */
static void trie_node_destroy(TrieNode *node) {
    if (!node) return;
    for (int i = 0; i < AC_ALPHA_SIZE; i++) {
        trie_node_destroy(node->children[i]);
    }
    free(node);
}

/**
 * @brief Insert a word into the trie.
 * @param root Trie root node.
 * @param word String to insert.
 */
static void trie_insert(TrieNode *root, const char *word) {
    if (!root || !word) return;
    TrieNode *cur = root;
    for (const char *p = word; *p; p++) {
        int idx = (unsigned char)*p;
        if (!cur->children[idx]) {
            cur->children[idx] = trie_node_create();
            if (!cur->children[idx]) return; /* OOM */
        }
        cur = cur->children[idx];
    }
    cur->is_end = 1;
}

/**
 * @brief Walk the trie down to the node representing the prefix.
 * @param root   Trie root node.
 * @param prefix Prefix string.
 * @return Pointer to node at end of prefix, or NULL if prefix does not exist.
 */
static TrieNode *trie_find_prefix_node(TrieNode *root, const char *prefix) {
    TrieNode *cur = root;
    for (const char *p = prefix; *p; p++) {
        int idx = (unsigned char)*p;
        if (!cur->children[idx]) {
            return NULL;
        }
        cur = cur->children[idx];
    }
    return cur;
}

/**
 * @struct StringVec
 * @brief Dynamic array of string pointers for collecting query results.
 */
typedef struct {
    char **data;
    int count;
    int capacity;
} StringVec;

/**
 * @brief Append a string pointer to a StringVec, doubling capacity as needed.
 * @param v Dynamic string vector.
 * @param s String pointer to push.
 */
static void vec_push(StringVec *v, char *s) {
    if (v->count >= v->capacity) {
        int new_cap = v->capacity ? v->capacity * 2 : 16;
        char **tmp = realloc(v->data, sizeof(char *) * (size_t)new_cap);
        if (!tmp) return;
        v->data = tmp;
        v->capacity = new_cap;
    }
    v->data[v->count++] = s;
}

/**
 * @brief Recursive Depth-First Search (DFS) collecting all complete words under a node.
 *
 * @param node     Current trie node in traversal.
 * @param buf      Accumulator buffer holding the current word path.
 * @param depth    Current character depth in buffer.
 * @param buf_size Maximum capacity of accumulator buffer.
 * @param vec      Output StringVec collecting discovered words.
 */
static void dfs_collect(TrieNode *node, char *buf, int depth, int buf_size, StringVec *vec) {
    if (!node) return;
    if (node->is_end) {
        char *word = strndup(buf, (size_t)depth);
        if (word) vec_push(vec, word);
    }
    for (int i = 0; i < AC_ALPHA_SIZE; i++) {
        if (node->children[i]) {
            if (depth < buf_size - 1) {
                buf[depth] = (char)i;
                buf[depth + 1] = '\0';
                dfs_collect(node->children[i], buf, depth + 1, buf_size, vec);
            }
        }
    }
}

Autocomplete *Autocomplete_create(void) {
    Autocomplete *ac = malloc(sizeof(Autocomplete));
    if (!ac) return NULL;

    ac->root = trie_node_create();
    if (!ac->root) {
        free(ac);
        return NULL;
    }

    /* Populate from $PATH */
    const char *path_env = getenv("PATH");
    if (!path_env) return ac;

    char *path_copy = strdup(path_env);
    if (!path_copy) return ac;

    char *saveptr = NULL;
    char *dir = strtok_r(path_copy, ":", &saveptr);
    while (dir) {
        /* Skip Windows-mounted paths on WSL (/mnt/c, /mnt/e, etc.) to avoid
         * stalling on the slow interop bridge when the shell is running inside
         * WSL with a Windows-heavy $PATH.                                   */
        if (strncmp(dir, "/mnt/", 5) == 0) {
            dir = strtok_r(NULL, ":", &saveptr);
            continue;
        }

        DIR *dp = opendir(dir);
        if (dp) {
            struct dirent *ent;
            while ((ent = readdir(dp)) != NULL) {
                /* Skip hidden files and . / .. */
                if (ent->d_name[0] == '.') continue;

                /* Only insert if it looks executable (best-effort) */
                char full[4096];
                snprintf(full, sizeof(full), "%s/%s", dir, ent->d_name);
                if (access(full, X_OK) == 0) {
                    trie_insert(ac->root, ent->d_name);
                }
            }
            closedir(dp);
        }
        dir = strtok_r(NULL, ":", &saveptr);
    }
    free(path_copy);

    return ac;
}

void Autocomplete_add(Autocomplete *ac, const char *word) {
    if (!ac || !word || !*word) return;
    trie_insert(ac->root, word);
}

char **Autocomplete_query(Autocomplete *ac, const char *prefix, int *count) {
    if (count) *count = 0;
    if (!ac || !prefix) return NULL;

    /* Find the node at the end of prefix */
    TrieNode *node = trie_find_prefix_node(ac->root, prefix);
    if (!node) return NULL;

    /* We need a mutable buffer big enough for any word */
    int buf_size = 4096;
    char *buf = malloc((size_t)buf_size);
    if (!buf) return NULL;

    /* Copy prefix into buf so DFS appends onto it */
    int prefix_len = (int)strlen(prefix);
    memcpy(buf, prefix, (size_t)prefix_len);
    buf[prefix_len] = '\0';

    StringVec vec = {NULL, 0, 0};
    dfs_collect(node, buf, prefix_len, buf_size, &vec);
    free(buf);

    if (count) *count = vec.count;
    return vec.data; /* caller owns this */
}

char *Autocomplete_best(Autocomplete *ac, const char *prefix) {
    if (!ac || !prefix) return NULL;

    int count = 0;
    char **results = Autocomplete_query(ac, prefix, &count);
    if (!results || count == 0) {
        Autocomplete_free_results(results, count);
        return NULL;
    }

    if (count == 1) {
        char *best = strdup(results[0]);
        Autocomplete_free_results(results, count);
        return best;
    }

    /* Find longest common prefix among all results */
    /* Start with the first result as the baseline */
    int lcp_len = (int)strlen(results[0]);

    for (int i = 1; i < count && lcp_len > 0; i++) {
        int j = 0;
        while (j < lcp_len && results[i][j] == results[0][j]) {
            j++;
        }
        lcp_len = j;
    }

    char *best = strndup(results[0], (size_t)lcp_len);
    Autocomplete_free_results(results, count);
    return best;
}

void Autocomplete_free_results(char **results, int count) {
    if (!results) return;
    for (int i = 0; i < count; i++) {
        free(results[i]);
    }
    free(results);
}

void Autocomplete_destroy(Autocomplete *ac) {
    if (!ac) return;
    trie_node_destroy(ac->root);
    free(ac);
}
