#ifndef SANDBOX_COMPLETION_AUTOCOMPLETE_H_
#define SANDBOX_COMPLETION_AUTOCOMPLETE_H_


/**
 * Trie-Based Autocomplete Engine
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
 */

#ifdef __cplusplus
extern "C" {
#endif

#include <unistd.h>

static constexpr int AC_ALPHA_SIZE = 256;
static constexpr size_t AC_MAX_PREFIX_LEN = 65536;
static constexpr size_t AC_EXTRA_BUF_LEN = 4096;

typedef struct TrieNode {
    struct TrieNode *children[AC_ALPHA_SIZE];
    bool is_end; /* true if a complete word ends here */
} TrieNode;

/**
 * @brief Trie-Based Autocomplete Engine for SandboxShell
 * Opaque handle representing an autocomplete engine instance.
 */
typedef struct {
    TrieNode *root;
} Autocomplete;

/**
 * @brief Allocate an autocomplete engine and pre-seed it with executables from $PATH.
 * @return Heap-allocated Autocomplete pointer, or NULL on memory allocation failure.
 */
Autocomplete *Autocomplete_create();

/**
 * @brief Insert a single word or command into the autocomplete trie.
 * @param ac    Pointer to Autocomplete engine.
 * @param word  NUL-terminated word string to index.
 */
void Autocomplete_add(Autocomplete *ac, const char *word);

/**
 * @brief Find all words in the trie that begin with the specified prefix.
 * @param ac     Pointer to Autocomplete engine.
 * @param prefix Prefix string to query (empty string matches all words).
 * @param count  Output pointer receiving the total number of matches found.
 * @return Heap-allocated array of strings, or NULL if no matches found.
 *         Caller must free with Autocomplete_free_results().
 */
char **Autocomplete_query(Autocomplete *ac, const char *prefix, int *count);

/**
 * @brief Compute the Longest Common Prefix (LCP) among all words matching a prefix.
 * @param ac     Pointer to Autocomplete engine.
 * @param prefix Current user input prefix.
 * @return Heap-allocated string representing the furthest unambiguous expansion,
 *         or NULL if no matches exist. Caller must free().
 */
char *Autocomplete_best(Autocomplete *ac, const char *prefix);

/**
 * @brief Free the string array returned by Autocomplete_query().
 * @param results Heap-allocated array of string pointers.
 * @param count   Number of elements in the array.
 */
void Autocomplete_free_results(char **results, int count);

/**
 * @brief Recursively release all memory allocated by the autocomplete engine.
 * @param ac Pointer to Autocomplete engine (safe to pass NULL).
 */
void Autocomplete_destroy(Autocomplete *ac);

#ifdef __cplusplus
}
#endif

#endif /* SANDBOX_COMPLETION_AUTOCOMPLETE_H_ */
