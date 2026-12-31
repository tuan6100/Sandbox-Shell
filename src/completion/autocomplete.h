#ifndef SANDBOX_COMPLETION_AUTOCOMPLETE_H_
#define SANDBOX_COMPLETION_AUTOCOMPLETE_H_


/**
 * @file autocomplete.h
 * @brief Trie-Based Autocomplete Engine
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

static constexpr int AC_ALPHA_SIZE = 256; // Full 8-bit unsigned byte alphabet (UTF-8 safe)
static constexpr size_t AC_MAX_PREFIX_LEN = 65536; // Maximum supported query prefix length in bytes
static constexpr size_t AC_EXTRA_BUF_LEN = 4096; // Extra DFS suffix buffer capacity beyond prefix length

/**
 * @struct TrieNode
 * @brief Internal node in the 256-way byte prefix tree.
 */
typedef struct TrieNode {
    struct TrieNode *children[AC_ALPHA_SIZE]; // Child pointers indexed by unsigned byte value (0..255)
    bool is_end; // true if a complete indexed word terminates at this node
} TrieNode;

/**
 * @struct Autocomplete
 * @brief Handle representing a Trie-based autocomplete engine instance.
 */
typedef struct {
    TrieNode *root; // Root node of the prefix tree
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
 * @note Caller must free with Autocomplete_free_results().
 */
char **Autocomplete_query(Autocomplete *ac, const char *prefix, int *count);

/**
 * @brief Free the string array returned by Autocomplete_query().
 * @param results Heap-allocated array of string pointers.
 * @param count Number of elements in the array.
 */
void Autocomplete_free_results(char **results, int count);

/**
 * @brief Collect context-aware autocomplete candidates for an in-shell `sbx` command line.
 * @param line_before_word Text preceding the current token under completion (e.g. "sbx ", "sbx commit ").
 * @param prefix           Partial token currently being typed (e.g. "st", "--m", or "").
 * @param out_cands        Caller-provided array receiving static candidate strings matching `prefix`.
 * @param max_cands        Maximum entries that can be stored in `out_cands`.
 * @return Number of matching candidates (>= 0) when `line_before_word` is an `sbx` command context,
 *         or -1 when not an `sbx` command (caller should fall back to normal completion).
 */
int Autocomplete_complete_sb_command(const char *line_before_word, const char *prefix,
                                     const char **out_cands, int max_cands);

/**
 * @brief Recursively release all memory allocated by the autocomplete engine.
 * @param ac Pointer to Autocomplete engine (safe to pass NULL).
 */
void Autocomplete_destroy(Autocomplete *ac);

#ifdef __cplusplus
}
#endif

#endif /* SANDBOX_COMPLETION_AUTOCOMPLETE_H_ */
