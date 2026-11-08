#ifndef SANDBOX_COMPLETION_AUTOCOMPLETE_H_
#define SANDBOX_COMPLETION_AUTOCOMPLETE_H_

/**
 * ============================================================================
 * Trie-Based Autocomplete Engine for SandboxShell
 * ============================================================================
 *
 * This header defines the interface for the high-performance prefix-tree (Trie)
 * command autocomplete engine.
 *
 * Features:
 *   - 256-branch nodes supporting full 8-bit extended ASCII and UTF-8 bytes.
 *   - Dynamic prefix search with Depth-First Search (DFS) word collection.
 *   - Longest Common Prefix (LCP) reduction for standard shell Tab completion.
 *   - Auto-population from executables discovered across host $PATH directories.
 * ============================================================================
 */

/**
 * @struct Autocomplete
 * @brief Opaque handle representing an autocomplete engine instance.
 */
typedef struct Autocomplete Autocomplete;

/**
 * @brief Allocate an autocomplete engine and pre-seed it with executables from $PATH.
 *
 * Algorithm:
 *   1. Allocates heap memory for `Autocomplete` container and root `TrieNode`.
 *   2. Retrieves the `$PATH` environment variable via getenv(3).
 *   3. Tokenizes the path string on colon (':') delimiters using re-entrant strtok_r(3).
 *   4. For each directory:
 *      - Skips Windows DrvFS paths (`/mnt/*`) on WSL to avoid high-latency 9P/interop calls.
 *      - Scans files using opendir(3) and readdir(3).
 *      - Filters out hidden files (leading dot '.').
 *      - Tests execute permissions using access(X_OK).
 *      - Inserts matching executable filenames into the trie.
 *   5. Returns the initialized engine.
 *
 * @return Heap-allocated Autocomplete pointer, or NULL on memory allocation failure.
 */
Autocomplete *Autocomplete_create(void);

/**
 * @brief Insert a single word or command into the autocomplete trie.
 *
 * Algorithm:
 *   1. Validates non-NULL word and non-empty string.
 *   2. Traverses down the trie character-by-character using 8-bit unsigned char indices.
 *   3. Dynamically allocates missing intermediate child nodes via calloc(3).
 *   4. Marks the terminal node with `is_end = 1`.
 *
 * @param ac    Pointer to Autocomplete engine.
 * @param word  NUL-terminated word string to index.
 */
void Autocomplete_add(Autocomplete *ac, const char *word);

/**
 * @brief Find all words in the trie that begin with the specified prefix.
 *
 * Algorithm:
 *   1. Traverses the trie from root matching the characters of `prefix`.
 *   2. If any character node is missing, returns NULL (prefix does not exist).
 *   3. Once the prefix node is reached, performs a recursive Depth-First Search (DFS)
 *      down all 256 child branches.
 *   4. Accumulates completed words (`is_end == 1`) into a dynamic string vector (`StringVec`).
 *   5. Sets `*count` to the number of discovered words.
 *   6. Returns a NULL-terminated array of dynamically allocated string pointers.
 *
 * @param ac     Pointer to Autocomplete engine.
 * @param prefix Prefix string to query (empty string matches all words).
 * @param count  Output pointer receiving the total number of matches found.
 * @return Heap-allocated array of strings, or NULL if no matches found.
 *         Caller must free with Autocomplete_free_results().
 */
char **Autocomplete_query(Autocomplete *ac, const char *prefix, int *count);

/**
 * @brief Compute the Longest Common Prefix (LCP) among all words matching a prefix.
 *
 * Algorithm:
 *   1. Queries all matching candidates via `Autocomplete_query()`.
 *   2. If 0 matches found, returns NULL.
 *   3. If exactly 1 match found, returns a duplicate of that string.
 *   4. If multiple matches found:
 *      - Sets baseline common length `lcp_len` to the length of the first match.
 *      - Iterates through candidate strings 1..N-1, reducing `lcp_len` to the
 *        count of matching initial characters.
 *      - Returns a substring of length `lcp_len` (e.g. "git-che" -> "git-check").
 *
 * @param ac     Pointer to Autocomplete engine.
 * @param prefix Current user input prefix.
 * @return Heap-allocated string representing the furthest unambiguous expansion,
 *         or NULL if no matches exist. Caller must free().
 */
char *Autocomplete_best(Autocomplete *ac, const char *prefix);

/**
 * @brief Free the string array returned by Autocomplete_query().
 *
 * Algorithm:
 *   1. If results is NULL, returns immediately.
 *   2. Iterates from index 0 to `count - 1`, freeing each individual string.
 *   3. Frees the outer pointer array `results`.
 *
 * @param results Heap-allocated array of string pointers.
 * @param count   Number of elements in the array.
 */
void Autocomplete_free_results(char **results, int count);

/**
 * @brief Recursively release all memory allocated by the autocomplete engine.
 *
 * Algorithm:
 *   1. Post-order recursive traversal freeing all child `TrieNode` instances.
 *   2. Frees the root node.
 *   3. Frees the `Autocomplete` container struct.
 *
 * @param ac Pointer to Autocomplete engine (safe to pass NULL).
 */
void Autocomplete_destroy(Autocomplete *ac);

#endif /* SANDBOX_COMPLETION_AUTOCOMPLETE_H_ */
