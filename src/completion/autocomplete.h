#ifndef SANDBOX_COMPLETION_AUTOCOMPLETE_H_
#define SANDBOX_COMPLETION_AUTOCOMPLETE_H_

/**
 * Trie-based command autocomplete engine for SandboxShell.
 */

typedef struct Autocomplete Autocomplete;

/**
 * Allocate a new autocomplete engine and pre-populate it with every
 * executable found in the directories listed in $PATH.
 * Returns NULL on allocation failure.
 */
Autocomplete *Autocomplete_create(void);

/**
 * Insert a single word into the autocomplete trie.
 * @param ac    The autocomplete engine.
 * @param word  NUL-terminated string to insert. No-op if NULL or empty.
 */
void Autocomplete_add(Autocomplete *ac, const char *word);

/**
 * Return all words in the trie that start with @p prefix.
 *
 * @param ac      The autocomplete engine.
 * @param prefix  The prefix to search for (may be an empty string).
 * @param count   Output: number of results returned.
 * @return  Heap-allocated array of heap-allocated strings, or NULL if none.
 *          The caller must free each string and then the array itself, or
 *          call Autocomplete_free_results().
 */
char **Autocomplete_query(Autocomplete *ac, const char *prefix, int *count);

/**
 * Compute the longest string S such that every word matching @p prefix
 * starts with S. This implements the "common-prefix expansion" behaviour
 * of Tab completion (i.e. expand as far as all matches agree).
 *
 * @param ac      The autocomplete engine.
 * @param prefix  The current typed prefix.
 * @return  Heap-allocated NUL-terminated string (caller must free), or
 *          NULL if there are no matches.
 */
char *Autocomplete_best(Autocomplete *ac, const char *prefix);

/**
 * Free the array returned by Autocomplete_query().
 * @param results  Array of strings (may be NULL).
 * @param count    Number of elements.
 */
void Autocomplete_free_results(char **results, int count);

/**
 * Release all memory held by the autocomplete engine.
 */
void Autocomplete_destroy(Autocomplete *ac);

#endif /* SANDBOX_COMPLETION_AUTOCOMPLETE_H_ */
