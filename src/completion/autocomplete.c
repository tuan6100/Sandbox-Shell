#include "autocomplete.h"
#include <dirent.h> 
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static TrieNode *trie_node_create() {
    TrieNode *node = calloc(1, sizeof(TrieNode));
    return node;
}

static void trie_node_destroy(TrieNode *node) {
    if (!node) {
        return;
    }
    for (int i = 0; i < AC_ALPHA_SIZE; ++i) {
        trie_node_destroy(node->children[i]);
    }
    free(node);
}

static void trie_insert(TrieNode *root, const char *word) {
    if (!root || !word) {
        return;
    }
    TrieNode *cur = root;
    for (const char *p = word; *p; ++p) {
        int idx = (unsigned char)*p;
        if (!cur->children[idx]) {
            cur->children[idx] = trie_node_create();
            if (!cur->children[idx]) {
                return; /* OOM */
            }
        }
        cur = cur->children[idx];
    }
    cur->is_end = true;
}

static TrieNode *trie_find_prefix_node(TrieNode *root, const char *prefix) {
    TrieNode *cur = root;
    for (const char *p = prefix; *p; ++p) {
        int idx = (unsigned char)*p;
        if (!cur->children[idx]) {
            return nullptr;
        }
        cur = cur->children[idx];
    }
    return cur;
}

typedef struct {
    char **data;
    int count;
    int capacity;
} StringVec;

static int vec_push(StringVec *v, char *s) {
    if (v->count >= v->capacity) {
        int new_cap = v->capacity ? v->capacity * 2 : 16;
        char **tmp = realloc(v->data, sizeof(char *) * (size_t)new_cap);
        if (!tmp) {
            return -1;
        }
        v->data = tmp;
        v->capacity = new_cap;
    }
    v->data[v->count++] = s;
    return 0;
}

static void dfs_collect(TrieNode *node, char *buf, size_t depth, size_t buf_size, StringVec *vec) {
    if (!node) {
        return;
    }
    if (node->is_end) {
        char *word = strndup(buf, depth);
        if (word) {
            if (vec_push(vec, word) != 0) {
                free(word);
                return;
            }
        }
    }
    for (int i = 0; i < AC_ALPHA_SIZE; ++i) {
        if (node->children[i]) {
            if (depth + 1 < buf_size) {
                buf[depth] = (char)i;
                buf[depth + 1] = '\0';
                dfs_collect(node->children[i], buf, depth + 1, buf_size, vec);
            }
        }
    }
}

Autocomplete *Autocomplete_create() {
    Autocomplete *ac = malloc(sizeof(Autocomplete));
    if (!ac) {
        return nullptr;
    }

    ac->root = trie_node_create();
    if (!ac->root) {
        free(ac);
        return nullptr;
    }

    // Populate from $PATH
    const char *path_env = getenv("PATH");
    if (!path_env) {
        return ac;
    }

    char *path_copy = strdup(path_env);
    if (!path_copy) {
        return ac;
    }

    char *saveptr = nullptr;
    char *dir = strtok_r(path_copy, ":", &saveptr);
    while (dir) {
        DIR *dp = opendir(dir);
        if (dp) {
            struct dirent *ent;
            while ((ent = readdir(dp)) != nullptr) {
                // Skip hidden files and . / ..
                if (ent->d_name[0] == '.') {
                    continue;
                }

                // Only insert if it looks executable (best-effort)
                char full[4096];
                snprintf(full, sizeof(full), "%s/%s", dir, ent->d_name);
                if (access(full, X_OK) == 0) {
                    trie_insert(ac->root, ent->d_name);
                }
            }
            closedir(dp);
        }
        dir = strtok_r(nullptr, ":", &saveptr);
    }
    free(path_copy);

    return ac;
}

void Autocomplete_add(Autocomplete *ac, const char *word) {
    if (!ac || !word || !*word) {
        return;
    }
    trie_insert(ac->root, word);
}

char **Autocomplete_query(Autocomplete *ac, const char *prefix, int *count) {
    if (count) {
        *count = 0;
    }
    if (!ac || !prefix) {
        return nullptr;
    }
    TrieNode *node = trie_find_prefix_node(ac->root, prefix);
    if (!node) {
        return nullptr;
    }
    size_t prefix_len = strlen(prefix);
    if (prefix_len > AC_MAX_PREFIX_LEN) {
        return nullptr;
    }
    size_t buf_size = prefix_len + AC_EXTRA_BUF_LEN;
    char *buf = malloc(buf_size);
    if (!buf) {
        return nullptr;
    }
    memcpy(buf, prefix, prefix_len);
    buf[prefix_len] = '\0';
    StringVec vec = {
        .data = nullptr,
        .count = 0,
        .capacity = 0
    };
    dfs_collect(node, buf, prefix_len, buf_size, &vec);
    free(buf);
    if (count) {
        *count = vec.count;
    }
    return vec.data;
}

char *Autocomplete_best(Autocomplete *ac, const char *prefix) {
    if (!ac || !prefix) {
        return nullptr;
    }
    int count = 0;
    char **results = Autocomplete_query(ac, prefix, &count);
    if (!results || count == 0) {
        Autocomplete_free_results(results, count);
        return nullptr;
    }
    if (count == 1) {
        char *best = strdup(results[0]);
        Autocomplete_free_results(results, count);
        return best;
    }

    // Find longest common prefix among all results
    int lcp_len = (int)strlen(results[0]);
    for (int i = 1; i < count && lcp_len > 0; ++i) {
        int j = 0;
        while (j < lcp_len && results[i][j] == results[0][j]) {
            ++j;
        }
        lcp_len = j;
    }

    char *best = strndup(results[0], (size_t)lcp_len);
    Autocomplete_free_results(results, count);
    return best;
}

void Autocomplete_free_results(char **results, int count) {
    if (!results) {
        return;
    }
    for (int i = 0; i < count; ++i) {
        free(results[i]);
    }
    free(results);
}

void Autocomplete_destroy(Autocomplete *ac) {
    if (!ac) {
        return;
    }
    trie_node_destroy(ac->root);
    free(ac);
}
