#define _POSIX_C_SOURCE 200809L

#include "autocomplete.h"
#include <ctype.h>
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

void Autocomplete_free_results(char **results, int count) {
    if (!results) {
        return;
    }
    for (int i = 0; i < count; ++i) {
        free(results[i]);
    }
    free(results);
}

static bool ac_next_token(const char **cursor, char *out, size_t out_sz) {
    if (!cursor || !*cursor || !out || out_sz == 0) {
        return false;
    }
    const char *p = *cursor;
    while (*p && isspace((unsigned char)*p)) {
        ++p;
    }
    if (*p == '\0') {
        *cursor = p;
        return false;
    }
    size_t n = 0;
    while (*p && !isspace((unsigned char)*p)) {
        if (n + 1 < out_sz) {
            out[n++] = *p;
        }
        ++p;
    }
    out[n] = '\0';
    *cursor = p;
    return true;
}

static int ac_collect_prefix_matches(const char *const *pool, size_t pool_len,
                                     const char *prefix, const char **out_cands, int max_cands) {
    size_t plen = prefix ? strlen(prefix) : 0;
    int count = 0;
    for (size_t i = 0; i < pool_len && count < max_cands; ++i) {
        if (plen == 0 || strncmp(pool[i], prefix, plen) == 0) {
            out_cands[count++] = pool[i];
        }
    }
    return count;
}

int Autocomplete_complete_sb_command(const char *line_before_word, const char *prefix,
                                     const char **out_cands, int max_cands) {
    if (!line_before_word || !out_cands || max_cands <= 0) {
        return -1;
    }

    /* Support completing after a command separator (`;` or `|`). */
    const char *seg = line_before_word;
    for (const char *p = line_before_word; *p; ++p) {
        if (*p == ';' || *p == '|') {
            seg = p + 1;
        }
    }

    const char *cur = seg;
    char cmd_tok[64] = {0};
    if (!ac_next_token(&cur, cmd_tok, sizeof(cmd_tok))) {
        return -1;
    }
    if (strcmp(cmd_tok, "sbx") != 0) {
        return -1;
    }

    /* Token 1: `sbx <subcommand>` */
    char sub_tok[64] = {0};
    if (!ac_next_token(&cur, sub_tok, sizeof(sub_tok))) {
        static const char *const k_subcmds[] = {
            "status", "commit", "rollback", "savepoint", "snapshot", "auto-commit", "help"
        };
        return ac_collect_prefix_matches(k_subcmds, sizeof(k_subcmds) / sizeof(k_subcmds[0]),
                                         prefix, out_cands, max_cands);
    }

    /* Track the last complete token preceding the cursor to complete option values. */
    char prev_tok[64] = {0};
    char tmp_tok[64] = {0};
    int arg_count = 0;
    while (ac_next_token(&cur, tmp_tok, sizeof(tmp_tok))) {
        snprintf(prev_tok, sizeof(prev_tok), "%s", tmp_tok);
        ++arg_count;
    }

    if (strcmp(sub_tok, "help") == 0) {
        if (arg_count > 0) {
            return 0;
        }
        static const char *const k_help_topics[] = {
            "status", "commit", "rollback", "savepoint", "snapshot", "auto-commit"
        };
        return ac_collect_prefix_matches(k_help_topics, sizeof(k_help_topics) / sizeof(k_help_topics[0]),
                                         prefix, out_cands, max_cands);
    }

    if (strcmp(sub_tok, "snapshot") == 0 || strcmp(sub_tok, "snap") == 0) {
        if (arg_count > 0) {
            return 0;
        }
        static const char *const k_snap_cmds[] = {"status", "refresh", "--help"};
        return ac_collect_prefix_matches(k_snap_cmds, sizeof(k_snap_cmds) / sizeof(k_snap_cmds[0]),
                                         prefix, out_cands, max_cands);
    }

    if (strcmp(sub_tok, "auto-commit") == 0 || strcmp(sub_tok, "autocommit") == 0) {
        if (arg_count > 0) {
            return 0;
        }
        static const char *const k_ac_cmds[] = {"on", "off", "status", "--help"};
        return ac_collect_prefix_matches(k_ac_cmds, sizeof(k_ac_cmds) / sizeof(k_ac_cmds[0]),
                                         prefix, out_cands, max_cands);
    }

    if (strcmp(sub_tok, "savepoint") == 0) {
        static const char *const k_sp_opts[] = {"--help"};
        return ac_collect_prefix_matches(k_sp_opts, sizeof(k_sp_opts) / sizeof(k_sp_opts[0]),
                                         prefix, out_cands, max_cands);
    }

    bool is_filterable = strcmp(sub_tok, "status") == 0 ||
                         strcmp(sub_tok, "commit") == 0 ||
                         strcmp(sub_tok, "rollback") == 0;
    if (is_filterable) {
        if (strcmp(prev_tok, "--sort") == 0 || strcmp(prev_tok, "-o") == 0) {
            static const char *const k_sort_vals[] = {
                "path", "name", "size", "status", "none",
                "path:asc", "path:desc", "name:asc", "name:desc",
                "size:asc", "size:desc", "status:asc", "status:desc"
            };
            return ac_collect_prefix_matches(k_sort_vals, sizeof(k_sort_vals) / sizeof(k_sort_vals[0]),
                                             prefix, out_cands, max_cands);
        }
        if (strcmp(prev_tok, "--status") == 0) {
            static const char *const k_status_vals[] = {"new", "modify", "delete", "conflict"};
            return ac_collect_prefix_matches(k_status_vals, sizeof(k_status_vals) / sizeof(k_status_vals[0]),
                                             prefix, out_cands, max_cands);
        }
        if (strcmp(sub_tok, "status") == 0) {
            static const char *const k_status_opts[] = {
                "--path", "--name", "--pattern", "--status", "--sort", "--asc", "--desc", "--help"
            };
            return ac_collect_prefix_matches(k_status_opts, sizeof(k_status_opts) / sizeof(k_status_opts[0]),
                                             prefix, out_cands, max_cands);
        }
        if (strcmp(sub_tok, "commit") == 0) {
            static const char *const k_commit_opts[] = {
                "--path", "--name", "--pattern", "--status", "--sort", "--asc", "--desc",
                "--replace", "--top", "--end", "--words", "--markers", "--help"
            };
            return ac_collect_prefix_matches(k_commit_opts, sizeof(k_commit_opts) / sizeof(k_commit_opts[0]),
                                             prefix, out_cands, max_cands);
        }
        static const char *const k_rollback_opts[] = {
            "-i", "-f", "--path", "--name", "--pattern", "--status", "--sort", "--asc", "--desc", "--help"
        };
        return ac_collect_prefix_matches(k_rollback_opts, sizeof(k_rollback_opts) / sizeof(k_rollback_opts[0]),
                                         prefix, out_cands, max_cands);
    }

    return 0;
}

void Autocomplete_destroy(Autocomplete *ac) {
    if (!ac) {
        return;
    }
    trie_node_destroy(ac->root);
    free(ac);
}
