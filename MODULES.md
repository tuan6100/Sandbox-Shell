# SandboxShell — Module Architecture & Technical Documentation

This document provides a comprehensive technical breakdown of all modules in **SandboxShell**, explaining their design, responsibilities, core data structures, algorithms, and integration points.

---

## Architecture Overview

```
                                      +--------------------+
                                      |     CLI Module     |
                                      |    (src/cli/)      |
                                      +---------+----------+
                                                |
                                                v
                                      +--------------------+
                                      |   Main Shell REPL  |
                                      |    (src/main.c)    |
                                      +---+-----+--------+-+
                                          |     |        |
         +--------------------------------+     |        +--------------------------------+
         |                                      |                                         |
         v                                      v                                         v
+------------------+                  +-------------------+                     +-------------------+
|  Parser & Lexer  |                  |    Autocomplete   |                     | Sandbox Subsystem |
|  (src/parser/)   |                  | (src/completion/) |                     |   (src/sandbox/)  |
+------------------+                  +-------------------+                     +---+-----+-----+---+
                                                                                    |     |     |
                                                      +-----------------------------+     |     +-----------------------------+
                                                      |                                   |                                   |
                                                      v                                   v                                   v
                                            +--------------------+              +--------------------+              +--------------------+
                                            |  Container Engine  |              | Filesystem Tracker |              | Transaction Engine |
                                            |   (container.c)    |              |    (sandbox.c)     |              |   (transaction.c)  |
                                            +--------------------+              +--------------------+              +--------------------+
```

---

## 1. CLI Module (`src/cli/`)

- **Header**: [`src/cli/cli_args.h`](file:///d:/WORK/Developement/C/SanboxShell/src/cli/cli_args.h)
- **Source**: [`src/cli/cli_args.c`](file:///d:/WORK/Developement/C/SanboxShell/src/cli/cli_args.c)

### 1.1 Purpose
The CLI module handles the parsing and validation of command-line arguments passed to the `sandboxshell` binary on startup.

### 1.2 Data Structures
```c
typedef struct {
    char *allowed_write_paths[CLI_MAX_ALLOW_WRITE];
    int allowed_write_count;
    int auto_commit;
    char *workspace_path;
    int show_help;
} CliArgs;
```

### 1.3 Supported Options
| Flag | Short | Description |
|---|---|---|
| `--workspace <path>` | `-ws <path>` | Sets initial workspace directory (calls `chdir` before initializing sandbox). |
| `--auto-commit` | `-ac` | Auto-commits changes immediately without user confirmation prompt. |
| `--allow-write <path>`| `-aw <path>` | Whitelists a host directory for direct un-sandboxed writes. |
| `--help` | `-h` | Prints usage information and exits. |

### 1.4 Design Decisions
- **Zero Allocations**: Pointers inside `allowed_write_paths` directly reference elements of `argv`, avoiding heap allocation overhead during startup.
- **Defensive Bounds**: Clamped by `CLI_MAX_ALLOW_WRITE` (256) to prevent unbounded memory growth.

---

## 2. Parser & Lexer Module (`src/parser/`)

- **Tokenizer Header**: [`src/parser/tokenizer.h`](file:///d:/WORK/Developement/C/SanboxShell/src/parser/tokenizer.h)
- **Tokenizer Source**: [`src/parser/tokenizer.c`](file:///d:/WORK/Developement/C/SanboxShell/src/parser/tokenizer.c)
- **Parser Header**: [`src/parser/parser.h`](file:///d:/WORK/Developement/C/SanboxShell/src/parser/parser.h)
- **Parser Source**: [`src/parser/parser.c`](file:///d:/WORK/Developement/C/SanboxShell/src/parser/parser.c)

### 2.1 Purpose
Transforms raw user input strings into a structured Abstract Syntax Tree (AST) of commands, pipelines, and I/O redirections.

### 2.2 Tokenizer (`tokenizer.c`)
The tokenizer scans characters sequentially into discrete syntax tokens:

```c
typedef enum {
    TOKEN_WORD,
    TOKEN_REDIR_OUT,    /* >  stdout truncate */
    TOKEN_REDIR_APPEND, /* >> stdout append   */
    TOKEN_REDIR_IN,     /* <  stdin redirect  */
    TOKEN_PIPE,         /* |  pipeline        */
    TOKEN_EOF,          /* End of input       */
    TOKEN_EMPTY,
    TOKEN_SEMICOLON,    /* ;  command sequence*/
    TOKEN_NEWLINE
} TokenType;
```

#### Key Capabilities:
- **Quote Handling**: Supports single quotes (`'...'`, literal preservation) and double quotes (`"..."`, preserving spaces within arguments).
- **Escape Characters**: Handles backslash escapes (`\ ` for literal spaces, `\"`, etc.).
- **Metacharacters**: Detects shell operators `|`, `>`, `>>`, `<`, `;`.

### 2.3 Command Parser (`parser.c`)
Assembles tokens into a linked list of `Command` structures:

```c
typedef struct command {
    const char *args[256]; /* NULL-terminated argument vector */
    int argc;
    char *redir_in;        /* Input redirection path (<)   */
    char *redir_out;       /* Output redirection path (>)  */
    char *redir_append;    /* Append redirection path (>>) */
    struct command *next;  /* Next command in pipeline     */
} Command;
```

#### Parsing Workflow:
1. Loops through `Tokenizer_next()`.
2. Groups consecutive `TOKEN_WORD` tokens into `args[]`.
3. Attaches `TOKEN_REDIR_IN`, `TOKEN_REDIR_OUT`, and `TOKEN_REDIR_APPEND` targets.
4. On `TOKEN_PIPE`, creates a new chained `Command` node and links via `cmd->next`.
5. On `TOKEN_SEMICOLON`, introduces a separator boundary for sequential execution.

---

## 3. Autocomplete & REPL Engine (`src/completion/`)

- **Header**: [`src/completion/autocomplete.h`](file:///d:/WORK/Developement/C/SanboxShell/src/completion/autocomplete.h)
- **Source**: [`src/completion/autocomplete.c`](file:///d:/WORK/Developement/C/SanboxShell/src/completion/autocomplete.c)

### 3.1 Purpose
Provides fast, prefix-tree (Trie) based command autocompletion inspired by the Fish shell.

### 3.2 Core Data Structures
```c
typedef struct TrieNode {
    char ch;
    int is_end;
    struct TrieNode *children[256];
} TrieNode;

struct Autocomplete {
    TrieNode *root;
};
```

### 3.3 Key Functions
- `Autocomplete_create()`: Allocates the trie and scans all directories in system `$PATH` (e.g., `/usr/bin`, `/bin`, `/usr/local/bin`), indexing every executable into the trie.
- `Autocomplete_add(ac, word)`: Inserts dynamic commands, built-ins, and previously entered history entries.
- `Autocomplete_query(ac, prefix, &count)`: Returns all words matching the current prefix.
- `Autocomplete_best(ac, prefix)`: Finds the longest common prefix across all candidate matches (for standard Tab-expansion).
- `Autocomplete_destroy(ac)`: Recursively frees the entire trie.

---

## 4. Sandbox Subsystem (`src/sandbox/`)

The core engine of SandboxShell is divided into three coordinated components:

---

### 4.1 Container & Namespace Engine (`container.c`)

- **Header**: [`src/sandbox/container.h`](file:///d:/WORK/Developement/C/SanboxShell/src/sandbox/container.h)
- **Source**: [`src/sandbox/container.c`](file:///d:/WORK/Developement/C/SanboxShell/src/sandbox/container.c)

#### Responsibilities:
Provides per-process kernel-level namespace isolation for command execution.

#### Namespace Architecture:
1. **Rootless User Namespace (`CLONE_NEWUSER`)**:
   - Maps the calling user's UID/GID to `0:0` inside the container using `/proc/self/uid_map` and `/proc/self/gid_map`.
   - Allows commands to run as pseudo-root (UID 0), enabling package managers (`apt`, `npm -g`) and file operations without actual root privileges on the host.
2. **Mount Namespace (`CLONE_NEWNS`)**:
   - Detaches from host mount propagation using `mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)`.
   - **OverlayFS Mounts**: Layered over `$HOME`, `/usr`, `/opt`, `/etc`, and `/var/lib` with `lowerdir=<host>` and `upperdir=<sandbox_root>/upper<path>`.
   - **Volatile In-Memory Tmpfs**: Applied to ephemeral paths like `/var/log`, `/var/cache`, `/run`.
   - **Windows DrvFS Support (`/mnt/*`)**: Since DrvFS filesystems do not support Linux OverlayFS xattrs, DrvFS directories are isolated using private recursive bind-mounts (`MS_BIND | MS_REC`) pointing to `<sandbox_root><cwd>`.
   - **VFS Working Directory Re-entry**: Always invokes `chdir(cwd)` after mount configuration to transition the kernel's `current->fs->pwd` into the newly mounted sandbox layer.
3. **UTS Namespace (`CLONE_NEWUTS`)**:
   - Sets the container hostname to `"sandbox"`.
4. **Network Preservation**:
   - Intentionally omits `CLONE_NEWNET`, allowing tools like `git`, `curl`, and `wget` full host network access without complex virtual bridge configurations.
5. **Fake Sudo Injection**:
   - Generates an executable shim at `<sandbox_root>/.sandbox_bin/sudo` and prepends it to `$PATH`. Inside the user namespace, child processes are already UID 0; the shim strips sudo flags and runs commands directly.

---

### 4.2 Filesystem Sandbox & Change Tracker (`sandbox.c`)

- **Header**: [`src/sandbox/sandbox.h`](file:///d:/WORK/Developement/C/SanboxShell/src/sandbox/sandbox.h)
- **Source**: [`src/sandbox/sandbox.c`](file:///d:/WORK/Developement/C/SanboxShell/src/sandbox/sandbox.c)

#### Responsibilities:
Manages the sandbox root directory (`/tmp/sandbox_XXXXXX`), detects modified files, and applies changes upon authentication.

#### Key Mechanics:
1. **CRC-32 Sidecar Metadata**:
   - For every mirrored file from host path `/path/to/file`, a checksum is stored at:
     ```
     <sandbox_root>/.sandbox_meta/path/to/file.crc32
     ```
2. **Three-Way State Comparison**:
   - `SB_PENDING_NEW`: File exists in sandbox mirror or overlay upperdir, but not on host.
   - `SB_PENDING_MODIFY`: File exists in both, but current checksum differs from baseline sidecar (falls back to nanosecond `mtime`).
   - `SB_PENDING_DELETE`: Detected via OverlayFS whiteout device (`mknod 0,0`) or sidecar missing counterpart.
   - `SB_PENDING_CONFLICT`: File was modified inside the sandbox AND also modified on the real host filesystem (e.g. by another concurrent session).
3. **Selective Commit & Conflict Merge Engine**:
   - `Sandbox_collect_pending()`: Walks the sandbox tree using `nftw()` and aggregates all staged items into a `PendingList`.
   - `Sandbox_commit_selected()`: Selectively commits chosen items to the real filesystem, applying the configured conflict resolution for each conflicted item.
   - `Sandbox_apply_conflict_merge()`: Merges conflicting changes according to:
     - `SB_CONFLICT_TOP`: Prepend sandbox content to top of host file.
     - `SB_CONFLICT_END`: Append sandbox content to end of host file.
     - `SB_CONFLICT_WORDS`: Word-level LCS diff merge, replacing differing/distinguished words in host file with sandbox versions.
     - `SB_CONFLICT_REPLACE`: Complete overwrite of host file with sandbox copy.
     - `SB_CONFLICT_MARKERS`: Standard diff conflict markers (`<<<<<<< REAL` / `=======` / `>>>>>>> SANDBOX`).
     - `SB_CONFLICT_SKIP`: Leaves host file untouched and retains pending sandbox change.
4. **Authentication Gate**:
   - Verifies the user's OS credentials before copying staged files to the real host filesystem using Linux PAM (`pam_authenticate`), `unix_chkpwd`, or `/etc/shadow` + `crypt(3)`.


---

### 4.3 Transaction Subsystem (`transaction.c`)

- **Header**: [`src/sandbox/transaction.h`](file:///d:/WORK/Developement/C/SanboxShell/src/sandbox/transaction.h)
- **Source**: [`src/sandbox/transaction.c`](file:///d:/WORK/Developement/C/SanboxShell/src/sandbox/transaction.c)

#### Responsibilities:
Maintains an in-memory audit log of file modifications, enabling checkpoints and rollbacks.

```c
typedef enum {
    TRANSACTION_OP_CREATE = 1,
    TRANSACTION_OP_MODIFY = 2,
    TRANSACTION_OP_DELETE = 3,
    TRANSACTION_OP_RENAME = 4,
} TransactionOpType;
```

#### Key Capabilities:
- `TransactionLog_savepoint()`: Creates an integer savepoint marker indexing the current log state.
- `TransactionLog_rollback_to()`: Safely discards mutations recorded after a designated savepoint.
- `TransactionLog_rollback()`: Discards all uncommitted mutations.
- `TransactionLog_set_auto_commit()`: Toggles auto-commit behavior for non-interactive scripts.

---

## 5. Core Application & REPL Orchestration (`src/main.c`)

- **Source**: [`src/main.c`](file:///d:/WORK/Developement/C/SanboxShell/src/main.c)

### 5.1 Responsibilities
Glues all modules together into an interactive shell session.

### 5.2 Key Subsystems in `main.c`:
1. **Line Editor & Interactive Prompt (`readline_with_completion`)**:
   - Sets terminal to raw mode (`termios`, disabling `ICANON` and `ECHO`).
   - Full Unicode (UTF-8) support: accurately handles multibyte character input, visual column display widths (`wcwidth`), multi-byte cursor navigation (left/right, home/end, delete, backspace, kill-ring).
   - Handles ANSI escape sequences, arrow keys, Ctrl+A/E (home/end), Ctrl+W (word kill), Ctrl+U (line kill), and Undo/Redo (Ctrl+Z/Ctrl+G).
   - Renders inline syntax color highlighting and dynamic Fish-style ghost suggestions.

2. **History Management**:
   - Maintains an in-memory circular history buffer.
   - Persists history to `~/.sandbox_history`.
   - Automatically imports existing command histories from `~/.bash_history`, `~/.zsh_history`, and `~/.local/share/fish/fish_history`.
3. **Pipeline Executor (`execute_pipeline`)**:
   - Spawns child processes using `fork()`.
   - Configures inter-process communication using `pipe()` and `dup2()`.
   - Handles input (`<`), output (`>`), and append (`>>`) redirections.
   - Enters sandbox isolation via `Container_enter()` in every child process before `execvp()`.
4. **Built-in Commands**:
   - `cd [dir]`: Changes directory with support for entering sandbox-only directories and updating mirror stubs.
   - `pwd`: Prints the virtual logical path (stripping internal sandbox root prefixes).
   - `status`: Displays an interactive table of all staged changes in the sandbox.
   - `commit`: Authenticates with OS password and merges staged modifications into the host filesystem.
   - `rollback [savepoint | history~N]`: Discards all pending modifications, or rewinds to a designated savepoint or N commands ago inside the sandbox.
   - `savepoint [name]`: Records a snapshot checkpoint in the sandbox.
   - `exit`: Cleans up temporary resources and exits cleanly.

---

## Module Interaction Sequence

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Main as REPL (main.c)
    participant Parser as Lexer & Parser
    participant Container as Container Engine
    participant Sandbox as Sandbox FS Mirror
    participant Host as Host Filesystem

    User->>Main: Enter command (e.g. "touch app.js")
    Main->>Parser: parse_commands(input)
    Parser-->>Main: AST Pipeline (Command node)
    Main->>Main: fork() child process
    Main->>Container: Container_enter()
    Note over Container: unshare(USER | MNT | UTS)<br/>Mount OverlayFS & Bind Mirrors<br/>chdir(cwd)
    Container-->>Main: In sandbox environment
    Main->>Main: execvp("touch", ["touch", "app.js"])
    Note over Sandbox: Writes land in sandbox mirror/upperdir<br/>Host filesystem untouched
    User->>Main: "status" or "list changes"
    Main->>Sandbox: Sandbox_collect_pending()
    Sandbox-->>User: [NEW] app.js
    User->>Main: "commit"
    Main->>User: Prompt OS Password
    User->>Main: Enter password
    Main->>Host: Verify via PAM / shadow & copy staged files
```
