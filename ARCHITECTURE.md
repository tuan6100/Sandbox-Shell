# Sandbox Shell: Solution Idea and Architecture

## 1. Solution Overview

**Sandbox Shell** (`sandboxshell`) is a transaction-oriented UNIX shell that isolates filesystem mutations in real time without the overhead, image management, or virtualization latency of traditional virtual machines or full container systems (e.g., Docker, Podman, QEMU).

### The Problem
When running untrusted scripts, installing dependencies (`pip`, `npm`, `cargo`, `dnf`, `apt`), testing build pipelines, or performing system maintenance, commands directly modify the host filesystem. If something breaks or writes unexpected files, reverting the system requires manual cleanup, filesystem snapshots (like Btrfs/ZFS), or running inside isolated container images that lack direct access to user files, GUI environments, or installed host applications.

### The Solution Idea
`sandboxshell` acts as a drop-in interactive shell that provides **transactional filesystem semantics** (`commit`, `rollback`, `changes`, `savepoint`):
- **Full Host Transparency**: Commands see and execute existing host binaries, development tools, and user files directly.
- **Automatic Write Interception**: All filesystem writes, modifications, and deletions are trapped in a temporary sandbox layer.
- **Network Transparency**: Network access (`git clone`, `curl`, package managers) remains fully functional without complex virtual network bridge configuration.
- **Zero-Accident Security Gate**: Staged changes can be reviewed, selectively chosen, and committed back to the real filesystem only after user confirmation and OS password authentication (via PAM / `/etc/shadow`).
- **Instant Rollback**: If a command produces undesirable output or breaks a dependency, the sandbox can be discarded instantly without touching the host.

---

## 2. High-Level System Architecture

```mermaid
graph TD
    User([User Terminal]) <--> REPL[Interactive Line Editor / REPL]
    
    subgraph Frontend Subsystem
        REPL --> Tokenizer[Tokenizer & Lexer]
        Tokenizer --> Parser[Command & Pipeline Parser]
        REPL <--> AutoComplete[Trie-based Autocomplete]
        REPL <--> History[History Store ~/.sandboxshell_history]
    end

    subgraph Core Shell & Execution Engine
        Parser --> Executor[Command Executor]
        Executor -->|Built-ins| Builtins[Built-ins: cd, exit, commit, rollback, status, savepoint]
        Executor -->|External Commands| ProcessManager[Process Manager / Fork-Exec]
    end

    subgraph Sandboxing & Isolation Layer
        ProcessManager --> ContainerMgr[Container Namespace Manager]
        ContainerMgr --> Namespaces[Linux Namespaces: USER, MOUNT, PID, UTS, IPC]
        ContainerMgr --> StorageStaging[Storage Staging Engine]
        
        subgraph Storage Engine
            StorageStaging --> OverlayFS[OverlayFS Upper/Work Layer]
            StorageStaging --> LazyMirror[Lazy Mirror Engine /tmp/sandbox_XXXXXX]
            StorageStaging --> MetaSidecar[CRC-32 Baseline Hash Store .sandbox_meta]
        end
    end

    subgraph Transaction & Security Subsystem
        Builtins --> TxEngine[Transaction & Commit Engine]
        TxEngine --> ChangeDetector[Diff & Change Detection Engine]
        ChangeDetector <--> StorageStaging
        TxEngine --> AuthGate[PAM / Shadow OS Authentication Gate]
        AuthGate -->|Confirmed & Verified| RealFS[(Host Real Filesystem)]
    end
```

---

## 3. Core Subsystems & Components

### 3.1 Interactive Line Editor & REPL (`src/main.c`, `src/completion/`)
- **Raw Mode Terminal Control**: Puts the terminal into raw mode (`termios`) with ANSI/VT100 escape sequence decoding.
- **Navigation & Shortcuts**:
  - `Left` / `Right` arrow keys for intra-line cursor navigation.
  - `Ctrl + Left` / `Ctrl + Right` (and `Alt + B` / `Alt + F`) for fast word-level navigation.
  - `Home` (`Ctrl + A`) and `End` (`Ctrl + E`) for line boundary jumping.
  - `Ctrl + U` (cut to start) and `Ctrl + K` (cut to end).
  - `Up` / `Down` arrows for history traversal.
- **History Store**:
  - In-memory circular buffer synchronized with `~/.sandboxshell_history`.
  - Commands executed inside or outside sandbox sessions persist across shell restarts.
- **Autocomplete Engine (`src/completion/autocomplete.c`)**:
  - **Trie Data Structure**: Indexes built-in commands and all executable binaries located across `$PATH`.
  - **Dynamic Filesystem Completion**: Expands relative and absolute paths, inspecting both the real directory and staged sandbox paths.
  - **Interactive Tab Suggestion**: Implements inline ghost suggestions and cycling through candidate completions.

---

### 3.2 Parser & Lexer (`src/parser/`)
- **Tokenizer (`tokenizer.c`)**:
  - Splits raw user input into tokens, taking into account single quotes (`'...'`), double quotes (`"..."`), escapes, and shell metacharacters (`|`, `<`, `>`, `>>`, `;`, `&`).
- **Pipeline Parser (`parser.c`)**:
  - Builds an AST-like `Pipeline` data structure containing chained `Command` nodes with arguments and input/output redirection paths (`<`, `>`, `>>`).

---

### 3.3 Isolation & Sandboxing Layer (`src/sandbox/`)

The sandboxing strategy uses a hybrid multi-tier isolation model:

```
+------------------------------------------------------------------------+
|                            Parent Shell                                |
|  - Tracks real CWD (via getcwd)                                        |
|  - Tracks sandbox root: /tmp/sandbox_XXXXXX/                           |
+------------------------------------------------------------------------+
                               |
                               | (fork/clone)
                               v
+------------------------------------------------------------------------+
|                    Sandbox Container Process                           |
|                                                                        |
|  1. Namespaces:                                                        |
|     - CLONE_NEWUSER: Rootless execution, maps current UID/GID to 0     |
|     - CLONE_NEWNS: Private mount namespace                             |
|     - CLONE_NEWPID: Isolated process tree                              |
|     - CLONE_NEWUTS / IPC: Hostname and IPC isolation                   |
|     - [NETWORK PRESERVED]: CLONE_NEWNET omitted -> full internet access|
|                                                                        |
|  2. Filesystem Strategy:                                               |
|     - Primary: OverlayFS mounts with lowerdir (real system) and         |
|       upperdir/workdir under /tmp/sandbox_XXXXXX/upper                 |
|     - Fallback / Mirroring: Shallow lazy copy of working directories   |
|       into /tmp/sandbox_XXXXXX/mnt/... with preserved timestamps       |
|                                                                        |
|  3. Execution:                                                         |
|     - Child chdir into sandbox mirror path                             |
|     - Injected pseudo-root / fake sudo shim in PATH                    |
+------------------------------------------------------------------------+
```

#### Why Rootless Namespaces (`CLONE_NEWUSER`)?
Using unprivileged user namespaces allows mapping the caller's UID/GID to `0:0` inside the container. This enables operations like `sudo apt install`, package managers, or file creation requiring root-like ownership *inside the sandbox* without granting actual root privileges on the host system.

#### Why Preserving the Network Namespace?
Tools such as `git clone`, `curl`, `wget`, `npm`, and `dnf` require network connectivity. By avoiding `CLONE_NEWNET`, the sandbox avoids complex virtual ethernet interfaces (veth pairs), routing rules, and NAT tables, allowing seamless internet access.

---

### 3.4 Change Detection & CRC-32 Sidecars (`src/sandbox/sandbox.c`)

When a directory is mirrored into the sandbox, simple timestamp (`mtime`) checks can suffer from race conditions or sub-second clock resolution issues. `sandboxshell` uses a **content-aware sidecar architecture**:

1. **Sidecar Generation**:
   - For every mirrored file from real path `/path/to/file`, a baseline CRC-32 checksum is stored under:
     ```
     <sandbox_root>/.sandbox_meta/path/to/file.crc32
     ```
2. **Three-Way State Comparison**:
   - **`[NEW]`**: File exists in sandbox mirror or overlay upperdir, but does not exist in host filesystem.
   - **`[MODIFY]`**: File exists in both. Current sandbox file checksum `CRC(fpath) != baseline_crc`. (Falls back to nanosecond `mtime` if no sidecar exists).
   - **`[DELETE]`**: A baseline `.crc32` exists in `.sandbox_meta`, but the file was removed from the sandbox mirror. Or an OverlayFS whiteout marker (`.wh.<name>` / character device `0,0`) is present.
   - **`[CONFLICT]`**: Real file was modified outside the sandbox after the baseline checksum was computed.

---

### 3.5 Transaction & Security Subsystem (`src/sandbox/transaction.c`, `src/sandbox/sandbox.c`)

`sandboxshell` manages state transitions using database-style transaction semantics:

```
[Start Session] ──> [Pending Mutations in Sandbox] ──> [status]
                           │                                  │
                           │ (rollback)                       │ (commit)
                           v                                  v
                   [Discard Sandbox]             [Interactive Selection]
                                                              │
                                                              v
                                                 [Authentication Gate]
                                                 (PAM / Shadow Verification)
                                                              │
                                                              v
                                                 [Apply Changes to Real FS]
```

1. **Transaction Journal (`TransactionLog`) & Snapshot Engine**:
   - In-memory structured journal recording logical changes, operations, and checkpoints.
   - **Filesystem Snapshots (`.snapshots/`)**: Captures atomic filesystem states (`upper/`, `mnt/`, `.sandbox_meta/`) at session start (`clean`), explicitly via `savepoint <name>`, and rolling history checkpoints (`hist_<seq>`) before modifying commands.
   - **Targeted Rollback**:
     - `rollback`: Reverts the entire sandbox to the initial clean baseline.
     - `rollback <savepoint>`: Reverts filesystem changes to a designated named savepoint.
     - `rollback history~N` or `rollback ~N`: Rewinds filesystem state back `N` commands ago.
2. **Interactive Selection**:
   - Users can commit all changes at once or review and selectively apply changes (`commit -i`).
3. **Multi-Stage Authentication Gate**:
   - Changes are never written to the host filesystem without user verification.
   - Stage 1: Linux PAM (`pam_start`, `pam_authenticate`).
   - Stage 2: Fallback to `unix_chkpwd` setuid helper.
   - Stage 3: Direct `/etc/shadow` lookup via `getspnam(3)` and `crypt(3)`.

---

## 4. Codebase Directory Structure

```
SanboxShell/
├── CMakeLists.txt                # Root CMake build configuration
├── .clang-format                 # Code formatting rules (C11, WebKit-derived)
├── ARCHITECTURE.md               # Architecture and solution design documentation
├── README.md                     # User guide and command overview
│
├── src/
│   ├── main.c                    # Interactive REPL, line editor, signal handlers, command loop
│   ├── cli/
│   │   ├── cli_args.h            # Command-line arguments definition
│   │   └── cli_args.c            # CLI options parser (--workspace, -c, etc.)
│   ├── completion/
│   │   ├── autocomplete.h        # Trie autocomplete API
│   │   └── autocomplete.c        # Trie construction, PATH scanner, Tab completion
│   ├── parser/
│   │   ├── tokenizer.h           # Token types and lexer interface
│   │   ├── tokenizer.c           # Lexical scanner for tokens and quoting
│   │   ├── parser.h              # AST structures (Command, Pipeline, Redirections)
│   │   └── parser.c              # Pipeline construction from tokens
│   └── sandbox/
│       ├── sandbox.h             # Core Sandbox API (lifecycle, mirror, commit, rollback)
│       ├── sandbox.c             # Sandbox filesystem mirror, sidecar hashes, commit engine
│       ├── container.h           # Container namespace isolation API
│       ├── container.c           # Linux user/mount/pid namespace setup and OverlayFS mounts
│       ├── net_sandbox.h         # Network sandbox interface definitions
│       ├── net_sandbox.c         # Network sandbox implementations & stubs
│       ├── transaction.h         # Transaction log and journal API
│       └── transaction.c         # In-memory transaction journal and checkpoints
│
└── tests/
    ├── CMakeLists.txt            # Test configuration (CMocka framework)
    ├── test_parser.c             # Pipeline and command parsing tests
    ├── test_tokenizer.c          # Tokenizer quoting and splitting tests
    ├── test_sandbox.c            # Sandbox creation, mirroring, and change detection tests
    ├── test_transaction.c        # Transaction log and journal unit tests
    ├── test_cli_args.c           # Command-line option parsing tests
    ├── test_autocomplete.c       # Trie prefix and filesystem autocomplete tests
    ├── test_integration.c        # End-to-end sandbox lifecycle integration tests
    └── test_container.c          # Container namespace setup and probing tests
```

---

## 5. Security & Isolation Invariants

1. **Host Immutability by Default**: No child process spawned by the shell can directly write to or delete files from the host filesystem. All mutations land in the sandbox upper/mirror layer.
2. **Explicit User Consent**: Even if commands run with pseudo-root privileges inside the user namespace, real filesystem commit requires explicit user authorization and password verification.
3. **Path Traversal Containment**: Path resolution inside the sandbox mirror strips and re-roots targets to prevent escaping sandbox bounds during execution.
4. **Leak-Free Resource Cleanup**: When the shell exits or is rolled back, all temporary directories under `/tmp/sandbox_*` and associated mount namespaces are unmounted and recursively cleaned via `nftw()`.
