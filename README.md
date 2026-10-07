# Sandbox Shell

This project is designed to sandbox the shell environment without relying on virtualization or containerization technologies.
It can interact directly with installed applications (including GUI-based software, CLI software, executables file, databases, etc.) globally or locally,
yet remains isolated from the actual environment to protect the computer from file-system-related risks.

## Features
- **Sandbox isolation** — commands run inside a lightweight sandbox that mirrors the
  real filesystem. Writes stay in the sandbox until committed.
- **Real-FS mirroring** — the sandbox is lazily populated on startup and on every `pwd`, `cd`
  (shallow copy-on-cd). `ls` and `cat` see the same files as the real directory.
- **Commit / rollback** — type `commit` to push staged changes to the real FS after
  a y/N confirmation and OS password verification. Type `rollback` to discard changes.
- **Concurrent Conflict Resolution** — when concurrent sessions modify the same file, `commit` detects the conflict and provides resolution strategies:
  - `write to top` (`--top` or `[t]`): Prepend sandbox content to the top of the real file.
  - `write to end` (`--end` or `[e]`): Append sandbox content to the end of the real file.
  - `replace distinguish words` (`--words` or `[w]`): Merge at word level, replacing differing words with sandbox versions while keeping common text.
  - `replace entire file` (`--replace` or `[r]`): Overwrite the real file with the sandbox copy.
  - `conflict markers` (`--markers` or `[m]`): Insert standard diff markers (`<<<<<<< REAL` / `=======` / `>>>>>>> SANDBOX`).
- **Checkpoints & History Rollback** — type `savepoint [name]` to create a checkpoint.
  Type `rollback <savepoint>` to rewind to a specific savepoint, or `rollback history~N`
  (or `rollback ~N`) to revert the sandbox state to N commands ago.
- **Password-protected commits** — uses `shadow(5)` + `crypt(3)` to verify the OS
  password before writing anything. No extra packages required.
- **Full Unicode (UTF-8) Support** — full support for multibyte Unicode characters (Vietnamese accents, CJK, emojis, etc.) across the interactive line editor (cursor positioning, display width, backspace, kill ring), file previews, and autocompletion trie.
- **Tab-completion** — design like [fish shell](https://fishshell.com/).
- **Built-in commands**: `exit`, `status`, `commit`, `rollback`, `savepoint`.


## Usage

```shell
sandboxshell [--workspace /path] [--auto-commit]
```
- **`--workspace` (`-ws`)** — Specify the affected directory; the default is global (excluding directories for which the current user lacks permissions or ownership).
- **`--auto-commit` (`-ac`)** — commit every change immediately without prompts. Require user's password first.

### Commit Conflict Options
You can resolve conflicts non-interactively via flags:
```shell
commit --top      # Prepend sandbox content to top of conflicted files
commit --end      # Append sandbox content to end of conflicted files
commit --words    # Replace differing/distinguished words in conflicted files
commit --replace  # Overwrite conflicted files completely
commit --markers  # Insert standard diff conflict markers
```
Or run `commit` interactively to preview differences and choose the resolution per file (with `!` to apply your choice to all remaining conflicts).

