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
  a y/N confirmation and OS password verification. Type `rollback` to discard them.
- **Password-protected commits** — uses `shadow(5)` + `crypt(3)` to verify the OS
  password before writing anything. No extra packages required.
- **Tab-completion** — design like [fish shell](https://fishshell.com/).
- **Built-in commands**: `exit`, `list changes`, `commit`, `rollback`, `savepoint`.

## Usage

```shell
sandboxshell [--workspace /path] [--auto-commit]
```
- **`--workspace` (`-ws`)** — Specify the affected directory; the default is global (excluding directories for which the current user lacks permissions or ownership).
- **`--auto-commit` (`-ac`)** — commit every change immediately without prompts. Require user's password first.
