---
name: sandbox's architecture and mechanism
description: Discussion on transaction-based sandbox designs.
---

## Overview
Before applying the change, user need to confirm the prompt and provide their exact password registered in the real session.
File creation, modification, and deletion operations will be recorded to support commit and rollback operations.
Requirements that need to be met
    - Atomicity: Either all changes are applied to the actual file system, or none are. (Unit of work)
    - Isolation: Simultaneously running sandbox processes do not affect each other. **Consider race condỉtion**. eg. when two sandbox processes try to commit at the same time, what will happen? Will it overwrite each other's changes? Will it fail to commit? 

## Architecture

```
sandbox shell (parent process)
 ├─ real CWD tracked by parent process getcwd()
 ├─ sandbox = /tmp/sandbox_XXXXXX/
 │    └─ mirrors real CWD: sandbox + real_path
 │         (shallow-copied on startup & cd, mtime preserved)
 └─ child processes chdir into sandbox mirror before exec
         ↑ writes land in sandbox, not real FS
```

### Commit algorithm (mtime-based change detection)

The sandbox is pre-populated with copies of real files whose **mtime is preserved**.
On `commit`, `nftw` walks the sandbox tree and only copies files where:

- **`[NEW]`** — no counterpart exists in the real FS
- **`[MODIFY]`** — sandbox mtime > real file mtime (file was written in this session)

Unmodified copies are skipped — zero unnecessary writes.

### Save checkpoint algorithm

## Password verification

`commit` calls `getspnam(3)` to read `/etc/shadow`, then `crypt(3)` to verify.

> **Note**: reading `/etc/shadow` requires membership in the `shadow` group.
> If the process lacks access, a warning is printed and the y/N prompt acts as
> the security gate. Enable full verification with:
> ```shell
> sudo usermod -aG shadow $USER   # then log out and back in
> ```