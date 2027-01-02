# User Guide

This guide covers platform-specific setup, reviewing staged changes, resolving merge conflicts during commit, and using SandboxShell's isolation levels and safe mode.

---

## For Ubuntu Users

Starting with **Ubuntu 24.04 LTS**, AppArmor sets `kernel.apparmor_restrict_unprivileged_userns=1` by default, which blocks unprivileged binaries from creating user and mount namespaces.

By design, SandboxShell **fails closed** when isolation cannot be created (it will never silently run commands directly against your real filesystem).

### Automatic One-Step Setup on First Launch (Recommended)

The first time you run `sandboxshell` interactively on Ubuntu 24.04+, SandboxShell detects the AppArmor restriction and prompts:

```text
Install AppArmor profile & enable unprivileged ICMP ping for '/usr/local/bin/sandboxshell' now via sudo and restart? (y/N):
```

Answer **`y`** and enter your `sudo` password once. SandboxShell writes a scoped profile at `/etc/apparmor.d/sandboxshell` (granting `userns` only to `sandboxshell`, keeping Ubuntu's protection intact for everything else) and automatically restarts into an isolated session.

### Manual Options

If you are running non-interactively (e.g., CI or `ctest`) or prefer configuring manually, choose one of the options below:

#### Option 1 — Temporary (Testing Only)

Quickest way to test or run the test suite — remember to re-enable the restriction once you are done:

```bash
# Enable unprivileged user namespaces for testing:
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0

# Re-enable Ubuntu's default AppArmor restriction after testing:
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=1
```

#### Option 2 — Scoped AppArmor Profile (Recommended, Permanent)

Grants `userns` permission **only** to `sandboxshell`, keeping Ubuntu's default AppArmor restriction intact for every other program:

```bash
sudo tee /etc/apparmor.d/sandboxshell > /dev/null <<'EOF'
abi <abi/4.0>,
include <tunables/global>

profile sandboxshell /usr/local/bin/sandboxshell flags=(unconfined) {
  userns,
}
EOF
sudo apparmor_parser -r /etc/apparmor.d/sandboxshell
```

*(If you run SandboxShell from a local build path instead of `/usr/local/bin/sandboxshell`, replace the path in the profile accordingly.)*

#### Option 3 — Persistent System-Wide Sysctl

```bash
echo 'kernel.apparmor_restrict_unprivileged_userns = 0' | sudo tee /etc/sysctl.d/99-sandboxshell-userns.conf
sudo sysctl --system
```

### Switching to Your Shell on Ubuntu

Inside the sandbox, you can run `su $USER` to enter your usual interactive shell (`bash`, `zsh`, `fish`, etc.) with your dotfiles and history while remaining fully isolated. Type `exit` to return to the `[user@host ...]> ` SandboxShell prompt to run `sbx` commands.

---

## Running `sandboxshell` with `sudo` (Not Recommended)

You should **normally launch `sandboxshell` as your regular unprivileged user (without `sudo`)**:

- Package managers (`sudo apt`, `sudo dnf`, `pacman`, `zypper`) already work **inside** an unprivileged sandbox through SandboxShell's virtual privilege layer without needing real root on the host.
- When you commit staged changes to system directories (`/etc`, `/usr`, `/var`), `sbx commit` automatically elevates via `sudo` only for the final write step after you review and confirm.

Running **`sudo sandboxshell`** (as real `root`, UID `0`) has important security and usability caveats:

- **Real root capabilities inside the sandbox:** Although OverlayFS still stages filesystem modifications, commands execute as real UID `0` without an unprivileged user-namespace boundary. They retain real kernel capabilities (host processes, network, device nodes), so **never run untrusted scripts or binaries under `sudo sandboxshell`**.
- **`--strict` is refused as root:** `sudo sandboxshell --strict` exits immediately (`refusing to run --strict as root (UID 0)`). Always run `--strict` as a regular user.
- **Root-owned files & environment mismatches:** New files created in your workspace will be owned by `root:root` upon commit, `$HOME` resolves to `/root` (losing your dotfiles/shell configuration), and GUI applications may fail to connect to your desktop Wayland/X11 socket (`XDG_RUNTIME_DIR` defaults to `/run/user/0`).
- **Locked `root` password on commit:** `sbx commit` authenticates against the current user (`root`). On distros like Ubuntu where the `root` password is locked by default, password authentication for `root` will fail unless a root password is set.
- **Only valid fallback:** If unprivileged user namespaces are hard-disabled by your kernel (`user.max_user_namespaces=0`) and cannot be enabled, `sudo sandboxshell` can still create a mount namespace + OverlayFS for **trusted** local testing.

---

## View Your File Changes

Run `sbx status` at the SandboxShell prompt to see every staged change (`NEW`, `MODIFY`, `DELETE`, `CONFLICT`) along with per-file and total disk-size deltas:

```bash
sbx status
```

### Filtering and Sorting from the Command Line

You can pre-filter and sort the table directly:

```bash
# Filter by filename substring or glob:
sbx status --name '*.conf'

# Filter by path prefix / glob and sort largest changes first:
sbx status --path /etc --sort size:desc

# Filter by glob, /regex/, re:<regex>, or negated !pattern:
sbx status --pattern '/\.log$/'
sbx status --pattern '!*.tmp'

# Filter by change kind (new, modify, delete, conflict):
sbx status --status modify,conflict
```

If no pending file matches a CLI filter, SandboxShell reports the unmatched filter immediately instead of showing an empty table.

### Interactive Diff Inspection

When run interactively, `sbx status` opens a lightweight inspector prompt:

| Input | Action |
| --- | --- |
| `<1-N>` or `<filename>` | Open a scrollable, colorized line-by-line diff viewer (`↑`/`↓`, `PgUp`/`PgDn`, `q`) |
| `fp <expr>` / `fn <expr>` | Filter live by path or filename |
| `fg <glob\|/regex/\|!pat>` | Filter live by pattern or regex |
| `fs <kinds>` / `fc` | Filter by status (`new,modify,delete,conflict`) or clear all filters |
| `s <path\|name\|size\|status> [asc\|desc]` | Sort the table live |
| `0` (or `l`) / `q` (or Enter) | Reprint the table / exit inspect mode |

You can also jump straight to a file's diff without entering interactive mode:

```bash
sbx status 1
sbx status incoming.txt
```

---

## Resolve Conflicts During Commit

A **`CONFLICT`** occurs when a file was modified on the real host (for example, by an external editor or another committed sandbox session) after your sandbox read or staged changes to it. SandboxShell also re-checks host metadata right before writing (TOCTOU protection) so concurrent writes are never silently overwritten.

### Interactive Conflict Resolution

When you run `sbx commit`, you can select specific files, inspect diffs (`v <#>`), filter live (`fp`/`fn`/`fg`/`fs`), or open any conflicting file directly in your editor:

- **Before confirming commit:** type `e <#> [vim|nano]` at the selection prompt to edit a staged file in `$VISUAL` / `$EDITOR` (or an explicit editor such as `vim` or `nano`). Saving marks that conflict as manually resolved.
- **At the per-file conflict prompt:** SandboxShell displays the differing hunks and offers 6 merge choices (plus `7` / `skip` to leave the file uncommitted):
  1. **`--top` (`-t`)** — place differing sandbox hunks above host hunks.
  2. **`--end` (`-e`)** — place differing sandbox hunks below host hunks.
  3. **`--words` (`-w`)** — merge differing words via LCS word-level diff.
  4. **`--replace` (`-r`)** — overwrite the host file with the sandbox version.
  5. **`--markers` (`-m`)** — write Git-style `<<<<<<<` / `=======` / `>>>>>>>` conflict markers into the file.
  6. **Open in editor (`$VISUAL` / `$EDITOR`, fallback `vim` / `nano` / `vi`)** — manually edit and save the merged result directly inside the sandbox before applying it to the host.

### Non-Interactive / Batch Conflict Flags

Pass a strategy flag directly to apply it across all selected conflicts:

```bash
sbx commit --markers
sbx commit --replace --name '*.conf'
sbx commit --top
```

### Commit Safety Guarantees

- **Atomic Batch Rollback:** If any file in a commit batch fails to write (for example, permission error or concurrent host modification), every file already applied in that batch is rolled back automatically.
- **OS Authentication & Wrong-Password Guard:** Committing requires real OS authentication (via `unix_chkpwd` / `crypt` / `su`) unless your Linux account is passwordless. System paths outside user-writable directories automatically elevate via `sudo`. Exceeding `--max-auth-attempts` (default: `5`) automatically discards all staged sandbox changes to protect your host.

---

## Rollback, Savepoints & Auto-Commit

### Selective & Full Rollback

```bash
sbx rollback                     # Discard ALL staged changes
sbx rollback --name '*.tmp'      # Discard changes matching a filename filter
sbx rollback -f config.ini       # Discard a single file by name, path, or index
sbx rollback -i                  # Interactively choose files to discard
sbx rollback ~2                  # Rewind 2 commands back in sandbox history
```

### Named Savepoints

Create lightweight deduplicated checkpoints before risky operations and jump back anytime:

```bash
sbx savepoint before_upgrade
# ... test changes ...
sbx rollback before_upgrade
```

### Prompt-Free Fast Commit (`auto-commit`)

`sbx auto-commit` keeps commands isolated in the sandbox — it only skips interactive confirmation and password re-prompts on `sbx commit` after verifying your password once:

```bash
sbx auto-commit on       # Authenticate once
sbx commit               # Applies staged changes immediately without re-prompting
sbx auto-commit off      # Disables mode and wipes cached credentials from RAM
```

*(Disabled in `--strict` mode. Conflicts still require an explicit merge flag.)*

---

## Isolation Levels & Strict Mode

### Isolation Levels (`--isolation` / `-i`)

| Level | Flag | Behavior |
| --- | --- | --- |
| **Read Committed** *(default)* | `-i read-committed` | Starts immediately with zero copy overhead. Reads reflect external host edits and commits from other sessions immediately. |
| **Repeatable Read** | `-i repeatable-read` (`-i rr`) | Captures a frozen workspace snapshot at startup (budget controlled by `--snapshot-budget`, default `512 MiB`). External edits or deletions will not disturb your session until you run `sbx snapshot refresh`. |
| **Serializable** | `-i serializable` (`-i ser`) | Combines full `repeatable-read` snapshot stability with an exclusive single-session lock (`--exclusive`), preventing concurrent sandboxes for your user. |

Use `--snapshot-path <dir>` (`-sp`, repeatable up to 32 times) to freeze additional directories alongside your workspace, and `sbx snapshot status` / `sbx snapshot refresh` to inspect or update your snapshot.

### Strict / Untrusted Mode (`--strict` / `-st`)

Designed for inspecting or testing untrusted scripts and pre-downloaded packages:

- **Offline network namespace (`CLONE_NEWNET`):** Blocks all outbound and local network traffic.
- **Process & IPC isolation (`CLONE_NEWPID`, `CLONE_NEWIPC`):** Hides host processes and kills any lingering background processes on exit.
- **Credential masking:** Hides `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.docker`, `~/.git-credentials`, `/etc/shadow`, and scrubs sensitive environment variables.
- **Zero privileges & syscall filtering:** Sets `NO_NEW_PRIVS=1`, drops all Linux capabilities (`CapEff=0`, `CapBnd=0`), and applies a strict `seccomp-bpf` filter.
- **Offline package testing:** Pre-download `.deb` / `.rpm` packages before entering `--strict`, then run `sudo dpkg -i <pkg>.deb` or `sudo rpm -ivh <pkg>.rpm` directly at the `[strict ...]> ` prompt to test installation completely offline without leaking to the host.

*(Cannot be combined with `--auto-commit` or `--allow-write`.)*

---

## Command Reference

### Startup Options (`sandboxshell [OPTIONS]`)

| Option | Short | Description |
| --- | --- | --- |
| `--workspace <path>` | `-ws` | Start the sandbox inside `<path>` instead of the current directory |
| `--allow-write <path>` | `-aw` | Allow direct host writes to `<path>` bypassing staging (repeatable) |
| `--auto-commit` | `-ac` | Authenticate once at startup for prompt-free `sbx commit` |
| `--strict` | `-st` | Enable offline hardened safe mode for untrusted code |
| `--isolation <level>` | `-i` | `read-committed` (default), `repeatable-read`, or `serializable` |
| `--exclusive` | `-ex` | Allow only one sandbox session at a time for the current user |
| `--snapshot-path <dir>` | `-sp` | Freeze an extra directory in the startup snapshot (up to 32 times) |
| `--snapshot-budget <MiB>` | `-sb` | Max snapshot copy size in MiB (default `512`, `0` = unlimited) |
| `--max-auth-attempts <N>` | `-ma` | Wrong password attempts before auto-rollback on commit (default `5`) |
| `--version` | `-v`, `-V` | Print version and exit |
| `--help` | `-h` | Print CLI help and exit |

### Built-In Commands (`sbx`)

| Command | Summary |
| --- | --- |
| `sbx status [opts \| <#> \| <file>]` | List, filter, sort, and inspect colorized diffs of staged changes |
| `sbx commit [opts] [merge flag]` | Atomically commit selected staged changes to the real host |
| `sbx rollback [sp \| ~N \| -i \| opts \| -f <file>]` | Discard all or selected staged changes, or rewind to a checkpoint |
| `sbx savepoint [name]` | Create a named or numbered rollback checkpoint |
| `sbx snapshot [status \| refresh]` | Inspect or refresh the frozen `repeatable-read` / `serializable` snapshot |
| `sbx auto-commit [on \| off \| status]` | Toggle prompt-free commit mode |
| `sbx help [command]` | Show built-in help overview or command-specific usage |
