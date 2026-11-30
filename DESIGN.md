# sesscred — Design

Nov 28, 2026 · status: approved for implementation (v0.1)

sesscred is a session-scoped credential store for Linux. The name is
used for the command, the Python package and the PyPI distribution.

## 1. Purpose and scope

sesscred hands a username and password for a named *domain* to scripts
and programs, asking the user at most once per session. On the first
request the credential comes from a password source (a password manager
such as KeePassXC) or from a dialog; later requests are served from a
session cache that disappears by itself when the session ends.

Typical callers:

- scripts that run `sudo` (sesscred is the `SUDO_ASKPASS` helper);
- `ssh`, `scp`, `git` over ssh (sesscred is the `SSH_ASKPASS` helper);
- scripts that call web services needing a user and password;
- helpers that type or paste a password into another program;
- mount programs and other tools that read a password from a command.

It is a command (`sesscred`), an askpass helper (`sesscred-askpass`)
and a Python library (`sesscred.get_credentials()`).

Not in scope: storing credentials permanently (that is the password
manager's job), Windows or macOS, and protection against malicious
programs running as the same user (see §2).

## 2. Threat model

sesscred is a **convenience and safety-check tool, not a security
boundary**.

- Every process running as the same user is trusted. Such a process can
  read the session cache directly, read KeePassXC's association file
  and talk to KeePassXC itself, read an unlocked desktop keyring over
  D-Bus, write to the user's terminal, or forge its own command line.
  sesscred does not try to stop it.
- The permission prompt (§7) exists to make the user aware of who is
  asking and to catch mistakes: a script asking for the wrong domain, a
  credential going to an unexpected program, a forgotten automation.
- What sesscred does guarantee: secrets never reach other users, never
  outlive the session in the cache, are never written to a terminal,
  log or command line by sesscred, and a credential the configuration
  says to confirm is never released without an explicit "yes".
  sesscred writes to a persistent store only after the user said yes
  in its dialog (§7a).

Requester identification (§8) reads `/proc` and is therefore advisory.
Its result is shown to the user and used for policy, never trusted as
proof of identity.

## 3. Concepts

| Term | Meaning |
| --- | --- |
| Domain | Opaque name of what the credential is for: a host name, `host[sudo]`, `/path/key[ssh]`, a service name. Compared exactly (case-sensitive). |
| User | The account name. May be empty for password-only secrets. |
| Credential | (domain, user, password). A domain may have several users. |
| Session | The lifetime of the cache: see §4. |
| Cache | Where credentials are kept during the session. One *backend* implements it; `name` selects one of several independent caches. |
| Source | Something that can produce a credential without asking the user: KeePassXC, or a plug-in. |
| Prompt | The dialog (GUI or terminal) that asks the user to type a credential or to approve a release. |
| Requester | The chain of processes that asked sesscred for the credential (§8). |
| Requester definition | A named pattern over that chain, defined in the configuration, used by the policy and shown in prompts. |
| Policy | Per-domain settings: may it be cached, must the release be confirmed, which requesters are trusted or blocked (§7). |

## 4. Sessions

A session is, by default, **the user's login session: from logging in
(graphically or otherwise) until logging out**. Two narrower scopes are
available:

| Scope | How | Ends when |
| --- | --- | --- |
| Login session (default) | The kernel session keyring created by `pam_keyinit` (or the display manager) at login. Every process started from that login shares it. | The last process of the login exits (normally at logout). |
| Process subtree | `sesscred run -- CMD`: CMD and all its descendants get a new, private session keyring. | The last process of the subtree exits. |

v0.1 implements both with one backend, `keyring` (§12.4).

Known limits, which the documentation must state:

- If the login has no session keyring of its own (no `pam_keyinit` in
  the PAM stack), the kernel falls back to the *user-session keyring*,
  which is shared by all logins of the user and survives logout.
  sesscred detects this and refuses to use the cache (error, exit 3),
  suggesting `sesscred run` or enabling `pam_keyinit`.
- Programs started outside the login, such as cron jobs and
  `systemd --user` services, are in a different session and do not see
  the login's cache. On desktops that launch terminals as
  `systemd --user` services (GNOME Terminal, for example), terminals do
  not share the graphical login's keyring. A second backend tied to the
  logind graphical session is planned for those desktops (§16).
- A process that keeps running after logout (`nohup`, a detached
  `tmux`) keeps its session keyring alive.

## 5. Query flow

```
 get(domain, user?)
   │  resolve policy, identify requester
   ▼
 requester blocked? ──yes──────────────────────────────► DENY
   │ no
   ▼
 --retry? ──yes──► forget cached entry ─────────────┐
   │ no                                             │
   ▼                                                │
 cache hit? ──yes──► CONFIRM ──approved──► RETURN   │
   │ no                 └─────refused────► DENY     │
   ▼                                                │
 take session lock, look in cache again             │
   │ (hit: as above)                                │
   ▼                                                │
 sources, in order ──found──► CONFIRM ──refused──► DENY
   │ nothing                     │ approved         │
   │                             ▼                  │
   │                     store if allowed ─► RETURN │
   ▼                                                │
 typing allowed? ◄──────────────────────────────────┘
   │ yes        └──no──────────────────────────────► NOTHING
   ▼
 dialog asks to type ──typed──► OFFER WRITE ─► store if allowed ─► RETURN
   └──cancelled / timeout──────────────────────────► NOTHING

 CONFIRM: only when the policy requires it for this requester (§7);
          otherwise "approved" without asking.
OFFER WRITE: only with `save` sources (§7a): after a retry, "update
          the item it came from?"; otherwise the save form.
```

1. Validate the domain and user (§11.1). Load the configuration and
   resolve the policy for (domain, user) (§10.4). If the caller gave no
   user and the matching `[[credential]]` block names one, that user is
   used from here on.
2. Identify the requester (§8). If it matches a requester listed in
   `blocked`, deny without asking.
3. With `--retry` (§9), forget the cached entry and go straight to
   step 7: the previous credential was wrong, so the sources, which
   would return the same one, are skipped.
4. Look the credential up in the cache. On a hit, apply the
   confirmation rule (§7). Approved or not needed: return it. Refused:
   deny.
5. On a miss, take the session lock (§12.5) and look in the cache
   again, in case another process just stored it while we waited.
6. Ask each source of the policy's `sources`, in order. The first one
   that returns a credential wins. Apply the confirmation rule; a
   refusal ends the query (it does **not** fall through to the next
   source or to the prompt). Store it in the cache if `cache` allows,
   and return it.
7. If typing is allowed (`input = true` in the policy and the caller
   did not ask for `--no-input`), show the password dialog, which names
   the requester. A credential the user types is approved by typing it:
   no separate confirmation. If the policy has `save` sources, offer
   to store it there (§7a). Store it in the cache if `cache` allows and
   return it.
8. Otherwise, or if the user cancels, return nothing.

Every query first settles the pending saves whose evidence has arrived
(§7a.3), when the configuration has `save` sources.

A source's or dialog's failure is reported on stderr (without secrets)
and treated as "nothing found" for that step; failure to *store* in the
cache is a warning and the credential is still returned.

## 6. Session cache requirements

- One entry per (domain, user); storing again replaces the entry.
- Each entry keeps: domain, user, password, the source it came from
  (`keepassxc`, `prompt`, …), the source's entry label if any, the time
  it was stored, and its expiry time if any.
- Lookup by (domain, user), or by domain alone, which returns the most
  recently stored user for that domain.
- List entries (never passwords), sorted by domain then user.
- Remove one entry, all entries of a domain, or all entries.
- Optional expiry per entry (`cache = "8h"`).
- Several independent caches selected by `name`.
- Only the owning user's processes in the same session can read it.
- A lock serialises the "miss → ask → store" sequence between
  processes, so two scripts starting at the same time cause one dialog,
  not two.

## 7. Policy and confirmation

For each request the policy (§10.4) gives:

| Setting | Values | Default | Meaning |
| --- | --- | --- | --- |
| `cache` | `true`, `false`, or a duration such as `"8h"` | `true` | Keep the credential for the session, never keep it, or keep it at most that long. |
| `confirm` | `true` / `false` | `false` | Ask the user before releasing a credential they did not just type (from a source *or from the cache*). |
| `trusted` | list of requester names | `[]` | Requesters released to without confirmation even when `confirm = true`. |
| `blocked` | list of requester names | `[]` | Requesters always refused, without asking. |
| `input` | `true` / `false` | `true` | Whether the user may be asked to type this credential. |
| `sources` | list of source names | `[]` | Sources to ask, in order. |
| `save` | list of source names | `[]` | Sources that may store what the user types, always after asking (§7a). |

Decision for releasing a credential to the current requester:

1. The requester matches a name in `blocked` → **deny**.
2. The user just typed the credential in the dialog → **allow** (the
   dialog showed the requester).
3. `confirm = true` and the requester matches no name in `trusted` →
   **ask** with a yes/no dialog. Only an explicit "yes" allows. "No",
   closing the dialog, a timeout, or having no dialog available at all
   (no display and no terminal) all **deny**.
4. Otherwise → **allow**.

A denial ends the query: exit status 1, message on stderr.

The confirmation dialog shows the domain, the user, where the
credential comes from (cache / KeePassXC entry title), the requester
(§8.4) and the controlling terminal. Its default button is "No".

## 7a. Writing to sources

sesscred stores credentials in persistent stores (the desktop keyring,
later KeePassXC) only in these cases, all inside the session lock and
all after the user said yes in a sesscred dialog:

| Flow | When | Dialog |
| --- | --- | --- |
| F2 save | the user typed a credential and the policy has `save` sources | with several usable ones, "Save to" (the first pre-selected); then that source's save form |
| F3 update | a retry (§9) forgot an entry that came from a `save` source and names its item (`ref`), and the user typed a new password for the same user | "Update the password of USER for DOMAIN in SOURCE (ENTRY)?", Update / Keep, default Keep |
| F4 explicit | `sesscred save DOMAIN [USER] [--to SOURCE]`, `save_credential()` | as F2, with the policy's `save` sources, else every source that can write (a pending save is committed without a dialog) |

Never in the background, never from a source's lookup, never because
of a cache hit alone. Nothing is ever deleted from a store.

`save = ["*"]` stands for every source instance that can write, in the
order of `config check`. "Save to" accepts only the names it offers.

### 7a.1 The save form

One dialog with every field that matters for the target store,
pre-filled, from `Writer.save_fields()`: for the Secret Service the
label, the user (shown) and the collection. The password is never shown
or edited: it is the one just typed. Buttons *Save* / *Don't save*;
closing it, a timeout or no dialog means no. Empty answers keep the
suggestion; a required field left empty shows the form again (three
times at most). yad is used for forms when zenity was chosen and yad is
configured and installed, since zenity cannot pre-fill fields; kdialog
shows one dialog per field; the terminal one prompt per field.

### 7a.2 Save when it works

sesscred never learns that a password worked, only that it failed (a
retry). So the save form of a typed credential (F2) also asks *Save:
when it works* (the default) or *now*. When sesscred was run from an
interactive shell (a shell on a terminal with no script and no `-c`),
the user typed the command, and no later process will show that the
password worked: the form then suggests *now*. "When it works" records a
**pending save** in the cache entry only (target, the form's answers,
the asking process and its attempt number; no secret beyond the cached
one), written later with no further dialog once there is evidence. With
`cache = false` there is no entry to keep it in, so the form offers
only "now".

### 7a.3 Evidence

Checked at the start of every later query (no background process):

- **sudo and ssh** (through the askpass helper, which passes the
  process it answers and how many answers it already gave it): they ask
  again after a wrong password. The save is written when that process
  is still running 10 seconds after the answer without having asked
  again, or has ended without asking again on an attempt below 3 (the
  default of sudo's `passwd_tries` and ssh's
  `NumberOfPasswordPrompts`). Ending after the third attempt means it
  gave up: the pending save is discarded. The process asking again is
  a retry, which forgets the entry and with it the pending save.
- **Other callers** (`sesscred get`, the library): a cache hit from a
  different process, with no `--retry` in between, writes it. A script
  that knows the login worked can run `sesscred save DOMAIN` at once.
- `sesscred list` shows pending saves; they end with the session. With
  `-v`, every query says which pending saves wait and why.

Rejected: probing with `sudo -n true` (Debian's sudo 1.9 keeps tickets
per terminal, and every probe is logged), a watcher process left
running after the helper exits (sesscred has no background processes).

### 7a.4 Conflicts

A writer replaces only items sesscred created for (domain, user), and
the very item a wrong password came from (F3, after checking that it
still describes the credential). When another program's item already
holds a different password for the credential, nothing is written
(`Conflict`) and a warning says so; the same password counts as saved.
A failed write is a warning: the credential is still returned and
cached.

## 8. Requester identification

### 8.1 The process chain

sesscred walks the process tree upwards and keeps, for each process,
its PID, start time, executable, command line, working directory and
controlling terminal, read from `/proc/PID/{stat,cmdline,exe,cwd}`.

- Start: the parent process for the `sesscred` command and for
  `sesscred-askpass` (whose parent is `sudo` or `ssh`); the calling
  process itself for the library.
- Stop: at PID 1, at a process that cannot be read, after 32 steps, or
  on a cycle.
- `exe` cannot be read for processes owned by another user or running
  set-uid, such as `sudo`. Their path is then taken from `argv[0]` and
  is marked *unverified*.

### 8.2 What each process is called

Each process gets a **path**, used for matching and display:

- If it is an interpreter running a script, the path is the script,
  made absolute with the process's working directory. Interpreters:
  `sh bash dash zsh ksh mksh fish tcsh csh` and `python* perl ruby node
  php lua tclsh`, recognised by the basename of the executable or of
  `argv[0]` (so `#!` scripts are recognised too). The script is the
  first argument that is not an option, knowing which options take a
  value (`-o`, `-O`, `--rcfile`, `-W`, `-X`, `-I`, …). Options that
  mean "inline code" or "read stdin" (`-c`, `-e`, `-E`, `-s`, `-m`,
  `-r`, `-`) mean there is no script.
- Otherwise, the path is the executable.

The process's **arguments** are the command-line words after the script
(for scripts) or after `argv[0]` (for programs), joined by spaces.

### 8.3 Meaningful processes

When matching and displaying, these processes are looked through:

- interpreters with no script (an interactive shell, `bash -c …`);
- wrappers: `env nice ionice nohup setsid stdbuf timeout time flock
  xargs chrt taskset`, plus any listed in the `wrappers` setting;
- a process with the same path and arguments as its parent (a subshell
  such as `$(…)`); only the outer one is kept.

What remains is the **requester chain**, nearest first.

### 8.4 Requester definitions

A requester definition names a pattern over the requester chain:

```toml
[requester.mount-nas]
label = "NAS mount script"
chain = ["mount-nas.sh", "sudo"]
```

- `chain` lists processes **outermost first**, the way you would
  describe it: "mount-nas.sh runs sudo, which asks sesscred". The last
  pattern must match the nearest meaningful process, the one before it
  the next, and so on. Processes further out are ignored.
- `"..."` in the list stands for any number of processes (including
  none): `["backup.sh", "..."]` means "backup.sh, at any distance".
- Each element is a pattern string, or a table
  `{ path = "PATTERN", args = "PATTERN" }` to match the arguments too.
- Patterns use one wildcard, `*`, matching any run of characters;
  everything else, including `[`, `]` and `?`, is literal. A pattern
  containing `/` is matched against the full path; otherwise against
  its basename. `args` patterns are matched against the joined
  arguments.
- Unverified paths (§8.1) only match basename patterns: write `"sudo"`,
  not `"/usr/bin/sudo"`.
- `label` is shown in prompts; it defaults to the definition's name.

A request may match several definitions; the policy checks each list
(`trusted`, `blocked`) against all matching names.

What prompts show:

```
Requested by: NAS mount script
  sudo  (pid 4312)
  /home/alice/bin/mount-nas.sh --all  (pid 4301)
  xterm  (pid 2701)
Terminal: /dev/pts/3
```

The first line is present only when a definition matches. The chain is
cut after four processes.

`sesscred requester` prints the chain as sesscred sees it from where
it is run, and which definitions match; it is meant for writing
definitions.

## 9. Wrong passwords: retry

A password from the cache or from a source may be wrong (changed, or
mistyped earlier). Callers say so by asking again with `--retry`
(library: `retry=True`): the cached entry is forgotten, sources are
skipped, and the user is asked to type it. Typical script:

```sh
curl_user() { paste -sd: | sed 's/[\\"]/\\&/g; s/.*/user = "&"/'; }
creds=$(sesscred get --format lines example.com) || exit 1
until printf '%s\n' "$creds" | curl_user | curl -fsK - https://example.com/api
do  creds=$(sesscred get --retry --format lines example.com) || exit 1
done
```

`sesscred-askpass` does this automatically (§13.3).

## 10. Configuration

### 10.1 Goals

The configuration must be easy to read and to write by hand, and later
by a helper command. Hence: one file, few concepts, every setting
optional with a sensible default, no version numbers to keep in step,
strict checking with helpful messages, and commands that explain what
the file means for a given domain.

### 10.2 File

- Format: TOML.
- Location: `$SESSCRED_CONFIG`, else
  `$XDG_CONFIG_HOME/sesscred/config.toml` (normally
  `~/.config/sesscred/config.toml`). `-c FILE` overrides both.
- No file at the default location means all defaults: no sources, the
  dialog only, everything cached for the session. A file named by `-c`
  or `$SESSCRED_CONFIG` that does not exist is an error.
- The file must be owned by the user and not writable by group or
  others; otherwise sesscred refuses to run (exit 2). It never needs
  to contain secrets.
- An optional top-level `version = 1` is accepted for future format
  changes; it is never required.

### 10.3 Structure

```toml
# Programs to look through when identifying the requester, besides the
# built-in list (env, nice, timeout, flock, ...).
wrappers = ["chronic"]

[session]
backend = "keyring"   # the only backend in v0.1
name = "default"      # cache name; -n NAME overrides it

[prompt]
ui = ["zenity", "kdialog", "yad", "tty"]   # first usable one is used
timeout = 120                               # seconds; then "cancel"

[defaults]              # applies to every domain...
sources = ["keepassxc"]
cache = true
confirm = true
trusted = ["typer"]

[[credential]]          # ...unless the first matching block says otherwise
domain = "myhost[sudo]"
user = "alice"
keepassxc = { url = "http://myhost.example", title = "My laptop" }
trusted = ["typer", "mount-nas"]

[[credential]]
domain = ["*.example.com", "example.com"]
keepassxc = "https://example.com"
cache = "8h"

[requester.typer]
label = "Password typer"
chain = ["typer"]

[requester.mount-nas]
label = "NAS mount script"
chain = ["mount-nas.sh", "sudo"]

[source.keepassxc]
unlock = true          # ask KeePassXC to show its unlock dialog
```

Top-level keys and tables:

| Key | Type | Meaning |
| --- | --- | --- |
| `version` | integer | Optional; only `1` is valid. |
| `wrappers` | list of patterns | Extra processes to look through (§8.3). |
| `[session]` | table | `backend` (string, default `"keyring"`), `name` (string, default `"default"`, `[A-Za-z0-9._-]{1,64}`). |
| `[prompt]` | table | `ui` (list, default as above), `timeout` (seconds, default 120, 5–3600). |
| `[defaults]` | table | Any policy setting of §7. |
| `[[credential]]` | array of tables | `domain` (pattern or list of patterns, required), `user` (string), any policy setting of §7, and one lookup key per source (`keepassxc = …`). |
| `[requester.NAME]` | table | `chain` (required), `label` (§8.4). |
| `[source.NAME]` | table | Settings of that source (§12.8 for KeePassXC). |

Domain patterns use the same single wildcard as requester patterns:
`*`; `myhost[sudo]` is literal.

Durations are an integer number of seconds or a string with a unit:
`"90s"`, `"30m"`, `"8h"`, `"2d"`.

### 10.4 How a request is resolved

1. Take the first `[[credential]]` block whose `domain` matches the
   requested domain and whose `user`, if it has one, equals the
   requested user (when the request names one).
2. Each policy setting comes from that block if it sets it, else from
   `[defaults]`, else from the built-in default. Lists are replaced,
   not merged.
3. Source lookups (`keepassxc = …`) come only from the block. A source
   with no lookup in the block uses its default lookup (§12.8).

### 10.5 Checking

Unknown keys (with a "did you mean" suggestion), wrong types, bad
patterns or durations, requester names in `trusted`/`blocked` that are
not defined, sources that are not installed, and lookup keys for
sources that do not exist are all **errors**: sesscred refuses to run
with that file (exit 2) and says where the problem is. There are no
warnings that let a mistake pass silently.

Commands:

- `sesscred config check [FILE]` — validate and report all problems.
- `sesscred config explain DOMAIN [USER]` — show which block matches,
  the resulting policy with the origin of each value
  (block / defaults / built-in), and the source lookups.
- `sesscred config path` — print the file in use.
- `sesscred config example` — print a commented example file.

A later version adds commands to create and edit the file; the
configuration module keeps a single declarative schema (key, type,
default, help text) so that checking, `explain`, `example` and the
future editor share it, and edits go through `tomlkit` to keep the
user's comments and layout.

## 11. Command-line interface

```
sesscred [-c FILE] [-n NAME] [-v] COMMAND ...
```

Global options, accepted before or after the command:

| Option | Meaning |
| --- | --- |
| `-c FILE`, `--config FILE` | Configuration file. |
| `-n NAME`, `--name NAME` | Cache name (overrides `session.name`). |
| `-v`, `--verbose` | Explain on stderr what happens: matching block, cache hit or miss, sources tried and why skipped, policy decisions. Never secrets. |
| `-V`, `--version` | Print the version. |

Commands:

| Command | Meaning |
| --- | --- |
| `get DOMAIN [USER] [--retry] [--no-input] [--format F]` | Obtain a credential (§5). |
| `list [DOMAIN [USER]]` | Show cached entries: domain, user, source, stored, expires. The source says when a save waits for evidence, and marks *(updatable)* entries whose stored item a wrong password would offer to update (the entry knows the item, and its source is in the domain's `save`). |
| `forget DOMAIN [USER]` / `forget --all` | Remove entries. |
| `save DOMAIN [USER] [--to SOURCE]` | Store the cached credential in a source after its save form, or commit its pending save (§7a). Exit 0 saved, 1 not cached or cancelled, 3 the store failed. |
| `run [--] COMMAND [ARG...]` | Run COMMAND with a private cache for it and its descendants (§4). |
| `askpass PROMPT` | Same as `sesscred-askpass PROMPT` (§13). |
| `requester` | Show the requester chain and matching definitions (§8.4). |
| `config check\|explain\|path\|example` | §10.5. |
| `completion install [--alias NAME]... [--dry-run]` | Install Bash completion (§11.2). |

`get` output formats (`--format`):

- `lines` (default): user, newline, password, newline. When stdout is a
  terminal the password is printed as `********`.
- `password`: only the password and a newline (masked on a terminal).
- `json`: `{"user": "...", "password": "..."}` (masked on a terminal).

With `lines` and `password`, a user or password containing a newline is
an error (exit 3): use `json`.

`--no-input` forbids asking the user to type anything. Confirmation
dialogs required by the policy are still shown, since the configuration
demands them; with no way to show one, the request is denied.

Exit status, all commands: `0` success; `1` no credential (not found,
cancelled, denied) or nothing to forget; `2` usage or configuration
error; `3` other errors (no session keyring, backend failure).

### 11.1 Domain and user values

Domains are 1–255 bytes of UTF-8 after stripping surrounding
whitespace; users 0–255 bytes. Neither may contain control characters.
Values are never changed otherwise (no case folding).

### 11.2 Shell completion

Bash completion uses `argcomplete` (a required dependency). `sesscred
completion install` writes sesscred's argcomplete registration into
bash-completion's per-user directory (`$BASH_COMPLETION_USER_DIR`, else
`$XDG_DATA_HOME/bash-completion`, else
`~/.local/share/bash-completion`, each plus `completions`), which
bash-completion loads on demand. Each `--alias NAME` adds a file
completing an alias of a sesscred command (`alias sg='sesscred get'`)
by rewriting the command line before calling argcomplete's function.
Files already up to date are left alone; `--dry-run` only reports.

Completers suggest domains (cached ones and literal `[[credential]]`
domains; only cached ones for `forget`, `list` and `save`, which act on
cache entries), users (cached or configured for the domain typed, with
the same rule) and cache names. Unquoted completions are escaped for
bash as usual, except `[` and `]` when no file in the current directory
matches the name as a pattern: `myhost[sudo]` is shown and inserted as
typed (bash passes an unmatched pattern unchanged unless `failglob` or
`nullglob` is set). They read the configuration and the *names* of cache entries
(key descriptions) only: never a password, a source or a dialog. Any
problem yields no suggestions and no output.

## 12. Implementation

### 12.1 Platform and dependencies

- Linux, Python ≥ 3.11 (`tomllib` in the standard library; also
  required by `linux-keyctl`).
- Required: `linux-keyctl ≥ 1.1` (kernel keyring backend); 1.2 adds
  `get_keyring_id`, used when present (§12.4).
- Extra `keepassxc`: `PyNaCl ≥ 1.5`. sesscred includes its own client
  for the KeePassXC browser protocol (§12.8) instead of
  `keepassxc-proxy-client`: that package's last release (0.1.7, 2023)
  ends a message whenever a read returns less than 4096 bytes, does
  not check reply nonces, has no timeouts and cannot wait for the
  database-unlocked signal.
- Extra `secretservice`: `secretstorage ≥ 3.3` (with `jeepney` and
  `cryptography`), for the Secret Service source (§12.8a). Not
  python-keyring, which hides attributes, collections and prompts; not
  libsecret through GObject introspection, which does not install into
  a virtual environment.
- Extra `keyring`: `keyring ≥ 25`, for the python-keyring backend
  (§12.11); only keyring imports that module.
- Required: `argcomplete ≥ 3.0` (Bash completion, §11.2).
- Extra `docs`: `sphinx ≥ 8, < 10` (§15.1).
- Extra `edit` (later): `tomlkit`.
- Dialogs use whichever of `zenity`, `kdialog`, `yad` is installed;
  the terminal dialog needs nothing.
- License GPL-3.0-or-later. Author "Juan D. Martin".

### 12.2 Package layout

```
src/sesscred/
  __init__.py      public library API, __version__
  errors.py        exception hierarchy
  values.py        domain/user checks, patterns, durations, display escaping
  config.py        schema, loading, checking, resolution, explain, example
  process.py       /proc reading and the requester chain
  requester.py     requester definitions, matching, description
  policy.py        release decision
  runtime.py       private runtime directory, locks, askpass state
  cache/__init__.py  backend interface, Entry, open_cache()
  cache/keyring.py   kernel keyring backend
  cache/memory.py    in-process backend for tests
  sources/__init__.py  Source, Reader, Writer, Found, plug-in registry
  sources/keepassxc.py  KeePassXC source
  sources/kpxc.py       KeePassXC browser-protocol client
  sources/secretservice.py  Secret Service (desktop keyring) source
  pykeyring.py          python-keyring backend (§12.11)
  gitcred.py            git credential helper (§13a)
  prompt/__init__.py  Prompter interface, request, selection
  prompt/tty.py      terminal dialog
  prompt/gui.py      zenity, kdialog and yad dialogs
  engine.py        the query flow of §5
  askpass.py       sesscred-askpass
  cli.py           command line
  completion.py    Bash completion: completers and installer (§11.2)
  hardening.py     process hardening for the command and helper (§12.10)
  schema.py        declarative settings schema (config and plug-ins)
docs/              Sphinx manual (§15.1)
tools/docs.py      strict documentation build and loopback preview
```

### 12.3 Library API

```python
from sesscred import (get_credentials, list_credentials, forget_credentials,
                      save_credential)

cred = get_credentials("example.com")              # Credential | None
cred = get_credentials("myhost[sudo]", "alice", retry=True)
cred.user, cred.password

get_credentials(domain, user=None, *, retry=False, interactive=True,
                config=None, name=None) -> Credential | None
list_credentials(*, config=None, name=None) -> list[EntryInfo]
forget_credentials(domain=None, user=None, *, all=False,
                   config=None, name=None) -> int
save_credential(domain, user=None, *, to=None, config=None,
                name=None) -> str | None
```

- `Credential` is a named tuple `(user, password)` of `str`.
  `EntryInfo` is `(domain, user, source, entry, stored, expires,
  pending, linked)`: `pending` names the source a pending save waits
  for, `linked` says the entry knows its stored item (never the handle
  itself).
- `save_credential()` is F4 (§7a): it returns the source written to,
  or `None`.
- `domain` and `user` may be `str` or UTF-8 `bytes`.
- `interactive=False` is `--no-input`. `config` is a path; `name` a
  cache name.
- `None` means no credential (not found, cancelled or denied).
  Configuration problems raise `ConfigError`; an unusable cache raises
  `SessionError`; both derive from `SesscredError`.
- `forget_credentials()` with neither a domain nor `all=True` raises
  `ValueError`. It returns the number of entries removed.
- The library never prints, never exits, and does not change process
  settings (core dumps etc.); the command does (§14).

### 12.4 Kernel keyring backend (`keyring`)

- **Session check.** With `linux-keyctl` ≥ 1.2, the serials of the
  session keyring and of the user-session keyring are compared
  (`get_keyring_id`); equal means the process has no session keyring of
  its own (§4): raise `SessionError`. A session keyring description
  starting with `_uid_ses.` means the same (the only test with 1.1; with
  1.2 it catches user namespaces, where the user-session keyring is the
  namespace's own while the inherited one is still the session keyring).
- **Cache keyring.** One keyring per cache name, described
  `sesscred:NAME`, linked directly into the session keyring. It is
  found by listing the session keyring's own links (not a recursive
  search, which could find one linked under the user keyring, whose
  lifetime is not the session's). Created with `new_keyring()` under
  the creation lock (§12.5) and given permissions possessor-all,
  user-view.
- **Entries.** One `user` key per entry, in the cache keyring.
  Description: `U@D`, where U and D are the user and domain
  percent-encoded (`urllib.parse.quote(..., safe="")`), so `@` in
  either is unambiguous. Payload: UTF-8 JSON
  `{"v":1,"domain","user","password","source","entry","stored","expires"}`.
  Stored with `add_key()`, which replaces an existing key with the same
  description atomically; permissions possessor-all, user-view;
  `set_timeout()` when `cache` is a duration. If either of the last two
  steps fails (or the process is terminated), the key is invalidated,
  never left without its permissions or expiry; a payload whose
  `expires` has passed is ignored on read.
- **Lookup** by (domain, user): `search()` within the cache keyring.
  By domain only: list the cache keyring, parse descriptions, read the
  matching payloads and take the latest `stored`.
- **Remove**: `invalidate()` (immediate, unlike `revoke()`).
  **Clear**: `clear()` on the cache keyring.
- **Quota.** `EDQUOT` (default 200 keys / 20000 bytes per user,
  shared with other keyring users) is reported as "kernel key quota
  exceeded" with the `/proc/sys/kernel/keys/` settings to raise.
- `sesscred run`: `join_session_keyring(None)` (new anonymous session
  keyring), then `execvp`.


### 12.5 Runtime directory and locks

- Directory: `$XDG_RUNTIME_DIR/sesscred`, else `/tmp/sesscred-UID`.
  Created with mode 0700; if it exists it must be a real directory (not
  a symlink), owned by the user, with no group/other access, or
  sesscred refuses to use it.
- Creation lock `create.lock`: `flock` held only while finding or
  creating a cache keyring.
- Cache lock `cache-keyring-SESSION-NAME.lock` (SESSION: the session
  keyring's serial; with linux-keyctl 1.1, `cache-keyring-SERIAL.lock`
  with the cache keyring's serial, which creates it): held for steps
  5–7 of §5. If the cache storage cannot be created, the lock is named
  after the backend and cache name instead, so queries that do not
  store still run. Waiting gives up, with "timed out waiting for the
  lock held by another sesscred dialog", after the longest time a
  holder may take: 3 × the `timeout` of every source the configuration
  names (KeePassXC's unlock, approval and access dialogs), plus two
  prompt timeouts, plus 30 seconds.
- Directory, lock and state-file errors are `SessionError` (exit 3).
- Lock files contain nothing; stale ones are harmless.

### 12.6 Process inspection

`process.py` reads `/proc` only (no `psutil`). The executable is
`readlink(/proc/PID/exe)` with the ` (deleted)` suffix removed; the
start time is field 22 of `stat`, parsed after the last `)` because
the command name may contain spaces and parentheses; the terminal is
`tty_nr` from `stat`, mapped to `/dev/pts/N` or `/dev/ttyN`.

### 12.7 Sources and plug-ins

```python
class Source(abc.ABC):                  # what every source has
    type: ClassVar[str]                 # registered type name
    name: str                           # instance name
    SETTINGS: ClassVar[Schema]          # keys of [source.NAME]
    @classmethod
    def check_lookup(cls, value): ...   # value of `NAME = ...` in blocks
    def __init__(self, settings, context): ...
    def close(self): ...

class Reader(Source):                   # can look credentials up
    def find(self, domain, user, lookup) -> Found | None: ...

class Writer(Source):                   # can store them (§7a)
    def save_fields(self, domain, user, lookup) -> list[Field]: ...
    def save(self, domain, user, password, lookup, values) -> Saved: ...
    def update(self, ref, domain, user, password, lookup) -> Saved: ...

@dataclass
class Found:
    user: str
    password: str
    entry: str | None      # label shown in prompts and `list`
    ref: str | None        # opaque handle of the item, for update()
```

- A source *type* is a class discovered through the entry-point group
  `sesscred.sources`; KeePassXC is registered there like any plug-in.
  A type implements `Reader`, `Writer` or both; a class without either
  is refused. A class written for 0.1 (`Source` with `find`) is
  accepted as a reader, with a note in `config check`.
- The configuration uses source *instances*. Every installed type is
  an instance of the same name; `[source.NAME]` with `type = "T"` adds
  another instance of type `T` with its own settings. `sources`, the
  per-block lookups and (from 0.3) `save` name instances. An instance
  may not take a reserved name or the name of another installed type.
  Each instance gets its own state directory: the state directory
  itself for the instance named like its type (as in 0.1), else
  `state/source/NAME/`.
- A source is created only when a request needs it. `find()` returns
  `None` for "nothing here" and raises `SourceUnavailable(reason)`
  when it cannot be used now (not running, locked and not unlocked);
  either way the next source is tried.
- `Writer` methods are only called after the user said yes in a
  sesscred dialog (§7a); a writer never overwrites an item it did not
  create (`Conflict`), except the item `update()` is asked to fix.
  `save_fields()` describes the save form; its answers reach `save()`
  as `values`.
- The schemas let `config check` validate plug-in settings too;
  `config check` also lists each instance with its type and
  capabilities (`read`, `write`).

### 12.8 KeePassXC source

Settings (`[source.keepassxc]`): `socket` (path; default: the first
socket owned by the user among
`$XDG_RUNTIME_DIR/app/org.keepassxc.KeePassXC/…BrowserServer`,
`$XDG_RUNTIME_DIR/org.keepassxc.KeePassXC.BrowserServer`,
`/tmp/org.keepassxc.KeePassXC.BrowserServer`: anyone can create the
`/tmp` name while KeePassXC is not running), `unlock` (default
`true`), `timeout` (seconds to wait for KeePassXC, default: the prompt
timeout).

Lookup in a block: `keepassxc = "URL"` or
`keepassxc = { url = "URL", title = "TITLE", login = "LOGIN" }`.

- `url`: what KeePassXC searches for. Without a scheme, `https://` is
  tried, then `http://`.
- `title`: keep only entries with exactly this title.
- `login`: the user name as stored in KeePassXC, when it differs from
  the one callers ask for. Without it, entries are filtered by the
  requested user, if any; an entry with an empty login (a password-only
  secret such as a key passphrase) serves any requested user when no
  entry has that login.
- Without a lookup, a domain that looks like a host name
  (`[A-Za-z0-9.-]+` with an optional `:port`) is searched as
  `https://DOMAIN` then `http://DOMAIN`; other domains are not
  searched.
- Several matching entries: the first one KeePassXC returns.

Protocol client (`kpxc.py`), following KeePassXC's
`keepassxc-protocol.md`:

- Unix socket, JSON messages. After connecting, the peer's user ID
  (`SO_PEERCRED`) must be the user's own, whatever the `socket`
  setting says. Replies are read into a buffer and split
  with `json.JSONDecoder.raw_decode`, so message boundaries do not
  depend on read sizes. Unsolicited messages (`database-locked`,
  `database-unlocked`) are recognised and set aside.
- `change-public-keys` with a fresh key pair and client ID per
  connection. Every encrypted reply's nonce must be the request nonce
  incremented, or the reply is rejected.
- Association: kept in `$XDG_STATE_HOME/sesscred/keepassxc.json`
  (mode 0600, directory 0700), one `{id, key}` per database hash.
  Each connection runs `test-associate` first (required by KeePassXC
  before `get-logins`). Error 8 (association failed) → `associate`,
  which KeePassXC asks the user to approve, done once and under a lock;
  error 1 (database locked) never causes re-association.
- Locked database with `unlock = true`: requests carry
  `triggerUnlock`, and sesscred waits for `database-unlocked` up to
  `timeout`, then retries once.
- Error 15 (no logins) → `None`. When the user refuses KeePassXC's
  own access dialog, KeePassXC (2.7) answers with an empty entry list,
  which also gives `None`; error 6 (cancelled or denied) is treated the
  same way should a version send it.
- Socket timeouts on every read: `timeout`.
- Writing (§7a), checked against KeePassXC's `BrowserAction` and
  `BrowserService`: `get-logins` entries carry a `uuid`, kept as
  `Found.ref`. The save form offers the URL (the lookup's, else
  `https://DOMAIN` for host names, else empty and required), the user
  (shown), the group (paths from `get-database-groups`; the `group`
  setting, else "KeePassXC-Browser Passwords") and the title KeePassXC
  will derive from the URL's host and port (shown: `set-login` has no
  title, notes or custom fields). `save` refuses (`Conflict`) when an
  entry with the same URL and login has another password, picks or
  creates the group (`create-new-group`, which KeePassXC confirms),
  sends `set-login` without `uuid`, and then looks the entry up again,
  since KeePassXC answers "success" to every add. `update(ref)` checks
  that `get-logins` for the URL still returns the entry `ref` with that
  login, then sends `set-login` with `uuid`; KeePassXC asks unless
  *Always allow updating entries* is set, refuses entries with an
  empty login, and reports the outcome in the reply's `error` field
  (`"success"` or `"error"`). Nothing is saved to disk by the protocol:
  KeePassXC does when it autosaves or the user saves.

### 12.8a Secret Service source

`secretservice` reads items over the session bus from whatever owns
`org.freedesktop.secrets` (gnome-keyring, KeePassXC's Secret Service,
KWallet 6).

- Transport: jeepney through secretstorage. Every D-Bus call made by
  the source has a time limit; secrets are read in secretstorage's
  encrypted (DH) session.
- Queries: a lookup is an exact attribute match (`"SERVICE"` is short
  for `{service = SERVICE}`). Without one, the `search` conventions in
  order, stopping at the first that yields an item: `sesscred`
  (`xdg:schema = io.readthedocs.sesscred.Credential`, `domain`,
  `user`), `keyring` (`service`, `username`) and `network` (`server`,
  plus `port` or `protocol = ssh`; only for `host`, `host:port` and
  `host[ssh]`). Queries never include the user, so items without a
  login are found too.
- Choice: unlocked items, then most recently modified; with a
  requested user, the first item whose login (the lookup's
  `user_attr`, else `username`, `user`, `UserName`, `account`) is that
  user, else the first item without a login, else none. `Found.ref` is
  the item's object path.
- Locked items are considered only when no unlocked item fits: with
  `unlock = true` the service's `Unlock` prompt runs, waited for up to
  `timeout`. A dismissed prompt, or `unlock = false`, makes the source
  unavailable (after trying the remaining conventions). On timeout
  sesscred stops waiting but does **not** call the prompt's `Dismiss`:
  gnome-keyring 48 aborts when a pending unlock prompt is dismissed,
  which would take the user's keyring down. The dialog stays until the
  user answers.
- Writing (§7a): `save` stores items with schema
  `io.readthedocs.sesscred.Credential`, attributes `domain`, `user`,
  and python-keyring's `service`/`username` (so other programs find
  them), plus `application = sesscred`, in the collection chosen in the
  form (default: the `collection` setting, `"default"` meaning the
  service's default collection). It replaces the secret and label of
  sesscred's own item for (domain, user) in that collection; an item of
  another program with `service`/`username` and a different password is
  a `Conflict`. `update(ref)` re-reads the item, checks it still
  matches one of the queries for the request (lookup or conventions)
  and its login, and replaces its secret. A locked collection is
  unlocked as for reading. Items are created through sesscred's own
  timed `CreateItem` call, not secretstorage's, whose prompt handling
  has no time limit.
- No access control: once a collection is unlocked, every program of
  the user can read it over D-Bus. sesscred's confirmation covers only
  what passes through sesscred (§2).
- Tests: a fake bus for the logic; a real `gnome-keyring-daemon` on a
  private `dbus-daemon` with no service directories (nothing else can
  be activated) for the D-Bus layer. The fixture refuses to run on the
  outer session bus.

### 12.9 Prompts

```python
class Prompter(abc.ABC):
    def ask_credentials(self, req) -> tuple[str, str] | None
    def confirm(self, req) -> bool              # default answer: no
    def ask_text(self, req, secret) -> str | None   # askpass, other prompts
    def notify(self, req)                       # askpass, no answer
    def ask_form(self, req, fields) -> dict | None  # save forms (§7a.1)
```

`req` carries a title, the message, the domain, a fixed user if known,
the requester description and the terminal.

- Selection: the first entry of `prompt.ui` that is usable. GUI tools
  need `$DISPLAY` or `$WAYLAND_DISPLAY` and the program on `PATH`; `tty`
  needs `/dev/tty` to open. None usable: no prompt (fail closed).
- All user-supplied text shown in a dialog (domain, user, requester,
  prompt text) has control, format, surrogate and line/paragraph
  separator characters (Unicode Cc, Cf, Cs, Zl, Zp) replaced by `?` and
  is escaped for the tool: Pango markup and backslashes for `zenity` and
  `yad`, HTML inside `<qt>…</qt>` for `kdialog`. A multi-line message
  (an ssh host-key question, say) keeps its line breaks: up to 20 lines
  of up to 300 characters each, then `…`.
- The dialog tools run without `ZENITY_*`, `DIALOG_*` and `YAD_OPTIONS`
  in their environment, since those can change exit codes, timeouts and
  buttons (an unanswered question could otherwise read as "Yes").
- `zenity`: `--forms` with `--add-entry`/`--add-password` and an
  unprintable separator; `--password`; `--question --default-cancel`;
  `--timeout`. `kdialog`: `--inputbox`, `--password`,
  `--warningyesno`. `yad`: `--form` with `:H` hidden field,
  `--question`-style buttons. Timeouts are also enforced by killing the
  child. Button labels come from the request (Allow/Deny, Save/Don't
  save, Update/Keep).
- Forms (`ask_form`): yad `--form` with pre-filled fields (values as
  extra arguments) and editable combos (`CBE`, items separated by an
  unprintable character); zenity `--forms`, which cannot pre-fill, with
  the suggestion in each label and a combo box for choices; kdialog one
  `--inputbox`/`--combobox` per field; tty one line per field. A
  default or choice starting with `-` is never passed to a tool (it
  could be read as an option); the suggestion still applies to an
  empty answer.
- Focus: window managers with focus-stealing prevention (Mutter,
  Muffin) may open a dialog started from a terminal or by sudo/ssh
  without keyboard focus. On X11 with `xdotool` installed, the dialog's
  window is found by its PID (`xdotool search --sync --onlyvisible
  --pid`) and activated (`windowactivate`); the search is ended when the
  dialog closes. Nothing is done on Wayland or without `xdotool`.
- `tty`: opens `/dev/tty` (never stdin/stdout, which carry data),
  writes the message, reads the password with echo off, discards
  pending input before yes/no questions (`tcflush`) so earlier
  keystrokes cannot answer them, and gives up after the timeout.
- Ctrl-C, end of input, closing the window, or a timeout cancel.

### 12.10 Hardening (command and askpass only)

At start: `RLIMIT_CORE` set to 0 and `prctl(PR_SET_DUMPABLE, 0)`, so no
core dumps and no same-user debugger attach; `umask 077`; SIGTERM and
SIGHUP raise an exception, so a dialog child is killed rather than left
on screen (a signal inherited as ignored, as under `nohup`, stays
ignored). `sesscred run` restores the umask, the core limit and the
inherited SIGTERM/SIGHUP dispositions, resets SIGPIPE and SIGXFSZ
(ignored by Python) to their defaults, and undoes Python's C-locale
coercion (`LC_CTYPE`) before running the user's command, so it behaves
as if started directly.

### 12.11 python-keyring backend

`sesscred.pykeyring:SesscredKeyring`, registered under the
`keyring.backends` entry point, lets programs that use python-keyring
(twine, poetry, pip, scripts) ask sesscred: `get_password(service,
user)` and `get_credential(service, user | None)` are
`Engine.get(service, user)`, with the calling program as requester;
`set_password` is `Engine.put` (cache it, offer to save it, as if typed);
`delete_password` forgets the cache entry only, and raises
`PasswordDeleteError` when there was none. Its priority is −1: keyring
picks the highest-priority backend, or, with several above 0, a
`ChainerBackend` that asks each of them in turn (checked in keyring
25.7.0), so a backend at 0 or above could be chosen or chained on its
own and show sesscred dialogs for lookups the desktop keyring misses
(0 ties with keyring's `fail` backend). Selected only by
`default-keyring = sesscred.pykeyring.SesscredKeyring` in
`keyringrc.cfg` or `PYTHON_KEYRING_BACKEND`.

## 13. Askpass helper

`sesscred-askpass PROMPT` (also `sesscred askpass PROMPT`) is meant
for `SUDO_ASKPASS` and `SSH_ASKPASS`:

```sh
export SUDO_ASKPASS=$(command -v sesscred-askpass)   # then: sudo -A ...
export SSH_ASKPASS=$(command -v sesscred-askpass) SSH_ASKPASS_REQUIRE=prefer
# prefer: only with DISPLAY or WAYLAND_DISPLAY set; force: always
```

It prints the answer on stdout and exits 0, or prints nothing and
exits 1 when there is no answer. A refused yes/no question prints `no`
and exits 1: ssh treats an empty answer as "yes", so the helper never
relies on its output alone. When stdout is a terminal (the helper run
by hand; sudo and ssh always read a pipe) secrets are printed as
`********`, and the run is never taken as a retry.

### 13.1 Recognised prompts

| Situation | Domain | User |
| --- | --- | --- |
| Parent is `sudo`, or the parent cannot be read and the prompt starts with `[sudo]` | `HOST[sudo]` (short host name) | the last word of the prompt before `:` if it is an existing account, else the invoking user |
| `USER@HOST's password:` or `(USER@HOST) Password:` | `HOST[ssh]` (after the last `@`) | USER |
| `Enter passphrase for key 'PATH':`, `Enter passphrase for PATH:` or ssh-add's `Bad passphrase, try again for PATH:` (a retry) | `PATH[ssh]` (relative paths made absolute with the parent's working directory) | the invoking user |
| `SSH_ASKPASS_PROMPT=confirm` (host keys, agent confirmation) | — | yes/no dialog; prints `yes` or `no` |
| `SSH_ASKPASS_PROMPT=none` (touch your security key) | — | information dialog until ssh closes it |
| anything else | — | text dialog with the prompt; the answer is not cached |

The sudo case does not depend on the prompt's language. A further
question from the same sudo process (a one-time code asked by PAM
after the password) is a text dialog, not the sudo password: it does
not start with `[sudo]` and differs from the password prompt already
answered. The domains follow fixed conventions, so a configuration can
rely on them. Prompts asking for a user name (`Username for ...`, as
git asks through SSH_ASKPASS) are shown while typed.

### 13.2 Requester

The chain starts at the askpass helper's parent (`sudo`, `ssh`), so
`chain = ["mount-nas.sh", "sudo"]` describes "mount-nas.sh ran sudo".

### 13.3 Retry detection

`sudo` and `ssh` run the helper again when the password was wrong. The
helper records, in `askpass-PID-STARTTIME.json` in the runtime
directory, the (domain, user, prompt) it gave a password for to that
parent process, once the password is printed: a refused or cancelled
query is not recorded, since ssh then asks again without the password
being wrong. A second request for a recorded pair from the same parent
is a retry (§9). Files of processes that no longer exist are removed
on each run.

## 13a. git credential helper

`git-credential-sesscred` (`git config credential.helper sesscred`)
speaks git's credential protocol: an action argument and `key=value`
lines on stdin, up to an empty line; `[]` keys (`capability[]`) are
ignored. The domain is `host` as git gives it (with `:port`), the user
`username`; requests without a host (`protocol=cert`) are ignored. The
requester is git (the helper's parent).

- `get`: `Engine.get`; prints `username=` and `password=`, or nothing
  (git then asks in its own way). A credential with a newline or NUL is
  never printed.
- `store` (the server accepted the credential): `Engine.put(...,
  works=True, known=True)`. A cached credential with a pending save is
  written now (the evidence §7a.3 waits for). git sends `store` to every
  helper, also for credentials another helper gave (GitHub CLI's
  token): unless sesscred has that very credential cached, nothing is
  cached or asked. The manual recommends enabling the helper per host
  (`credential.https://HOST.helper`), since with several helpers a
  global sesscred may be asked first.
- `erase` (the server refused it): records (domain, user, time) in
  `git-erased.json` in the runtime directory (mode 0600, no secrets);
  the next `get` for that domain and user, within 10 minutes, is a
  retry (§9): the cache entry is forgotten, the user asked, and the
  item it came from offered for update (§7a, F3). A record without a
  user matches any user.
- Unknown actions are ignored, as git requires of helpers; errors are
  logged and answer nothing.

## 14. Security requirements

- Runtime and state directories 0700, files 0600, checked (not just
  created so) as in §12.5.
- The configuration file is refused if group/other-writable or not
  owned by the user.
- Passwords are never written to a terminal, never listed, never logged,
  never put in a command line or environment variable, and never put in
  exception messages.
- A credential is cached only when its policy allows.
- Confirmation fails closed (§7); a refusal ends the query.
- Text from requests and processes is sanitised before display (§12.9).
- No core dumps from the command or the helper (§12.10).

## 15. Testing

- Unit tests (pytest): values, configuration checking and resolution,
  chain building from a fake `/proc`, requester matching, policy,
  engine with the memory backend and fake sources/prompts, askpass
  prompt parsing and retry state, the KeePassXC client against a fake
  server using PyNaCl.
- Kernel tests: the test process joins a fresh anonymous session
  keyring first, so tests never touch the user's real cache.
- End-to-end: the command under `sesscred run`, the terminal dialog
  driven through a pseudo-terminal (`pexpect`).
- Secret Service: a real `gnome-keyring-daemon` on a private
  `dbus-daemon` with no service activation (§12.8a).
- git: real `git credential fill/approve/reject`, and real `git clone`
  over HTTP from a server in the test process (`git http-backend` with
  Basic authentication): the cached password, a wrong one followed by a
  retry, and a pending save written by git's `store` into the private
  gnome-keyring.
- Manual checklist (kept in `PROGRESS.md`): GUI dialogs, real
  KeePassXC association, unlock and lookup, `sudo -A` with a wrong
  password first, `ssh` password and passphrase prompts, password typers.
- Style: `black` (line length 79) and `pycodestyle`, as in
  `linux-keyctl`.

### 15.1 Documentation

The manual is built with Sphinx (classic theme, autodoc, Napoleon for
Google-style docstrings, viewcode), following the setup of kp-sync's
`docs/reusing-documentation.rst`:

- `python tools/docs.py build` makes a fresh, nitpicky build that fails
  on any warning; `python tools/docs.py serve --port 8000` also serves
  it on `127.0.0.1` only, until Ctrl-C. `--output PATH` selects the
  build directory.
- Pages: getting started, configuration, integration contracts, public
  API (with the stable / provisional / internal policy), internal
  reference, remaining modules (discovered automatically), command
  reference, contributing.
- Generated, never duplicated: API reference from docstrings, command
  reference from the argparse parser (`build_parser()` has no side
  effects), configuration tables from the settings schema.
- Building it never loads a configuration, touches a keyring or a
  private directory, reads `/proc`, shows a dialog, contacts KeePassXC,
  runs a program or opens a connection; `tests/test_documentation.py`
  enforces this by guarding those primitives during a real build.
- Sphinx is optional (`docs` extra). Generated HTML is ignored by git
  and left out of source distributions, which include the sources,
  extensions, stylesheet and tool, and can build the manual.

## 16. Later versions

- Backend tied to the logind graphical session, for desktops whose
  terminals run outside the login session (§4).
- `sesscred config add/edit` commands (with `tomlkit`).
- More sources as plug-ins: `pass`, Bitwarden CLI.
