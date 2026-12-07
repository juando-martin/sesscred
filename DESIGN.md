# sesscred — Design

Nov 28, 2026 · status: approved for implementation (v0.1)

sesscred is a session-scoped credential store for Linux. The name is
used for the command, the Python package and the PyPI distribution.

## 1. Purpose and scope

sesscred hands a username and password for a named *domain* to scripts
and programs, asking the user at most once per session. On the first
request the credential comes from a password store (a password manager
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
  log or command line by sesscred, and a credential whose permission is
  "ask" (§7) is never released without an explicit "yes" (or typing it).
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
| Store | Something that can produce a credential without asking the user: KeePassXC, or a plug-in. |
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
 stores, in order ──found──► CONFIRM ──refused──► DENY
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
OFFER WRITE: only with `save` stores (§7a): after a retry, "update
          the item it came from?"; otherwise the save form.
```

1. Validate the domain and user (§11.1). Load the configuration and
   resolve the policy for (domain, user) (§10.4). If the caller gave no
   user and the matching `[[credential]]` block names one, that user is
   used from here on.
2. Identify the requester (§8) and decide (§7). On deny, stop without
   asking, unless the user is unknown and knowing it could lift the deny.
3. With `--retry` (§9), forget the cached entry and go straight to
   step 7: the previous credential was wrong, so the stores, which
   would return the same one, are skipped.
4. Look the credential up in the cache. On a hit (looked up again under
   the session lock if a dialog is needed, so there is one at a time and
   a session allow just given counts), apply the
   permission for its user (§7). Approved or not needed: return it. Refused:
   deny.
5. On a miss, take the session lock (§12.5) and look in the cache
   again, in case another process just stored it while we waited.
6. Ask each store of the policy's `stores`, in order. The first one
   that returns a credential wins. Apply the permission for its user;
   a refusal ends the query (it does **not** fall through to the next
   store or to the prompt). Store it in the cache if `cache` allows,
   and return it.
7. If typing is allowed (`input = true` in the policy and the caller
   did not ask for `--no-input`), show the password dialog, which names
   the requester. Typing is a store like any other: the permission for
   the user typed applies before anything is released or stored; the
   dialog itself is the confirmation of an "ask". If the policy has `save` stores, offer
   to store it there (§7a). Store it in the cache if `cache` allows and
   return it.
8. Otherwise, or if the user cancels, return nothing.

Every query first settles the pending saves whose evidence has arrived
(§7a.3), when the configuration has `save` stores.

A store's or dialog's failure is reported on stderr (without secrets)
and treated as "nothing found" for that step; failure to *store* in the
cache is a warning and the credential is still returned.

## 6. Session cache requirements

- One entry per (domain, user); storing again replaces the entry.
- Each entry keeps: domain, user, password, the store it came from
  (`keepassxc`, `prompt`, …), the store's entry label if any, the time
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
| `otherwise` | `"ask"`, `"allow"`, `"deny"` | `"ask"` | Permission when no requester definition decides. |
| `trusted` | list of requester names | `[]` | Requesters released to without confirmation. |
| `blocked` | list of requester names | `[]` | Requesters always refused, without asking. |
| `input` | `true` / `false` | `true` | Whether the user may be asked to type this credential. |
| `stores` | list of store names | `[]` | Stores to ask, in order. |
| `save` | list of store names | `[]` | Stores that may save what the user types, always after asking (§7a). |
| `allow_session` | `true` / `false` | `true` | Offer "Allow for this session" in confirmations (§7.1). |

There are three permissions: **deny**, **ask** and **allow**. A requester
definition (§8.4) has a *verdict* on a (domain, user): the strictest of
its `deny`, `ask` and `allow` lists that mentions it, or none. An item
naming a user does not match while the user is unknown. Decision for
releasing a credential, from any store, the cache or typing:

1. A matching requester is in `blocked`, or is `final` with verdict deny
   → **deny**.
2. A matching requester is in `trusted` → **allow**. So `trusted` beats
   every deny that is not `final`, whatever its priority.
3. Some matching requesters have a verdict → that of the highest
   `priority` (0–100, default 50); on a tie, the strictest.
4. Otherwise → `otherwise`.

The order of definitions never matters, and a definition without lists
(a label) changes nothing. **Ask** shows a yes/no dialog: only an
explicit "yes" allows; "no", closing it, a timeout, or having no dialog
available (no display and no terminal) deny. The typing dialog is the
confirmation when the user types the credential.

A deny that names a user may appear only when the user becomes known (a
cache entry, a store's answer, what was typed), so every release decides
again, and before forgetting an entry on a retry. Conversely a deny with
the user unknown is provisional when deciding for one of the users that
matching definitions name gives another permission: the query goes on,
and the decision with the user is final.

For sudo, a decision covers more than one command: having got the
password, sudo does not ask again in that terminal for a while
(`timestamp_timeout`, 15 minutes by default), so sesscred is not asked
either, whatever its definitions say about later commands.

`confirm = true` / `false` is the old name of `otherwise = "ask"` /
`"allow"`; both in one table is an error. `put` and `save` refuse on
deny only.

A denial ends the query: exit status 1, message on stderr.

The confirmation dialog is short (§7.2). Its default button is "No".

### 7.1 Allow for this session

The confirmation has a third answer, **Allow for this session**, when
`allow_session` is true, the credential is (or will be) cached, and the
requester can be identified. It releases the credential and adds the
requester's fingerprint (§8.5) to the cache entry's `allowed` list (at
most 16, hex SHA-256 digests, no command lines). A later request for
the same (domain, user) from a requester with that fingerprint is
released without asking. The allowance ends with the entry: logout
(the session keyring), `sesscred forget`, a retry (§9: the entry is
forgotten) or the entry's `cache` lifetime. It never overrides
a deny, only an ask, and never applies to writes (§7a). Deny stays
the default: closing the dialog, a timeout, or an unknown answer deny.
`sesscred list` shows how many requesters an entry is allowed for.

With an ask, the typing dialog offers the same choice (`offer_session`):
a combo box in zenity and yad, a question after the password in the
terminal; once is the default and the meaning of anything unclear.
kdialog has no forms and always means once.

### 7.2 What dialogs show

Confirmations and typing dialogs show at most three lines:

```
NAS mount script wants the password of alice for myhost[sudo]
to run: mount /mnt/nas
started by: the script ~/bin/nightly.sh
```

- **Who**: the label (or name) of the matching definition with the
  highest priority; on a tie the one that decided, then by name; with
  none, the description (§8.6).
- **What for**, from the definition's `show`: `"command of NAME"` (what
  the process NAME of its chain does; NAME must be in it literally),
  `"label"` (nothing), or, if not set, what the nearest process does: an
  agent's command, else its command line. Or the definition's `text`,
  instead of `show`, with `{command}` replaced by that; nothing else in
  it is special.
- **Started by**: the next process in the scope that the match does not
  cover (an outermost `"..."` covers none). `show` never hides it: any
  script could run another one under its label.

Nor does `show` hide the user, the domain, "(name not verified)", or that
text was cut (at 100 characters, saying how much; paths keep their end,
with the name; the user a command runs as is never cut). Graphical
dialogs get lines of at most 90 characters: forms do not wrap, and would
hide the domain off the screen.

A name is verified if it is the executable's, or that of a script run by
a real interpreter. `argv[0]` is not: programs choose it. The mark is
shown when a process the match names (not one under `"..."`) has no
verified name; agents, set-uid, are not marked. This concerns what is
shown; matching (§8.4) is unchanged.

The command of an agent (`sudo`, `doas`, `pkexec`, `su`, `ssh`: a program
that cannot be read, or a verified one under `/usr`, `/bin` or `/sbin`,
never a script) is read from its arguments with a table of its options.
An unknown or ambiguous option, an odd `VAR=value`, or an option that
changes where or what it runs (`sudo -h`, `-D`, `ssh -J`, `-o` ...), shows
all the arguments instead: where the command starts is never guessed.
sudo replaces the commas of `--preserve-env=LIST` by separators in its own
arguments, so that the words that follow could be of the list: any text
may be in it, `-A`, `--` and `--preserve-env` too, but not `=`, with which
sudo stops. So it is clear only when the next word contains `=`.

**More…** asks the same question with the rest: where the credential
comes from, the processes (§8.4) with nearly whole arguments (800
characters of the nearest, 200 of the others), all matching definitions, the ruling
and what it overrode. Both dialogs share one deadline; with under 5 s
left the answer is Deny, with a warning. A dialog without room for the button (kdialog,
a plug-in without `has_more`), `[prompt] details = true`, or a timeout
under 15 s, shows it all
at once. Typing dialogs have no More…, but `details` applies; without
it they still show their notes (a store's password refused earlier,
§9; a store not asked, §12.7). A retry's typing dialog says "The last password was refused." in
any case. An ssh key's dialogs (domain `/path/to/key[ssh]`) ask for "the
passphrase of the ssh key PATH", in a Passphrase field.

## 7a. Writing to stores

sesscred stores credentials in persistent stores (the desktop keyring,
later KeePassXC) only in these cases, all inside the session lock and
all after the user said yes in a sesscred dialog:

| Flow | When | Dialog |
| --- | --- | --- |
| F2 save | the user typed a credential and the policy has `save` stores | with several usable ones, "Save to" (the first pre-selected); then that store's save form |
| F3 update | a retry (§9) forgot an entry that came from a `save` store and names its item (`ref`), or found that item's password refused earlier (also when its cache entry was already gone: git `erase`, python-keyring `delete_password`), and the user typed a new password for the same user | "Update the password of USER for DOMAIN in STORE (ENTRY)?", Update / Keep, default Keep |
| F4 explicit | `sesscred save DOMAIN [USER] [--to STORE]`, `save_credential()` | as F2, with the policy's `save` stores, else every store that can write (a pending save is committed without a dialog) |

Never in the background, never from a store's lookup, never because
of a cache hit alone. Nothing is ever deleted from a store.

`save = ["*"]` stands for every store instance that can write, in the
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
  `{ path = "PATTERN", args = "PATTERN" }` to match the arguments too
  (`args = ""`: no arguments). A string is matched against the arguments
  joined by spaces, so `"--mount *"` also matches `--mount x --force` and
  an argument `a b` is the same as `a` and `b`. A list has one pattern
  per argument (`""` for an empty one), the same number; a final `"..."`
  stands for any more, and `[]` for none. Empty arguments at the end of a
  command line cannot be told from padding and are not seen: a list
  cannot end with `""`, nor does a final `"*"` match one.
- Patterns use one wildcard, `*`, matching any run of characters;
  everything else, including `[`, `]` and `?`, is literal. A pattern
  containing `/` is matched against the full path; otherwise against
  its basename. An `args` string is matched against the joined
  arguments, a list as above.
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

Besides `chain` and `label`, a definition may set `priority`, `deny`,
`ask`, `allow` (lists of domain patterns or `{ domain, user }`, the user
literal) and `final` (needs a `deny`): see §7; and `show` or `text` (§7.2).

`sesscred requester show DOMAIN [USER]` adds the permission for DOMAIN,
why, and what it overrode.

`sesscred requester` prints the chain as sesscred sees it from where
it is run, where the scope (§8.5) ends, and which definitions match; it
is meant for writing definitions.

### 8.5 Requester fingerprint

What "the same requester" means for §7.1. The **scope** is the part of
the raw process chain (§8.1) that belongs to the request:

- with a controlling terminal (that of the nearest process): the
  processes attached to that terminal, up to the interactive shell; the
  terminal emulator and everything above it are outside;
- in both cases, only the processes below the first *limit*, a
  process whose executable or script matches `SCOPE_LIMITS` (session and
  window managers under `/usr`: `/usr/*-session`, `/usr/*/openbox`, ...)
  or the top-level `scope_limits` setting, which adds to them, or the
  user's `systemd --user`. A window manager started with `startx` shares
  its terminal, so limits apply in a terminal too;
- with neither: the whole chain.

Built-in limits are full paths and so match only verified executables:
by name, a script called `backup-session` would cut its own scope and
hide from the fingerprint who ran `sudo`.

The fingerprint is the SHA-256 of a canonical JSON of: whether there
was a terminal, and the meaningful processes (§8.3) inside the scope,
each as (path, arguments one by one, verified). No PIDs, no terminal device. So
the same script with the same arguments matches from any terminal
window; other arguments, a verified path instead of an unverified one,
or the same command started without a terminal (a launcher) do not.

### 8.6 Readable description

When no definition matches, the "Requested by:" line of every dialog
says in words who asks, from the meaningful processes in the request's
scope (§8.5), in English: *the script ~/bin/mount-nas.sh, through sudo
(run from a terminal)*.

- `sudo`, `su`, `doas`, `pkexec` and `ssh` nearest to the request are
  "through NAME" when something else started them.
- A script is named by its path (home as `~`), a program by its name,
  with "(unverified)" when its executable could not be read.
- The context is "run from a terminal", "run from the desktop" (below a
  session manager) or "run from a service" (below `systemd --user`).
- Nothing left in a terminal (a shell, `bash -c`) is "a shell in a
  terminal": sesscred cannot tell that the user typed it.

The process list stays below it. Like the rest of §8 it is advisory, and
all text is sanitised (§12.9). A matching definition's label replaces
the sentence.

### 8.7 Saved requests and `sesscred requester define`

A record of a request says: time, domain, user (of a typing dialog, the
*requested* one), the requester chain inside the scope (§8.5; nothing is
recorded if that is empty), the description (§8.6), how the dialog ended
and, if the user saved it, so and an id. Never what was typed. Records
are in `requests.json` in the runtime directory (0600).

| `remember_requests` | Records |
| --- | --- |
| `"saved"` (default) | only requests the user saves |
| `"all"` (= `true`) | also every query that shows a confirmation or typing dialog, unless a matching definition, not only the one the dialog names (§7.2), covers every process in scope |
| `"none"` (= `false`) | nothing |

Command lines may hold secrets of other programs, so by default only what
the user saves is recorded, and nothing is unless `$XDG_RUNTIME_DIR` is in
use and is a tmpfs (by its device in `/proc/self/mountinfo`; unknown
counts as no). Programs running as the user can read the file, and tmpfs
may be swapped out. At most 20 not saved, ignored after 24 hours and
erased when a dialog is shown or `requester recent` or `define` runs; at
most 50 saved, until logout: when full, saving is refused rather than
dropping the oldest; the same request (credential and processes)
replaces the earlier one, also when saved, and stays saved, and marked
(below), if it was. A dialog, `requester recent` or `define` with `"saved"`
erases those not saved, with `"none"` all, as does `requester clear`. A chain with a text over
1000 characters is not recorded: cut, it would give a wrong definition.

**Save request**, in a confirmation's More… (§7.2), records the request
and shows the dialog again without the button, saying so or why it could
not be saved. It releases nothing and changes no answer: the final one is
added to the record. The dialog shown again has at least 15 s, even if
little of the shared timeout was left (counted in the wait for the lock).
It is offered unless `"none"`, when a record can be made and the timeout
is at least 15 s. kdialog has no room for it.

`sesscred requester mark [DOMAIN [USER]]`, run in a script, saves the
chain that runs it: for kdialog and requests that show no confirmation.
That chain is the script's: `sudo` or `ssh`, run by it, would come nearer,
so `define` asks for that program and adds it, also when the request was
answered since. It writes to standard
error only: the script's output may be data.

`sesscred requester recent` lists the records (`*`: saved); `sesscred requester define`, in
a terminal, makes a definition from one:

- The user marks the processes that count and, for each, exact
  arguments (the default), any, or a pattern. Gaps become `"..."`;
  verified paths are full paths, others names. Exact arguments are
  written as a list; as the joined text for a record from before, or
  when one is `"..."`, which would not be literal (it says so). A path containing `*` is refused, since it could
  not be matched literally.
- It shows which recent requests and which of the user's running
  processes the definition matches, and what makes it broad (only
  sudo-like programs, no verified path, any arguments, gaps).
- The definition may get an `allow`: the request's domain (with its
  user, if it had one) or `"*"`; never `trusted`, which would beat denies
  (§7). It shows what the request's permission would then be, and the
  definitions that may match outside the record.
- The file is edited with `tomlkit` (extra `edit`), keeping comments.
  The result must parse to the old data plus exactly the intended
  change, and be a valid configuration; otherwise nothing is written and
  the TOML to paste is shown. The diff is shown and only "y" writes,
  atomically, keeping the mode and following a symlink, and only if the
  file is still the one that was read.

### 8.8 `sesscred edit` (also `sesscred requester edit`)

A window (tkinter: standard library, and it interprets no markup in the
text of other programs) to define requesters from recorded requests and
to change those of requester files (§10.6). `editor/model.py` decides and
writes, without a toolkit; `editor/view.py` shows. It reads no password,
asks no store and takes no session lock; only its Cached page (§8.11)
opens the cache, to list names and forget. Without tkinter or a display:
exit 3, pointing to `define`.

- From a request: the processes, outermost first, those not ticked
  becoming `"..."`; exact arguments, any, or a pattern; label, priority,
  `final`, `show`; a permission for the request's domain, and its user or
  any. **None by default**: a record proves nothing, since any program of
  the user's can write one. Patterns of domains only by hand.
- Shown live: what it matches among the records and the running
  processes, remarks, the permission of each record before and after,
  other definitions that may match, the dialog as it would be, the TOML.
- Allowing what another requester denies, also for another user it
  names, must be confirmed. Saving shows
  the change and asks; the default is no.
- It writes `NAME.toml`, private, at once and never over another file, in
  the directory in use, or `requesters.d` beside the default file. The
  whole configuration must be valid with it, and the file must parse to
  what was intended. The main file, and a changed file, must still be
  what was read. `define` makes the same checks.
- Requesters in the main file are changed and removed in place, keeping
  comments (§8.9). Files with comments or several requesters are
  read-only, since it rewrites whole files. Of an existing
  one the chain, and permissions beyond a single one, are kept as they are.
- Recorded requests, saved or not, can be deleted: those selected, or all.
  Each is found as it was read (saved ones by id), else by credential and
  processes, since it may have been recorded again meanwhile; one saved
  meanwhile is kept.
  It says how many were not found, and reads the records again.
- Selecting a recorded request highlights the requester definitions its
  recorded chain matches; the policy's deciding requester is stronger.
  Selecting a requester highlights the recorded requests its chain
  matches. This uses the same process matcher and policy ruling as the
  engine, without selecting or changing the other list.
- *Reload* and *Discard* read everything again, as after a file changed.
- Removing a requester shows the records whose permission changes, and is
  refused if the configuration would be invalid.
- Its window runs no profile files (`~/.sesscred.py`...) and has no `send`,
  with which any program on the display could run code in it.
- With an invalid configuration it only shows the error: a bad file stops
  sesscred, and must not be added to.
- The window opens large enough for the forms (up to 1180 by 760 pixels);
  the Requesters and Credentials forms get most of their panes. Finite
  choices and numbers take the width they need; free text stretches. Long
  process paths are cut in the middle, with the whole safe path in a tooltip.
- **Aa** opens Tk's font chooser; Ctrl+plus/minus changes the point size.
  Only family and size are applied to the standard Tk named fonts
  (`TkFixedFont` keeps its family). A confirmed choice is stored as
  `[look] font = "Family 12"` and marked as a cosmetic-only change; Cancel
  restores the previous font. Unsetting it restores the desktop defaults.
  If the Tk build cannot resolve the configured family, it uses Helvetica's
  scalable Xft fallback rather than Tk's bitmap `fixed` family.
  Ctrl+plus/minus keep the family written in `[look]`; a choice drawn
  with the same face and size as `[look]`'s (Tk's chooser names the
  face it renders) changes nothing and asks nothing.
- The mouse wheel never changes a choice it passes over; on the General
  page it scrolls the page, over a checklist whose rows all show too.
  A checklist shows at most 7 rows, with a scroll bar only while some
  are hidden.
- A confirmation's text is as tall as what it says, once laid out, up
  to 24 lines or what the screen leaves; up to there nothing is hidden,
  and beyond it scrolls, with a scroll bar. A dialog that grows below
  the screen's bottom moves up. "The screen" is the whole X screen,
  which is all Tk knows: with monitors of different heights, a dialog
  on the shorter one can still reach past its bottom (a known limit;
  finding the monitor would need xrandr or Xlib).

`define` writes such a file too when a directory is in use; otherwise the
main file.

### 8.9 Changing the main file

`editor/mainfile.py` sets, replaces and unsets
keys, and adds, removes and moves `[[credential]]` blocks, keeping comments.

- A key that is there is changed with `tomlkit`, given only its line. Given
  the whole file, it takes the comments above a table for the end of the one
  before, and moves blocks that other tables separate, to the same data.
- The rest is done on the text, split into tables. A table has the comments
  directly above its header and directly below its last key, and, if a block,
  the sub-tables that follow it. Comments with a blank line at both sides,
  or after the last key, stay where they are when it is moved or removed.
- A change is refused unless the result parses to the old data with exactly
  that change (`1` is not `true`), and the comments are the same, in order:
  fewer when something holding them is taken out, in another order when a
  block is moved.
- The whole must be a valid configuration with its requester files; it is
  written as `define` does (§8.7), only over the file that was read.
- tomlkit (extra `edit`) is only needed to change a key that is there, or
  in an inline table.

### 8.10 The Credentials page

A second page of the editor's window changes the `[[credential]]` blocks
through §8.9. `editor/credentials.py` decides, without a toolkit;
`editor/blocks_view.py` shows. It reads no password and asks no store.

- The blocks in order; those that certainly never match (an earlier block
  for any user, or the same one, takes every domain they name) in grey.
- A form: domains, user, each policy setting (empty: not set, with what
  applies then and where it comes from), and a lookup for each configured
  store (text, or an inline table).
- Store, requester and writer lists are checklists; ordered lists have
  Up/Down controls. User is Any / This user / No user. Known lookup
  shapes have separate fields (such as KeePassXC URL, title and login);
  unknown plug-in lookups remain text or raw TOML.
- Shown live: why it cannot be saved, what it gives that was not given,
  the permission of each recorded request before and after, the change.
- *What it gives* compares the policy before and after for sample
  requests: each block's domains, `*` read as `x`, with its user and with
  none; the recorded requests; one other domain. A policy gives more when
  `otherwise` is laxer, a requester is trusted or no longer blocked,
  typing or "this session" is offered, a store may save typed ones, or it
  is cached longer. It is a
  help, not a proof: a domain only a pattern matches may not be sampled,
  and the window says so. It is shown in red, and again when confirming.
- The user and lookups are written as typed, spaces included; `""` is an
  empty user (only requests with none). Unchanged fields keep their value.
  A lookup starting with `{` must be a valid inline table. Save is off
  while the block would be written as it is.
- Forms use human labels for the settings; tooltips retain their TOML
  keys. The uncommon `input`, `allow_session` and `blocked` settings are
  in an Advanced fold, opened automatically when one is explicitly set.
- Add (last), remove, up, down and reload; every change is shown (§8.12)
  and asked, the default no.
- *Try a domain* shows the block and policy that would apply
  (`config explain`).
- Help (`editor/help.py`, both pages): each field and button has a text,
  shown in a tooltip when the pointer rests on it and in a line at the
  bottom of the window while pointed at or focused (for the keyboard). The
  settings' texts are their descriptions in `config.py`, as `config
  example` prints them, with a few words on how to type them.
- One unsaved change at a time: leaving a page with one asks first.
  Changing page reads the files again; the page is shown anew only if
  they changed.

### 8.11 The General and Cached pages

**General** (`editor/general.py`, `general_view.py`): every other
setting: `wrappers`, `scope_limits`, `requester_dir`, `[defaults]`,
`[prompt]`, `[session]`, and `[store.NAME]` for each store, including the
installed types with no table yet.

- The forms are made from the schemas (`Setting`): a check function says
  how its value is typed (`kind`: bool, text, int, choice with its
  options, list, cache), else the value is typed as TOML. A new setting,
  or a store plug-in's, appears by itself, with its description as help.
- Finite choices and name lists use drop-downs or checklists; integer
  settings use spinboxes.
- Empty is not set; beside each field is what applies then.
- Sections have one-line explanations and human titles; defaults are
  said in words. Uncommon settings use the same Advanced fold.
- Stores can be added (a name and a type: `[store.NAME]` with `type`) and
  removed; removing one still in use is refused by the configuration's
  check.
- Changes go through §8.9 and are shown and confirmed as on the
  Credentials page, with what they loosen in `[defaults]`.

**Dangerous settings** (`Setting.dangerous`) can only be changed after
ticking *Allow dangerous changes*, off each time the window opens:
`otherwise`, `trusted`, `blocked` (also in blocks), `wrappers`,
`scope_limits`, `requester_dir`, a command store's `get` and `save`,
KeePassXC's `socket`, `session.backend`. They release credentials without
asking, change who a request is taken to be from, run programs, or decide
who gets or keeps secrets. Their fields are disabled, and a change that
sets, changes or unsets one cannot be saved, nor a block or a store
holding one be removed or moved, until it is ticked. The toggle only
prevents mistakes: what a block covers (domains, user, lookups) is not
guarded, though widening a block that trusts a requester is shown in red
as giving more. Every change is shown before it is written.

Old names (`[source.NAME]`, `sources`, `confirm`, §10) are read and kept.
A changed `sources` or `confirm` is written under its new name, and the
old one removed; a `[source.NAME]` table keeps its name (a `[store.NAME]`
beside it would be an error). A store that exists without a table (an installed type) is
*reset to defaults* by removing its table.

**Cached** (`editor/cached.py`, `cached_view.py`): the configured cache
(or `-n NAME`), by domain and user, from `Cache.keys()`, which reads key
descriptions only: the window never holds a password. Forget the
selected entries, or all, after asking.

## 9. Wrong passwords: retry

A password from the cache or from a store may be wrong (changed, or
mistyped earlier). Callers say so by asking again with `--retry`
(library: `retry=True`): the cached entry is forgotten, stores are
skipped, and the user is asked to type it. Typical script:

```sh
curl_user() { paste -sd: | sed 's/[\\"]/\\&/g; s/.*/user = "&"/'; }
creds=$(sesscred get --format lines example.com) || exit 1
until printf '%s\n' "$creds" | curl_user | curl -fsK - https://example.com/api
do  creds=$(sesscred get --retry --format lines example.com) || exit 1
done
```

`sesscred-askpass` does this automatically (§13.3).

The typing dialog of a retry says why it asks ("The last password was
refused.", or passphrase for an ssh key), with or without the details,
and whether or not an entry was cached.

### Guessing a retry

The command and library also cover callers that cannot report failure.
When the same direct caller (the command's parent, or the library
process) asks for the same domain and user again within 60 seconds,
sesscred asks whether the last password was wrong. It uses
`Engine.asker`'s PID and process start time, not the broader requester
chain, so parallel child jobs do not look like one caller. An explicit
user must match; without one, a cached user or a single unambiguous
hand-out must resolve the match. A subshell that starts a new parent is
a known false negative.

The question defaults to **It was right**. A refusal, close or timeout
marks the hand-out as right for the rest of that process; "It was wrong"
uses the normal retry path and may offer F3 even when the cache entry
has already gone. With no usable dialog, sesscred gives the credential
as before and logs that it may be wrong. Guessing is enabled only for
`sesscred get` and the library, not askpass, git, python-keyring, or an
explicit retry. It is asked also when nothing can be typed
(`--no-input`, `input = false`): "It was wrong" then marks the password
refused and the query fails saying so, so a script that keeps retrying
does not get the wrong password again (it could lock the account). The
question is a dialog like any
other: it is shown under the session lock, one at a time. An answer of
"right" that comes after the record expired is kept all the same; an
answer that cannot be recorded still counts. If the cache meanwhile
holds another password (another program retried), that one is given:
it was not the one refused.

`handed.json` holds one record per domain, user and asker identity:
time, origin, item label and reference, a keyed digest, and whether the
user said it was right. It never contains a password. Old records and
dead processes are purged; a record marked right remains only while its
process lives. The file has a short lock of its own, held only to read
and write it, so a cache hit never waits behind another query's dialog.
Recording a hand-out, or checking for one, never fails the query: if
the file or its lock cannot be used, the credential is handed out as
before.

### Remembering refusals

Before any retry removes a cached entry, sesscred records the refused
password's keyed digest for its domain and user. This covers explicit
retries, askpass, git `erase`, python-keyring `delete_password`, and a
confirmed guessed retry. A later store result with a matching digest is
skipped; other stores are still tried. If no good credential is found,
the typing dialog names every skipped item whose password was refused
earlier and offers the first of them, in chain order, for update (F3);
the others are left to the user. A changed store
password has a different digest and is used normally. A password the
user types is no longer refused, even one refused before (the server
failed once, or "It was wrong" was a slip), so the store's copy is used
again. If the refusals cannot be checked (the cache has no key), a
store's password is used as before; the key is made only once a
refusal is recorded. When nothing can be typed (`--no-input`, `input =
false`, no dialog), the query fails, saying that the store's password
was refused earlier: handing it out again could lock the account. A
user the requester is denied is denied before any of this.

`refused.json` contains at most 64 `(domain, user, digest, time)`
records. The digest is HMAC-SHA-256 of the UTF-8 password, using a
random 32-byte key stored only in the session cache's kernel keyring.
The key is never written to disk; clearing the cache removes it.
python-keyring's repeated-get pattern is not guessed: its precise
`delete_password` signal is consumed by its next lookup, within ten
minutes. That signal also says where the password came from (store,
item label and reference), since `delete_password` forgets the cache
entry at once: the retry can still offer to update the store item.

## 10. Configuration


### 8.12 Showing a change

Every page shows a change the same way (`editor/summary.py`), in the
pane under its form as it is typed, and in the dialog that asks before
writing, whose default is no:

1. What it gives that was not given (§8.10), in red, in words: "nas for
   alice: cached until logout (was: not cached)", "mount gets it without
   asking", "when no requester decides, given without asking (was: asks
   you)".
2. The recorded requests whose permission changes: "nas (alice) words:
   given without asking (was: asks you)".
3. **What changes**, one line per setting, block or table: the file
   before and after are parsed and compared, so comments and layout do
   not count. Tables are named by what they are for (Defaults, Dialogs,
   Cache, Requester "x", Store "y"); blocks by number, domains and user;
   added, removed and moved blocks are found by content ("Block #1 (b):
   moved from #2"), a block whose settings changed by its domains. Values
   longer than 200 characters are cut.
4. **The change to the file**, the exact diff with the file named once,
   one click away (*Show the file change*) in the dialog: what is
   written, for whoever audits it.

The words are a reading of the change, not the change: the exact text is
always one click away before writing.
### 10.1 Goals

The configuration must be easy to read and to write by hand, and later
by a helper command. Hence: one file (and optional requester files,
§10.6), few concepts, every setting
optional with a sensible default, no version numbers to keep in step,
strict checking with helpful messages, and commands that explain what
the file means for a given domain.

### 10.2 File

- Format: TOML.
- Location: `$SESSCRED_CONFIG`, else
  `$XDG_CONFIG_HOME/sesscred/config.toml` (normally
  `~/.config/sesscred/config.toml`). `-c FILE` overrides both.
- No file at the default location means all defaults (besides the
  requester files, §10.6): no stores, the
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
stores = ["keepassxc"]
cache = true
otherwise = "ask"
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
allow = ["nas"]

[store.keepassxc]
unlock = true          # ask KeePassXC to show its unlock dialog
```

Top-level keys and tables:

| Key | Type | Meaning |
| --- | --- | --- |
| `version` | integer | Optional; only `1` is valid. |
| `wrappers` | list of patterns | Extra processes to look through (§8.3). |
| `requester_dir` | path | Directory of requester files (§10.6). |
| `[session]` | table | `backend` (string, default `"keyring"`), `name` (string, default `"default"`, `[A-Za-z0-9._-]{1,64}`). |
| `[prompt]` | table | `ui` (list, default as above), `timeout` (seconds, default 120, 5–3600). |
| `[defaults]` | table | Any policy setting of §7. |
| `[[credential]]` | array of tables | `domain` (pattern or list of patterns, required), `user` (string), any policy setting of §7, and one lookup key per store (`keepassxc = …`). |
| `[requester.NAME]` | table | `chain` (required), `label` (§8.4). |
| `[store.NAME]` | table | Settings of that store (§12.8 for KeePassXC). |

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
3. Store lookups (`keepassxc = …`) come only from the block. A store
   with no lookup in the block uses its default lookup (§12.8).

### 10.5 Checking

Unknown keys (with a "did you mean" suggestion), wrong types, bad
patterns or durations, requester names in `trusted`/`blocked` that are
not defined, stores that are not installed, and lookup keys for
stores that do not exist are all **errors**: sesscred refuses to run
with that file (exit 2) and says where the problem is. There are no
warnings that let a mistake pass silently.

Commands:

- `sesscred config check [FILE]` — validate and report all problems.
- `sesscred config explain DOMAIN [USER]` — show which block matches,
  the resulting policy with the origin of each value
  (block / defaults / built-in), and the store lookups.
- `sesscred config path` — print the file in use.
- `sesscred config example` — print a commented example file.

A later version adds commands to create and edit the file; the
configuration module keeps a single declarative schema (key, type,
default, help text) so that checking, `explain`, `example` and the
future editor share it, and edits go through `tomlkit` to keep the
user's comments and layout.

### 10.6 Requester files

`requesters.d/*.toml` hold **only `[requester.NAME]` tables**, whose order
has no meaning. `[[credential]]` (first match wins) and `[defaults]` stay
in the main file.

- The default configuration, whether its file exists or not, uses the
  `requesters.d` beside it, if it exists. Any other file (`-c`,
  `$SESSCRED_CONFIG`) has none, unless it sets the top-level
  `requester_dir` (relative to it, `~` allowed), which also replaces the
  default: a test file in `/tmp` must not pick up `/tmp/requesters.d`.
  Which file it is decides, not how it was named: `-c` with the default
  file keeps its directory, or its denies would silently be lost. When
  that cannot be told (the default location cannot be examined) and no
  absolute `requester_dir` is set, it is an error.
- A broken link on the way to the default file (`~/.config` on a volume
  not mounted) is an error too, not "no file".
- Files are `*.toml` not starting with `.` (swap and backup files are
  skipped), no subdirectories, at most 256 of 64 KiB. Directory and files
  are checked, once open, like the main file: the user's, not writable by
  group or others, regular after following symlinks.
- Anything but `requester`, a name defined twice in any files, a broken
  link, or a directory that exists but cannot be read is an error naming
  the file, and sesscred stops: skipping a file could lose a `deny`.
- `config check` lists the files and their definitions; `sesscred
  requester` says which file a matching one comes from.

## 11. Command-line interface

```
sesscred [-c FILE] [-n NAME] [-v] COMMAND ...
```

Global options, accepted before or after the command:

| Option | Meaning |
| --- | --- |
| `-c FILE`, `--config FILE` | Configuration file. |
| `-n NAME`, `--name NAME` | Cache name (overrides `session.name`). |
| `-v`, `--verbose` | Explain on stderr what happens: matching block, cache hit or miss, stores tried and why skipped, policy decisions. Never secrets. |
| `-V`, `--version` | Print the version. |

Commands:

| Command | Meaning |
| --- | --- |
| `get DOMAIN [USER] [--retry] [--no-input] [--format F]` | Obtain a credential (§5). |
| `list [DOMAIN [USER]]` | Show cached entries: domain, user, source, stored, expires. The source (a store, or `prompt` if typed) says when a save waits for evidence, and marks *(updatable)* entries whose stored item a wrong password would offer to update (the entry knows the item, and its store is in the domain's `save`). |
| `forget DOMAIN [USER]` / `forget --all` | Remove entries. |
| `save DOMAIN [USER] [--to STORE]` | Save the cached credential in a store after its save form, or commit its pending save (§7a). Exit 0 saved, 1 not cached or cancelled, 3 the store failed. |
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
(key descriptions) only: never a password, a store or a dialog. Any
problem yields no suggestions and no output.

## 12. Implementation

### 12.1 Platform and dependencies

- Linux, Python ≥ 3.11 (`tomllib` in the standard library; also
  required by `linux-keyctl`).
- Required: `linux-keyctl ≥ 1.2` (kernel keyring backend; 1.2 added
  `get_keyring_id`, §12.4).
- Extra `keepassxc`: `PyNaCl ≥ 1.5`. sesscred includes its own client
  for the KeePassXC browser protocol (§12.8) instead of
  `keepassxc-proxy-client`: that package's last release (0.1.7, 2023)
  ends a message whenever a read returns less than 4096 bytes, does
  not check reply nonces, has no timeouts and cannot wait for the
  database-unlocked signal.
- Extra `secretservice`: `secretstorage ≥ 3.3` (with `jeepney` and
  `cryptography`), for the Secret Service store (§12.8a). Not
  python-keyring, which hides attributes, collections and prompts; not
  libsecret through GObject introspection, which does not install into
  a virtual environment.
- Extra `keyring`: `keyring ≥ 25`, for the python-keyring backend
  (§12.11); only keyring imports that module.
- Required: `argcomplete ≥ 3.0` (Bash completion, §11.2).
- Extra `docs`: `sphinx ≥ 8, < 10` (§15.1).
- Extra `edit`: `tomlkit ≥ 0.12`, for `sesscred requester define`
  (§8.7).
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
  reqfiles.py      requester files (requesters.d)
  editor/          the requester editor: model.py, view.py (tkinter)
  process.py       /proc reading and the requester chain
  requester.py     requester definitions, matching, description
  policy.py        release decision
  wording.py       short text of dialogs, commands of sudo, ssh...
  runtime.py       private runtime directory, locks, askpass state
  cache/__init__.py  backend interface, Entry, open_cache()
  cache/keyring.py   kernel keyring backend
  cache/memory.py    in-process backend for tests
  stores/__init__.py  Store, Reader, Writer, Found, plug-in registry
  stores/keepassxc.py  KeePassXC store
  stores/kpxc.py       KeePassXC browser-protocol client
  stores/secretservice.py  Secret Service (desktop keyring) store
  stores/command.py    command store: password-manager tools (§12.8b)
  recent.py, define.py  recent requests, `requester define` (§8.7)
  editor/mainfile.py    changes to the main file (§8.9)
  editor/credentials.py, blocks_view.py  the Credentials page (§8.10)
  editor/general.py, general_view.py  the General page (§8.11)
  editor/cached.py, cached_view.py  the Cached page (§8.11)
  editor/help.py        tooltips and help texts
  pykeyring.py          python-keyring backend (§12.11)
  gitcred.py            git credential helper (§13a)
  prompt/__init__.py  Prompter interface, request, selection
  prompt/tty.py      terminal dialog
  prompt/gui.py      zenity, kdialog and yad dialogs
  ui/__init__.py     ask() checks every answer; selection
  ui/base.py         questions, Subject, Details, the UI interface
  ui/lines.py        LineUI: a UI made of a Prompter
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
  pending, linked)`: `pending` names the store a pending save waits
  for, `linked` says the entry knows its stored item (never the handle
  itself).
- `save_credential()` is F4 (§7a): it returns the store written to,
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

- **Session check.** The serials of the session keyring and of the user-session keyring are compared
  (`get_keyring_id`); equal means the process has no session keyring of
  its own (§4): raise `SessionError`. A session keyring description
  starting with `_uid_ses.` means the same (it catches user namespaces,
  where the user-session keyring is the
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
  keyring's serial): held for steps
  5–7 of §5. If the cache storage cannot be created, the lock is named
  after the backend and cache name instead, so queries that do not
  store still run. Waiting gives up, with "timed out waiting for the
  lock held by another sesscred dialog", after the longest time a
  holder may take: 3 × the `timeout` of every store the configuration
  names (KeePassXC's unlock, approval and access dialogs), plus two
  prompt timeouts, plus 30 seconds.
- Directory, lock and state-file errors are `SessionError` (exit 3).
- Lock files contain nothing; stale ones are harmless.
- `handed.json` records recent hand-outs for retry guessing;
  `refused.json` stores keyed digests, and `git-erased.json` and
  `keyring-deleted.json` mark explicit refusals by git and
  python-keyring (one file each, so one never takes the other's
  signal). All are mode 0600 and contain no passwords. Short locks,
  held only to read and write them: `handed.lock`, `refused.lock`, and
  `retry.lock` for the two signal files.

### 12.6 Process inspection

`process.py` reads `/proc` only (no `psutil`). The executable is
`readlink(/proc/PID/exe)` with the ` (deleted)` suffix removed; the
start time is field 22 of `stat`, parsed after the last `)` because
the command name may contain spaces and parentheses; the terminal is
`tty_nr` from `stat`, mapped to `/dev/pts/N` or `/dev/ttyN`.

### 12.7 Stores and plug-ins

Before 0.6, stores were called *sources*. The old names still work: the
setting `sources`, `[source.NAME]` tables (`config check` notes them;
using an old and a new name for the same thing is an error), the
entry-point group and module `sesscred.sources` (the plug-in interface
only, not its built-in submodules), `SourceUnavailable` and
`Engine(sources=...)`. `source` remains the name of where a cached entry
came from (a store, or `prompt`), in the cache, `EntryInfo` and `list`,
and of the state subdirectory, so that nothing needs migrating.

```python
class Store(abc.ABC):                  # what every store has
    type: ClassVar[str]                 # registered type name
    name: str                           # instance name
    SETTINGS: ClassVar[Schema]          # keys of [store.NAME]
    @classmethod
    def check_lookup(cls, value): ...   # value of `NAME = ...` in blocks
    def __init__(self, settings, context): ...
    def close(self): ...

class Reader(Store):                   # can look credentials up
    def find(self, domain, user, lookup) -> Found | None: ...

class Writer(Store):                   # can store them (§7a)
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

- A store *type* is a class discovered through the entry-point group
  `sesscred.stores`; KeePassXC is registered there like any plug-in.
  A type implements `Reader`, `Writer` or both; a class without either
  is refused. A class written for 0.1 (`Store` with `find`) is
  accepted as a reader, with a note in `config check`.
- The configuration uses store *instances*. Every installed type is
  an instance of the same name; `[store.NAME]` with `type = "T"` adds
  another instance of type `T` with its own settings. `stores`, the
  per-block lookups and (from 0.3) `save` name instances. An instance
  may not take a reserved name or the name of another installed type.
  Each instance gets its own state directory: the state directory
  itself for the instance named like its type (as in 0.1), else
  `state/source/NAME/`.
- A store is created only when a request needs it. `find()` returns
  `None` for "nothing here" and raises `StoreUnavailable(reason)`
  when it cannot be used now (not running, locked and not unlocked);
  either way the next store is tried. When no store has it and one
  could not be asked, the typing dialog says which and why ("Not
  asked: keepassxc: KeePassXC is not running …"), as does the result
  when nothing can be typed; a store that failed otherwise is named
  with its error's type only. Without it nothing on the screen says
  why the store was passed over (sudo's askpass shows no log).
- A store that is not running (`StoreNotRunning`) or stayed locked
  (`StoreLocked`) may do better if tried again. When nothing else gave
  the credential and it could be typed, the user is asked first, once
  for all such stores: "Try again" (the default), "Cancel" or "Type it"
  (a `YesNo` with an `extra` button). Enter, Escape or closing the
  dialog try again: a stray Enter meant for the store's unlock dialog
  must never open a typing dialog, and should not cancel the command.
  The exception is kdialog: Escape and closing press Cancel, and so
  does Enter where Qt uses GNOME's button order (GNOME, XFCE, MATE),
  so there a stray Enter cancels (it still types nothing). A click
  on Cancel (`c` in a terminal), or no answer (its timeout, a dialog
  that failed where its exit status tells, Ctrl-C: `None`) cancels the
  query: trying again for nobody would wait for the store each time and
  may show its unlock dialog again. When one that is not running has
  `start`, a question comes before: "Open NAME" or "Not now" (the
  default); only a click on "Open NAME" runs that command, never Enter
  or the timeout (NAME is the type's `TITLE`, "KeePassXC", for an
  instance of the type's own name). It runs in its own session, not
  waited for, through a
  shell that sets the umask, soft core limit and locale sesscred found
  (`hardening.for_child`) and then becomes the store (`exec`): no Python
  code runs between fork and exec (unsafe with threads), and no `&` (a
  shell starts those with SIGINT and SIGQUIT ignored). A command that
  cannot run or is killed (exit 126 or 127, or a signal, within a
  second) is said in the next question, at once, and not offered
  again. One that ends with another error may be a launcher that
  handed over to a running KeePassXC, so the store is still waited for;
  if it does not come, "Could not start NAME: ... failed (exit status
  N)" is said instead of waiting for it again. Either way the note is
  also in the typing dialog and in the final error, and the "finish
  there first" hint is left out. Otherwise the store is tried again for
  up to 30 s while it is still not running. A store just started is
  tried again whatever its error, as its unlock dialog may already be
  open. A retry connects to KeePassXC anew (it may have been restarted).
  A `socket` set by hand that is missing counts as not running when it
  has KeePassXC's socket name (or the one before 2.6) in a directory
  that exists (KeePassXC removes the socket when it quits), else as a
  wrong setting. With `unlock = false`, a locked database is
  `StoreLocked` with `waited` false: no unlock dialog was asked for, so
  no question (the typing dialog at once), and no "finish there first"
  hint. `start` is a key of any `[store.NAME]` (like `type`; no type may
  define it), a command as a list of words, dangerous for the editor. A
  typing dialog opens only if the user chooses it: a store's own unlock
  dialog may still be open (nothing can close KeePassXC's: no protocol
  or D-Bus call), and a typing dialog could take the rest of a master
  password and hand it to sudo or a remote server. After 3 rounds of
  "Try again" the query fails, saying why (and any store password
  refused earlier), without a typing dialog. The session lock wait
  counts those rounds and starts. Other failures (not installed,
  refused) go straight to the typing dialog with the note: trying again
  would not help. A store still not running, locked or just started at
  the end is not offered to save or update what is then typed: saving
  there would fail, and it likely holds it already. A store failing
  otherwise is (a save may ask again for a declined association), and so
  is one that recovered after "Try again".
- `Writer` methods are only called after the user said yes in a
  sesscred dialog (§7a); a writer never overwrites an item it did not
  create (`Conflict`), except the item `update()` is asked to fix.
  `save_fields()` describes the save form; its answers reach `save()`
  as `values`.
- The schemas let `config check` validate plug-in settings too;
  `config check` also lists each instance with its type and
  capabilities (`read`, `write`).

### 12.8 KeePassXC store

Settings (`[store.keepassxc]`): `socket` (path; default: the first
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
  `unlock_wait` seconds (default 30, at most `timeout`), then retries
  once. The wait is short because KeePassXC sends nothing when its
  unlock dialog is dismissed: with the dialog timeout, sudo looked
  stuck for two minutes. A timeout set for the store, without
  `unlock_wait`, is the unlock wait, as before `unlock_wait`. When the
  wait runs out, the store raises `StoreLocked`; with no socket, or a
  socket nobody listens on, `StoreNotRunning` (§12.7: the user is
  asked before typing).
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

### 12.8a Secret Service store

`secretservice` reads items over the session bus from whatever owns
`org.freedesktop.secrets` (gnome-keyring, KeePassXC's Secret Service,
KWallet 6).

- Transport: jeepney through secretstorage. Every D-Bus call made by
  the store has a time limit; secrets are read in secretstorage's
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
  `timeout`. A dismissed prompt, or `unlock = false`, makes the store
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

### 12.8b Command store

`type = "command"` instances run a password manager's tool. Settings:
`get` (required), `save`, `format` (`lines`/`json`), `json_password`,
`json_user`, `save_input`, `not_found`, `timeout`. A lookup is the entry
name (a string). `not_found` is exit codes (`[1]`) or `{ exit, message
}`: "no such entry" needs the exit code and, with a message, that text
(case-insensitive) in the tool's error output; every other failure is
`StoreUnavailable`. An instance with `save` must give the message
(`check_settings`), because the save's overwrite check rests on it and
many tools exit 1 for "locked" too. Measured for `pass` (2026-11-30):
missing entry exit 1 with "is not in the password store", decryption
failure exit 2, and `pass insert -m` overwrites an existing entry when
stdin is not a terminal even without `-f`.

- Templates: argument lists, no shell. `{domain}`, `{user}`, `{lookup}`
  (default: the domain) are replaced inside arguments; other
  placeholders and unbalanced braces are configuration errors; an
  argument that is exactly `{user}` is dropped without a user; a value
  that would make an argument start with `-` is refused (no option
  injection through a domain or an entry name).
- Running: standard input closed (`get`) or the secret (`save`);
  standard error read only for `not_found`'s message, never logged; at
  most 64 KiB of each; exit 0 found, `not_found` nothing, others and
  timeouts `StoreUnavailable`.
- Output: `lines` (first line the password; `login:`/`user:`/
  `username:` gives the user; an entry for another user than the one
  asked is "nothing") or `json` (dotted paths). `Found.ref` is the
  entry name.
- Writing (only with `save`; `writable()` is false otherwise, so the
  instance is read-only for `config check`, `save` and `*`): the save
  form asks for the entry name; `save` reads the entry first (same
  password: done; another: `Conflict`), then writes the password, and
  with `save_input = "password-and-login"` a `login:` line, to the
  command's standard input. `update(ref)` checks that the entry still
  exists for that user, then writes.
- The type needs a table (`NEEDS_TABLE`): there is no implicit
  `command` instance, and `stores = ["command"]` is an error.

### 12.9 Prompts

What sesscred asks goes through one interface, so that the toolkit
showing it can be replaced (`sesscred.ui`, 0.10):

```python
class UI(abc.ABC):
    name: str
    def unusable(self) -> str             # "" if usable, else why
    def ask(self, question) -> answer | None
```

A question describes what is asked and what may be answered: `Confirm`
(DENY, ONCE or, if offered, SESSION; Save request as a callback called
at most once), `Type` (a credential), `Form`, `YesNo`, `Text` (unknown
askpass prompts) and `Notice`. Who asks is a `Subject` of separate
fields (who, marks such as "name not verified", user, domain, what it
is doing, who started it), so that every UI shows all of them; the rest
is `Details` (origin, permission and why, what it overrides, the
processes). All their text is sanitised and cut before a UI sees it.

`ui.ask(ui, question)` is the only way a question is asked. Whatever the
UI returns, the answer must be of the question's kind; SESSION only if
offered (a typed credential's "this session" not offered is ignored, as
before); form values must pass `finish_form` unchanged; free text at
most 4096 characters without line breaks or NUL; and it must come
within the time the UI says the question may take (`UI.seconds`): by
default the timeout plus 30 s, plus 15 s after Save request; `LineUI`
adds a timeout for each further dialog it may show (kdialog's user and
password boxes, a form shown again up to 3 times, one kdialog box per
field). An exception refuses, logged by its type only; one in Save
request is said in the dialog ("Not saved: …"), which goes on. A
question a UI does not know is answered None: refused. Confirm and Type
cannot be built without a `Subject`.

Today's UI is `LineUI`, made of the dialog tools below (`Prompter`): it
holds the short confirmation, More…, Save request and their shared
deadline (§7.2), and uses yad for forms when zenity was chosen. Another
toolkit is another `UI` class; the engine does not change.

```python
class Prompter(abc.ABC):
    def ask_credentials(self, req) -> tuple[str, str] | None
    def confirm(self, req) -> bool              # default answer: no
    def ask_text(self, req, secret) -> str | None   # askpass, other prompts
    def notify(self, req)                       # askpass, no answer
    def ask_form(self, req, fields) -> dict | None  # save forms (§7a.1)
    def choose(self, req, extra) -> "yes" | "extra" | "no"   # §7.1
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
- Three-way questions (`choose`, §7.1), Deny the default: zenity
  `--question --default-cancel --extra-button=LABEL` (the extra button
  prints its label and exits 1 like Deny, which prints nothing); yad
  buttons Deny:1, extra:2, Allow:0 (Escape and closing give other
  codes; a second extra button is 3); kdialog sets no default button,
  and Qt focuses the first button in the desktop's order, which Enter
  presses: "yes" in the KDE and Windows orders, "cancel" in GNOME's
  (tried with PyQt5 under each), never "no", which sits between them;
  so Deny is "yes" (0) and Allow "no" (1); Escape and closing give 2 ("cancel",
  in kdialog's own message box since 20.12 and in KMessageBox's
  before; a plain `--warningyesno` would give "no", Allow, in the
  latter), so kdialog always shows `--warningyesnocancel`: the third
  button is the extra one if it grants nothing (`extra_safe`, the
  store question's Cancel), else a "Cancel" that says no (no "for
  this session" with kdialog: once). Only a question that says so
  (`YesNo.extra_safe`) has its extra button there. Exit 1 (Allow) is also what a
  failing program gives, so it counts only after `--print-winid`
  printed `winId: N`, which kdialog does when the dialog appears;
  else it is no answer. A timeout, a failed dialog or Ctrl-C
  answer `ABORT` (zenity 5, yad 70, kdialog killed; for all three, a
  signal or 255; zenity's exit 1 when it cannot open the display is
  not told from Deny: the store question then tries again, at most
  three rounds), a no for the
  confirmations, Cancel for the store question; tty `[y/s/d/N]`,
  naming the default when it is not Deny (`[y/c/N=Try again]`); no
  terminal is no answer.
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
`delete_password` forgets the cache entry only (the next lookup is a
retry, §9), and raises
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
  user matches any user, and a `get` without a user (git may send the
  user with `erase` only) takes the latest record of the domain and is
  a retry for its user; the other users' records stay. When `erase`
  carries the cached password, that entry is remembered as refused and
  forgotten at once, and the record says where it came from; the retry
  then hands out a password cached since (another program's) instead
  of forgetting it. If another password is cached already when `erase`
  comes, it was cached after the refused one was given: no retry is
  recorded. A `get` without a user also takes the records without one.
  The signal is recorded even if the cache cannot be read.
- python-keyring's `delete_password(service, user)` records a retry
  signal of its own (`keyring-deleted.json`, with where the password
  came from) and a keyed mark for the cached password before forgetting
  it, without the session lock (a dialog may hold it); its next lookup,
  within 10 minutes, is a retry (but a password cached since is handed
  out), and python-keyring is not retry-guessed.
- Unknown actions are ignored, as git requires of helpers; errors are
  logged and answer nothing.

The shared refusal state also records a keyed digest before a cached
credential is forgotten. Git's `erase` is therefore both a retry signal
and a refusal mark; the shared mark file contains no password.

## 14. Security requirements

- Runtime and state directories 0700, files 0600, checked (not just
  created so) as in §12.5.
- The configuration file is refused if group/other-writable or not
  owned by the user.
- Passwords are never written to a terminal, never listed, never logged,
  never put in a command line or environment variable, and never put in
  exception messages.
- A credential is cached only when its policy allows.
- Refused-password records use HMAC-SHA-256 with a random key kept in
  the session cache; plain password hashes are never written. The key
  never leaves the session keyring; keyed digests are kept only in the
  private runtime directory.
- Confirmation fails closed (§7); a refusal ends the query.
- Text from requests and processes is sanitised before display (§12.9).
- No core dumps from the command or the helper (§12.10).

## 15. Testing

- Unit tests (pytest): values, configuration checking and resolution,
  chain building from a fake `/proc`, requester matching, policy,
  engine with the memory backend and fake stores/prompts, askpass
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
- `sesscred config add/edit` commands.
- Further store plug-ins where a command line is not enough (a native
  KWallet 5 client, say).
