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
| Requester | The chain of processes that asked sesscred for the credential (§8), and what recognition made of it: the tool, the programs, the origin. |
| Rule | One entry of the ordered list in `rules.toml` that says who gets which credential: allow, ask or deny (§7). |
| Program | A named description of a program (`[program.NAME]` in `rules.toml`) that rules refer to and dialogs show. |
| Policy | Per-domain settings of `[[credential]]` blocks: may it be cached, typed, saved, which stores (§7, §10.4). Who gets it is the rules'. |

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
 rules deny?    ──yes──────────────────────────────────► DENY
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

 CONFIRM: only when the rules say ask (§7); "approved" without
          asking when they say allow.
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
| `input` | `true` / `false` | `true` | Whether the user may be asked to type this credential. |
| `stores` | list of store names | `[]` | Stores to ask, in order. |
| `save` | list of store names | `[]` | Stores that may save what the user types, always after asking (§7a). |
| `allow_session` | `true` / `false` | `true` | Offer "Allow for this session" in confirmations (§7.1). |

Who gets the credential is decided by **rules** (`rules.toml`, beside
`config.toml`): one ordered list, the first rule that fits decides, and
`otherwise` (default `"ask"`) when none does. §7b is the full design;
the manual's "Rules" section is the user's view.

**Ask** shows a yes/no dialog: only an explicit "yes" allows; "no",
closing it, a timeout, or having no dialog available (no display and no
terminal) deny. The typing dialog is the confirmation when the user types
the credential.

For sudo, a decision covers more than one command: having got the
password, sudo does not ask again in that terminal for a while
(`timestamp_timeout`, 15 minutes by default), so sesscred is not asked
either, whatever its rules say about later commands.

`put` and `save` refuse on deny only.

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

### 7.1a Always…

A confirmation can add a lasting rule (`always.py`, §7b.10). It never
answers by itself: a second dialog shows the narrowest rule for the
request (the outermost program with exactly its arguments, the tool with
exactly its command, the origin, the domain and the user), where it goes
(just above the rule that asked if that rule is in `rules.toml`, else at
the end) and every warning it would raise or be the cause of.

- sesscred's own dialog (`gtk`, §12.9) has a **Remember** choice under
  the question: *no* (the default), *for this session* (when offered,
  §7.1) and *always…*. With *always…*, Deny or Allow opens the second
  dialog, which only confirms: **Always allow** (or **Always deny**), or
  Cancel.
- zenity, yad and the terminal have an **Always…** button (`a`) instead;
  the second dialog offers **Always allow**, **Always deny** and Cancel.
- Cancel is the default, as are Escape and a timeout: nothing is added
  and the question is shown again.
- The rule is added under the rules file's lock and only if the file is
  still the one that decided (§10.6); the request is then answered the
  same way. A new program gets a `[program.NAME]` table and the rule a
  `note` with the date.

The proposal is shown, not edited: a form where a step, "any arguments"
or "only from cron" can be chosen before adding is left for later
(§16). The rule is widened afterwards in the editor.

### 7.1b Use a stored entry

When no store has the credential, the typing dialog of `gtk` offers
**Use a stored entry…**: the user points to an entry already in a store
instead of typing it (`Answer.stored`). The dialog runs as a child that
answers once, so the engine drives a sequence (`Engine._use_stored`):

1. `Lookup`: the store (those that can read and take a lookup typed as
   text, the policy's first) and the lookup, with the store's
   `LOOKUP_HINT`. The lookup is checked by the store's `check_lookup`.
2. The store lists the entries it finds (`Reader.matches`, KeePassXC:
   `get-logins` of the URL, each with the simplest lookup, adding
   `title` and `login`, that finds just it); a store that cannot list
   gives what `find` finds. None found: step 1 again, with the store's
   `LOOKUP_MISSING` (KeePassXC: add the URL to the entry, or type one
   it has).
3. `Pick`: the entries by title and user, never a secret, and
   **Remember it for this domain** (ticked) showing the block
   (`pointing.plan`).
4. `find` with the picked lookup; the credential is handed out as from
   that store (cached with its entry and ref), after the rules: a deny
   still refuses, and "for this session" applies as when typing. The
   pointing is the user's word, as typing is. The block is written
   (if the file is still what was read): exactly the request's domain
   and user, just before the block that matched (with its settings and
   lookups, and the store added to `stores` if needed), or the lookup
   set in that block if it already is exactly that. A block with a
   `user` also applies to requests naming none, one without to every
   user: requests for the domain with no user, other users named in
   blocks and an unnamed one are resolved before and after, and those
   that change are listed in the Pick dialog, where Remember then starts
   unticked (so a block for a user always lists requests naming none,
   unless the request remembered named none). Nothing is
   remembered for a domain with `*`, or if the file no longer resolves
   the request to the same block. A store's answer is checked as in a
   lookup (user, password, ref), and any exception of a store gives
   the Lookup dialog again with its type only.

Back returns one step; the whole sequence is shown at most
`POINT_ROUNDS` times. The store is never written. Only `gtk` offers it
for now; the terminal may later, with the same engine code.

### 7.2 What dialogs show

Confirmations and typing dialogs show at most three lines:

```
NAS mount script wants the password of alice for myhost[sudo]
to run: mount /mnt/nas
started by: the script ~/bin/nightly.sh
```

- **Who**: when the deciding rule names a program, its label (or
  name); otherwise the description of who asks (§8.6).
- **What for**: the program's `text`, with `{command}` replaced by what
  the tool does (nothing else in it is special); else what the tool does
  (its command); else, without a tool, the program's arguments.
- **Started by**: the next program out from the one the rule named, or
  from the nearest when none was named. A program's `text` never hides
  it: any script could run another one under its label.

Nor does a program's `text` hide the user, the domain, "(name not verified)", or that
text was cut (at 100 characters, saying how much; paths keep their end,
with the name; the user a command runs as is never cut). Graphical
dialogs get lines of at most 90 characters: forms do not wrap, and would
hide the domain off the screen.

A name is verified if it is the executable's, or that of a script run by
a real interpreter. `argv[0]` is not: programs choose it. The mark is
shown when the program the deciding rule names has no
verified name; tools, set-uid, are not marked. This concerns what is
shown; rules match unverified names only by name (§8.4).

The command of a tool (`sudo`, `doas`, `pkexec`, `su`, `ssh`: a program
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
comes from, the processes with nearly whole arguments (800
characters of the nearest, 200 of the others), what each was taken for,
the origin, and the ruling with the rule that decided. Both dialogs share one deadline; with under 5 s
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
- The evidence is judged under the session lock on the entry as it is
  then, and only the pending save it is about is written: one already
  written, forgotten or replaced meanwhile is left alone.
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

## 7b. Rules

Permissions are thought of as "this program may use this password",
sometimes only after asking, sometimes depending on its arguments. The
processes above it serve to know which program is asking. Rules come
mostly from dialogs (§7.1a); the editor is mainly for review (§8.8).

### 7b.1 The model

- A **program** is a name for something that asks: a path (or a name
  given by a recognizer), and a label for dialogs.
- A **rule** says: this program, asking this way, for this password,
  gets allow, ask or deny.
- The **rule list** is ordered: `rules.toml` top to bottom, then each
  file of `rules.d` in file-name order. The first rule that fits
  decides; if none does, `otherwise` (ask unless changed).

This replaced 0.10's requesters, priorities, `final`, `trusted`,
`blocked` and per-credential `otherwise` (§7b.11).

### 7b.2 What is known of a request

Taken from the process chain (§8.1, §8.3):

| Fact | Meaning | Example |
| --- | --- | --- |
| tool | The nearest process, if it is a tool that asks for others: `sudo`, `su`, `doas`, `pkexec`, `ssh`, `git` (a `[recognize]` entry adds more) | `sudo` |
| command | That tool's arguments | `mount /mnt/nas` |
| steps | The other programs and scripts in the chain, nearest first, each with its arguments | `~/bin/nas.sh --mount nightly` |
| origin | Where the chain starts: `terminal`, `desktop`, `cron`, `service` (systemd), `ssh` (a remote login), `unknown` | `cron` |
| domain, user | The password asked for; the user may not be known yet | `myhost[sudo]`, `alice` |

### 7b.3 Files

```
~/.config/sesscred/config.toml        stores, dialogs, cache, [[credential]]
~/.config/sesscred/rules.toml         your programs and rules (dialogs and the editor write it)
~/.config/sesscred/rules.d/NN-*.toml  programs and rules of packages, one file per package
```

`rules.toml` is plain TOML and may be edited by hand. Dialogs, the
editor and `rule approve` keep its comments (§10.6); a rule also has a
`note`, shown in dialogs and the editor. `[[credential]]` blocks keep
`cache`, `stores`, `save`, `input`, `allow_session` and the store
lookups.

### 7b.4 Format

```toml
otherwise = "ask"

[program.nas]
label = "NAS mount script"
path = "~/bin/nas.sh"

[program.git]
path = "git"                     # no "/": matched by name

[program.backup]
path = "~/bin/backup.sh"

[program.rsync]
path = "rsync"

[[rule]]
program = "nas"
tool = "sudo"
command = "mount /mnt/*"
from = "cron"
domain = "myhost[sudo]"
user = "alice"
action = "allow"

[[rule]]
program = "nas"
domain = "myhost[sudo]"
action = "ask"
note = "check the mount point"   # shown in the dialog and the editor

[[rule]]
program = "rsync"                # rsync, but only when backup.sh runs it
under = "backup"
tool = "ssh"
domain = "nas[ssh]"
action = "allow"

[[rule]]
program = "none"                 # typed in a shell, no program of yours
tool = "sudo"
command = "apt *"
from = "terminal"
domain = "myhost[sudo]"
action = "ask"
```

| Key | Fits when | Left out |
| --- | --- | --- |
| `program` | that program is one of the steps; `"none"`: there are no steps | any program |
| `args` | that program's arguments fit (§8.4) | any arguments |
| `tool` | the tool is this one; `"none"`: the program asked sesscred itself | any |
| `command` | the tool's arguments fit | any |
| `from` | the origin is this one, or one of a list | anywhere |
| `under` | that other program is a step further out than `program`: "`program`, run by this one". A name, or `{ program = "A", args = "PATTERN" }` | whoever runs it |
| `only` | `true`: the steps are this program (and the `under` one) and nothing else | other programs may be above or below it |
| `domain`, `user` | the password fits (`domain` a pattern or a list) | any domain; any user |
| `action` | required: `allow`, `ask`, `deny` | |
| `note` | free text | |
| `id` | a short name records and a kind's memory go by (§7b.9) | |
| `type` | a kind of rule, which adds a condition and its own keys (§7b.8) | the plain rule |

A `[program.NAME]` has `label`, `path` (a file, or a name without `/`)
or `name` (a recognizer's name, a pattern), `args`, and `text` (what
dialogs say it does, `{command}` replaced). Patterns are those of §8.4.
The optional top-level `version` is 2.

### 7b.5 Deciding

1. Rules are tried in order. For each, sesscred matches the keys of
   §7b.4; if they fit and the rule has a `type`, its kind is asked
   whether its condition holds (§7b.8). A rule that does not fit, or
   whose condition does not hold, is passed over.
2. The first rule left decides, with the `action` written in the file.
3. If none is left: `otherwise`.

A decision is taken for every release (cache, store or typed); "ask"
needs an explicit yes, and "Allow for this session" turns an ask into
an allow (§7.1). When the user is not known yet, the walk has three
answers: fits, does not fit, may fit (the rule names a user, or its kind
says it depends on the user). The request is refused early only if the
first rule that fits says deny and no rule before it may fit; otherwise
the query goes on and every release decides again once the user is known
(a cache entry, a store's answer, what was typed), as does forgetting an
entry on a retry. An allow becomes an ask when the process chain changed
while it was read (`Ruling.lower`).

`sesscred rule explain DOMAIN [USER]` and the editor's **Test** show the
walk: for each rule, whether it fits and, if not, which key does not.

### 7b.6 Package files

A file in `rules.d` holds `[program.X]` and `[[rule]]` tables. Its rules
may name only programs of the same file (`under` too), each a full path
without `*`. Each file is complete by itself, and so is `rules.toml`:
to override a package rule, a rule for that program goes in
`rules.toml`, which comes first.

A package file is **approved** once seen: `sesscred rule approve FILE`
prints its programs and rules and records the file's name and the
SHA-256 of the bytes shown in `rules.toml` (`[approved]`). Until then,
and again after the file changes, its `allow` rules decide ask; its
`ask` and `deny` rules apply as written, and why it asks says "its file
is not approved yet". The editor shows package rules as a read-only
group.

### 7b.7 Warnings

Given by the editor and `sesscred config check`, and shown before a
dialog adds a rule:

- **Never applies**: an earlier rule fits everything this one fits
  (decided for `*` patterns, one pair of rules at a time).
- **Partly overridden**: an earlier rule with another action fits part
  of what this one fits. A note only: a narrow rule above a wide one is
  the normal way to write exceptions.
- A rule with a `type` may or may not apply, so it never makes a later
  rule "never applies"; it can itself be flagged by its keys.

Warnings change nothing by themselves (§10.5).

### 7b.8 Kinds of rule

A rule is three parts, and only the middle one can be extended:

1. **Who and what**: the keys of §7b.4, always matched by sesscred, so
   the warnings, the limits on package files and "explain" work for
   every kind.
2. **A condition**, from the rule's kind: "only between these hours",
   "at most three times a day". The plain rule has none.
3. **The action**, written in the file.

```toml
[[rule]]
type = "hours"                   # a kind
program = "backup"
tool = "ssh"
domain = "nas[ssh]"
between = "01:00-05:00"          # a key of that kind
action = "allow"                 # outside those hours: the next rule
```

A kind is a class (`rules.Kind`) registered by name: `TITLE`, `SETTINGS`
(as a store's, which check the file and give the editor its fields),
`check(request, memory)` answering `Holds`, `Ignore` (each with a reason
in words) or `DependsOnUser`, `decided(request, outcome, memory)` once
per request when it is over, and `describe()` for the editor's row.

- A kind sees the request of §7b.2 and its own settings, never the
  password. `check` has no side effects: a request is decided more than
  once, and the editor and "explain" run rules on recorded requests.
- Errors refuse: a kind that is not installed is a mistake in the file
  and stops sesscred; a kind that raises denies that request and names
  the rule. Neither is passed over, which could lose a deny. A kind must
  answer fast and without the network.
- What a kind remembers is kept by sesscred, per rule `id`, not by the
  kind; a lasting permission is always a rule in the file. Changing
  anything but `note` and the position starts it anew. When a request is
  about to be released, sesscred locks that rule's memory, asks `check`
  once more and calls `decided` before unlocking, so that two requests
  at once cannot both take the last of "three times a day".
- "Allow for this session" and package approval change another rule's
  answer, so they are not kinds.
- A kind that gives its own verdict instead of a condition was left
  out: the file would no longer say what happens.

No kinds are installed yet, and the entry point group `sesscred.rules`
opens once two real ones (say hours and a daily limit) have proved the
interface; the memory, `decided` and its lock come with them (§16).

### 7b.9 Details

- **Exact values.** `*` is always a wildcard, so a rule made from a
  request whose arguments contain `*` would be wider than the request.
  Exact values are written apart: `args = { exact = ["--mount", "a*b"] }`,
  and likewise `command`, `domain` and `user`. Dialogs write the exact
  form; it is turned into a pattern in the editor. `user = { exact = "" }`
  is a password without a user: "Always…" writes it for one, since a rule
  without `user` is for every user.
- **Which step.** A rule fits when some step fits `program` and `args`;
  with `under`, when also some step further out fits it; with `only`,
  there are no other steps. If a program appears twice in the chain, any
  fitting pair will do. When a `[program.X]` and the rule both have
  `args`, both must fit the same arguments: those of either of the
  step's two names (§8.3).
- **Rule ids.** Each rule may have an `id`, a short random name. Records
  and a kind's memory go by it, so they follow a rule that is moved. One
  is added to each rule that lacks it when the file is written anew
  (§10.6).
- **A chain that changed while it was read, or was not read whole.** Each
  process is checked again (PID, start time, parent, executable,
  command line and where that is in memory: `exec` keeps the first two) after reading it. What could
  not be read is unknown: a key that needs it does not fit. An allow
  becomes an ask, and there is no "Allow for this session" nor "Always…",
  if a process changed or went away, if nothing could be read, or if
  there are more than 32; not if what is missing is further out than the
  terminal emulator or the origin, where the request ends anyway.
  Processes of other users that /proc hides (`hidepid`) count as the end
  of the chain: they can never be read there.
- **Writing the files.** Dialogs, the editor and `rule approve` take a
  lock, read the file again, apply their one change and replace the file
  in one step; a change made on a copy that has since changed is refused
  (§10.6).
- **Nobody to ask.** When no dialog can be shown or nobody answers in
  time, ask refuses. Recording such a request as "could not ask", so
  that a cron job that failed for this shows on the Requests page, is
  left for later (§16).
- **Explain and Test are simulations when not run live.** `rule explain`
  uses the chain of the place it runs from. On a recorded request, the
  editor walks the rules with what the record holds, and what it cannot
  know then (a kind's condition) is "depends".

### 7b.10 Rules from dialogs

"Always…" (§7.1a) proposes the narrowest rule for the request:

- **Program**: the outermost step, the program that you or cron started.
  A program not yet defined gets a `[program.NAME]` named after its file.
  A program sesscred cannot verify, or that is not a full path, gets no
  rule, nor does a request whose processes changed while they were
  read; the dialog says why.
- **Arguments and command**: exactly those of the request.
- **Origin** and **password**: the request's.
- **Place**: just above the first rule that would otherwise decide the
  request; when that rule is in a package file, or nothing decides, at
  the end of `rules.toml`.

**A program that asks for the first time.** When no rule covers a
request, `otherwise` decides and the dialog says so ("No rule covers
this program yet"). It can be answered once, for the session, or with
"always…"; or answered now and decided later: every request asked about
is recorded (§8.7), and the editor's **Requests** page makes a rule from
a record. This is what every "ask" does, whichever rule led to it.

### 7b.11 Converting from 0.10

No migration inside sesscred: `tools/convert-rules.py` converts a 0.10
configuration once.

| 0.10 | Becomes |
| --- | --- |
| `[requester.NAME]` with `chain` | `[program.NAME]` with `path`; the rest of the chain becomes `tool`, `command`, `args`, `from` in its rules |
| `allow`, `ask`, `deny` lists | one rule each |
| `priority`, `final`, "strictest on a tie" | the order of the list |
| `trusted`, `blocked` in a block | rules for that program and that block's domains, placed first |
| `otherwise` in a block | a rule for that domain without a program |
| a chain naming two programs | `program` and `under` |
| a chain naming three or more programs | not expressible; the script reports it |
| `requesters.d` | `rules.d` |

The script puts the rules in an order that gives 0.10's decisions:
`blocked` and `final` denies; then `trusted`; then each requester's lists
by descending `priority`, deny before ask before allow on a tie; then a
block's `otherwise`. It then decides every recorded request, and every
pair of old requester and domain, with the old and the new rules, and
lists each difference and each chain it could not convert. It never
widens a permission without saying so. A configuration with 0.10's
permission settings is refused with a message naming the script (§10.3).

### 7b.12 Flaws and risks

1. **The list grows.** Exact-argument rules from dialogs pile up, one per
   sudo command. Merging rules that differ only in arguments into one
   pattern, and "not used" (no recorded request reached the rule), are
   left for later (§16).
2. **"Program in the chain" is broad.** A rule for `git` also applies
   when a script you did not think of runs git; a rule for `make` covers
   everything make runs. The outermost program by default, `only = true`,
   and the editor's list of recent requests a rule decides limit it.
3. **Two programs per rule at most.** A chain of three named programs
   cannot be written; the conversion script reports such chains.
4. **The origin is a guess from ancestors**: cron by the name of a root
   process, `at` and systemd timers count as service, tmux as terminal.
   The dialog and `sesscred requester` show what was found.
5. **Warnings are per pair of rules.** A rule covered only by several
   earlier rules together is not flagged.
6. **Your catch-all rules hide package rules.** A rule such as "any
   program, `myhost[sudo]` → allow" comes before every package rule for
   that domain. The warning says so.
7. **Package approval asks again after every update** that changes the
   file, and a package could write `rules.toml` itself: approval guards
   against rules never seen, not against a program that means harm.
8. **Records end at logout** unless `keep_requests = "disk"`, which
   writes command lines, which may hold passwords, to a file.
9. **One click makes a lasting allow.** Mitigated by the second dialog
   showing the rule, Cancel as its default, and the Requests page. Any
   program running as you can also write the files itself.
10. **sudo's own cache** still lets later sudo commands in a terminal run
    without asking sesscred, whatever the rules say (§7).
11. **Late refusal when the user is unknown**: you may choose a user and
    then be refused (§7b.5).
12. **GTK3** gets maintenance only, and PyGObject comes from system
    packages. sesscred's own dialogs start a Python with GTK for each
    question (some tenths of a second), and the other dialogs are kept
    working as fallbacks.
13. **Recognising programs stays a guess** (§8.3). The table cannot read
    every command line (clustered options, `--opt=value`), so it gives up
    often and the program is then the interpreter. A program can rewrite
    its own arguments, and what a recognizer reads from the environment
    or the control group is inherited by children.
14. **Extension points cost something**: kinds and recognizers are
    interfaces to keep stable, others' code runs in every decision, rules
    with a condition weaken the warnings, and what a kind remembers is a
    state to look at to know what will happen.

## 8. Requester identification

### 8.1 The process chain

sesscred walks the process tree upwards and keeps, for each process,
its PID, parent, start time, executable, command line, working directory,
controlling terminal, whether it runs as another user and its control
group, read from `/proc/PID/{stat,cmdline,exe,cwd,status,cgroup}`.

- Start: the parent process for the `sesscred` command and for
  `sesscred-askpass` (whose parent is `sudo` or `ssh`); the calling
  process itself for the library.
- End where the system begins, without a list of names: the chain is
  cut after the first of the run of other users' processes that ends it,
  with none of the user's above (a daemon: the display manager's session
  child, root's `sshd` or `cron`); the walk also stops after the user's
  `systemd --user`. Set-uid programs the user started (`sudo`, `su`,
  `pkexec`, `firejail`, even two in a row) have the user's processes
  above them, and stay. Inside such a run, only a shipped tool goes by
  its name: another name a process there gives (`cron`, a wrapper)
  cannot set the origin; it is a step like any program. The owner is the kernel's word; a list would
  never be complete (`lightdm`, `gdm`, `sddm`... need none).
- Also at PID 1 (not kept), at a process that cannot be read, after 32
  steps, or on a cycle.
- The control group (`session-2.scope`, `app-….scope`,
  `user@UID.service/…`) is kept as a hint only: it exists under systemd,
  and the user can move their own processes between groups.
- `exe` cannot be read for processes owned by another user or running
  set-uid, such as `sudo`. Their path is then taken from `argv[0]` and
  is marked *unverified*.

### 8.2 What each process is called

Each process gets a **path**, used for matching and display:

- If it is an interpreter running a script, the path is the script,
  made absolute as said below. Interpreters:
  `sh bash dash zsh ksh mksh fish tcsh csh` and `python* perl ruby node
  php lua tclsh`, recognised by the basename of the executable or of
  `argv[0]` (so `#!` scripts are recognised too). The script is the
  first argument that is not an option, knowing which options take a
  value (`-o`, `-O`, `--rcfile`, `-W`, `-X`, `-I`, …). Options that
  mean "inline code" or "read stdin" (`-c`, `-e`, `-E`, `-s`, `-m`,
  `-r`, `-`) mean there is no script. After a long option it does not
  know (not in `value_options` nor `flags`, without `=`), an argument
  that is not an option may be its value: the script is not guessed and
  the interpreter is the program.
- A script given by a **relative path** may have changed directory since,
  so the working directory does not say where it is. In order:
  1. A shell keeps its script open: `/proc/PID/fd/255` (bash) or 10 to 12
     (dash, BusyBox) is the kernel's word. The path as given is kept if
     it leads to that file (a link keeps its name); else the file's own
     path, if it has the same name. Two such files (one inherited): not
     sure.
  2. The `PWD` of the environment it was started with, if that directory
     holds the script and the working directory does not hold another of
     that name.
  3. Else the likely path is shown, and the name is **not verified**: no
     rule with a full path fits it, and "Always…" makes none.

  A subshell (a fork: the same arguments at the same address) has its
  parent's name. The program of a `[recognize]` entry of the user's (a
  jar) counts as sure while the process is in the directory of its `PWD`.
  Of an environment only `PWD` is kept, and it is read only for a process
  with a relative path among its arguments.
- An interpreter of the user's that renamed itself (`setproctitle`:
  `python3.13` showing only `cinnamon-launcher`) has no script among
  its arguments. Its name is looked for in the `PATH` it was started
  with: its own (`/proc/PID/environ`), or, when renaming wrote over the
  whole environment, its parent's if that is the user's and not a
  service manager that only adopted it (a guess: the parent may have
  changed its PATH since it started); never a
  default `PATH`, which may hold another program of that name. With a
  `/`, it is looked for from its working directory. Not in another root
  directory or mount namespace (a container, a sandbox: their files are
  not ours), and the environment is read only for such an interpreter
  (environments hold secrets). The first file found counts only if its
  `#!` line (through `env`) names an interpreter of the same kind as
  the executable, and its directory is resolved as `/proc` resolves
  paths (`/bin` is `/usr/bin`). Recognition then takes that file for
  the program the interpreter runs, marked *inferred* and not verified:
  it is shown as *probably* that program, no rule matches it by its full
  path (`path` or `name`), and no rule is made from it (the name and `PATH` are the
  process's own word). Never for another user's process. The result is
  kept in the record, so a replay does not depend on the files later.
- Otherwise, the path is the executable.

The process's **arguments** are the command-line words after the script
(for scripts) or after `argv[0]` (for programs), joined by spaces.

### 8.3 Recognition: tool, programs, origin

`recognize.py` turns the chain into the **facts** rules are matched
against (§7b.2):

- the **tool**, when the nearest process asks on behalf of others
  (`sudo su doas pkexec ssh git`), and its arguments, the **command**;
- the **steps**: the other programs and scripts, nearest first;
- the **origin**: `terminal`, `desktop`, `cron`, `service`, `ssh` or
  `unknown`.

What a process is comes from one table of entries, the first that fits
deciding: the user's `[recognize.NAME]` tables (in `config.toml`), then
recognizers (a plug-in interface, not open yet), then the shipped ones.
The shipped entries are data, not code: `recognize.toml` in the package,
in the user's format, so that what sesscred knows can be read, copied
and overridden: a user's entry with a shipped NAME replaces it (it is
not tried after), and `off = true`, alone, turns it off (an error for a
NAME nothing ships, so a typo is not silently ignored). Recorded
requests are cut at origins of the same table (§7b.9), so the editor's
simulations follow it. Adding a desktop needs no code. The
code keeps only the logic: the `systemd --user` check, the system
directories of tools, which names are believed, and multi-call
programs. The interpreters `process.py` describes a command with are the
shipped `runs` entries too, so there is one list.

An entry has a `path` (a pattern, or a list of them; `versions = true`
lets a version number follow, so `python` matches `python3.13`), or a
`regex` on the name without its directory, and a role:

- `runs`: an interpreter; its program is the first argument that is not
  an option (knowing which options take a value), the value of an option
  (`java -jar`), or the argument after a word (`uv run`). Options meaning
  "inline code" (`-c`, `-e`...) mean nothing to name: it is looked
  through. `attached` options take a value only joined to them
  (`perl -i.bak`); `flags` are the long options without a value (their
  `--no-` forms too), needed only when an argument that is not an option
  follows; a `shell` reads `+o` as an option too.
- `wrapper`: looked through (`env nice ionice nohup setsid stdbuf timeout
  time flock xargs chrt taskset`).
- `tool`: as above.
- `origin`: where requests start (session and window managers, desktop
  shells and panels such as `cinnamon` or `xfce4-panel`, cron,
  `systemd --user`, sshd); the chain is cut there. For a command run
  over ssh without a terminal, the login's own `sshd-session: alice@notty`
  runs as the user with an executable that cannot be read: directly
  below root's sshd it is part of the origin, not a program.

An `argv[0]` name counts for a tool, wrapper or origin only when the
executable cannot be read because the process runs as another user (its
effective user ID in `/proc/PID/status`: `sudo` set-uid, root's cron); a
process of the user's that made itself not dumpable cannot be read either,
and is not believed. Such a process of another user whose command line
was rewritten (`/usr/sbin/CRON -f`, `sshd: alice@pts/0`) matches a
full-path entry whose last part is a plain name by its kernel name
(`comm`). A program's `name` (a recognizer's identity) fits only a name a
recognizer gave or a verified one. `systemd --user` is the user's service
manager only if its executable, when readable, is `systemd`. Built-in
tools that can be read must also be
under `/usr/`, `/bin/` or `/sbin/`: a script of the user's called `sudo`
is a program. A process nothing recognises is itself the program, with
all its arguments: which argument is the program is never guessed.

The chain is cut where the request comes from: at the first origin, or,
when the nearest process has a terminal, at the first process outside it
(the terminal emulator, tmux), the origin being `terminal`, or else
where the system begins (§8.1), with origin `unknown` unless an entry
names it: a daemon's processes are never programs of a request. Entries
are still needed for what runs as the user below that point (the
desktop's shell, panels, launchers), and to name the origin. Inside,
wrappers and interpreters with nothing to name are looked through, and a
process running exactly its parent's command (a subshell such as `$(…)`)
is kept once, unless it is another script of the same relative name
(`./build.sh` running `./build.sh` in another directory) or may be one.
`~` in a `path` is the home directory from the password database, never
`$HOME`, and paths are compared after resolving symbolic links.

A process is not always the program (`python3 backup.py` is backup.py,
`java -jar app.jar` is app.jar), and no list of interpreters is ever
complete. So recognition has three layers:

1. **Never guess.** A process nothing recognises is itself the program,
   and everything it was given is its arguments; so is a known one with
   an option sesscred does not know. Rules still work, since the real
   program is then in the arguments, and a program can be told apart by
   them: `[program.accounts]` with `path = "java"` and
   `args = "-jar /opt/accounts/app.jar *"`.
2. **One table**: the built-in entries and the user's
   `[recognize.NAME]` (`config.toml`; never package files, since an
   entry changes how every rule fits).
3. **Recognizers** (`recognize.Recognizer`, entry point group
   `sesscred.recognizers`), for what a command line cannot tell: the
   application of a flatpak or desktop launcher, the systemd unit of a
   service, a Python module run with `-m`. A recognizer is given one
   process and answers what it is (a name such as `flatpak:org.example.App`
   or `unit:backup.timer`, which a `[program.X]` `name` fits), or
   nothing. It must be fast, have no side effects and never see the
   password; one that raises denies the request.

- **Both names fit.** A `[program.X]` fits a step by its recognised name
  or by its executable, each with its own arguments, so a rule written
  before an entry existed keeps working, and a deny for `java` still
  covers every jar. A rule's `args` are tried with both.
- **A program working through a child** is a child step: "rsync, but
  only when backup.sh runs it" is `program` and `under`.
- **Seeing it**: `sesscred requester` and "explain" say, for each
  process, what it was taken for and by which entry.

The plug-in group opens once a desktop-launcher and a systemd-unit
recognizer have proved the interface. With it comes reading each
process once per request: what a recognizer asks of a process
(environment, control group, open files) read from `/proc` the first
time and kept, a failed read too, so every recognizer sees the same
facts (§16).

### 8.4 Patterns

Rules (§7), programs and recognition entries use one pattern language:

- One wildcard, `*`, matching any run of characters; everything else,
  including `[`, `]` and `?`, is literal. A path pattern containing `/`
  is matched against the full path; otherwise against its basename.
  `{ exact = "..." }` is literal throughout.
- Arguments: a string is matched against the arguments joined by spaces
  (`""` or `[]`: none), so `"--mount *"` also fits `--mount x --force`. A
  list has one pattern per argument, the same number; a final `"..."`
  stands for any more. `{ exact = [...] }` is literal. Empty arguments at
  the end of a command line cannot be told from padding and are not seen.
- Unverified paths (§8.1) only fit basename patterns: write `"sudo"`, not
  `"/usr/bin/sudo"`.

`sesscred requester [show DOMAIN [USER]]` prints the chain as sesscred
sees it from where it is run, what each process was taken for, the
origin, and, with a domain, the ruling; `sesscred rule explain DOMAIN
[USER]` walks the rules.

### 8.5 Requester fingerprint

What "the same requester" means for §7.1: the SHA-256 of a canonical JSON
of the origin, the tool, whether its name was verified, its command, and
each step as (name, arguments one by one, verified). No PIDs, no terminal
device. So the same script with the same arguments matches from any
terminal window; other arguments, a verified path instead of an
unverified one, or the same command started from a launcher do not.

### 8.6 Readable description

When the deciding rule names no program, the "who" of every dialog says
in words who asks, from the facts, in English: *the script
~/bin/mount-nas.sh, through sudo (run from a terminal)*.

- The tool is "through NAME" when something else started it.
- A script is named by its path (home as `~`), a program by its name,
  with "(unverified)" when its executable could not be read.
- The context is the origin: "run from a terminal", "run from the
  desktop", "run by cron", "run from a service", "run from an ssh login".
- Nothing left in a terminal (a shell, `bash -c`) is "a command typed in
  a terminal": sesscred cannot tell more.

Like the rest of §8 it is advisory, and all text is sanitised (§12.9). A
program's label replaces the sentence when the deciding rule names one.

### 8.7 Recorded requests

A record of a request says: time, domain, user (of a typing dialog, the
*requested* one), the tool and the steps (nothing is recorded if there is
neither), the origin, the description (§8.6), how it ended and, if the
user saved it, so and an id. Never what was typed. Records written by
0.10 have no tool: their first process is taken for one as recognition
would.

It also keeps the whole chain as read (§8.1): each process's executable
(when it could be read), command line, kernel name, working directory,
terminal, whether it runs as another user, control group, and where its
script was (§8.2), which the disk may not say later. A record says too
if the chain changed or was not read whole (§7b.9): its simulation lowers
an allow as live, and no rule is made from it. A
simulation recognizes it again with the table in use, so a change of
`[recognize]` shows exactly, and the Requests page can show every
process and what it is taken for. A chain with a text over 1000
characters is left out (the record is used as an older one, from its
steps): cut, it would recognize something else. Records of 0.11 and
earlier have no chain.

| `remember_requests` | Records |
| --- | --- |
| `"asked"` (default, = `true`) | every request that showed a confirmation or typing dialog, and those the user saves |
| `"saved"` | only requests the user saves |
| `"all"` | also those decided without a dialog (answer "allowed, not asked"...) |
| `"none"` (= `false`) | nothing |

| `keep_requests` | Where |
| --- | --- |
| `"session"` (default) | `requests.json` in the runtime directory, only if `$XDG_RUNTIME_DIR` is in use and is a tmpfs (by its device in `/proc/self/mountinfo`; unknown counts as no). At most 20 not saved, ignored after 24 hours; at most 50 saved, until logout. Erases a file left on disk. |
| `"disk"` | `requests.json` in the state directory: at most 200 not saved and 50 saved, none older than 30 days. A dangerous setting: command lines may hold secrets of other programs. |

Either file is 0600, though programs running as the user can read it.
Old ones are erased when a dialog is shown or `requester recent` runs;
with `"saved"` those not saved, with `"none"` all, as does `requester
clear` (in both places). When the saved ones are full, saving is refused
rather than dropping the oldest; the same request (credential and
processes) replaces the earlier one, also when saved, and stays saved,
and marked (below), if it was. A chain with a text over 1000 characters
is not recorded: cut, it would give a wrong rule. A record is walked as recorded,
but its chain is cut at the first verified process an origin entry in
use now matches by its executable (the user's, or a shipped one not
turned off): one recorded before that entry existed (or by 0.10)
may go past the desktop, whose shell would otherwise be its outermost
program.

**Save request**, in a confirmation's More… (§7.2), records the request
and shows the dialog again without the button, saying so or why it could
not be saved. It releases nothing and changes no answer: the final one is
added to the record. The dialog shown again has at least 15 s, even if
little of the shared timeout was left (counted in the wait for the lock).
It is offered unless `"none"`, when a record can be made and the timeout
is at least 15 s. kdialog has no room for it.

`sesscred requester mark [DOMAIN [USER]]`, run in a script, saves the
chain that runs it: for kdialog and requests that show no confirmation.
It writes to standard error only: the script's output may be data.

`sesscred requester recent` lists the records (`*`: saved), each with
what the rules would decide for it now.

### 8.8 `sesscred edit` (also `sesscred requester edit`)

A GTK3 window (PyGObject; text is always set as plain text, never as
Pango markup) with a sidebar of pages: Rules, Requests and Programs for
`rules.toml` (`editor/rules_edit.py` decides,
`editor/gtk_view.py` shows), and Passwords, Stores, Dialogs, Cached
and Recognize for `config.toml` (§8.10, §8.11; `editor/gtk_config.py`
and `editor/gtk_recognize.py` show, `editor/recognition.py` decides). The
modules without a toolkit decide and write; the `gtk_*` modules show,
sharing `editor/gtk_common.py`. It reads no password, asks no store and
takes no session lock; only the Cached page opens the cache, to list
names and forget. Without PyGObject or a display: exit 3.

- With an invalid configuration it only shows the error: a bad file stops
  sesscred, and must not be added to.
- The rules pages keep their changes, in one `RulesFile`, until Save;
  the `config.toml` pages make one change at a time and write it at
  once, and leaving such a page with a change asks first.
- Settings marked dangerous can be changed only with "Allow dangerous
  changes", off at each start.
- `[look] font` (`"Family 12"`) sets GTK's font for the window; unset, the
  desktop's.
- A rule's or a program's form that was changed and not applied is applied
  by itself before another row is chosen, another change is made, Save, or
  closing. If it is not valid, the editor stays on it and says why. Any
  other refresh keeps what was typed; only Revert, or deleting that rule
  or program, forgets it.
- New never replaces: a name already used (for `[recognize]`, a shipped
  one too) is refused.
- Read again reads `config.toml` too and shows its pages anew.
- The mouse wheel never changes a choice it passes over.
- A confirmation lists what the change does in words, what it gives
  that was not given in red first, and the file's diff in an expander.

The rules pages:

- **Rules**: the list in order, each row read as a sentence, package
  rules as a read-only group, `otherwise` last; a form below the list
  for the selected rule, with Move up/down, Duplicate and Delete, its
  warnings, and how many recent requests it decides. **Test a request**
  walks the rules for a recorded request or a typed domain (§7b.5).
- **Requests**: what was asked recently (§8.7): when, who in words,
  which password, what was decided and by which rule. Selecting one
  selects its rule; a rule can be made from it, as by "Always…"
  (§7b.10). Below, its recorded chain (§8.1), recognized again with the
  table in use: each process, whether it runs as another user, what it
  is taken for and by which entry (grey outside the request).
  Recognize… opens the Recognize page on the entry deciding the
  selected process, or a suggested new one: its executable when read
  (a name otherwise), as the desktop if it is a program under `/usr/`
  in the login session's control group (`session-N.scope`), else to
  look through: a suggestion to check, never saved by itself.
- **Programs**: name, label, path or name, arguments, and how dialogs
  show it.
- Before saving, the confirmation lists the rules added, removed, moved
  and changed, and the recorded requests decided otherwise. It warns in
  red when a password may now be given without asking: a recorded
  request would get one, an allow rule was added or changed, or, while
  something allows (an allow rule, `otherwise`, or an approved package
  file's allow rule), a rule that asks or denies was removed, changed or
  moved below an allow rule, or a program a rule names changed. If `rules.toml` changed on disk,
  nothing is saved, and Revert reads it again.
- In a form, `[]` for the arguments means none at all, an empty field
  any: `args = ""` is shown as `[]`.

The Recognize page (`config.toml`): your `[recognize.NAME]` entries,
then the shipped ones in use (grey), as tried; a form for the one
selected (a shipped one's is its copy: saving it replaces it), Turn
off (`off = true`) and Remove. What a change does is replayed on the
recorded requests (their chains, §8.7) with the configuration before
and after: every request whose programs, origin or decision would
change is listed, and one that gets more (deny → ask → allow) in red,
as a confirmation's warning. Changing or turning off a shipped entry,
and a new role `wrapper` or `tool`, are dangerous changes: they take a
process out of what rules can name.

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
- The whole must be a valid configuration with its rules files. It is
  written atomically, private, keeping the mode and following a symlink,
  and only over the file that was read.
- tomlkit (extra `edit`) is only needed to change a key that is there, or
  in an inline table.

### 8.10 The Passwords page

The Passwords page changes the `[[credential]]` blocks through §8.9,
and `[defaults]`. `editor/credentials.py` decides, without a toolkit;
`editor/gtk_config.py` shows. It reads no password and asks no store.

- The blocks in order; those that certainly never match (an earlier block
  for any user, or the same one, takes every domain they name) in grey.
- A form: domains, user, each policy setting (empty: not set, with what
  applies then and where it comes from), and a lookup for each configured
  store (text, or an inline table).
- Store and writer lists are checklists; ordered lists have
  Up/Down controls. User is Any / This user / No user. Known lookup
  shapes have separate fields (such as KeePassXC URL, title and login);
  unknown plug-in lookups remain text or raw TOML.
- Shown live: why it cannot be saved, what it gives that was not given,
  the change.
- *What it gives* compares the policy before and after for sample
  requests: each block's domains, `*` read as `x`, with its user and with
  none; the recorded requests; one other domain. A policy gives more when
  typing or "this session" is offered, a store may save typed ones, or it
  is cached longer. It is a
  help, not a proof: a domain only a pattern matches may not be sampled,
  and the window says so. It is shown in red, and again when confirming.
- The user and lookups are written as typed, spaces included; `""` is an
  empty user (only requests with none). Unchanged fields keep their value.
  A lookup starting with `{` must be a valid inline table. Save is off
  while the block would be written as it is.
- Forms use human labels for the settings; tooltips retain their TOML
  keys. The uncommon `input` and `allow_session` settings are
  in an Advanced fold, opened automatically when one is explicitly set.
- Add (last), remove, up, down and reload; every change is shown (§8.12)
  and asked, the default no.
- *Try a domain* shows the block and policy that would apply
  (`config explain`).
- Help (`editor/help.py`, both pages): each field and button has a text,
  shown in a tooltip when the pointer rests on it. The
  settings' texts are their descriptions in `config.py`, as `config
  example` prints them, with a few words on how to type them.
- One unsaved change at a time: leaving a page with one asks first.
  Leaving it that way, Discard, Reload, Read again and every save read the
  files again and show the pages anew. Otherwise changing page reads
  nothing: a file changed outside is noticed when saving, and not
  written over.

### 8.11 The settings and Cached pages

**Settings** (`editor/general.py`): every other setting, made from the
schemas: `[defaults]` (on the Passwords page), `[prompt]` and `[look]`
(Dialogs), `[session]` (Cached), and `[store.NAME]` (Stores) for each
store, including the installed types with no table yet.
`[recognize.NAME]` tables have their own page (§8.8).

- The forms are made from the schemas (`Setting`): a check function says
  how its value is typed (`kind`: bool, text, int, choice with its
  options, list, cache), else the value is typed as TOML. A new setting,
  or a store plug-in's, appears by itself, with its description as help.
- Finite choices and name lists use drop-downs or checklists; numbers are
  typed.
- Empty is not set; beside each field is what applies then.
- Sections have one-line explanations and human titles; defaults are
  said in words. Uncommon settings use the same Advanced fold.
- Stores can be added (a name and a type: `[store.NAME]` with `type`) and
  removed; removing one still in use is refused by the configuration's
  check.
- Changes go through §8.9 and are shown and confirmed as on the
  Credentials page, with what they loosen in `[defaults]`.

**Dangerous settings** (`Setting.dangerous`) can only be changed after
ticking *Allow dangerous changes*, off each time the window opens: a
command store's `get`, `save` and `start`, KeePassXC's `socket`,
`session.backend`, `prompt.keep_requests`. They run programs, decide who
gets or keeps secrets, or keep command lines on disk. Their fields are disabled, and a change that
sets, changes or unsets one cannot be saved, nor a block or a store
holding one be removed or moved, until it is ticked. The toggle only
prevents mistakes: what a block covers (domains, user, lookups) is not
guarded. Every change is shown before it is written.

Old names (`[source.NAME]`, `sources`, §10) are read and kept. A changed
`sources` is written under its new name, and the old one removed; a `[source.NAME]` table keeps its name (a `[store.NAME]`
beside it would be an error). A store that exists without a table (an installed type) is
*reset to defaults* by removing its table.

**Cached** (`editor/cached.py`): the configured cache
(or `-n NAME`), by domain and user, from `Cache.keys()`, which reads key
descriptions only: the window never holds a password. Forget the
selected entries, or all, after asking.

### 8.12 Showing a change

Every page shows a change the same way (`editor/summary.py`), in the
pane under its form as it is typed, and in the dialog that asks before
writing, whose default is no:

1. What it gives that was not given (§8.10), in red, in words: "nas for
   alice: cached until logout (was: not cached)".
2. **What changes**, one line per setting, block or table: the file
   before and after are parsed and compared, so comments and layout do
   not count. Tables are named by what they are for (Defaults, Dialogs,
   Cache, Recognize "x", Store "y"); blocks by number, domains and user;
   added, removed and moved blocks are found by content ("Block #1 (b):
   moved from #2"), a block whose settings changed by its domains. Values
   longer than 200 characters are cut.
3. **The change to the file**, the exact diff with the file named once,
   one click away (*Show the file change*) in the dialog: what is
   written, for whoever audits it.

The words are a reading of the change, not the change: the exact text is
always one click away before writing.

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

Several programs may hold the same wrong password and retry at once.
What is wrong is therefore judged under the session lock, on the entry
cached then: a password cached since the caller got its own is handed
out (after the rules), not marked refused. The caller's own password is
known from its last hand-out record (`handed.json`, below; the askpass
helper keeps one too), or from the refusal git or python-keyring
signalled; it is then marked refused, and its store item offered for
update, even if the entry is gone. Without either, it is taken to be the one cached when the
retry began.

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

`handed.json` holds one record per domain, user, asker identity and
`[[question]]` (§13.4), for 10 minutes, though only the first 60 seconds
make sesscred ask:
time, origin, item label and reference, a keyed digest, and whether the
user said it was right (that very password: another one handed out later
is not). It never contains a password. Old records and
dead processes are purged; a record marked right remains only while its
process lives. The file has a short lock of its own, held only to read
and write it, so a cache hit never waits behind another query's dialog.
Recording a hand-out, or checking for one, never fails the query: if
the file or its lock cannot be used, the credential is handed out as
before. If a hand-out cannot be recorded, the file is removed: an older
record would make every retry of that caller give the same password.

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

Not done, by choice: the store is updated when the user presses Update,
not only once the new password has worked (a pending update, like the
pending saves of §7a.2, would be possible); no guessing for
python-keyring, git and askpass; and sesscred never watches exit codes,
sends desktop notifications, or tries a password against the server
before handing it out (that could lock the account).

## 10. Configuration

### 10.1 Goals

The configuration must be easy to read and to write by hand, and later
by a helper command. Hence: one file for settings and one for rules
(plus package rule files, §10.6), few concepts, every setting
optional with a sensible default, no version numbers to keep in step,
strict checking with helpful messages, and commands that explain what
the file means for a given domain.

### 10.2 File

- Format: TOML.
- Location: `$SESSCRED_CONFIG`, else
  `$XDG_CONFIG_HOME/sesscred/config.toml` (normally
  `~/.config/sesscred/config.toml`). `-c FILE` overrides both.
- No file at the default location means all defaults (besides the
  rules files beside it, §10.6): no stores, the
  dialog only, everything cached for the session. A file named by `-c`
  or `$SESSCRED_CONFIG` that does not exist is an error.
- The file must be owned by the user and not writable by group or
  others; otherwise sesscred refuses to run (exit 2). It never needs
  to contain secrets.
- An optional top-level `version` (1 or 2) is accepted; it is never
  required.

### 10.3 Structure

```toml
[session]
backend = "keyring"   # the only backend in v0.1
name = "default"      # cache name; -n NAME overrides it

[prompt]
ui = ["gtk", "zenity", "kdialog", "yad", "tty"]   # first usable one
timeout = 120                               # seconds; then "cancel"

[defaults]              # applies to every domain...
stores = ["keepassxc"]
cache = true

[[credential]]          # ...unless the first matching block says otherwise
domain = "myhost[sudo]"
user = "alice"
keepassxc = { url = "http://myhost.example", title = "My laptop" }

[[credential]]
domain = ["*.example.com", "example.com"]
keepassxc = "https://example.com"
cache = "8h"

[recognize.chronic]     # look through chronic, like nice
path = "chronic"
role = "wrapper"

[store.keepassxc]
unlock = true          # ask KeePassXC to show its unlock dialog
```

and, beside it, `rules.toml`:

```toml
otherwise = "ask"

[program.mount-nas]
label = "NAS mount script"
path = "~/bin/mount-nas.sh"

[[rule]]
program = "mount-nas"
tool = "sudo"
domain = "myhost[sudo]"
action = "allow"
```

Top-level keys and tables:

| Key | Type | Meaning |
| --- | --- | --- |
| `version` | integer | Optional; `1` or `2`. |
| `[session]` | table | `backend` (string, default `"keyring"`), `name` (string, default `"default"`, `[A-Za-z0-9._-]{1,64}`). |
| `[prompt]` | table | `ui` (list, default as above), `timeout` (seconds, default 120, 5–3600), `details` (§7.2), `remember_requests` and `keep_requests` (§8.7). |
| `[defaults]` | table | Any policy setting of §7. |
| `[[credential]]` | array of tables | `domain` (pattern or list of patterns, required), `user` (string), any policy setting of §7, and one lookup key per store (`keepassxc = …`). |
| `[[question]]` | array of tables | `text`, `domain` (required) and `user`: which password an askpass prompt means (§13.4). |
| `[recognize.NAME]` | table | `path` (or `regex`), `versions`, `role` and the role's keys (§8.3). |
| `[store.NAME]` | table | Settings of that store (§12.8 for KeePassXC). |

Domain patterns use the same single wildcard as other patterns (§8.4):
`*`; `myhost[sudo]` is literal.

The settings 0.10 had for permissions (`[requester.NAME]`, `requesters.d`,
`requester_dir`, `trusted`, `blocked`, `otherwise`, `confirm`, `wrappers`,
`scope_limits`) are errors that name `tools/convert-rules.py`, which writes
the rules that do the same and checks them against 0.10's own decisions.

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
patterns or durations, rules naming programs that are not defined,
stores that are not installed, and lookup keys for stores that do not
exist are all **errors**: sesscred refuses to run with that file (exit 2)
and says where the problem is. The only warnings are about rules hidden
by earlier ones (§7), which change nothing by themselves.

Commands:

- `sesscred config check [FILE]` — validate and report all problems.
- `sesscred config explain DOMAIN [USER]` — show which block matches,
  the resulting policy with the origin of each value
  (block / defaults / built-in), and the store lookups.
- `sesscred config question TEXT` — show which `[[question]]` matches a
  prompt, and `config explain` for the domain and user it means. Asks,
  looks up and hands out nothing; exits 1 if it cannot tell the
  password (also for a relative ssh key path, which only the helper can
  complete).
- `sesscred config approve [FILE]` — show and approve files of
  `credentials.d` (§10.7).
- `sesscred config path` — print the file in use.
- `sesscred config example` — print a commented example file.

The configuration module keeps a single declarative schema (key, type,
default, help text), shared by checking, `explain`, `example` and the
editor (§8.11), whose changes keep the user's comments and layout
(§8.9). Commands to change the file may come later (§16).

### 10.6 Rules files

`rules.toml` and `rules.d/*.toml` sit beside the configuration file in
use, whichever it is (`rulefiles.py`; §7b.5, §7b.6).

- `rules.toml`: `version`, `otherwise`, `[program.NAME]`, `[[rule]]`,
  and `[approved]` (package file name to SHA-256).
- `rules.d/*.toml`, read in file-name order after `rules.toml`: only
  `[program.NAME]` and `[[rule]]`, each program a full path without `*`,
  and rules may name only their own file's programs. Until approved,
  their `allow` counts as ask.
- Files are `*.toml` not starting with `.` (swap and backup files are
  skipped), no subdirectories. Directory and files are checked, once
  open, like the main file: the user's, not writable by group or others,
  regular after following symlinks.
- A broken link, an unreadable directory, or any problem in any file is
  an error naming the file, and sesscred stops: skipping a file could lose
  a `deny`. A broken link on the way to the default configuration
  (`~/.config` on a volume not mounted) is an error too, not "no file",
  and so is one for `rules.d`, not "no package files".
- Writing (`rule approve`, "Always…") goes through `rulefiles.change`:
  under a lock, only if the file is still the one read, checked with the
  package files, replaced in one step (following a symlink, keeping the
  file's mode, 0600 for a new one). The change is made to the text by
  `editor/mainfile.RulesFile` (§8.9), keeping comments, and that text is
  written only if it parses to exactly the intended data; otherwise the
  file is written anew without its comments. If it had any, the old file
  is kept as `rules.toml.bak` (`.bak2`... if that is another file), and
  `rule approve` says so, and "Always…" before the rule is added.
- `config.toml` is compared and replaced under the same lock
  (`.rules.lock`, beside it).

### 10.7 `credentials.d`

`credentials.d/*.toml`, beside the configuration file in use, hold only
`[[credential]]` and `[[question]]` tables. They are read in file-name
order after the main file's, with the checks of `rules.d` (§10.6): a
problem in one stops sesscred.

- Approval is by content, in `rules.toml`'s `[approved]` under
  `credentials.d/NAME`, for every file: the user's own cannot be told from
  a package's (same owner, same directory). `sesscred config approve
  [FILE]` shows a file and records it.
- A file not approved is not ignored, since `[defaults]` would then look
  up, or offer to save, what the file keeps out of a store. Its blocks
  still match, and give nothing but typing: no store, cache, save, "Use a
  stored entry", nor the block's user (`Resolution.waiting`). Its questions
  still match, and give the plain dialog.
- The user must know whenever a file not approved changes what happens:
  the typing dialog, the plain dialog and a confirmation asked only because
  a `rules.d` file is not approved name the file and the command that
  approves it, not behind Details (`Subject.notice`); so do the warnings, for
  requests without a dialog, and the editor, above its pages.
- "Use a stored entry" (§7.1b) never changes these files, which would need
  a new approval: it copies the block to the end of the main file, whose
  blocks come first. Nothing is remembered if any of these files was added,
  changed, removed or approved since the dialog showed the block: it could
  override one that the user has not seen.
- A pending save (§7a) is written by the configuration as its files are at
  that moment, read again, not as the command read them when it started. It
  keeps the user that was requested, and what tells the place the form was
  for (a digest of the store's type and settings and of the lookup). While
  the block's file is not approved, or the configuration cannot be read, the
  save waits; if the block names another store, entry or store settings, it
  is dropped with a warning. This holds for the main file's blocks too. A
  pending save made by 0.12 has neither, so only the approval is checked; it
  ends with the login session.
- `config approve` shows every value whole, and characters that cannot be
  seen as `\uXXXX`: the approval is of the whole file. The editor shows their tables, read-only.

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
| `requester [show DOMAIN [USER]\|recent\|mark\|clear\|edit]` | Show how sesscred sees the calling processes (§8.1 to §8.3); the recorded requests (§8.7). |
| `rule explain DOMAIN [USER]\|approve FILE\|example` | Walk the rules for a request made from here; approve a package file; print a commented rules file (§7, §10.6). |
| `edit` | The editor (§8.8). |
| `config check\|explain\|question\|approve\|path\|example` | §10.5, §10.7, §13.4. |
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
- Extra `edit`: `tomlkit ≥ 0.12`, for the editor's changes to the main
  file (§8.9).
- Dialogs are sesscred's own with PyGObject and GTK 3 (from the system,
  not an extra), which the editor needs too; else whichever of `zenity`,
  `kdialog`, `yad` is installed. The terminal dialog needs nothing.
- License GPL-3.0-or-later. Author "Juan D. Martin".

### 12.2 Package layout

```
src/sesscred/
  __init__.py      public library API, __version__
  errors.py        exception hierarchy
  values.py        domain/user checks, patterns, durations, display escaping
  config.py        schema, loading, checking, resolution, explain, example
  rules.py         rules, programs, the walk, warnings (§7)
  rulefiles.py     rules.toml and rules.d: reading, approving, writing
  always.py        rules made from a confirmation (§7.1a)
  questions.py     [[question]]: which password a prompt means (§13.4)
  recognize.py     tool, programs and origin of a chain (§8.3)
  recognize.toml   the shipped [recognize.NAME] entries (§8.3)
  editor/          the editor: model.py, files.py, gtk_*.py (GTK3)
  process.py       /proc reading and the process chain
  pointing.py      remembering a stored entry pointed to (§7.1b)
  refusals.py      refused passwords and retry signals (§9)
  requester.py     the requester: facts, fingerprint, description
  wording.py       short text of dialogs, commands of sudo, ssh...
  runtime.py       private runtime directory, locks, askpass state
  cache/__init__.py  backend interface, Entry, open_cache()
  cache/keyring.py   kernel keyring backend
  cache/memory.py    in-process backend for tests
  sources.py       the old name of stores (before 0.6), for plug-ins
  stores/__init__.py  Store, Reader, Writer, Found, plug-in registry
  stores/keepassxc.py  KeePassXC store
  stores/kpxc.py       KeePassXC browser-protocol client
  stores/secretservice.py  Secret Service (desktop keyring) store
  stores/command.py    command store: password-manager tools (§12.8b)
  recent.py        recorded requests (§8.7)
  editor/mainfile.py    changes to the main file (§8.9)
  editor/rules_edit.py  the Rules, Requests and Programs pages' model
  editor/credentials.py  the Passwords page's blocks (§8.10)
  editor/general.py     settings from the schemas (§8.11)
  editor/cached.py      the Cached page's entries (§8.11)
  editor/recognition.py  the Recognize page, a request's processes (§8.8)
  editor/summary.py     what a change does, in words (§8.12)
  editor/labels.py      human names of the settings
  editor/texts.py       text shown, made safe and short
  editor/gtk_view.py    the window and the rules pages (GTK3)
  editor/gtk_config.py  the config.toml pages (GTK3)
  editor/gtk_recognize.py  the Recognize page (GTK3)
  editor/gtk_common.py  shared widgets and dialogs
  editor/help.py        tooltip texts
  pykeyring.py          python-keyring backend (§12.11)
  gitcred.py            git credential helper (§13a)
  prompt/__init__.py  Prompter interface, request, selection
  prompt/tty.py      terminal dialog
  prompt/gui.py      zenity, kdialog and yad dialogs
  prompt/gtk.py      sesscred's own GTK3 dialogs; gtkdialog.py runs them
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
tools/convert-rules.py  0.10 permissions to rules (§10.3)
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
  signal); `git-given.json` holds keyed digests of what git was given
  in the last ten minutes (§13a). All are mode 0600 and contain no passwords. Short locks,
  held only to read and write them: `handed.lock`, `refused.lock`, and
  `retry.lock` for the signal files and `git-given.json`.
- `change.lock` is held for each single change of a cache entry, so that
  "replace (or forget) it if it is still this password" is one step.
  `forget`, git's `erase` and `delete_password` take it but not the
  session lock, which a dialog may hold. If it cannot be had in 5
  seconds, the change is made without it. An entry forgotten or replaced
  while a dialog or a store was busy is never written back.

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

- Transport: jeepney through secretstorage. Every call to the service
  has a time limit, also opening the encrypted (DH) session and reading
  a secret, which are sesscred's own calls: secretstorage's have none.
  A secret that is not UTF-8 text is refused, not altered.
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
  `user_attr` and no other; else the convention's own attribute, then
  `username`, `user`, `UserName`, `account`) is that user, else the first item without a login, else none. `Found.ref` is
  the item's object path.
- Locked items are considered only when no unlocked item fits: with
  `unlock = true` the service's `Unlock` prompt runs, waited for up to
  `timeout`. A dismissed prompt, or `unlock = false`, makes the store
  unavailable (after trying the remaining conventions): `StoreLocked`,
  not waited for. On timeout (`StoreLocked`, waited for: the query then
  asks "Try again" before any typing dialog, §12.7)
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
  timeouts `StoreUnavailable`. It is waited for until it ends, not until
  its output is closed, which an agent it leaves running may keep open
  (but `get` until its output ends with a whole line, or is closed).
- A password that is not UTF-8 text is refused, and one with a line
  break is not saved: only its first line would be read back.
- Output: `lines` (first line the password; `login:`/`user:`/
  `username:` gives the user; an entry for another user than the one
  asked is "nothing") or `json` (dotted paths). `Found.ref` is the
  entry name. No output at all, or JSON that is `null`, `{}` or `[]`,
  is "no such entry"; other output without a password is an entry that
  exists: nothing is found (with a warning), and it is not saved over.
- Writing (only with `save`; `writable()` is false otherwise, so the
  instance is read-only for `config check`, `save` and `*`): the save
  form asks for the entry name; `save` reads the entry first (same
  password: done; another: `Conflict`), then writes the password, and
  with `save_input` `"password-and-login"` or `"entry"` a `login:`
  line, to the command's standard input. `update(ref)` checks that the entry still
  exists for that user. With `save_input = "entry"` it writes back all
  that `get` printed, byte for byte, with the first line replaced (a
  `pass` entry keeps its notes and otpauth lines). A command may instead
  take all it reads for the password, which sesscred cannot tell: so
  without that setting an entry with lines other than those sesscred
  itself writes is refused (`Conflict`), before writing anything. Also
  refused: a `json` entry, since the output is not what `save` reads,
  and one over 64 KiB, which was not read whole.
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
  need the program on `PATH` and a `$DISPLAY` or `$WAYLAND_DISPLAY` that
  answers (something listens at its socket): the variable outlives its
  server in an old tmux session, or after `ssh -X` was cut. `tty`
  needs `/dev/tty` to open. None usable: no prompt (fail closed). If
  the `gtk` dialog still cannot open the display (its exit status 3:
  nothing was asked, `CannotShow`), the next usable entry is asked.
- `gtk` (`prompt/gtk.py`; §7.1a): sesscred's own dialogs, first in
  the default `prompt.ui`. Usable with a display, PyGObject (found, not
  imported) and `Gtk-3.0.typelib`. Each dialog is
  `prompt/gtkdialog.py` run by the same Python with the same packages
  but not the current directory on its path (`-P`, not `-I`, which
  would drop `PYTHONPATH` and user site-packages that found PyGObject in
  sesscred's own process), so GTK
  is never loaded into sesscred's process (which may be inside another
  program, as the keyring backend): the sanitised request goes as JSON
  on stdin, the answer comes back as JSON on stdout, and it is killed
  `GRACE` seconds after its timeout. Text is set as plain text. Any
  exit status but 0, unparsable output or an answer not offered is no
  answer. Details are behind a **Details** toggle at the left of the
  buttons, in the same window (`Prompter.has_details_button`): the
  message keeps who asks, what for and the short notes (a refused
  password, a store locked, a request saved), so they are always
  seen; `prompt.details` opens it at first. A confirmation has no
  More…, and
  `remember=True` (`Prompter.has_remember`) turns "for this session" and
  "always…" into a Remember choice beside Deny and Allow; an `always`
  answer carries the button pressed (`Prompter.always_action`), so the
  rule's dialog only confirms it: Always allow (or deny), or Cancel,
  the default.
- All user-supplied text shown in a dialog (domain, user, requester,
  prompt text) has control, format, surrogate and line/paragraph
  separator characters (Unicode Cc, Cf, Cs, Zl, Zp) replaced by `?` and
  is escaped for the tool: Pango markup and backslashes for `zenity` and
  `yad`, HTML inside `<qt>…</qt>` for `kdialog`. A multi-line message
  (an ssh host-key question, say) keeps its line breaks: up to 20 lines
  of up to 600 characters each, then `…`.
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
| a `[[question]]` of the configuration (§13.4) | as it says | as it says, else the invoking user |
| anything else | — | text dialog with the prompt; the answer is not cached |

The sudo case does not depend on the prompt's language. A further
question from the same sudo process (a one-time code asked by PAM
after the password) is a text dialog, not the sudo password: it does
not start with `[sudo]` and differs from the password prompt already
answered. The domains follow fixed conventions, so a configuration can
rely on them. Prompts asking for a user name (`Username for ...`, as
git asks through SSH_ASKPASS) are shown while typed.

### 13.2 Requester

The chain starts at the askpass helper's parent (`sudo`, `ssh`), which
becomes the tool: a rule with `program = "mount-nas"` and `tool = "sudo"`
fits "mount-nas.sh ran sudo".

### 13.3 Retry detection

`sudo` and `ssh` run the helper again when the password was wrong. The
helper records, in `askpass-PID-STARTTIME.json` in the runtime
directory, the (domain, user, prompt) it gave a password for to that
parent process, just before the password is printed, since the program
may ask again as soon as it reads it (the record is taken back if it
cannot be printed). A refused or cancelled query is not recorded, since ssh then asks again without the password
being wrong. A second request for a recorded pair from the same parent
is a retry (§9). Every answer is recorded, also to the same prompt:
their number is the attempt that §7a.3 needs. The files are changed under
a lock (`askpass.lock`), as two helpers may answer one process at once. Files of processes that no longer exist are removed
on each run.

### 13.4 Configured questions

A `[[question]]` (`questions.py`) says which password a prompt means:
`text`, a regular expression, and the templates `domain` and `user`.

- It is tried only for a prompt that §13.1 does not know, never for one of
  sudo (its further PAM questions stay uncached). `re.fullmatch` on the
  stripped prompt; the first that matches decides.
- It decides which password is meant, nothing else: any program can print
  a prompt. Rules, cache, stores and `input` apply, and dialogs show the
  prompt (`Subject.question`).
- `domain` ends in a literal `[WORD]`, not `sudo`, `ssh` or `http`: what a
  prompt says cannot name a password of sudo, ssh or git, or one of a bare
  host. Brackets inside a captured value are harmless, since the literal
  ending comes last. A captured value that is empty, or has `*`, a control
  or format character, or a lone surrogate, is refused, and so is a domain
  that `check_domain` would strip: the prompt then gets the plain dialog,
  with the reason.
- Time: a prompt over 4096 characters is not compared, and the expressions
  run in a forked child killed after 2 seconds (`re` cannot be interrupted
  from a thread). The child is started only if there are questions to try.
- Retry: the same text from the same process within 10 minutes. Not the
  domain and user alone, as for sudo and ssh: two questions may mean one
  password, and a long-lived program may need it again later. For the
  same reason a hand-out record (§9) is one per question: a retry refuses
  the password that this question got, not one given to another since.
  Two helpers that ask the same at once for one process are no retry: the
  second starts before the first has recorded an answer, waits for the
  session lock, and gets the cached answer (or its own dialog, with
  `cache = false`). One that starts after that record is a retry, whether
  or not the program has read the first answer yet: they look the same.
- Pending saves (§7a): the program ending proves nothing, since it ends
  after a wrong password too. So the evidence is a reuse by another
  process, as for `sesscred get`, and the form suggests saving at once
  and says that nothing proved the password (`Asker.unproved`).

## 13a. git credential helper

`git-credential-sesscred` (`git config credential.helper sesscred`)
speaks git's credential protocol: an action argument and `key=value`
lines on stdin, up to an empty line; `[]` keys (`capability[]`) are
ignored. The domain is `host` as git gives it (with `:port`), or
`host[http]` for `protocol=http`, which sends the password unencrypted:
it never gets the `https://` password nor fits its rules. The user is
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
  recorded. git also sends `erase` for a credential another helper gave:
  if the password is not cached, it counts only if `git-given.json` says
  that sesscred gave it in the last ten minutes (`cache = false`, or an
  entry that expired). A `get` without a user also takes the records without one.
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
  chain building from a fake `/proc`, recognition, rules and their
  warnings,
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
- Manual checklist (the manual's *Contributing* page): GUI dialogs, real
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
- The plug-in groups for rule kinds and recognizers, once two real ones
  of each have proved the interfaces (§7b.8, §8.3), with a kind's memory,
  `decided` and its lock, and each process read once per request.
- In "Always…", a form to choose another step, "any arguments" or "only
  from cron" before the rule is added (§7.1a).
- In the editor: merging rules that differ only in arguments, "not
  used" for rules no recorded request reached, moving rows by dragging,
  an "Override…" for package rules, and "Add another kind…" once kinds
  are installed.
- Recording a request that had to be asked but could not be (no dialog),
  so that it shows on the Requests page (§7b.9).
- Further store plug-ins where a command line is not enough (a native
  KWallet 5 client, say). Not planned: `systemd-creds` (secrets of
  services, not of user logins), the xdg-desktop-portal Secret (one
  master secret per sandboxed app) and reading keyring files directly
  (they need the login password).
- "Use a stored entry…" and the Details button in zenity and yad, which
  have only sesscred's own dialog for now (§7.1b).
- In the editor: keyboard shortcuts (save, reload, discard), the file's
  name in the window title (it matters with `-c`), and a Passwords list
  that says more than domains and user (where each block looks the
  password up, whether it is cached, when it asks).
