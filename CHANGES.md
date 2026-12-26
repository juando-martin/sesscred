# Changes

## Unreleased

Questions of other programs:

- `[[question]]` in `config.toml` tells `sesscred-askpass` which password a
  program's question means: a regular expression that the whole question
  must match, and the domain (and user) made from its named groups. The
  password then comes from the cache or the stores, under the same rules
  as any other, and the dialogs show the question. Before, only the
  questions of `sudo` and `ssh` were known.
- `sesscred config question TEXT` shows what a question becomes, without
  asking or handing out anything.
- `credentials.d/*.toml`, beside `config.toml`, holds further
  `[[credential]]` and `[[question]]` tables, one file per package, say.
  Each file counts once you approve it with `sesscred config approve`, and
  again after any change, your own too. Until then its credentials can only
  be typed, and its questions get a plain window; the dialogs, the warnings
  and the editor say which file and how to approve it.
- A confirmation asked only because a file of `rules.d` is not approved now
  says so in the dialog itself, with the command that approves it.

Man pages:

- `sesscred(1)`, `sesscred-askpass(1)`, `git-credential-sesscred(1)` and
  `sesscred(5)`, the configuration. They are made from the manual, which now
  has a chapter for each helper.

Manual:

- Corrected and shortened. The curl example asks for the password again
  only when the server says that it is wrong; before, it did so after any
  failure, also of the network. The commands that write an example
  configuration do not replace a file that is there. The command reference
  has all exit statuses.

Helpers:

- `sesscred-askpass --help` and `--version` (`-h`, `-V`) print the usage
  and the version. Before, they were taken for a question, and opened a
  window. Any other text is still a question, also one that begins with
  `-`. `git-credential-sesscred` has the same options.

Wrong passwords:

- `sesscred-askpass` records an answer before it prints it: a program that
  asks again at once is seen as a retry.
- A save "when it works" follows the configuration as it is when it is
  written: a store that the credential does not name any more gets nothing.

Dialogs:

- When `DISPLAY` or `WAYLAND_DISPLAY` names a display that is gone (an old
  tmux session, a cut `ssh -X`), sesscred asks with the next way in
  `prompt.ui`, such as the terminal. Before, it refused without saying why.
- A line break pasted with a password is left out in sesscred's own dialog.
- `sudoedit FILE` is treated as `sudo -e FILE`: its password comes from the
  cache and the stores, and rules for `sudo` apply.
- A command run over ssh without a terminal (`ssh host command`) no longer
  has the login's `sshd-session` as one more program, which kept
  `program = "none"` and `only` from fitting and made "Always…" refuse.

Stores:

- KeePassXC: after a late answer, a restart, or a database locked while you
  were typing, sesscred connects again (and asks to unlock) instead of
  failing.
- KeePassXC: with `login` in the lookup, **Update** and **Save** use that
  user name. An entry found at `http://` can be updated.
- Secret Service: opening the session and reading a password have a time
  limit too. When the keyring's unlock dialog is not answered, sesscred
  asks "Try again" before it opens a dialog of its own, which could take
  the keyring's password. What you type is not offered to be saved in a
  keyring that is locked.
- Command stores: a program that the tool leaves running (an agent, say)
  no longer makes sesscred wait for the whole timeout and fail.
- Passwords are no longer changed without a word: one that is not UTF-8 is
  refused, one with a line break is not saved in a command store, and
  `sesscred-askpass` does not give it to `sudo` or `ssh`, which would take
  its first line.

## 0.12.2

Fixes for wrong or lost passwords:

- A third wrong password typed for `sudo` or `ssh` and marked to be
  saved "when it works" is no longer saved in the store.
- When two programs retry the same wrong password at once, the second
  gets the password typed for the first. Before, sesscred could ask
  again, or mark the new, good password as refused and forget it.
- A cached password that is replaced or forgotten while another program
  waits, or while a save form is open, no longer comes back, and a
  save waiting for evidence is written only once, and only for the
  password that was proved.
- Command stores: **Update** no longer erases the other lines of the
  entry (notes, URL, `otpauth`). With the new `save_input = "entry"` the
  `save` command gets the whole entry with its first line changed. **If
  you use `pass`, add that line** to its `[store.NAME]` table; set it
  only for a command that stores all it reads. Without it, an entry with
  other lines is not updated, and a warning says so. With `format =
  "json"` the update is always refused, since the rest would be lost.
- Command stores: an entry that exists but in which no password is found
  is no longer overwritten by a save.
- Secret Service: an item with another user's name in an attribute the
  search did not expect (`server` with `username`, say) is no longer
  handed out as yours.
- git: a refused password that another credential helper gave no longer
  makes sesscred forget its own and ask.

Fixes for rules that decided wrongly:

- An `allow` becomes an `ask` whenever the processes asking could not all
  be read: one ended meanwhile or ran another program, there are more
  than 32, or none could be read (as for a script that is the first
  process of a container). Before, the outer ones could be missing
  without a word, and a `deny` for them did not apply.
- A script started by a relative path (`./run.sh`) that changes directory
  is no longer taken for a file of that name in the new directory.
  sesscred finds the file the shell has open, or the directory the script
  was started in; if neither is sure, the name is shown as not verified
  and rules with its full path do not fit, so it may ask more often.
- A recorded request whose processes could not all be read says so: the
  editor shows it as asking, and makes no rule from it.
- A script that runs another with the same command line (`./build.sh` in
  two directories) no longer hides it.
- The value of an option sesscred does not know is no longer taken for
  the script (`node --env-file .env app.js` was `.env`). More options of
  `node`, `php`, `ruby`, `fish`, `zsh` and `bash` are known, and
  `[recognize.NAME]` takes `flags`, the long options without a value.
  **If you have an entry with `role = "runs"`** for an interpreter used
  with such options, list them there: otherwise the interpreter is the
  program.
- A rule's `args` are tried with both names of a program that runs
  another: a deny for `java` with `-jar *` was missed when `java` was
  recognized by its jar.
- "Always…" for a password without a user makes a rule for that one, not
  for every user. By hand, that is `user = { exact = "" }`.
- A `rules.d` that is a broken link is an error; before, the package
  rules were ignored without a word.
- git: an `http://` remote, which sends the password unencrypted, has a
  domain of its own, `HOST[http]`. It no longer gets the `https://`
  password, nor fits its rules. **If you use one**, sesscred asks for its
  password again, and its rules and `[[credential]]` blocks need the new
  name.

Fixes for the editor, and for files that sesscred writes:

- What you type in the form of a rule or a program is no longer lost if
  you choose another row, change something else, press **Save…** or close
  the window without pressing **Apply**: it is applied first. If it is not
  valid, the editor stays on that row and says why. Nothing is written
  before you confirm **Save…**.
- **New** with the name of a program or of a `[recognize]` entry that
  already exists is refused. Before, it replaced the program, or was mixed
  into the entry.
- After **Read again**, a `[[credential]]` block that was open can no
  longer be saved over another one, if `config.toml` had changed.
- The mouse wheel no longer changes the program of a rule, or the type of
  a new store, as it passes over them.
- Two programs that change `config.toml` at once (the editor, and
  **Remember it for this domain** in a dialog) no longer lose one of the
  changes.
- When the comments of `rules.toml` cannot be kept, as when approving a
  changed package file without `tomlkit`, the old file is kept as
  `rules.toml.bak`, and sesscred says so.
- `sesscred completion install --alias NAME` no longer replaces a
  completion file of that name that is not sesscred's.

## 0.12.1

- Editor: deleting a rule or a program no longer raises an `IndexError`
  (printed to the terminal) when the deleted row had been clicked. The
  list now ignores the selections GTK makes while it is refilled.

## 0.12.0

- **Use a stored entry…**: when no store has the password, sesscred's
  own dialog lets you point to an entry already in a store instead of
  typing it: choose the store, type how to find it (for KeePassXC, a
  URL the entry has), and pick the entry. **Remember it for this
  domain** (ticked) adds a `[[credential]]` block with that lookup to
  `config.toml`, for exactly this domain and user; it starts unticked
  when the block would also change other requests for the domain, and
  says which. sesscred never changes the store.
- sesscred's own dialogs are shorter: who asks, what for and short
  notes stay, and the rest (where the password comes from, the rule,
  the processes) is behind a **Details** button, in the same window;
  `details = true` in `[prompt]` opens it at first.
- The editor shows the stores a block inherits (from `[defaults]`)
  ticked and greyed, with **Change…** to set them in the block and
  **Use the default** to unset them.
- What sesscred knows about processes without configuration (shells,
  interpreters, wrappers, tools, desktops, cron, sshd) is now a data
  file in its package, `recognize.toml`, in the format of
  `[recognize.NAME]`. Recognition is unchanged.
- `[recognize.NAME]` takes a list of patterns in `path`, `versions =
  true` (a version number may follow: `python` matches `python3.13`),
  `regex` in place of `path`, and for `runs`, `attached` and `shell`.
- An entry of yours with the NAME of a shipped one replaces it (it was
  tried first, the shipped one after); `off = true` turns a shipped
  entry off.
- The process chain stops where the system begins, by the processes'
  owners and not by names: after a process of another user whose
  parent is not yours (the display manager, root's sshd or cron), or
  after your `systemd --user`. A set-uid program you started (`su`,
  `sudo`) is walked past. A request is cut there too, so a daemon is
  never one of its programs, even on a desktop sesscred does not know.
- The editor has a **Recognize** page for `[recognize]`: yours and
  the shipped entries, a form, Turn off and Remove, and, before saving,
  the recorded requests the change would treat differently (in red if
  it gives more). The Requests page shows a request's processes, what
  each is taken for and by which entry, with **Recognize…** to start an
  entry from one.
- A program in Python (or another interpreter) that renames itself,
  such as `cinnamon-launcher`, is shown as its script: found by that
  name in the `PATH` it was started with and checked by its `#!` line.
  It is marked *inferred* and not verified: rules naming its full path
  do not match it. It was looked through before.
- Each recorded request keeps its whole chain (executables, command
  lines, terminals, owners, control groups), and simulations recognize
  it again with your `[recognize]` entries: changing one shows exactly
  what it changes.

## 0.11.1

- `tools/convert-rules.py`: the report lists each rule it leaves out
  (where it came from in 0.10, and what it said), and no longer says
  that requesters of `requesters.d` are in `rules.toml` when their rules
  were among those left out.
- The desktop's shell and panels end a chain, as session and window
  managers did: Cinnamon (`cinnamon`, `muffin`), Budgie, Pantheon
  (`gala`), and the MATE, Xfce, LXDE and LXQt panels. A request from a
  Cinnamon keyboard shortcut was taken for one by `cinnamon`, so
  *Always…* proposed a rule for the whole desktop (or, for a request
  recorded by 0.10, refused: "cinnamon-launcher is not a full path").
  Recorded requests are cut at the desktop too.

## 0.11.0

- New permissions: rules. Who gets which credential is now in
  `rules.toml` beside `config.toml`: one ordered list where the first
  rule that fits decides, and `otherwise` when none does. A rule can want
  a program (`[program.NAME]`, with its arguments), the program that
  started it (`under`), the tool (`sudo`, `ssh`...) and its command,
  where the request started (`from`: terminal, desktop, cron, service,
  ssh), the domain and the user. `sesscred rule explain DOMAIN` walks
  the rules for a request from where it is run; `sesscred config check`
  warns about rules that the ones before them hide.
- Packages can add rules for their own programs in `rules.d`; their
  `allow` asks until you approve the file (`sesscred rule approve`).
- `[recognize.NAME]` tables in `config.toml` say what a process is when
  sesscred cannot tell: an interpreter and which argument is its
  program (`java -jar app.jar`), a wrapper, a tool, or where requests
  start (your window manager).
- Removed: `[requester.NAME]`, `requesters.d`, `requester_dir`,
  `trusted`, `blocked`, `otherwise` and `confirm` in `config.toml`,
  `wrappers`, `scope_limits`, and `sesscred requester define`. sesscred
  refuses them and says so; `tools/convert-rules.py` writes the rules
  that do the same.
- `sesscred edit` is a new GTK3 window (PyGObject: `python3-gi`); the Tk
  one is gone, and tkinter is no longer needed. Its pages: Rules,
  Requests and Programs for `rules.toml` (rules as sentences with
  warnings, a form for each, rules made from recent requests, testing a
  request, and what a change does before it is saved), and Passwords
  (`[defaults]` and the credential blocks), Stores, Dialogs and Cached
  for `config.toml`. The font chooser is gone: `[look] font` is on the
  Dialogs page.
- Writing `rules.toml` (the editor, *Always…*, `rule approve`) keeps
  its comments.
- Dialogs of sesscred's own, in GTK3: `gtk`, now first in
  `[prompt] ui`. Each runs as a child process (the same Python), killed
  after its timeout like the other tools. A confirmation has a
  *Remember* choice (no, for this session, always…) above Deny and
  Allow; with *always…*, the rule is shown, then added with the action
  chosen. A `ui` list in your configuration that does not name `gtk`
  keeps the dialogs it names. PyGObject comes from your system: install
  sesscred with `pipx install --system-site-packages` (or a virtual
  environment with system packages) to use them; otherwise zenity and
  the others are used as before.
- `sesscred requester recent` says what the rules would decide now for
  each recorded request.
- In rules, `~` is your home directory as the system knows it, never
  `$HOME` as the program asking set it, and paths are compared after
  resolving symbolic links.
- Confirmations in zenity, yad and the terminal offer **Always…**: it
  shows the narrowest rule for the request, and "Always allow" or
  "Always deny" adds it to `rules.toml`; Cancel, the default, adds
  nothing.
- A rule whose kind fails denies the request and names the rule.
- A process's own name (`argv[0]`) makes it a tool such as sudo, a
  wrapper or an origin only when it runs as another user: a program of
  yours that hides its executable is no longer taken for sudo.
- `remember_requests` now defaults to `"asked"`: every request that
  showed a dialog is recorded, for `requester recent` and rules. `"all"`
  now also records what the rules decided without asking (it used to
  mean what `"asked"` means now); `true` means `"asked"`.
- `[prompt] keep_requests = "disk"` keeps recorded requests after you
  log out, in the state directory: at most 200, for 30 days. The
  default, `"session"`, keeps them in memory as before.
- Requests recorded by 0.10 are read with their tool (sudo, ssh...), so
  `requester recent` judges them as the rules would.

## 0.10.0

- Security fix: with kdialog, Enter answered Allow to a confirmation.
  kdialog sets no default button, and Qt's is then the first one,
  which was Allow; Deny now comes first, and a Cancel button, where
  Escape and closing the window land, also says no. Allow counts only
  if kdialog showed its dialog, not when it fails. kdialog no longer
  offers "Allow for this session" (Escape would have pressed it): it
  allows once.
- Dialogs go through one interface, so that the toolkit showing them
  can be replaced: sesscred describes what it asks (a confirmation, a
  credential to type, a form, a yes/no question, free text, a notice)
  and a user interface shows it. Every answer is checked by sesscred
  whatever the interface returns. The dialogs look as before, but for
  the change below. For library users, `Engine(ui=...)` takes a
  `sesscred.ui.UI`; `Engine(prompter=...)` keeps working.
- Wrong passwords are remembered as keyed refusal marks so stores do not
  hand the same password out again. The command and library ask about a
  quick second request from the same process, while git, askpass and
  python-keyring use their precise retry signals.
- When a password is asked again because the last one was wrong
  (`--retry`, git, ssh, sudo), the dialog says so: "The last password
  was refused." An ssh key's dialog asks for "the passphrase of the ssh
  key PATH" in a Passphrase field, instead of a user's password.
- Editor: the font chooser opens with families whose names have spaces,
  and Ctrl+plus/minus keep the family written in `[look]` instead of the
  one Tk renders it with. The mouse wheel no longer changes a choice
  (such as Permission, or the type of a new store) it passes over, and
  on the General page scrolls the page over a checklist whose rows are
  all shown; a checklist has a scroll bar only while some of its rows
  are hidden. A store's timeout is labelled "Timeout (seconds)". A
  confirmation shows every line of what changes, and stays on the
  screen: with a single note, the last line of what changes was hidden
  below the edge.
- When a store could not be asked (KeePassXC not running, or its
  database still locked), the typing dialog says which and why, and so
  does the error with `--no-input`; before, only the log said it,
  which sudo and ssh do not show. KeePassXC's new `unlock_wait`
  (default 30 seconds) bounds the wait for an unlock, which used to
  be the full dialog timeout.
- When a store is closed or stays locked and nothing else gives the
  password, sesscred asks "Try again", "Cancel" or "Type it" before
  showing a typing dialog, so a master password still being typed
  into KeePassXC cannot land in it. A store may have a `start` command
  (`[store.keepassxc] start = ["keepassxc"]`): sesscred then first
  asks whether to open it, and runs it only on a click (a command
  that cannot run, or fails and the store does not come, is said in
  the next question). For store plug-ins, `start` is reserved like
  `type`: a store type with a setting of that name no longer loads. A store that could not be
  asked is not offered to save the password then typed.
- A closed KeePassXC is reported as "KeePassXC is not running" instead
  of "cannot connect to KeePassXC: Connection refused".
- Plug-in interface: `Store.TITLE`, the type's name for the user
  ("KeePassXC"), shown for an instance of the type's own name.

## 0.9.0

- The editor opens with more room for its forms, gives choices only the
  width they need, and keeps the full action labels readable instead of
  squeezing them into fixed-width buttons. Disabled button labels have
  stronger contrast and use an ASCII ellipsis that renders correctly on
  all fonts. Long process paths are cut in the middle, with the full path
  in the tooltip.
- Finite configuration values are choices instead of typed lists: store
  and requester lists are checklists (with Up/Down where order matters),
  the user of a credential is Any/This/No user, numbers are spinboxes,
  and known store lookups have separate fields. Selecting a recorded
  request highlights the requesters that match it, with the one that
  decides it stronger; selecting a requester highlights its requests.
  The Relation column also says “Matches” or “Decides” explicitly.
- Forms use plain-language setting and section labels, show "Default:"
  values in words, and fold uncommon advanced settings away unless the
  file already sets one. Tooltips retain the TOML key, and change
  summaries use the same labels as the form.
- The editor has an **Aa** font chooser and Ctrl+plus/minus shortcuts.
  Its family and size are saved as `[look] font`, after the usual change
  preview and confirmation, and applied again on the next launch.
  Font families unavailable to Tk use a scalable sans-serif fallback
  instead of its unantialiased bitmap `fixed` font.
- The editor shows a change in words before writing it: **What changes**
  lists each setting, block and table added, removed or changed ("Block
  #1 (nas, user bob): user alice → bob", "Dialogs: timeout 60 → 90"), and
  what it gives that was not given reads "nas for alice: cached until
  logout (was: not cached)". The exact change to the file is one click
  away, **Show the file change**, in the dialog that asks before writing.

## 0.8.0

The first release since 0.4.0: it also contains the changes listed under
0.7.0 and 0.6.0, which were never published on PyPI. Among them, a
**changed default** (0.6.0): sesscred now asks before releasing any
credential that no requester definition decides on, and scripts without
a display or terminal are refused then; `otherwise = "allow"` in
`[defaults]` restores the old behaviour (see 0.6.0 below).

- `sesscred edit` (also `sesscred requester edit`): the editor's window has
  a second page, Credentials, to add, change, remove and reorder
  `[[credential]]` blocks, keeping the file's comments. It shows what a
  change gives that was not given (looked for in sample domains), how the
  permissions of recorded requests change, and the whole change before
  writing it. It can also show the block and policy for a domain.
- The editor's **General** page changes every other setting (`[defaults]`,
  `[prompt]`, `[session]`, stores, `wrappers`...), forms made from the
  settings' own descriptions; stores can be added and removed. Settings
  that can release credentials or run programs need "Allow dangerous
  changes" ticked first.
- Its **Cached** page lists the cached credentials by name (never reading
  a password) and forgets some or all.
- The editor explains each field and button: in a tooltip, and in a line
  at the bottom of the window for the one pointed at or with the focus.
- Requesters in the main file can be changed and removed in the editor,
  keeping comments.
- Blocks that can never match (an earlier one takes all they could have)
  are marked.

## 0.7.0 (not released on PyPI)

- `sesscred requester edit`: a window to define requesters from recorded
  requests, and to change or remove those in `requesters.d`, showing how
  permissions would change, and to delete recorded requests (needs
  tkinter).
- `sesscred requester define` writes a file of its own when `requesters.d`
  (or `requester_dir`) is in use; that does not need tomlkit.
- With `remember_requests = "all"`, the same request is recorded once, and
  one whose programs a requester covers wholly is not recorded, unless
  saved.
- A requester's `text` replaces the second line of dialogs, with
  `{command}` for what will run.
- `sudo --preserve-env=LIST` is understood when the next argument contains
  `=`; otherwise all the arguments are shown, as the list cannot be told
  from the command. The manual says what to do instead.

## 0.6.0 (not released on PyPI)

It also contains the changes once listed under 0.5.0, which was never
released.

- **Changed default: sesscred now asks before releasing any credential**
  that no requester definition decides on, cached ones included. Scripts
  without a display or terminal are refused then. To get the old
  behaviour, set `otherwise = "allow"` in `[defaults]`. A configuration
  that sets `confirm` there is not affected, except that with `true`
  typing dialogs offer "this session": `confirm = true` / `false` is now
  the old name of `otherwise = "ask"` / `"allow"`.
- Requester definitions have permissions: lists `deny`, `ask` and
  `allow` of domains (or `{ domain, user }`), a `priority` (the highest
  of the matching ones decides, on a tie the strictest) and `final`.
  `trusted` still wins over all but `blocked` and a `final` deny.
  `sesscred requester show DOMAIN [USER]` and `sesscred config explain`
  show the result.
- Requester definitions can be in separate files,
  `~/.config/sesscred/requesters.d/*.toml`, or the directory named by the
  top-level `requester_dir`. A bad file stops sesscred.
- Shorter dialogs: who wants the password, what for (the command sudo
  will run, where ssh connects) and who started it; **More…** shows the
  rest, as does `[prompt] details = true` at once. A requester's `show`
  chooses the second line. The terminal's key for it is `m`.
  yad's text is larger, with a margin.
- Typing a password is a store like any other: a deny for the user typed
  refuses it, and the dialog offers once or this session.
- `sesscred.policy.decide()` has new arguments and returns a `Ruling`;
  `Policy.otherwise` replaces `Policy.confirm`; `Request.offer_session`
  and `Answer.session` are new.
- Password *sources* are now called **stores**: the setting `stores`
  (was `sources`), `[store.NAME]` tables, the module and entry-point
  group `sesscred.stores`, `Store`, `StoreContext`, `StoreUnavailable`.
  The old names still work in the configuration (`sesscred config
  check` points them out), in plug-ins and in the library. Importing
  a built-in store's own module (`sesscred.sources.keepassxc`) does not.
  Cached entries and KeePassXC associations are unaffected.
- New store type `command`: credentials from a password manager's
  command-line tool (`pass`, `gopass`, `rbw`, `op`, ...), configured as
  `[store.NAME]` with `type = "command"`, a `get` command and
  optionally a `save` command (then it can store what you type, like
  the keyring and KeePassXC). No shell; passwords only through the
  tool's standard input and output; `lines` or `json` output.
  `not_found` matches "no such entry" by exit code and the tool's
  message; a store that can save requires the message, so a locked
  store is never mistaken for a missing entry.
- Confirmations offer **Allow for this session**: the same requester
  (the processes in its terminal, or below the desktop session, with
  their arguments) then gets that credential without asking until it
  leaves the cache. Policy setting `allow_session` (default true);
  `sesscred list` shows how many requesters an entry is allowed for.
  The scope stops below session and window managers; the top-level
  setting `scope_limits` adds programs to the built-in list, and
  `sesscred requester` shows where it ends.
- Dialogs say in words who asks ("the script ~/bin/mount-nas.sh,
  through sudo (run from a terminal)") when no requester definition
  matches.
- **Save request**, under a confirmation's More…, records the request and
  asks again; `sesscred requester mark`, in a script, records the script.
  `sesscred requester recent` lists the records, and `sesscred requester
  define` makes a requester definition from one and adds it to the
  configuration (extra `sesscred[edit]`), optionally with an `allow`,
  after showing what it matches, the resulting permission and the exact
  change. The `[prompt]` setting `remember_requests` is `"saved"` by
  default; `"all"` records every dialog, `"none"` nothing. Records hold
  command lines, which may hold secrets: they are only kept in memory
  (tmpfs), until logout or `sesscred requester clear`. In a chain,
  `args = ""` means no arguments, and a list, `args = ["--mount", "*"]`,
  has one pattern per argument (`"..."` at the end: any more). `define`
  writes exact arguments as a list, and "Allow for this session" tells an
  argument `a b` from `a` and `b`.
- Requires linux-keyctl 1.2.
- Prompters: `Prompter.has_more`; `Prompter.choose()` for three-way
  questions (zenity extra button, yad, kdialog yes/no/cancel, terminal
  `[y/s/N]`).
- Plug-in interface: `Store.NEEDS_TABLE`, `check_settings()` and
  `writable()`; `capabilities()` takes an instance's settings.

## 0.4.0

The first release since 0.1.1: it also contains the changes listed
under 0.3.0 and 0.2.0, which were shared only as snapshot tags and never
published on PyPI.

- `git-credential-sesscred`, a git credential helper: git asks sesscred
  for HTTPS credentials; its `store` writes a pending save at once (the
  password worked; credentials from other helpers are ignored) and its
  `erase` makes the next request a retry that offers to update the
  stored item.
- A python-keyring backend, `sesscred.pykeyring.SesscredKeyring` (extra
  `sesscred[keyring]`), used only when selected.
- `sesscred list` marks *(updatable)* the entries whose stored item a
  wrong password would offer to update; `EntryInfo` gains `linked`.
- Dialogs get the keyboard focus when they open (X11, with `xdotool`
  installed), even when the window manager's focus-stealing prevention
  would leave them behind the terminal.
- Completion for `forget`, `list` and `save` offers only cached
  domains and users, not the configured ones; names such as
  `myhost[sudo]` are completed without backslashes unless a file in the
  current directory matches them.
- Releases run the full test suite first: the PyPI upload happens only
  when it passes. CI no longer runs on tag pushes.

## 0.3.0 (not released on PyPI; tag `snapshot-0.3.0.dev0`)

- Saving what you type: the new `save` policy setting names sources
  that may store a typed credential. A form (pre-filled; label and
  collection for the keyring) asks first, and by default the credential
  is stored only once it has worked (sudo or ssh did not ask again,
  another program reused it; typed at a shell prompt, the form suggests
  saving at once). After a wrong stored password, sesscred offers to
  update that item. New `sesscred save` command and `save_credential()`
  function; `sesscred list` shows pending saves.
- The `secretservice` source can store items (`collection` setting),
  and so can `keepassxc` (URL, group and title in the form; `group`
  setting; updates confirmed by KeePassXC). With several `save`
  sources, or `save = ["*"]` (every source that can), a first dialog
  asks where; `sesscred save` without configured sources asks too.
- Plug-in interface: `Writer.save_fields()`; `save()` receives the
  form's values and `update()` the block's lookup.

## 0.2.0 (not released on PyPI; tag `snapshot-0.2.0.dev0`)

- Source instances: `[source.NAME]` with `type = "..."` adds another
  source of an installed type, with its own settings, lookups and state
  (for example a second KeePassXC). `config check` lists every source
  with its type and whether it can read or write.
- New `secretservice` source (extra `sesscred[secretservice]`): reads
  the desktop keyring (gnome-keyring, KeePassXC's Secret Service,
  KWallet 6) over D-Bus. Finds python-keyring items, network passwords
  (as stored by git's libsecret helper) and items selected by
  attributes; unlocks the keyring with its own dialog when allowed.
- Plug-in interface: sources derive from `Reader` and/or `Writer`;
  `Found` gains `ref`; new `Saved` and `Conflict`. Plug-ins written for
  0.1 still work as readers. `save` is now a reserved name.

## 0.1.1

- Package metadata links the manual at https://sesscred.readthedocs.io/.
- Release and CI workflows use the Node.js 24 versions of the GitHub
  actions.

## 0.1.0

First release.

- `sesscred get/put/forget/list/run` and the `sesscred-askpass` helper
  for `sudo -A` and ssh (passwords, keyboard-interactive, key
  passphrases, host-key questions), with retry detection.
- Policy by domain and requesting program, built from the process
  chain; confirmation and prompt dialogs with zenity, kdialog, yad or
  the terminal.
- Sources: a typed prompt, and KeePassXC through its browser protocol.
- Cache in the kernel session keyring (linux-keyctl).
- Bash completion, Sphinx manual and design document.
