# Changes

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
