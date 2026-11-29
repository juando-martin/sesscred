# Changes

## 0.2.0 (unreleased)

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
