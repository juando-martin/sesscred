# Changes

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
