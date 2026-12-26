# sesscred

A session-scoped credential store for Linux. sesscred gives any program
that needs a user name and password (a script, a mount, a web client,
`sudo`, `ssh`, ...) the credential it asks for, asking you at most once
per login session. Credentials come from your password
manager (KeePassXC) or from a dialog, and are kept in the kernel
keyring until you log out.

```console
$ sesscred get example.com            # asks once, then remembers
alice
********
$ sesscred get example.com | paste -sd: |      # curl -K - reads user = "..."
>   sed 's/[\\"]/\\&/g; s/.*/user = "&"/' | curl -K - https://example.com/api
$ sudo -A systemctl restart nginx     # with SUDO_ASKPASS=sesscred-askpass
```

- **Once per session.** The cache is the kernel session keyring: it is
  shared by everything you start from your login and disappears when
  you log out. Passwords are never written to disk.
- **Password manager first.** KeePassXC, the desktop keyring or a tool
  such as `pass` is asked before you are (more stores can be added as
  plug-ins).
- **You decide who gets what.** A credential can require your approval
  before it is released, also from the cache; the dialog shows which
  program is asking. Rules allow, ask or deny by program, arguments,
  sudo command and where it was started (terminal, cron...).
- **sudo and ssh helper.** `sesscred-askpass` answers sudo and ssh
  password and passphrase prompts, and notices a wrong password.
- **Simple configuration.** Optional TOML files, checked strictly,
  with `sesscred config explain` and `sesscred rule explain` to show how
  any domain is handled.

sesscred is a safety and convenience tool, not a security boundary:
other programs running as you could read the cache directly. It keeps
secrets from other users, off the disk and out of terminals, logs and
command lines.

## Installation

```sh
pip install "sesscred[keepassxc]"     # or: pipx install "sesscred[keepassxc]"
pip install "sesscred[secretservice]" # the desktop keyring (gnome-keyring, ...)
pip install "sesscred[keyring]"       # the python-keyring backend
pip install "sesscred[edit]"          # sesscred edit (also needs PyGObject)
```

Python 3.11 or later on Linux. Dialogs are sesscred's own (GTK3, with
PyGObject: `python3-gi`), else `zenity`, `kdialog` or `yad` when a
display is available, otherwise the terminal. PyGObject comes from your
system (`python3-gi`, `gir1.2-gtk-3.0`), so install sesscred where it
can see it (`pipx install --system-site-packages`, or a virtual
environment made with `--system-site-packages`); without it, sesscred
uses zenity and the editor does not open. For KeePassXC,
enable *Browser Integration* in its settings; the first time, KeePassXC
asks you to approve the connection. The `secretservice` store reads
the desktop keyring (gnome-keyring, KWallet 6, KeePassXC's Secret
Service) through D-Bus.

## Using it

```sh
sesscred get DOMAIN [USER]          # user and password, one per line
sesscred get DOMAIN --format password
sesscred get DOMAIN --format json
sesscred get DOMAIN --retry         # the last one was wrong: ask again
sesscred get DOMAIN --no-input      # never ask to type it
sesscred list                       # cached entries, never passwords
sesscred forget DOMAIN [USER]       # or: sesscred forget --all
sesscred run -- COMMAND             # COMMAND gets a private cache
```

A *domain* is any name you choose: a host name, `myhost[sudo]`, a
service name. On a terminal, passwords are printed as `********`; they
are only printed when the output goes to a pipe or a file. When the
same script asks again for a credential it got less than a minute
before, sesscred asks you whether the last password was wrong.

Exit status: 0 success, 1 no credential (not found, cancelled or
refused), 2 usage or configuration error, 3 other errors.

### sudo and ssh

```sh
export SUDO_ASKPASS="$(command -v sesscred-askpass)"   # then: sudo -A ...
export SSH_ASKPASS="$(command -v sesscred-askpass)"
export SSH_ASKPASS_REQUIRE=prefer   # "force" where DISPLAY is not set
```

With `prefer`, ssh uses the helper only when `DISPLAY` or
`WAYLAND_DISPLAY` is set; on a console or an ssh login use `force`
(sesscred then asks on the terminal).

| Prompt | Domain | User |
| --- | --- | --- |
| sudo (any language) | `HOST[sudo]` | the account sudo asks about |
| `user@host's password:` | `host[ssh]` | `user` |
| `Enter passphrase for key '/path':` (ssh, ssh-add) | `/path[ssh]` | you |
| host-key and confirmation questions | — | yes/no dialog |

When sudo or ssh asks again because the password was wrong, the helper
forgets it and asks you to type it.

### From Python

```python
from sesscred import get_credentials, forget_credentials

cred = get_credentials("example.com")        # Credential or None
if cred:
    user, password = cred
cred = get_credentials("example.com", retry=True)   # it was wrong
```

### Shell completion

```sh
sesscred completion install          # Bash; add --alias sg for alias sg='sesscred get'
```

Completes commands, options, cached and configured domains, users and
cache names. It reads only names, never passwords, and never contacts
KeePassXC.

## Configuration

Optional: `~/.config/sesscred/config.toml` (or `$SESSCRED_CONFIG`, or
`-c FILE`). Without it, sesscred asks you and caches until logout.

```toml
[defaults]                    # every domain...
stores = ["keepassxc"]       # ask KeePassXC before asking you

[[credential]]                # ...unless the first matching block says otherwise
domain = "myhost[sudo]"
user = "alice"
keepassxc = { url = "https://myhost.example", title = "My laptop" }

[[credential]]
domain = ["example.com", "*.example.com"]
keepassxc = "https://example.com"
cache = "8h"
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `stores` | `[]` | Password stores to ask, in order. |
| `cache` | `true` | `true`: until logout; `false`: never; `"8h"`: at most that long. |
| `input` | `true` | Whether you may be asked to type it. |

Each setting comes from the first `[[credential]]` block matching the
domain (and user), else from `[defaults]`, else the default above. In
domains and patterns `*` is the only wildcard, so `myhost[sudo]` means
exactly that.

**Rules.** Who gets which credential is in `rules.toml`, beside
`config.toml`: one list, where the first rule that fits decides, and
`otherwise` when none does (`sesscred rule example` prints one):

```toml
otherwise = "ask"             # ask me before handing out a password

[program.backup]
label = "Nightly backup"      # shown in dialogs
path = "~/bin/backup.sh"

[[rule]]                      # backup.sh may run sudo rsync, from cron
program = "backup"
tool = "sudo"
command = "rsync *"
from = "cron"
domain = "myhost[sudo]"
action = "allow"
```

A rule can also want the program's arguments (`args`), the program that
started it (`under`) and the user. Run `sesscred requester` from your
script to see how sesscred sees it, and `sesscred rule explain DOMAIN`
to see which rule decides. Packages can add rules for their own programs
in `rules.d`, which ask until you approve them.

Rules come mostly from dialogs: choose *always…* in a confirmation (an
**Always…** button in zenity, yad and the terminal) and sesscred shows
the narrowest rule for that request, which **Always allow** or **Always
deny** adds to `rules.toml`. `sesscred edit` opens a window to review
and change the rules, see recent requests and make rules from them,
change the configuration, and forget cached passwords; every change is
shown in words before it is written, and comments are kept.

**Saving what you type.** `save = ["secretservice"]` (or `"keepassxc"`,
several, or `"*"` for any) offers, after you type a credential, to keep
it there: a form shows what will be stored (label and collection, or
URL and group), and by default it is stored only once the password has
worked (sudo or ssh did not ask again). A wrong stored password is
updated in place after a retry, when you agree; until then it is not
handed out again in this session. `sesscred save DOMAIN`
stores a cached credential at any time.

**Password-manager tools.** A `[store.NAME]` with `type = "command"`
runs a tool such as `pass`, `rbw` or `op` (`get = ["pass", "show",
"{lookup}"]`, optionally a `save` command), without a shell and with
passwords only on its standard input and output. For `pass`, set
`save_input = "entry"` too, so that correcting a password keeps the
entry's other lines.

**git and Python programs.** `git config --global credential.helper
sesscred` makes git ask sesscred (and tell it when a password worked or
was refused). With the `keyring` extra, programs using python-keyring
can select `sesscred.pykeyring.SesscredKeyring` as their backend.

**KeePassXC lookups.** `keepassxc = "URL"`, or `{ url, title, login }`:
`url` is searched in KeePassXC (`https://`, then `http://`, when no
scheme is given), `title` picks the entry by title, and `login` is the
KeePassXC user name when it differs from the one asked for. A domain
that looks like a host name is searched even without a lookup.

Other tables: `[prompt]` (`ui = ["gtk", "zenity", "kdialog", "yad", "tty"]`,
`timeout = 120`), `[session]` (`name`, for independent caches like
`-n NAME`), `[store.keepassxc]` (`unlock = true` to show KeePassXC's
unlock dialog, `unlock_wait` seconds for it, `socket`, `timeout`;
any store may have `start`, the command that opens it),
`[store.secretservice]`
(`unlock`, `timeout`, `search`, `collection` for saved items; lookups
`secretservice = "SERVICE"` or `{ ATTR = "VALUE" }`), `[store.NAME]`
with `type = "..."` for a second instance of a store, and
`[recognize.NAME]` (what a process is when sesscred cannot tell: an
interpreter and which argument is its program, a wrapper to look
through, a tool, or where requests start).

```sh
sesscred config check               # every problem, with suggestions
sesscred config explain 'myhost[sudo]'
sesscred config example             # a commented example file
```

## Sessions

The cache lives in the kernel session keyring that your login creates
(through `pam_keyinit` or the display manager). If your login has no
session keyring of its own, sesscred refuses to cache, since the
fallback keyring would outlive the session; use `sesscred run`. Cron
jobs and `systemd --user` services are separate sessions. On desktops
that start terminals as `systemd --user` services (GNOME Terminal, for
instance), terminals do not share the graphical login's keyring yet.

## Documentation

The manual (getting started, configuration reference, integration
contracts, API) is built from the sources with Sphinx:

```sh
pip install -e '.[docs]'
python tools/docs.py serve --port 8000    # http://127.0.0.1:8000
```

Installing sesscred with `pip` or `pipx` also installs man pages, made from
the same manual: `man sesscred`, `man 5 sesscred` (the configuration),
`man sesscred-askpass` and `man git-credential-sesscred`. If `man` does not
find them, they are in `share/man` of the environment sesscred is installed
in.

## License

GPL-3.0-or-later.
