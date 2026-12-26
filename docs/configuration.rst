Configuration
=============

The configuration is one optional TOML file:
``~/.config/sesscred/config.toml`` (more precisely
``$XDG_CONFIG_HOME/sesscred/config.toml``), or the file named by
``$SESSCRED_CONFIG``, or by ``-c FILE``. Without it, sesscred asks you
and caches every credential until logout.

The file must be owned by you and not writable by group or others,
since it decides who gets which credential. It never needs to contain
secrets. Every key is checked: an unknown key, a wrong type or a name
that is not defined is an error, reported with a suggestion, and
sesscred refuses to run until it is fixed. ``sesscred config check``
reports every problem at once.

The settings below are generated from the same schema the checker uses.

How a request is resolved
-------------------------

1. The first ``[[credential]]`` block whose ``domain`` matches the
   requested domain, and whose ``user`` (if it has one) equals the
   requested user (if one was given), is used. When the caller names no
   user and the block has one, the block's user is used.
2. Each policy setting comes from that block if it sets it, else from
   ``[defaults]``, else from the default below. Lists are replaced, not
   merged.
3. Store lookups (``keepassxc = ...``) come only from the block.

``sesscred config explain DOMAIN [USER]`` shows the result, with the
origin of every value.

Patterns use one wildcard, ``*``, which matches any run of characters.
Everything else is literal, including ``[``, ``]`` and ``?``, so
``myhost[sudo]`` means exactly that. Durations are a number of seconds
or a number with a unit: ``"90s"``, ``"30m"``, ``"8h"``, ``"2d"``.

Policy: ``[defaults]`` and ``[[credential]]``
---------------------------------------------

.. sesscred-config:: policy

A ``[[credential]]`` block also has ``domain`` (a pattern or a list of
patterns, required), an optional ``user``, and one lookup per store,
such as ``keepassxc = ...``.

Who gets the credential is not set here but by the rules
(:ref:`rules`). A refusal ends the query: sesscred never falls back to
another store or to the password dialog. All of this applies to cached
credentials too.

.. _rules:

Rules: ``rules.toml``
---------------------

Who gets which credential is decided by the rules, in ``rules.toml``
beside the configuration file (``~/.config/sesscred/rules.toml``). It
has its own file because dialogs and the editor write it. They keep your
comments, for which ``tomlkit`` is needed (``sesscred[edit]``). When they
cannot be kept, the file as it was stays beside it as
``rules.toml.bak`` (``.bak2`` and so on if there is one already), and
sesscred says so. A ``note`` in a rule is always kept, and dialogs show
it. ``sesscred rule example`` prints a commented file. Without
``rules.toml``, every request asks.

The rules are one list, tried in order: **the first rule that fits a
request decides**, and when none does, ``otherwise`` does (``"ask"``
unless you change it)::

   version = 2
   otherwise = "ask"          # allow, ask or deny

   [program.nas]
   label = "NAS mount script"     # shown in dialogs
   path = "~/bin/nas.sh"

   [[rule]]                   # nas.sh may sudo mount /mnt/..., from cron
   program = "nas"
   tool = "sudo"
   command = "mount /mnt/*"
   from = "cron"
   domain = "myhost[sudo]"
   action = "allow"

   [[rule]]                   # anything else nas.sh does with sudo: ask
   program = "nas"
   domain = "myhost[sudo]"
   action = "ask"
   note = "check the mount point"

To *ask* needs an explicit "yes". "No", closing the dialog, a timeout, or
having no way to show a dialog all refuse. When you type the credential,
the dialog where you type it is the question.

What a request is
~~~~~~~~~~~~~~~~~

sesscred reads the processes that led to the request and makes of them:

the tool
   ``sudo``, ``su``, ``doas``, ``pkexec``, ``ssh`` or ``git``, when it
   is the process that asked, with its *command* (for sudo, what it
   will run; for ssh, where it connects);
the program
   the nearest program or script past the tool, with its arguments;
   the others further out are looked at by ``under``;
the origin
   where the chain starts: ``terminal``, ``desktop``, ``cron``,
   ``service`` (systemd), ``ssh`` (a remote login), or ``unknown``.

Shells without a script, subshells and wrappers (``env``, ``nice``,
``timeout``, ``nohup``, ``setsid``, ``flock``, ``xargs`` and the like)
are looked through. An interpreter running a script is that script.
``sesscred requester``, run from anywhere, shows what sesscred makes of
it.

A script started by a relative path (``./run.sh``) is looked for where it
was started, also if it changed directory since. When sesscred cannot be
sure where that was, its name is *not verified*: rules with its full path
do not fit it. Start it by its full path to avoid that.

An ``allow`` becomes an ``ask`` when the processes changed while sesscred
read them, or could not all be read.

Programs: ``[program.NAME]``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``path``
   What it is: a path with ``/`` is a file (``~`` is your home
   directory), a name without one is that program anywhere. Paths are
   compared after resolving symbolic links. Required, unless ``name``
   is given.
``name``
   In place of ``path``: what a recognizer calls it, such as
   ``flatpak:org.example.App``.
``args``
   Its arguments, when they tell it apart (see below).
``label``
   Shown in dialogs instead of its path.
``text``
   Shown in dialogs instead of what it does; ``{command}`` in it
   becomes that.

Rules: ``[[rule]]``
~~~~~~~~~~~~~~~~~~~

A rule has an ``action`` (``"allow"``, ``"ask"`` or ``"deny"``) and the
conditions it needs. What a rule leaves out fits anything.

``program``
   A ``[program.NAME]``: the program must be that one. ``"none"``: no
   program past the tool (``sudo`` typed in a terminal).
``args``
   With ``program``: its arguments.
``tool``
   ``"sudo"``, ``"ssh"``... or ``"none"`` (no tool asked).
``command``
   With ``tool``: what it does.
``from``
   An origin, or a list of them.
``under``
   With ``program``: another program further out, "``program``, run by
   this one". A name, or ``{ program = "NAME", args = ... }``.
``only``
   ``true``: there are no programs but ``program`` (and ``under``).
``domain``
   A pattern, or a list of them.
``user``
   The user. A rule with ``user`` cannot decide while the user is not
   known yet (the dialog asks for it): it is decided once you type it.
   ``{ exact = "" }`` is no user at all, as for a password alone.
``note``
   A note, shown with the rule.
``id``
   A name of its own, optional: sesscred adds one to each rule when it
   has to write the file anew.

Patterns have one wildcard, ``*``; ``{ exact = "..." }`` is a value with
no wildcard. ``args`` and ``command`` as a string are matched against
the arguments joined by spaces, so ``"--mount *"`` also matches
``--mount x --force``. As a list they have one pattern per argument and
must match each of them; ``"..."`` at the end means "and any more", and
``[]`` (or ``""``) no arguments::

   args = ["--mount", "*"]

Empty arguments at the end of a command line are not seen: a list cannot
end with ``""``, and ``["--mount", "*"]`` does not match ``--mount ""``
(write ``["--mount", "..."]``).

A program fits by what sesscred made of it, or by its own executable
with all its arguments: a deny for ``java`` covers every jar.

``sesscred config check`` warns about a rule that can never decide
because the ones before it cover it, and about one that is partly
overridden. ``sesscred rule explain DOMAIN [USER]`` walks the rules for
a request from where it is run: each rule tried, why it does not fit,
and the one that decides. ``sesscred requester show DOMAIN`` says the
same in short. ``sesscred config explain DOMAIN`` lists the rules that
may decide for a domain.

.. warning::

   **sudo asks only once in a while.** After it has got the password, it
   does not ask again in that terminal for some time (15 minutes unless
   ``timestamp_timeout`` in sudoers says otherwise), so sesscred is not
   asked either. An ``allow`` for ``sudo safe-thing`` thus also lets
   ``sudo unsafe-thing`` run after it, even with a ``deny`` for that one.
   Rules for single sudo commands only work as they read with
   ``Defaults timestamp_timeout=0``, with which sudo always asks.

Telling programs apart is a safety check against mistakes, not
protection from programs running as you: such programs can forge their
command line. A process's own name for itself (its ``argv[0]``) counts
for a tool, a wrapper or where requests start only when its executable
cannot be read because it runs as another user, as ``sudo`` (set-uid)
and root's cron do; a program of yours that hides its executable is not
believed. Such names are marked *(name not verified)* in dialogs. cron
and sshd, which rewrite their command lines, are recognised by their
kernel name.

Package files: ``rules.d``
~~~~~~~~~~~~~~~~~~~~~~~~~~

A package can add rules for its own programs in a file of
``~/.config/sesscred/rules.d``; the files are read by name, after
``rules.toml``. Such a file may only name programs it defines, each a
full path without ``*``, and its ``allow`` counts as ``ask`` until you
approve it::

   sesscred rule approve 50-backup.toml

which shows its programs and rules first. Approval is kept in
``rules.toml`` with the file's checksum: a changed file must be approved
again. The directory and its files must be yours and not writable by
group or others, and a file with any problem stops sesscred, as the
main one does: leaving it out could lose a ``deny``. Files starting with
``.`` are ignored. ``sesscred config check`` lists the files in use.

A configuration file given with ``-c`` or ``$SESSCRED_CONFIG`` uses the
``rules.toml`` and ``rules.d`` beside it.

Questions of other programs: ``[[question]]``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``sesscred-askpass`` knows the questions of ``sudo`` and ``ssh``. Any
other program that asks through an askpass helper gets a plain window: no
store is asked, and nothing is kept. A ``[[question]]`` in
``config.toml`` says which password its question means::

   [[question]]
   text = '''backup: passphrase of (?P<path>/.+), to .+:'''
   domain = "{path}[backup]"

   [[credential]]
   domain = "*[backup]"
   stores = ["keepassxc"]
   keepassxc = { url = "https://backup.example.com", title = "Backup" }
   cache = false

``text``
   A regular expression (Python's) that the whole question must match,
   without the spaces around it. ``(?P<path>/.+)`` is a group named
   ``path``. Write it between ``'''``, so that ``\`` needs no doubling.
``domain``
   The domain of the password; ``{path}`` is what the group captured. It
   must end with a word of your own in brackets, other than ``[sudo]``,
   ``[ssh]`` and ``[http]``, so that no question leads to a password meant
   for something else.
``user``
   The user, a text or ``{group}``. By default, your login name.

The questions of ``sudo`` and ``ssh`` come first; then the first
``[[question]]`` that matches decides. See what a question becomes, without
asking or handing out anything, with::

   sesscred config question 'backup: passphrase of /srv/data, to nas:'

A question only says *which* password is meant. Any program can print the
same words, so the rules, the cache and the stores apply as always, and
the dialogs show the question itself.

The plain window is used, and says why, if a group captured nothing, a
``*``, a line break or a character that cannot be seen; if the question is
longer than 4096 characters; or if comparing it takes more than 2 seconds.

**Saving.** With ``save``, you are offered to save what you type. sesscred
cannot tell whether these programs accepted it, so the form says so and
suggests saving at once. If you choose *when it works* instead, it is
saved when another process gets it from the cache, or when you run
``sesscred save DOMAIN USER``. With ``cache = false`` it can only be saved
at once.

**A wrong password.** The same question from the same process within 10
minutes means that the last answer was wrong, and you are asked. A program
that ends instead is a new process next time, and gets the same password
again. Correct it in its store, then forget the cached one, if any::

   sesscred forget '/srv/data[backup]' alice

Further credentials: ``credentials.d``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``~/.config/sesscred/credentials.d/*.toml`` hold more ``[[credential]]``
and ``[[question]]`` tables, and nothing else: one file per package, or
per program. Those of ``config.toml`` are tried first, then each file's in
order of name. The files must be yours and not writable by group or
others, and a problem in one stops sesscred.

A file counts once you approve it, whether you or a package wrote it::

   sesscred config approve 50-backup.toml

which shows its tables first; without a name it goes through every file
that waits. Approval is kept in ``rules.toml`` with the file's checksum: a
changed file must be approved again. ``sesscred config check`` lists the
files and those that wait.

**Any edit counts**, your own too, even of a comment: approve the file
again after it, or what depends on it stops. Until then its questions get
the plain window, and a password that one of its ``[[credential]]`` tables
is for can only be typed: it is not looked up, kept or saved. A script with
nobody there to type gets no password. The dialogs say which file is not
approved and how to approve it; without a dialog, the warnings do. The
editor shows it above its pages. Tables in ``config.toml`` never need
approval. Ignoring the file would be
worse: ``[defaults]`` could look the password up, or offer to save it,
where the file says not to. So a file that waits with ``domain = "*"``
stops the stores for every domain that ``config.toml`` has no table for.

The editor shows these tables, but does not change them.

Recognizing programs: ``[recognize.NAME]``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

In ``config.toml``, tables of ``[recognize.NAME]`` say what processes
are, when sesscred cannot tell by itself. ``path`` is a pattern as in
``[program.NAME]``, or a list of them. With ``versions = true`` a
version number may follow: ``path = "python"`` then also matches
``python3.13``. In place of ``path``, ``regex`` is a regular expression
the whole name (without its directory) must match, such as
``"(tclsh|wish)[0-9.]*"``. ``role`` is one of:

``"runs"``
   An interpreter: the program is the script it runs. ``program`` says
   which argument that is: ``"first"`` (the first that is not an
   option, the default), ``{ option = "-jar" }`` (the one after it), or
   ``{ after = "run" }`` (the first after that subcommand).
   ``value_options`` are options that take a value, and ``no_program``
   options that mean there is no script to name (``-c``). ``flags`` are
   the long options without a value (``--norc``). A long option in none
   of them, followed by something that may be its value, leaves the
   interpreter as the program. ``attached``
   are short options whose value can only be written joined to them
   (``perl -i.bak``), and ``shell = true`` says it is a shell, which
   reads ``+o`` as an option too.
``"wrapper"``
   Looked through, like ``nice``.
``"tool"``
   A tool, like ``sudo``.
``"origin"``
   Where requests start, with ``origin = "desktop"`` (or ``terminal``,
   ``cron``, ``service``, ``ssh``): your window or session manager, if
   sesscred does not know it.

For example::

   [recognize.java]
   path = "java"
   role = "runs"
   program = { option = "-jar" }
   value_options = ["-cp", "-classpath"]

   [recognize.mywm]
   path = "/usr/bin/mywm"
   role = "origin"
   origin = "desktop"

Programs that run others on your behalf (shells, ``sudo``, your
scripts) are not origins: what is above them would no longer tell
requests apart.

What sesscred knows without configuration is in the same format, in
``recognize.toml`` in its package: the shells, interpreters, wrappers
(``nice``, ``timeout``...), tools (``sudo``, ``ssh``, ``git``...),
desktops, cron and sshd. Your entries are tried before it. An entry of
yours with the NAME of one of them replaces it, and ``off = true``
alone turns it off::

   [recognize.xfce4-panel]
   off = true

Turning one off or changing it changes what your rules see: a program
it looked through, or the desktop it stopped at, becomes a program of
the request, so a rule that matched may no longer match. Copy the
shipped entry when you change it, and check your rules with ``sesscred
requester`` afterwards.

Upgrading from 0.10
~~~~~~~~~~~~~~~~~~~

``[requester.NAME]``, ``requesters.d``, ``requester_dir``,
``trusted``, ``blocked``, ``otherwise`` and ``confirm`` in
``config.toml``, ``wrappers`` and ``scope_limits`` are gone: sesscred
refuses to run while the configuration has any of them, and says so.
Nothing is handed out meanwhile, but ``sudo -A``, ssh and git fail
through sesscred until the configuration is converted, so convert it
first, then upgrade.

``tools/convert-rules.py`` writes the rules that decide as 0.10 did. It
is in sesscred's sources, not in the installed package, and it needs a
git clone of them: it takes 0.10.0's own code from the ``v0.10.0`` tag
and runs it in a separate process to get the old decisions (or give
``--old-src DIR``, a directory holding 0.10's ``sesscred`` package). It
needs Python 3.11 or later and nothing else.

1. With 0.10 still installed, in your desktop session (it also compares
   the requests recorded in it), convert into a new directory::

      git clone https://github.com/juando-martin/sesscred.git
      cd sesscred
      python3 tools/convert-rules.py --out ~/sesscred-converted

   It reads ``~/.config/sesscred/config.toml`` and its
   ``requesters.d`` (give another file as an argument) and never
   changes them. It writes:

   - ``rules.toml``: the rules, in an order that gives 0.10's decisions
     (``blocked`` and ``final`` denies first, then ``trusted``, then
     each requester's lists by descending priority), leaving out those
     that decide nothing the others do not;
   - ``config.toml``: your file without the removed settings, comments
     kept, with ``[recognize.NAME]`` tables for the old ``wrappers`` and
     ``scope_limits``;
   - ``report.txt``: what could not be converted (a chain naming three
     or more programs, which a rule cannot say), what is wider than
     before, and every request on which the old and the new rules
     decide differently, among sample requests for each old requester
     and domain and the requests recorded this session.

2. Read ``report.txt``. Fix ``rules.toml`` there by hand if something is
   wider than you want; ``sesscred rule example`` shows the format.

3. Keep a copy of your configuration, upgrade, and put the two files in
   place::

      cp -a ~/.config/sesscred ~/.config/sesscred.bak-0.10
      pipx upgrade sesscred          # or however you installed it
      cp ~/sesscred-converted/rules.toml ~/sesscred-converted/config.toml ~/.config/sesscred/
      sesscred config check

4. See what decides a request: ``sesscred rule explain 'myhost[sudo]'``
   from where it is made, and ``sesscred requester recent`` for the
   recent ones. ``sesscred edit`` shows the rules as sentences.

The old ``requesters.d`` is no longer read; delete it when you are
satisfied. If ``[prompt] ui`` lists dialogs, sesscred's own (``gtk``)
are used only if you add it there. To go back, reinstall 0.10.0 and
restore the copy::

   rm -rf ~/.config/sesscred && cp -a ~/.config/sesscred.bak-0.10 ~/.config/sesscred

Dialogs: ``[prompt]``
---------------------

.. sesscred-config:: prompt

Cache: ``[session]``
--------------------

.. sesscred-config:: session

KeePassXC: ``[store.keepassxc]``
---------------------------------

.. sesscred-config:: keepassxc

The default ``timeout`` is ``[prompt]``'s.

When KeePassXC is closed, or its database stays locked for
``unlock_wait`` seconds, and no other store gives the password,
sesscred asks before showing a typing dialog: **Try again** (the
default: open or unlock it first), **Cancel** or **Type it**. If
nobody answers before the dialog's timeout, the request is cancelled.
Any store may have a ``start`` command, for example
``start = ["keepassxc"]``, or the script you start it with (a list of
words); when KeePassXC is closed, sesscred first asks **Open
KeePassXC** or **Not now** (the default). Only a click on **Open
KeePassXC** runs the command, never Enter or the timeout; sesscred
then waits for KeePassXC. If the command cannot run, or fails and
KeePassXC does not come, the next question says so. A typing dialog never opens unless you
choose it: KeePassXC's unlock dialog may still be open, and what you
type there could land in it. After three tries, the request fails.
``start`` runs a program, so the editor counts it as a dangerous
change. With ``unlock = false``, a locked database is not waited for
nor asked about: the typing dialog opens at once (unless KeePassXC
was just started from that question), and KeePassXC is not offered
to save what you type.

A ``[[credential]]`` block
selects KeePassXC entries with ``keepassxc = "URL"`` or
``keepassxc = { url = "...", title = "...", login = "..." }``:

``url``
   What KeePassXC searches for. Without a scheme, ``https://`` is tried,
   then ``http://``.
``title``
   Keep only entries with exactly this title.
``login``
   The user name stored in KeePassXC, when it differs from the one
   callers ask for. Without it, entries are filtered by the requested
   user; an entry with an empty login (a password-only secret such as a
   key passphrase) serves any requested user when no entry has that
   login.

Without a lookup, a domain that looks like a host name is searched as
``https://DOMAIN`` then ``http://DOMAIN``; other domains are not
searched. When several entries match, the first one KeePassXC returns
is used.

Saving to KeePassXC (``save = ["keepassxc"]``) adds an entry through the
same connection, without a KeePassXC dialog, in the group chosen in the
form (``group`` above sets the suggestion; typing a new path such as
``Work/VPN`` creates it, after KeePassXC asks). KeePassXC sets the
entry's title from the URL's host, and keeps the change until it saves
the database (at once with *Automatically save after every change*).
The URL is how sesscred finds the entry again: for a domain that is not
a host name (``myhost[sudo]``), give the same URL in a
``keepassxc = "URL"`` lookup. An existing entry with the same URL and
user but another password is never overwritten.

Desktop keyring: ``[store.secretservice]``
-------------------------------------------

Reads the desktop keyring through the Secret Service D-Bus API:
gnome-keyring, KeePassXC with *Secret Service Integration* enabled,
KWallet 6, or whichever service owns ``org.freedesktop.secrets``.
Needs the ``secretservice`` extra (secretstorage). Add it to
``stores`` to use it::

   [defaults]
   stores = ["keepassxc", "secretservice"]

.. sesscred-config:: secretservice

Without a lookup, the conventions of ``search`` are tried in order:

``sesscred``
   Items sesscred stored (schema ``io.readthedocs.sesscred.Credential``,
   attributes ``domain`` and ``user``).
``keyring``
   python-keyring's items: ``service`` = the domain, login in
   ``username``. Also what ``secret-tool store service DOMAIN username
   USER`` creates.
``network``
   Network passwords (git's libsecret helper, GNOME): ``server`` = the
   host, with ``port`` for ``host:port`` and ``protocol = "ssh"`` for
   ``host[ssh]``. Not used for other domains (``myhost[sudo]``, key
   paths).

A ``[[credential]]`` block can name the item instead, with
``secretservice = "SERVICE"`` (python-keyring's service name) or a table
of attributes that must match exactly, such as ``secretservice = {
server = "git.example.com" }`` or ``secretservice = { Title = "NAS" }``
for a KeePassXC entry. The login is read from ``username``, ``user``,
``UserName`` or ``account``; ``user_attr = "NAME"`` in the table names
another attribute.

Among several items, sesscred takes one with the requested user (an
item without a login serves any user when none has it), preferring
unlocked and recently changed items. A locked collection is unlocked
with the keyring's own dialog when ``unlock`` is true; if that dialog is
not answered within ``timeout``, sesscred stops waiting and asks the
next store, leaving the dialog open; if no store has the password, it
asks whether to try again before you type it.

The keyring has no access control of its own: once it is unlocked, any
program running as you can read all of it. Permissions only cover what
programs get *through* sesscred.

Password-manager commands: ``type = "command"``
-----------------------------------------------

A store of type ``command`` runs a password manager's command-line
tool: ``pass``, ``gopass``, ``rbw`` (Bitwarden), ``op`` (1Password) and
the like. Each tool is a ``[store.NAME]`` table of its own::

   [store.pass]
   type = "command"
   get  = ["pass", "show", "{lookup}"]
   save = ["pass", "insert", "-m", "-f", "{lookup}"]
   save_input = "entry"          # it stores all it reads
   not_found = { exit = [1], message = "is not in the password store" }

   [[credential]]
   domain = "myhost[sudo]"
   stores = ["pass"]
   save = ["pass"]
   pass = "system/sudo"          # the entry: {lookup}

.. sesscred-config:: command

``{domain}``, ``{user}`` and ``{lookup}`` are replaced inside the
arguments (``{lookup}`` is the block's ``NAME = "..."``, else the
domain); an argument that is just ``{user}`` is left out when there is
no user, and ``{{``/``}}`` are literal braces. The command runs without
a shell, and a value that would make an argument start with ``-`` is
refused. With ``format = "lines"`` (the ``pass`` layout) the first line
is the password and a ``login:``, ``user:`` or ``username:`` line the
user; with ``format = "json"`` the values are read at the dotted paths
``json_password`` and ``json_user``::

   [store.bw]
   type = "command"
   get = ["rbw", "get", "--raw", "{domain}", "{user}"]
   format = "json"
   json_password = "data.password"
   json_user = "data.username"

   [store.op]
   type = "command"
   get = ["op", "read", "op://Private/{lookup}/password"]

The tool's exit status 0 means found. ``not_found`` says what "no such
entry" looks like: exit codes (``not_found = [1]``, the default), or
exit codes *and* a text the tool prints on its error output
(``not_found = { exit = [1], message = "..." }``, matched ignoring
case). Anything else, or ``timeout``, means the tool cannot be used now
and the next store is asked. Many tools exit with 1 for every error,
a locked vault as well as a missing entry, so give the message when you
can; see what your tool prints with, for example, ``pass show
no/such/entry``. Passwords only travel through the tool's standard input
and output; its error output is read only for this match, never logged.

With ``save``, the store can save what you type (see below): the form
asks for the entry name, the password goes to the command's standard
input, and an entry that already holds another password is never
overwritten. sesscred checks that by reading the entry first, so
``save`` requires the ``message`` form of ``not_found``: a save never
relies on an exit code that might mean "locked". Tools do not protect
the entry themselves: ``pass insert`` overwrites without asking when its
input is not a terminal, with or without ``-f``. An entry that exists
but in which sesscred finds no password (an empty first line, a wrong
``json_password``) is not overwritten either.

``save_input`` says what the command reads: the password
(``"password"``, the default), or also a ``login:`` line
(``"password-and-login"``), or ``"entry"``. The last one matters when you
correct a wrong password (*Update*) in an entry with other lines, such
as notes, a URL or an ``otpauth`` line: ``save`` then gets the whole
entry as ``get`` printed it, with only the first line changed, and
nothing is lost. Set it only if the command stores all it reads, as
``pass insert -m`` does: one that takes all of it for the password would
save your notes as part of the password. Without it, such an entry is
not updated, and a warning says so. A new entry gets the password and
the ``login:`` line. A ``json`` entry is never updated: change it with
the password manager.

Allow for this session
----------------------

When sesscred has to ask, the confirmation dialog offers three answers:
*Deny* (the default), *Allow*, and **Allow for this session**. The last
one also remembers the program that asked: the same program, with the
same arguments, gets that credential without asking again until it
leaves the cache (you log out, ``sesscred forget``, a wrong password,
or its ``cache`` time). "The same program" is judged from what sesscred made of the request
(:ref:`rules`): the tool and its command, each program with its
arguments, and the origin. A program started from a terminal and the
same one started from a launcher are asked separately.

The dialog where you type a password offers the same choice, except with
kdialog. A deny always wins, and saving always asks. ``allow_session =
false`` in a block removes the choice for that credential;
``sesscred list`` shows how many programs an entry is allowed for.

Always…
-------

sesscred's own dialog (``gtk``) has a *Remember* choice under the
question: *no*, *for this session* (when offered) and *always…*.
Choose *always…* and press **Allow** or **Deny**: it shows the rule it
would add, and **Always allow** (or **Always deny**) adds it and
answers; *Cancel*, the default, goes back to the question.

zenity, yad and the terminal offer an **Always…** button (``a`` in a
terminal) instead. It does not answer yet: it shows the rule it would add to
``rules.toml``, the narrowest one for this request: the program you or
cron started, with exactly these arguments; the tool with exactly this
command; where the request started; the domain; and the user. The rule
goes just above the rule that asked, or at the end when no rule of
``rules.toml`` did, and any rule it would hide, or be hidden by, is
named. Press **Always allow** or **Always deny** to add it and answer
this request the same way; *Cancel*, the default, as for Escape or a
timeout, goes back to the question without adding anything.

A program sesscred cannot verify (its file could not be read) or that
is not a full path gets no rule, and neither does a request whose
processes changed while sesscred read them; the dialog says why. If
``rules.toml`` changed since the request was decided, nothing is added.
A new program gets a ``[program.NAME]`` table of its own, and the rule a
``note`` with the date. Edit the rule afterwards to widen it: without
its ``args``, say, it fits any arguments (:ref:`rules`).

What dialogs show
-----------------

Dialogs are short: who wants the password, what for, and who started
that program::

   NAS mount script wants the password of alice for myhost[sudo]
   to run: mount /mnt/nas
   started by: the script ~/bin/nightly.sh

*More…* asks the same question showing the rest: where the password comes
from, the processes, where the request started, and which rule decided.
sesscred's own dialog keeps it in the same window: **Details**, at the
left of the buttons, opens the rest in a box under the choices, and
closes it again; who asks, what for, and short notes such as *The last
password was refused* are always shown. kdialog has no room for the
button, so it shows everything at once; so do the others with
``details = true`` in ``[prompt]``, which also opens **Details** at
first.

When a password is asked again because the last one was wrong, the
dialog where you type it says so: *The last password was refused.* For
an ssh key it asks for *the passphrase of the ssh key PATH*.

.. _stored-entry:

Using a password already in a store
-----------------------------------

When no store has the password, sesscred's own dialog (``gtk``) offers
**Use a stored entry…** beside OK, for a password you know is already
in a store under another name:

1. Choose the store and type how to find the entry: for KeePassXC, a
   URL the entry has, as KeePassXC shows it; for the Secret Service,
   the service; for a ``command`` store, the entry's name. **Find**
   looks for it; if nothing is found, the dialog says so and asks
   again. For KeePassXC: add the request's URL to the entry in
   KeePassXC, or type one it has. **Back** returns to the password
   dialog.
2. Pick one of the entries found (KeePassXC lists them by title and
   user; never a password). **Remember it for this domain**, ticked,
   shows the ``[[credential]]`` block it adds to ``config.toml``, for
   exactly this domain and user, so the next request finds the entry
   without asking::

      [[credential]]
      domain = "nas.example.com"
      user = "admin"
      keepassxc = "box.example.com"

   The block goes just before the one that applied to the request, with
   its settings; if that one already is exactly for this domain and
   user, the lookup is added to it. Widen it later on the editor's
   Passwords page.

   A block with a ``user`` also applies to requests that name no user,
   and one without a user to every user. When the block would change
   other requests for the domain, the dialog says which, and Remember
   starts unticked. A block for one user always does, when it was asked
   for that user: a later request that names no user would take the
   block's user, and its password. Nothing is
   remembered for a domain with ``*`` in it, which would be a pattern,
   or when ``config.toml`` changed while the dialog was open.

Pointing to the entry is your answer, as typing the password is: it is
handed out as from that store, after the rules (a deny still refuses),
and *Allow it for this session* applies as when typing. sesscred never
changes the store. Remembering needs ``tomlkit`` (``sesscred[edit]``)
and a configuration file; without them the entry is used once. Other
dialogs and the terminal type the password as before.

Who is the ``label`` of the program the deciding rule names; without
one, words such as *the script ~/bin/mount-nas.sh, through sudo (run
from a terminal)*. What for is what the tool does: the command of
``sudo``, ``su``, ``doas`` or ``pkexec``, or where ``ssh`` connects;
without a tool, the program's arguments. A program's ``text`` replaces
it; ``{command}`` in it becomes what the tool, or the program, does::

   [program.admin]
   label = "Administration"
   path = "/usr/local/bin/admin"
   text = "It will run: {command}"

If an option of ``sudo`` or the like is not known to sesscred, all its
arguments are shown. So are those of ``sudo --preserve-env=LIST``, even of
one variable, unless the next argument contains ``=``, as sudo rewrites the
list in a way that cannot be told from a command: keep variables as said in
:ref:`sudo-variables` instead. The line
*started by* and the mark *(name not verified)* are always shown.

Recorded requests
-----------------

In a confirmation, press *More…* and then **Save request**: sesscred
records the request and asks again, so that you can still allow or deny
it. In a script of yours, ``sesscred requester mark [DOMAIN [USER]]``
saves the script itself, without a dialog. Use it with kdialog, which
has no room for the button. ``sesscred requester recent`` lists them,
with the rule that would decide each now.

Which requests are recorded, and where, is set in ``[prompt]``::

   [prompt]
   remember_requests = "asked"   # or "saved", "all", "none"
   keep_requests = "session"     # or "disk"

``remember_requests`` says which: every request that showed a dialog
(``"asked"``, the default), only those you save (``"saved"``), also
those the rules decided without asking (``"all"``, so you can see what
your rules let through), or none.

Records include the command lines of the programs in the request, and
some programs take passwords or tokens there. sesscred never records the
passwords it handles.

``keep_requests`` says where:

- ``"session"``: in memory, until you log out. Nothing is recorded
  unless ``$XDG_RUNTIME_DIR`` is a tmpfs (it can be swapped out). Saved
  ones last until you log out, at most 50; the last 20 others (one for
  each different request) are kept for a day.
- ``"disk"``: in ``requests.json`` in sesscred's state directory
  (normally ``~/.local/state/sesscred``), so that requests made while
  you were away, by cron say, are still there: at most 200 besides 50
  saved ones, none older than 30 days. Command lines that hold secrets
  then stay on disk too, which is why the editor counts the setting as
  dangerous. Setting it back to ``"session"`` erases that file.

Either way the file is one only you can read, though other programs
running as you can. Old records are erased the next time sesscred shows
a dialog or runs ``requester recent``. ``sesscred requester clear``
erases them all, in memory and on disk; so does ``remember_requests =
"none"``.

The editor
----------

``sesscred edit`` opens the editor, a GTK3 window (it needs PyGObject:
``python3-gi`` and ``gir1.2-gtk-3.0`` in Debian). Its pages are on the
left: three for ``rules.toml``, five for ``config.toml``.

The rules pages keep their changes until **Save…** at the bottom,
which lists what they do in words: the rules added, removed,
moved and changed, and which recent requests would now be decided
otherwise. A warning in red says when a password may now be given
without asking: a recent request would get one, or an allow rule was
added or changed, or, while something allows (an allow rule, *anything
else*, or an approved package's rule), a rule that asks or denies was
removed, changed or moved below an allow rule, or a program a rule
names was changed. **Show the file change** there shows exactly what will be
written. Comments are kept (:ref:`rules`), and a change that would
make the rules invalid is refused, saying why, in the line at the
bottom. If ``rules.toml`` changed on disk meanwhile, nothing is saved:
**Revert** reads it again, and you make your change anew. In a rule,
``[]`` for the arguments means none at all; an empty field means any.

A form you changed is also applied by itself, without **Apply**, when you
choose another row, change something else, press **Save…** or close the
window. If it is not valid, the editor stays on that row and says why;
**Revert** forgets it, with every other change not saved.

- **Rules** lists the rules in order, as sentences: who (the program,
  what runs it, where it started), how (the tool and its command), which
  password, and the action. Rules from packages in ``rules.d`` are
  shown in a read-only group, and the last row, *anything else*, is
  ``otherwise``. A ⚠ marks a rule that earlier ones hide. Select a rule
  to change it in the form below the list and **Apply**; the buttons
  move, duplicate and delete it. **Test a request…** walks the rules,
  with the changes not saved, for a recorded request (optionally with
  another password or user), as ``sesscred rule explain``.
- **Requests** lists the recent requests (as ``sesscred requester
  recent``) and what the rules decide for each now. **Read again** reads
  them again, and ``config.toml`` with them. **Show its rule**
  selects the rule that decides it; **Make a rule…** proposes the
  narrowest rule for it, as *Always…* does, placed above the rule that
  decides it now, and adds it with the action you choose. Below the
  list are the processes of the selected request, nearest first, up to
  where the system begins: each with its arguments, whether it runs as
  you or as another user, what it is taken for (the tool, a program of
  the request, looked through, where it started, outside the request:
  grey), and the entry that says so. **Recognize…** opens the Recognize
  page on the entry for the selected process: the one that decides it
  now, or a new one to start from. Requests recorded by sesscred 0.11
  or earlier show only their programs.
- **Programs** lists the ``[program.NAME]`` tables: name, label, path,
  arguments and what dialogs say it does, and how many rules name each.
  A program that rules name cannot be deleted, and **New** does not take
  a name already used: select that program to change it.

The ``config.toml`` pages make one change at a time: change a form, read
below it what the change means, and **Save…** writes it at once, after
showing it again and asking. **Discard** forgets it; leaving the page
with a change asks first. As you type, the page says why the change
cannot be saved, if it cannot, and what it would give that is not given
now (in red: caching for longer, saving what you type, dialogs offering
*Allow for this session*...). The file's comments are kept.

- **Passwords** lists **Defaults for every password** (``[defaults]``)
  and your ``[[credential]]`` blocks, in the order they are tried (those
  that can never match in grey). Select one to change it; **Add**,
  **Remove…**, **Up** and **Down** change the blocks. An empty field is
  not set: beside it is what applies then, and whether it comes from
  ``[defaults]``. Store names are checklists (ordered ones have Up and
  Down); in a block that does not set them, the default's names are
  shown ticked and greyed: **Change…** sets them in the block, to edit,
  and **Use the default** unsets them again. A user is Any / This / No
  user. A known lookup, such as KeePassXC's, has separate URL, title and
  login fields; those of unknown plug-ins are typed as TOML. The uncommon **input** and
  **allow_session** settings are under **Advanced**, open by itself when
  the file sets one. **Try a domain** shows which block, and what
  policy, a request would get, as ``sesscred config explain``.
- **Stores** has each store's ``[store.NAME]``: add one with a name and a
  type, or remove it.
- **Dialogs** has ``[prompt]``, and ``[look] font``, the editor's font
  (``"Family 12"``; empty: the desktop's).
- **Cached** has ``[session]``, and lists what is cached in the session,
  by domain and user (no password is read), to forget the selected
  entries, or all. ``sesscred edit -n NAME`` shows another cache.
- **Recognize** lists your ``[recognize.NAME]`` entries, then the
  shipped ones in grey, in the order they are tried. Select one to see
  or change it; saving a shipped one writes your copy, which replaces
  it. **New** starts an entry, with a name not in the list, **Turn off…** writes ``off = true`` for
  a shipped one, and **Remove…** takes yours out (a shipped entry of
  that name is used again). Below the form, the recorded requests the
  change would treat differently: their programs, and their decision
  (in red if it gives more). Changing or turning off a shipped entry,
  and making something looked through or a tool, are dangerous changes.

Settings marked (!) can run programs or decide who gets or keeps
secrets: tick **Allow dangerous changes** at the bottom to change them.
It is off each time the window opens. Rest the pointer on a field or
button to see what it is for, and the key it sets in the file. The mouse
wheel never changes a choice it passes over.

Saving what you type: ``save``
------------------------------

With ``save`` in ``[defaults]`` or a block, sesscred offers to keep a
credential you type in a password store, so the next session finds it
there::

   [defaults]
   stores = ["keepassxc", "secretservice"]
   save = ["secretservice"]

   [[credential]]
   domain = "myhost[sudo]"
   save = []                  # never offer for sudo passwords

With several stores (``save = ["keepassxc", "secretservice"]``), a first
dialog asks where to save, the first one pre-selected. ``save = ["*"]``
offers every store that can save credentials.

After you type a credential, a form shows what will be stored,
pre-filled: for the desktop keyring the label, the user and the
collection; for KeePassXC the URL, the user, the group and the title
KeePassXC will give the entry. Nothing is written unless you press
*Save*. The form also asks when:

*when it works* (the default)
   sesscred waits for a sign that the password was right. For sudo and
   ssh: they did not ask again (they always do after a wrong
   password). For scripts: another program reused it from the cache
   without a retry. A wrong password discards it, and the right one
   you type next is offered instead.
*now*
   Store it at once. This is the suggestion when you run
   ``sesscred get`` yourself at a shell prompt, since nothing else will
   show that the password worked.

When a password from a ``save`` store turns out to be wrong (sudo or
ssh ask again, git's server refuses it, a python-keyring program deletes
it, ``sesscred get --retry``, or you answer *It was wrong*), sesscred
asks whether to update that same item with the one you type (KeePassXC
asks to confirm that too, unless *Always allow updating entries* is set
in its browser settings). Until then, that item's old password is not
handed out again in this session. ``sesscred save DOMAIN`` stores a
cached credential later, asking where when no ``save`` store is
configured (``--to STORE`` chooses), and ``sesscred list`` shows the
saves still waiting. sesscred never overwrites an item created by
another program with a different password, and never deletes anything.

More store instances: ``[store.NAME]`` with ``type``
-------------------------------------------------------

Every installed store type is also a store of the same name with its
default settings, so ``stores = ["keepassxc"]`` needs no table. To use
a type twice with different settings (two KeePassXC sockets, say), give
another table a ``type``::

   [store.work]
   type = "keepassxc"
   socket = "/run/user/1000/work/org.keepassxc.KeePassXC.BrowserServer"

   [defaults]
   stores = ["keepassxc", "work"]

   [[credential]]
   domain = "*.intranet.example.com"
   work = "https://intranet.example.com"

The instance takes the settings and lookups of its type, under its own
name: ``work = ...`` in a block, ``work`` in ``stores``. Its name may
not be one of the ``[[credential]]`` keys, nor the name of another
installed type. Each instance keeps its own state (the KeePassXC
association of ``work`` is in ``$XDG_STATE_HOME/sesscred/source/work/``).
Before 0.6, stores were called *sources*. The settings ``sources`` and
``[source.NAME]`` still work, and ``sesscred config check`` points them
out; don't use the old and the new name for the same thing.

``sesscred config check`` lists every store with its type and whether
it can read or write.

The editor: ``[look]``
----------------------

.. sesscred-config:: look

Top level
---------

``version``
   Optional: ``1`` or ``2``, which are the same here. Never required.
   (``rules.toml`` has ``version = 2``, and an ``[approved]`` table, which
   ``sesscred rule approve`` and ``sesscred config approve`` write.)

Example
-------

The output of ``sesscred config example``:

.. sesscred-config-example::

See also
--------

:manpage:`sesscred(1)`, :manpage:`sesscred-askpass(1)`,
:manpage:`git-credential-sesscred(1)`

The whole manual: https://sesscred.readthedocs.io/
