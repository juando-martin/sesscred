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

The tables below are generated from the same schema the checker uses.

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

Releasing a credential to the program asking for it:

1. a requester listed in ``blocked``, or whose ``deny`` is ``final``, is
   refused, without asking;
2. a requester listed in ``trusted`` gets it without asking;
3. of the requesters with permissions on it, the one with the highest
   ``priority`` decides (see :ref:`permissions`);
4. otherwise ``otherwise`` decides: ``"ask"`` unless you change it.

To *ask* needs an explicit "yes". "No", closing the dialog, a timeout, or
having no way to show a dialog all refuse. When you type the credential,
the dialog where you type it is the question. ``confirm = true`` and
``confirm = false`` are the old names of ``otherwise = "ask"`` and
``"allow"``.

With sudo, every different command counts as a different requester, so
you may prefer ``otherwise = "allow"`` in a block, or a requester with
``allow``, for what you use all the time.

A refusal ends the query: sesscred never falls back to another store
or to the password dialog. All of this applies to cached credentials
too.

Requesters: ``[requester.NAME]``
--------------------------------

.. sesscred-config:: requester

A requester definition names the processes that asked for a
credential, so that it can have permissions, ``trusted`` and
``blocked`` can refer to it and dialogs can show a label::

   [requester.mount-nas]
   label = "NAS mount script"
   chain = ["mount-nas.sh", "sudo"]

``chain`` lists processes from the outside in; the last one is the
process that called sesscred (for the askpass helper, ``sudo`` or
``ssh``). ``"..."`` stands for any number of processes, including none:
``["backup.sh", "..."]`` means "backup.sh, at any distance". Each
element is a pattern, or ``{ path = "PATTERN", args = "PATTERN" }`` to
match the arguments too. A pattern containing ``/`` matches a full
path, otherwise a program or script name. Programs whose executable
cannot be read, such as ``sudo``, match only by name.

``args`` as a string is matched against the arguments joined by spaces,
so ``args = "--mount *"`` also matches ``--mount x --force``. As a list it
has one pattern per argument, and must match each of them; ``"..."`` at
the end means "and any more", and ``[]`` no arguments::

   chain = [{ path = "/home/alice/bin/nas.sh", args = ["--mount", "*"] }, "sudo"]

In both, ``*`` is always a wildcard: a literal one cannot be written.
Empty arguments at the end of a command line are not seen: a list cannot
end with ``""``, and ``["--mount", "*"]`` does not match ``--mount ""``
(write ``["--mount", "..."]``).

When finding the requester, sesscred looks through shells without a
script, subshells, and wrappers (``env``, ``nice``, ``ionice``,
``nohup``, ``setsid``, ``stdbuf``, ``timeout``, ``time``, ``flock``,
``xargs``, ``chrt``, ``taskset``). The top-level ``wrappers`` list adds
more. ``sesscred requester`` shows the result from wherever it is run.

Requester files
~~~~~~~~~~~~~~~

Requester definitions can also be in separate files, in
``~/.config/sesscred/requesters.d``. Every ``*.toml`` file there may hold
``[requester.NAME]`` tables and nothing else; a name may be defined only
once in all the files::

   mkdir -m 700 ~/.config/sesscred/requesters.d
   # then write, for example, requesters.d/nas.toml

The directory and its files must be yours and not writable by group or
others. A file with any problem stops sesscred, as the main file does:
leaving it out could lose a ``deny``. Files starting with ``.`` are
ignored. ``sesscred config check`` lists the files in use.

A file given with ``-c`` or ``$SESSCRED_CONFIG``, other than the default
one, does not use that directory unless it names one with the top-level
``requester_dir = "PATH"`` (relative to the file), which must be before
any ``[table]``.

.. _permissions:

Permissions
~~~~~~~~~~~

``deny``, ``ask`` and ``allow`` list what a requester may have: domain
patterns, or ``{ domain = "PATTERN", user = "USER" }``::

   [requester.my-scripts]
   chain = ["/home/alice/bin/*", "..."]
   deny = ["*"]

   [requester.mount-nas]
   chain = ["/home/alice/bin/mount-nas.sh", "sudo"]
   priority = 60
   allow = ["myhost[sudo]", { domain = "nas", user = "alice" }]

When several requesters match, the highest ``priority`` decides; on a
tie, or within one requester, the strictest. The order in the file does
not matter. A requester without these lists, only a label say, changes
nothing. ``final = true`` makes its ``deny`` hold against any priority.

.. warning::

   ``trusted`` is checked before priorities, so a trusted requester gets
   the credential even if another matching one denies it at priority
   100. Only ``blocked`` and a ``final`` deny beat it. Check your
   ``trusted`` lists before relying on a ``deny``.

.. warning::

   **sudo asks only once in a while.** After it has got the password, it
   does not ask again in that terminal for some time (15 minutes unless
   ``timestamp_timeout`` in sudoers says otherwise), so sesscred is not
   asked either. An ``allow`` for ``sudo safe-thing`` thus also lets
   ``sudo unsafe-thing`` run after it, even with a ``deny`` for that one.
   Permissions for single sudo commands only work as they read with
   ``Defaults timestamp_timeout=0``, with which sudo always asks.

``sesscred requester show DOMAIN [USER]`` tells the permission of the
place it is run from and why; ``sesscred config explain DOMAIN`` lists
the requesters with permissions on it.

Requester identification is a safety check against mistakes, not
protection from programs running as you: such programs can forge their
command line.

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
next store, leaving the dialog open.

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
input is not a terminal, with or without ``-f``.

Allow for this session
----------------------

When sesscred has to ask, the confirmation dialog offers three answers:
*Deny* (the default), *Allow*, and **Allow for this session**. The last
one also remembers the program that asked: the same program, with the
same arguments, gets that credential without asking again until it
leaves the cache (you log out, ``sesscred forget``, a wrong password,
or its ``cache`` time). "The same program" is judged from the processes
in the request's *scope*: those in the same terminal (any terminal
window); without a terminal, those below your window or session manager.
A program started from a terminal and the same one started from a
launcher are asked separately.

The scope stops below the first program in a built-in list of session
and window managers installed under ``/usr`` (``/usr/*-session``,
``/usr/*/gnome-shell``, ``/usr/*/openbox``...), or ``systemd --user``.
Add yours if it isn't recognised, as a full path, where ``*`` matches
any text, or as a name; ``sesscred requester`` shows where the scope
ends::

   scope_limits = ["/usr/bin/mywm", "/opt/desktop/*-session"]

Put it at the top of the file, before any ``[table]``. Don't list
programs that run others on your behalf, such as shells, ``sudo`` or
your scripts: what is above them would no longer tell requesters apart.

The dialog where you type a password offers the same choice, except with
kdialog. A deny always wins, and saving always asks. ``allow_session =
false`` in a block removes the choice for that credential;
``sesscred list`` shows how many programs an entry is allowed for.

What dialogs show
-----------------

Dialogs are short: who wants the password, what for, and who started
that program::

   NAS mount script wants the password of alice for myhost[sudo]
   to run: mount /mnt/nas
   started by: the script ~/bin/nightly.sh

*More…* asks the same question showing the rest: where the password comes
from, the processes, the requesters that match and which one decided.
kdialog has no room for that button, so it shows everything at once; so
do the others with ``details = true`` in ``[prompt]``.

When a password is asked again because the last one was wrong, the
dialog where you type it says so: *The last password was refused.* For
an ssh key it asks for *the passphrase of the ssh key PATH*.

Who is the ``label`` of the matching ``[requester.NAME]`` with the
highest priority; without one, words such as *the script
~/bin/mount-nas.sh, through sudo (run from a terminal)*. What for is
chosen by the requester's ``show``:

not set
   what the nearest process does: the command of ``sudo``, ``su``,
   ``doas`` or ``pkexec``, where ``ssh`` connects, else its command line;
``"command of NAME"``
   what the program NAME, which must be in the ``chain``, does;
``"label"``
   nothing besides the label.

Or write your own with ``text``, in place of ``show``; ``{command}`` in it
becomes what the nearest process does::

   [requester.any-sudo]
   label = "Administration"
   chain = ["...", "sudo"]
   text = "It will run: {command}"

If an option of ``sudo`` or the like is not known to sesscred, all its
arguments are shown. So are those of ``sudo --preserve-env=LIST``, even of
one variable, unless the next argument contains ``=``, as sudo rewrites the
list in a way that cannot be told from a command: keep variables as said in
:ref:`sudo-variables` instead. The line
*started by* and the mark *(name not verified)* are always shown.

Defining a requester from a request you saw
-------------------------------------------

In a confirmation, press *More…* and then **Save request**: sesscred
records the request and asks again, so that you can still allow or deny
it. In a script of yours, ``sesscred requester mark [DOMAIN [USER]]``
saves the script itself, without a dialog; ``requester define`` then asks
whether the script asks through ``sudo``, ``ssh`` or the like. Use it
with kdialog, which has no room for the button.

Which requests are recorded is set in ``[prompt]``::

   [prompt]
   remember_requests = "saved"    # or "all", every dialog, or "none"

Records include the command lines of the programs in the request's scope
(see above), and some programs take passwords or tokens there. sesscred
never records the passwords it handles. Records are only kept in memory
(nothing is recorded unless ``$XDG_RUNTIME_DIR`` is a tmpfs; it can be
swapped out), in a file that programs running as you can read. Saved ones
last until you log out, at most 50. With ``"all"``, the last 20 others
(one for each different request, and none of which a requester, even one
that the dialog does not name, covers all the programs) are
used for a day, and erased the next time sesscred shows a dialog or runs
``requester recent`` or ``define``. ``sesscred requester clear`` erases
them all; so do those with ``"none"``.

``sesscred requester define`` (in a terminal; needs the ``edit`` extra)
lists the recorded requests and makes a
``[requester.NAME]`` from one: you choose which processes count and
whether their arguments must be the same, it shows what else the
definition would match, and adds it to your configuration, optionally
with an ``allow`` for that domain and user or for every domain, after
showing the change and asking: to a file of its own if you use
``requesters.d``, else to the main file, whose comments are kept.
``sesscred requester recent`` only lists the requests.

``sesscred edit`` (or ``sesscred requester edit``) does the same in a
window, and also changes and removes requesters, in ``requesters.d`` or in
the main file (it writes new ones in ``requesters.d`` if you use it). It shows, as you change it, what the requester
would match, how the permission of each recorded request would change, the
dialog and the file. Recorded requests can be deleted there. Nothing is allowed by default, and saving shows the
change and asks. It needs tkinter (``python3-tk`` in Debian). **Reload** reads the files again, for example after you
edited one. Requester files with comments or several requesters can be
seen but not changed there; in the main file, comments are kept.
Selecting a recorded request highlights the requester definitions that
match its recorded process chain, with the one that decides it shown
stronger. Selecting a requester highlights its recorded requests.

Its **Credentials** page lists your ``[[credential]]`` blocks, in the
order they are tried (those that can never match in grey), and adds,
changes, removes and moves them, keeping the comments of the file. An
empty field is not set: beside it is what applies then, and whether it
comes from ``[defaults]``. As you type it shows why the change cannot be
saved, if it cannot, and what it would give that is not given now (in
red: a laxer ``otherwise``, a requester trusted, caching for longer...).
That is looked for in the blocks' own domains and your recorded requests
only, so read **What changes**, which lists every setting, block and
table the change adds, removes or changes, in words. Saving shows it
again and asks; **Show the file change** there shows exactly what will
be written to the file.
**Try a domain** shows which block, and what policy, a request would get,
as ``sesscred config explain``.
Finite settings use controls rather than raw TOML: store and requester
names use checklists, ordered lists have Up/Down buttons, a user is Any /
This / No user, and a known lookup such as KeePassXC is separate URL,
title and login fields. Unknown plug-in values can still be entered as
TOML.
The editor uses plain-language labels and shows defaults in words. The
uncommon **input**, **allow_session** and **blocked** settings are under
**Advanced**, and the fold opens by itself when the file already sets one.
Resting on a field still identifies its TOML key.

The **General** page has every other setting: ``[defaults]``,
``[prompt]``, ``[session]``, each store's ``[store.NAME]`` (add one with
a name and a type, or remove it), and ``wrappers``, ``scope_limits`` and
``requester_dir``. Settings marked (!) can release credentials without
asking or run programs: tick **Allow dangerous changes** to change them.
It is off each time the window opens.
Finite choices are drop-downs or checklists and numeric settings are
spinboxes; the values written remain ordinary TOML.

The **Cached** page lists what is cached in the session, by domain and
user (no password is read), and forgets the selected entries, or all.
``sesscred edit -n NAME`` shows another cache.

Rest the pointer on a field or button, or move to it with Tab, to see
what it is for: in a tooltip, and in the line at the bottom of the
window.
The mouse wheel never changes a choice it passes over; on the General
page it scrolls the page. The **Aa** button opens a font chooser, and
Ctrl+plus/minus changes the size. The editor asks before saving the
family and size in ``[look] font = "Family 12"``; they are used again
the next time it opens.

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

Top level
---------

``version``
   Optional; only ``1`` exists. Never required.
``wrappers``
   A list of extra wrapper patterns, as above.

Example
-------

The output of ``sesscred config example``:

.. sesscred-config-example::
