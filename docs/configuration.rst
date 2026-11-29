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
3. Source lookups (``keepassxc = ...``) come only from the block.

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
patterns, required), an optional ``user``, and one lookup per source,
such as ``keepassxc = ...``.

Releasing a credential to the program asking for it:

1. a requester listed in ``blocked`` is refused, without asking;
2. a credential you just typed is released (the dialog showed who was
   asking);
3. with ``confirm = true``, a requester not listed in ``trusted`` needs
   an explicit "yes". "No", closing the dialog, a timeout, or having no
   way to show a dialog all refuse;
4. otherwise it is released.

A refusal ends the query: sesscred never falls back to another source
or to the password dialog. Confirmation applies to cached credentials
too.

Requesters: ``[requester.NAME]``
--------------------------------

.. sesscred-config:: requester

A requester definition names the processes that asked for a
credential, so that ``trusted`` and ``blocked`` can refer to them and
dialogs can show a label::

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

When finding the requester, sesscred looks through shells without a
script, subshells, and wrappers (``env``, ``nice``, ``ionice``,
``nohup``, ``setsid``, ``stdbuf``, ``timeout``, ``time``, ``flock``,
``xargs``, ``chrt``, ``taskset``). The top-level ``wrappers`` list adds
more. ``sesscred requester`` shows the result from wherever it is run.

Requester identification is a safety check against mistakes, not
protection from programs running as you: such programs can forge their
command line.

Dialogs: ``[prompt]``
---------------------

.. sesscred-config:: prompt

Cache: ``[session]``
--------------------

.. sesscred-config:: session

KeePassXC: ``[source.keepassxc]``
---------------------------------

.. sesscred-config:: keepassxc

The default ``timeout`` is ``[prompt]``'s. A ``[[credential]]`` block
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

Desktop keyring: ``[source.secretservice]``
-------------------------------------------

Reads the desktop keyring through the Secret Service D-Bus API:
gnome-keyring, KeePassXC with *Secret Service Integration* enabled,
KWallet 6, or whichever service owns ``org.freedesktop.secrets``.
Needs the ``secretservice`` extra (secretstorage). Add it to
``sources`` to use it::

   [defaults]
   sources = ["keepassxc", "secretservice"]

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
next source, leaving the dialog open.

The keyring has no access control of its own: once it is unlocked, any
program running as you can read all of it. ``confirm`` only covers what
programs get *through* sesscred.

Saving what you type: ``save``
------------------------------

With ``save`` in ``[defaults]`` or a block, sesscred offers to keep a
credential you type in a password source, so the next session finds it
there::

   [defaults]
   sources = ["keepassxc", "secretservice"]
   save = ["secretservice"]

   [[credential]]
   domain = "myhost[sudo]"
   save = []                  # never offer for sudo passwords

With several sources (``save = ["keepassxc", "secretservice"]``), a first
dialog asks where to save, the first one pre-selected. ``save = ["*"]``
offers every source that can store credentials.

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

When a password from a ``save`` source turns out to be wrong (sudo or
ssh ask again, or ``sesscred get --retry``), sesscred asks whether to
update that same item with the one you type (KeePassXC asks to confirm
that too, unless *Always allow updating entries* is set in its browser
settings). ``sesscred save DOMAIN`` stores a cached credential later,
asking where when no ``save`` source is configured (``--to SOURCE``
chooses), and ``sesscred list`` shows the saves still waiting. sesscred never overwrites an item created by another
program with a different password, and never deletes anything.

More source instances: ``[source.NAME]`` with ``type``
-------------------------------------------------------

Every installed source type is also a source of the same name with its
default settings, so ``sources = ["keepassxc"]`` needs no table. To use
a type twice with different settings (two KeePassXC sockets, say), give
another table a ``type``::

   [source.work]
   type = "keepassxc"
   socket = "/run/user/1000/work/org.keepassxc.KeePassXC.BrowserServer"

   [defaults]
   sources = ["keepassxc", "work"]

   [[credential]]
   domain = "*.intranet.example.com"
   work = "https://intranet.example.com"

The instance takes the settings and lookups of its type, under its own
name: ``work = ...`` in a block, ``work`` in ``sources``. Its name may
not be one of the ``[[credential]]`` keys, nor the name of another
installed type. Each instance keeps its own state (the KeePassXC
association of ``work`` is in ``$XDG_STATE_HOME/sesscred/source/work/``).
``sesscred config check`` lists every source with its type and whether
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
