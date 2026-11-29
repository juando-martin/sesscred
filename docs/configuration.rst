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
