sesscred-askpass
================

Synopsis
--------

| ``sesscred-askpass PROMPT``
| ``sesscred-askpass --help | --version``

Description
-----------

Answers one question of ``sudo``, ``ssh`` or another program that can use
an askpass helper. These programs run the helper with the question as its
argument, and read the answer from its standard output. To use it, for
example in ``~/.bashrc``::

   export SUDO_ASKPASS="$(command -v sesscred-askpass)"
   export SSH_ASKPASS="$(command -v sesscred-askpass)"
   export SSH_ASKPASS_REQUIRE=prefer   # "force" where DISPLAY is not set

Then ``sudo -A`` and ``ssh`` ask sesscred: its cache, your stores and,
failing those, a dialog, under the same rules as any other request.
``sesscred askpass PROMPT`` does the same.

On a terminal, a password is shown as ``********``.

Questions
---------

The question says which password is meant:

sudo's question for a password
   The domain ``HOST[sudo]``. ``HOST`` is the name of this computer up to
   the first dot: ``myhost``, not ``myhost.example.com``.
``user@host's password:`` and ``(user@host) Password:``, from ssh
   The domain ``host[ssh]`` and the user in the question.
The passphrase of a key, from ssh and ssh-add
   The domain ``/path/to/key[ssh]``.
Yes or no, such as a new host key
   A dialog with the two answers.
A question that a ``[[question]]`` of your configuration matches
   The domain and user it says: see :manpage:`sesscred(5)`.
Any other
   A plain window. No store is asked, and the answer is not kept.

``sesscred config question TEXT`` shows what becomes of a question, without
asking.

When the same process asks again, the last answer was wrong: sesscred
forgets it and asks you to type the password.

Options
-------

They count only as the only argument. Any other text is a question, also
one that begins with ``-``.

``-h``, ``--help``
   Show the usage and exit.
``-V``, ``--version``
   Show the version and exit.

Exit status
-----------

0
   Answered.
1
   No answer: refused, closed, not found, "no", or an error, which is
   explained on standard error.

Environment
-----------

``SESSCRED_CONFIG``
   The configuration file, instead of ``~/.config/sesscred/config.toml``.
``SESSCRED_VERBOSE``
   ``1`` explains on standard error what happens, never secrets (``0``,
   ``false``, ``no``, ``off`` or empty: quiet).

See also
--------

:manpage:`sesscred(1)`, :manpage:`sesscred(5)`, :manpage:`sudo(8)`,
:manpage:`ssh(1)`, :manpage:`ssh-add(1)`
