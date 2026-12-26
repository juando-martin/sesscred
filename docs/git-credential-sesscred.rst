git-credential-sesscred
=======================

Synopsis
--------

| ``git-credential-sesscred get|store|erase``
| ``git-credential-sesscred --help | --version``

Description
-----------

Make sesscred git's credential helper (installed with sesscred) for
the hosts it should handle::

   git config --global credential.https://git.example.com.helper sesscred

or for every host, when no other helper is configured::

   git config --global credential.helper sesscred

git asks its helpers in turn, so with several (GitHub CLI's
``gh auth git-credential`` for ``github.com``, say) a global sesscred
could be asked first and show its dialog before the other helper
answers; enabling sesscred per host avoids that. After a successful
login git tells *every* helper; sesscred ignores credentials it did not
give.

git then gets HTTPS credentials from sesscred: the cache, your stores
and, failing those, sesscred's dialog, for the domain ``HOST`` (or
``HOST:PORT``) and the user in the URL. An ``http://`` remote sends the
password unencrypted, so it has a domain of its own, ``HOST[http]``: it
never gets the ``https://`` password, and rules and ``[[credential]]``
blocks for ``HOST`` do not cover it. git tells sesscred what
happened, which makes saving reliable: when the server accepted the
credential, a save you approved (*when it works*) is written at once;
when it refused it, the next attempt within ten minutes asks you again and
offers to update the stored item. ``SESSCRED_VERBOSE=1 git fetch`` shows what sesscred
does.

Actions
-------

git runs the helper with one of these, and writes the request on its
standard input as ``key=value`` lines. Any other action is ignored, as git
wants.

``get``
   Print the user and the password as ``username=`` and ``password=``
   lines, or nothing if there is none: git then asks in its own way.
``store``
   The server accepted the credential. A save that waits for that is
   written now.
``erase``
   The server refused it. It is forgotten, and the next request within ten
   minutes asks you.

Options
-------

They count only as the only argument.

``-h``, ``--help``
   Show the usage and exit.
``-V``, ``--version``
   Show the version and exit.

Exit status
-----------

0
   Also without a credential, or after an error, which is explained on
   standard error.
1
   Interrupted.
2
   No action given.

Environment
-----------

``SESSCRED_CONFIG``
   The configuration file, instead of ``~/.config/sesscred/config.toml``.
``SESSCRED_VERBOSE``
   ``1`` explains on standard error what happens, never secrets.

See also
--------

:manpage:`sesscred(1)`, :manpage:`sesscred(5)`, :manpage:`gitcredentials(7)`,
:manpage:`git-config(1)`
