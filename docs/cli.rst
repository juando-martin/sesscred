Command reference
=================

Synopsis
--------

``sesscred [-c FILE] [-n NAME] [-v] COMMAND [ARGUMENTS]``

Description
-----------

Gives any program the user name and password it needs (scripts, ``sudo``,
``ssh``, git and others), asking at most once per login session.
Credentials come from a password manager or from a dialog, and are kept in
the kernel session keyring until you log out. Rules say which program gets
which credential.

``sesscred get DOMAIN`` is the command for scripts; ``sudo`` and ``ssh`` use
``sesscred-askpass``, and git ``git-credential-sesscred``. Without a
configuration, sesscred asks you.

Options
-------

They can be given before or after the command.

.. sesscred-options::

Commands
--------

.. sesscred-help::

Exit status
-----------

0
   Success. ``config question``: the password can be told.
1
   No credential: not found, cancelled or refused. Also:

   * ``forget``: there was nothing to forget;
   * ``save``: nothing is cached, or you did not save it;
   * ``rule approve``, ``config approve``: you did not approve;
   * ``config question``: it does not tell which password is meant;
   * ``askpass``: any error, also in the configuration;
   * interrupted with Ctrl-C.
2
   A mistake in the command line or in the configuration. The message says
   which.
3
   Other errors: the login has no session keyring of its own, a store could
   not save, or the credential has a line break and needs ``--format json``.
127
   ``run`` cannot start its command. When it can, the exit status is the
   command's.

``sesscred-askpass`` and ``git-credential-sesscred`` have fewer: see their
pages.

Environment
-----------

``SESSCRED_CONFIG``
   The configuration file, when there is no ``-c``.

Files
-----

``~/.config/sesscred/config.toml``
   The configuration, and beside it ``credentials.d``, ``rules.toml`` and
   ``rules.d``: see :manpage:`sesscred(5)`. ``$XDG_CONFIG_HOME`` replaces
   ``~/.config``.

Examples
--------

::

   sesscred get example.com                    # ask once, then from the cache
   sesscred get --format password example.com | some-program
   sesscred get --retry example.com            # it was wrong: ask again
   sesscred forget example.com alice
   sesscred rule explain 'myhost[sudo]'        # who would get it, and why

See also
--------

:manpage:`sesscred-askpass(1)`, :manpage:`git-credential-sesscred(1)`,
:manpage:`sesscred(5)`

The whole manual: https://sesscred.readthedocs.io/
