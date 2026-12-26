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
   Success.
1
   No credential (not found, cancelled, refused), or nothing to forget.
2
   A mistake in the command line or in the configuration.
3
   Other errors, such as no session keyring of its own.
127
   ``sesscred run`` cannot start its command. Otherwise its exit status is
   that of the command.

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
