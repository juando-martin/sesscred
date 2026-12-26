Getting started
===============

Requirements
------------

* Linux and Python 3.11 or later.
* A login with a session keyring of its own. Most distributions create
  one through ``pam_keyinit`` or the display manager; ``sesscred get``
  says so if yours does not (see `Sessions`_).
* For dialogs: PyGObject and GTK3 (``python3-gi``, ``gir1.2-gtk-3.0``)
  for sesscred's own, or ``zenity``, ``kdialog`` or ``yad``, when a
  display is available; otherwise the terminal. The editor needs
  PyGObject. On X11, ``xdotool`` (optional)
  gives each dialog the keyboard focus when it opens.
* For KeePassXC: *Settings → Browser Integration* enabled, and the
  ``keepassxc`` extra (PyNaCl).
* For the desktop keyring (gnome-keyring, KWallet 6, KeePassXC's Secret
  Service): the ``secretservice`` extra (secretstorage).

Installation
------------

Install sesscred as a command for your user, for example::

   pipx install 'sesscred[keepassxc]'
   # or: uv tool install 'sesscred[keepassxc]'
   # with the desktop keyring too: 'sesscred[keepassxc,secretservice]'

This provides ``sesscred``, ``sesscred-askpass`` and
``git-credential-sesscred``, and with ``pip`` and ``pipx`` a man page for
each, and :manpage:`sesscred(5)` for the configuration.

sesscred's own dialogs and the editor need PyGObject, which comes from
your system (``python3-gi`` and ``gir1.2-gtk-3.0`` in Debian). A
``pipx`` or ``uv tool`` environment does not see it, so give it the
system's packages::

   pipx install --system-site-packages 'sesscred[keepassxc,edit]'

or use a virtual environment made with ``--system-site-packages``
(``python3 -m venv --system-site-packages DIR`` or ``uv venv
--system-site-packages DIR``). Installing PyGObject itself with pip
works too, but builds it, which needs the GObject introspection and
cairo development packages. Without PyGObject sesscred uses zenity,
kdialog, yad or the terminal, and ``sesscred edit`` says it cannot
open. The ``edit`` extra (tomlkit) lets the editor change keys that are
already in your files.

First use
---------

Without a configuration file, sesscred asks you and caches the answer
until you log out::

   $ sesscred get example.com
   alice
   ********

On a terminal the password is printed as ``********``; it is printed
only when the output goes to a pipe or a file. Pass it on through pipes,
never as an argument (command lines are visible to other processes);
for curl, as a ``user = "..."`` line of a configuration read from
standard input::

   sesscred get example.com | paste -sd: |
       sed 's/[\\"]/\\&/g; s/.*/user = "&"/' | curl -K - https://example.com/api

Other everyday commands::

   sesscred list                     # what is cached (never passwords)
   sesscred forget example.com       # forget it
   sesscred get example.com --retry  # it was wrong: ask again

When a script asks again within a minute, sesscred asks you whether the
password was wrong (see :doc:`integration`).

sudo and ssh
------------

Use ``sesscred-askpass`` as the askpass helper, for example in
``~/.bashrc``::

   export SUDO_ASKPASS="$(command -v sesscred-askpass)"
   export SSH_ASKPASS="$(command -v sesscred-askpass)"
   export SSH_ASKPASS_REQUIRE=prefer   # "force" where DISPLAY is not set

Then ``sudo -A`` and ``ssh`` ask sesscred. With ``prefer``, ssh uses the
helper only when ``DISPLAY`` or ``WAYLAND_DISPLAY`` is set; on a console
or an ssh login, use ``force`` (sesscred then asks on the terminal).

A sudo password has the domain ``HOST[sudo]``, where ``HOST`` is the name
of your computer up to the first dot (``myhost[sudo]``); an ssh password
``host[ssh]``, and the passphrase of a key ``/path/to/key[ssh]``. When sudo or ssh asks again because the password
was wrong, the helper forgets it and asks you to type it.

.. _sudo-variables:

Always using it, and keeping variables through sudo
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

For ``sudo`` to use the helper without typing ``-A``, add to
``~/.bash_aliases`` or ``~/.bashrc``::

   alias sudo='sudo -A'

sudo removes most environment variables. To keep some, don't put
``--preserve-env=LIST`` in the alias: sesscred could then not tell which
command sudo runs. Tell sudo instead:

1. Open a file of its own with ``visudo``, which checks it before it is
   used (the name must not contain a dot)::

      sudo visudo -f /etc/sudoers.d/keep-env

2. Write this line, with your login in place of ``alice`` and the variables
   you want. These are for graphical programs and the ssh agent::

      Defaults:alice env_keep += "DISPLAY XAUTHORITY SSH_AUTH_SOCK"

   Don't keep variables that name a program to run, such as
   ``SSH_ASKPASS``, for a user who may only run some commands with sudo:
   root would run their program.

3. Check it (``\sudo`` is sudo without the alias)::

      \sudo -A env | grep -E '^(DISPLAY|XAUTHORITY|SSH_)'

Configuration
-------------

Write a commented example and adapt it. ``set -C`` makes the shell refuse
to overwrite a file that is already there::

   mkdir -p ~/.config/sesscred
   (set -C; sesscred config example > ~/.config/sesscred/config.toml)
   chmod 600 ~/.config/sesscred/config.toml
   sesscred config check
   sesscred config explain 'myhost[sudo]'

Who gets which credential is in ``rules.toml``, beside it. Without that
file, sesscred asks you each time, and dialogs write it for you when you
choose *always…*. To write it yourself, start from the example::

   (set -C; sesscred rule example > ~/.config/sesscred/rules.toml)
   chmod 600 ~/.config/sesscred/rules.toml

See :doc:`configuration` for every setting. ``sesscred requester``, run
from a script, shows how sesscred sees the processes asking, to help
writing rules; ``sesscred rule explain DOMAIN`` shows which rule
decides.

Bash completion
---------------

::

   sesscred completion install

writes sesscred's completion into bash-completion's per-user directory;
new shells complete commands, options, cached and configured domains,
users and cache names. ``--alias NAME`` also completes an alias such as
``alias sg='sesscred get'`` (a completion file of that name that is not
sesscred's is never replaced); ``--dry-run`` shows what would change.
Completion reads the configuration and the names of cached entries,
never a password, and never contacts KeePassXC.

Sessions
--------

The cache is the kernel session keyring of your login: every process
you start from it shares the cache, and the kernel discards it when the
last process of the session exits.

* If your login has no session keyring of its own, the kernel falls
  back to one shared by all your logins that survives logout. sesscred
  refuses to cache there and suggests ``sesscred run``.
* ``sesscred run -- COMMAND`` gives COMMAND and its descendants a cache
  of their own, discarded when they all exit. Without a command it
  starts your shell.
* Cron jobs and ``systemd --user`` services are separate sessions. On
  desktops that start terminals as ``systemd --user`` services (GNOME
  Terminal, for example), terminals do not share the graphical login's
  keyring yet.

Troubleshooting
---------------

``-v`` explains each step on standard error: which block matched,
whether the cache had it, which stores were tried and why they were
skipped, and every policy decision. Secrets are never shown. For the
askpass helper, set ``SESSCRED_VERBOSE=1``.

:doc:`cli` lists the exit statuses.
