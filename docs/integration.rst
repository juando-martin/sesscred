Integration contracts
=====================

Choosing an interface
---------------------

* **The command** (``sesscred get``) is the interface for shell
  scripts and other programs. It owns configuration loading, dialogs
  and exit statuses, and takes its *parent* process for the program
  asking.
* **The askpass helper** (``sesscred-askpass``) is for ``sudo -A`` and
  ``ssh`` only; sudo or ssh is the tool, and the program is what ran
  it.
* **The library** (:func:`sesscred.get_credentials`) is for Python
  programs. It takes the *calling process itself* for the program
  asking, so rules should name the Python script.

All three apply the same configuration and rules, and may show
dialogs or ask KeePassXC. None of them should be called while holding
a lock another sesscred dialog could need.

Using the command from scripts
------------------------------

Run it with separate arguments, never through a shell command string
built from untrusted text. Output formats:

``--format lines`` (default)
   The user and the password, each followed by a newline.
``--format password``
   Only the password and a newline.
``--format json``
   ``{"user": "...", "password": "..."}`` and a newline. Use it when a
   user or password may contain a newline: the other formats refuse
   those (exit status 3).

On a terminal the password is replaced by ``********`` in every
format, so the real value is only available through a pipe or a file.
Read it with ``$(...)`` or ``read``, and pass it to the next program on
its standard input or a private file descriptor: command lines and
environment variables of a process can be read by other processes.

Exit statuses: 0 success; 1 no credential (not found, cancelled,
refused) or nothing to forget; 2 usage or configuration error (the
message names the problem); 3 other errors (no session keyring of its
own, kernel key quota exceeded); 127 when ``sesscred run`` cannot start
its command.

Wrong passwords and retries
---------------------------

A cached or stored password can be wrong. When the service rejects it,
ask again with ``--retry`` (``retry=True`` in the library): the cached
entry is forgotten, the stores are skipped (they would give the same
answer) and the user is asked to type it::

   # user = "USER:PASSWORD" for curl -K -, through a pipe only
   curl_user() { paste -sd: | sed 's/[\\"]/\\&/g; s/.*/user = "&"/'; }

   creds=$(sesscred get example.com) || exit 1
   until printf '%s\n' "$creds" | curl_user | curl -fsK - https://example.com/api
   do  creds=$(sesscred get --retry example.com) || exit 1
   done

``printf`` is a shell builtin, so the password never appears on a
command line.

The askpass helper does this by itself: sudo and ssh run it again from
the same process after a wrong password.

A refused password is remembered until you log out (as a keyed digest,
never the password itself). If a store still returns it, that store is
skipped: you are asked to type the password, with a note naming each
store whose password was refused earlier, and offered to update the
first of them.
With ``--no-input`` (or ``input = false``), the request fails with that
reason instead: handing the old password out again could lock the
account. A store password that has changed since is used as usual.

For ``sesscred get`` and the library, sesscred also notices when the
same process asks again for the same domain and user within 60 seconds.
It asks whether the last password was wrong; **It was right** is the
default, so an ordinary repeat does not become a retry. With
``--no-input`` or ``input = false`` it is asked all the same: *It was
wrong* then makes the query fail, instead of handing out the wrong
password again. This guess is
not used for askpass, git or python-keyring, which have their own
failure signals.

Unattended use
--------------

``--no-input`` (``interactive=False``) never asks the user to type a
credential; the command fails with status 1 when it is not cached and
no store has it. Confirmations the configuration requires are still
asked, because the configuration demands them; with no display and no
terminal they are refused. To let a job run unattended, give it a rule
with ``action = "allow"`` (``from = "cron"`` or ``"service"`` keeps it
to the job). Without one sesscred asks.

Cron jobs and ``systemd --user`` services do not share the login's
cache (see :doc:`getting-started`).

Python library shape
--------------------

An illustrative fragment, not executed by the documentation build::

   from sesscred import get_credentials, SesscredError

   try:
       cred = get_credentials("example.com", interactive=False)
   except SesscredError as e:      # configuration or session problem
       raise SystemExit(f"sesscred: {e}")
   if cred is None:                # not found, cancelled or refused
       raise SystemExit("no credential")
   user, password = cred

The library never prints and never exits. Log messages go to the
``sesscred`` logger, silent unless the application configures logging.

git: ``git-credential-sesscred``
--------------------------------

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
when it refused it, the next attempt asks you again and offers to update
the stored item. ``SESSCRED_VERBOSE=1 git fetch`` shows what sesscred
does.

Python programs: the keyring backend
------------------------------------

Programs that use the ``keyring`` library (twine, poetry, pip, your
scripts) can ask sesscred too. Install sesscred with the ``keyring``
extra in the same environment as the program, then select the backend,
for one command::

   PYTHON_KEYRING_BACKEND=sesscred.pykeyring.SesscredKeyring twine upload dist/*

or for your user, in ``~/.config/python_keyring/keyringrc.cfg``::

   [backend]
   default-keyring = sesscred.pykeyring.SesscredKeyring

The backend is never chosen on its own: installing it changes nothing
until you select it. ``keyring.get_password(service, user)`` is a
sesscred request for the domain *service*; ``set_password`` caches the
credential and offers to save it; ``delete_password`` forgets the
cached entry (nothing is deleted from a store), and the next lookup
within ten minutes asks you to type the password and offers to update
the store item it came from.

Saving a credential once it works
---------------------------------

A script that knows its login succeeded (an HTTP 200, a mount that
worked) can store the credential at once instead of waiting for
sesscred's own evidence::

   creds=$(sesscred get nas.example.com) || exit 1
   ... log in ...  && sesscred save nas.example.com

or, from Python, :func:`sesscred.save_credential`. Both show the save
form (nothing is written without *Save*), or commit the save already
approved with *when it works*.

Password-store plug-ins
------------------------

A new password store (a secrets service, another password manager) is
a Python class registered under the ``sesscred.stores`` entry point
group; see :mod:`sesscred.stores` for the contract and an example.
Plug-ins written for ``sesscred.sources``, its name before 0.6, still
work.
Its settings and lookups are checked by ``sesscred config check``
through the schema it declares (:mod:`sesscred.schema`). A store that
can store credentials also derives from :class:`sesscred.stores.Writer`
and describes its save form with ``save_fields()``. A store whose
lookup can be typed as text is offered in *Use a stored entry*
(:ref:`stored-entry`); its ``LOOKUP_HINT`` says what to type, and
``matches()`` may list the entries a lookup finds, for the user to pick
one.

What not to depend on
---------------------

* The cache's storage layout (keyring descriptions, payload format),
  the files in the runtime directory (askpass, git and python-keyring
  retry signals, refused passwords, recent hand-outs) and the KeePassXC
  association file are internal and may change. Use ``sesscred list`` or
  :func:`sesscred.list_credentials` to see what is cached.
* Requester identification reads ``/proc`` and can be fooled by a
  process running as the same user. It is a safety check that makes the
  user aware of who is asking, not authentication.
* The modules documented in :doc:`internals` and :doc:`modules` are not
  interfaces, whatever their visibility in Python.
