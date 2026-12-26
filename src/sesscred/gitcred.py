# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""git credential helper, ``git-credential-sesscred`` (DESIGN §13a).

Enable it with::

    git config --global credential.helper sesscred

git runs ``git-credential-sesscred ACTION`` and writes the request on
its standard input as ``key=value`` lines (``protocol``, ``host``,
``path``, ``username``, ``password``), ended by an empty line:

``get``
    Answer with ``username=`` and ``password=`` lines: sesscred's cache,
    stores or dialog, for the domain ``host`` (with ``:port`` when git
    gives one; ``host[http]`` for an ``http://`` remote, which sends it
    unencrypted) and the user ``username``. Nothing printed means "none":
    git then asks in its own way.
``store``
    git used the credential and the server accepted it. If it is the
    one sesscred has cached (it gave it to git), a save waiting for
    evidence ("when it works") is written now. git sends ``store`` to
    every helper, also for credentials another helper gave (GitHub
    CLI's token, say): those are ignored, never cached or offered.
``erase``
    The server refused the credential. git tells every helper, also for
    a credential another helper gave: only one that sesscred gave git in
    the last ten minutes counts (or one ``erase`` does not say). It is
    remembered as refused and forgotten at once, and the next ``get`` for
    the same domain and user (if ``get`` has none, the user last erased;
    a record without one matches any), within ten minutes, is a retry:
    sesscred asks for the password and offers to update the stored item
    the refused one came from. A password another program caches before
    the retry is handed out instead; if another password is cached
    already, nothing is done. Until logout, a store still returning the
    refused password is skipped.

The requester sesscred shows is git itself (the helper's parent). Only
requests with a ``host`` are handled (not ``protocol=cert``).
"""

import logging
import os
import sys

from .refusals import RETRY_FOR, SIGNALS

log = logging.getLogger("sesscred")

#: The actions git sends.
ACTIONS = ("get", "store", "erase")
#: File, in the runtime directory, of the credentials git refused.
ERASED = SIGNALS["git"]
#: Seconds an ``erase`` marks the next ``get`` as a retry.
ERASED_FOR = RETRY_FOR
#: Largest request read from git, in bytes.
MAX_INPUT = 64 * 1024


def parse(text):
    """Parse git's credential request.

    Args:
        text: The ``key=value`` lines, up to an empty line.

    Returns:
        dict: The values (the last one for repeated keys; ``[]`` keys
        such as ``capability[]`` are ignored).
    """
    values = {}
    for line in text.split("\n"):
        line = line.rstrip("\r")
        if not line:
            break
        key, sep, value = line.partition("=")
        if sep and not key.endswith("[]"):
            values[key] = value
    return values


def domain_of(request):
    """The sesscred domain of a request: its ``host`` (with the port, as
    git gives it), or None without one. ``http://`` has a domain of its
    own, ``host[http]``: a password meant for ``https://`` is never sent
    unencrypted, nor given by its rules."""
    host = request.get("host", "").strip()
    if not host:
        return None
    if request.get("protocol", "").strip().lower() == "http":
        return host + "[http]"
    return host


def _read_erased(now):
    """The erase records still in force: ``[domain, user, time]``."""
    from .refusals import retry_records

    return retry_records("git", now)


def mark_erased(domain, user, now=None, origin=None):
    """Record that git's server refused the credential (``erase``);
    ``origin`` as in :func:`sesscred.refusals.mark_retry`."""
    from .refusals import mark_retry

    mark_retry("git", domain, user, now, origin=origin)


def _refuse(domain, user, password):
    """Forget the credential git says failed, if sesscred gave it,
    remembering it as refused: then the signal carries where it came
    from, and a password cached later is not taken for it.

    Returns:
        ``(user, origin)`` for :func:`mark_erased`, or None when the next
        ``get`` is no retry: another password is cached (it came after
        the refused one), or sesscred did not give this one.
    """
    if password is None:
        return user or "", None
    try:
        removed, ignore = _engine().refuse_given(domain, user, password)
    except Exception as e:  # the signal must be recorded all the same
        log.debug("git: could not forget the refused credential: %s",
                  type(e).__name__)  # fmt: skip
        return user or "", None
    if ignore:
        log.debug("git: not the credential sesscred has or gave; ignored")
        return None
    if removed is None:
        return user or "", None
    return removed.user, (removed.source, removed.entry, removed.ref)


def take_erased(domain, user, now=None):
    """The signal (once) if the credential was refused recently: the
    next ``get`` is then a retry; else None. See
    :func:`sesscred.refusals.take_retry`."""
    from .refusals import take_retry

    return take_retry("git", domain, user, now)


def _engine():
    from .config import load
    from .engine import Engine

    return Engine(load(), start_pid=os.getppid())


def run(action, text, out):
    """Handle one request from git.

    Args:
        action: ``get``, ``store`` or ``erase``.
        text: git's request.
        out: Where the answer goes (git reads it).

    Returns:
        int: 0, also when there is no answer (git then asks itself).
    """
    from .values import check_user

    request = parse(text)
    domain = domain_of(request)
    if domain is None:
        log.debug("git: no host in the request; nothing to do")
        return 0
    user = request.get("username")
    user = check_user(user) if user is not None else None
    if action == "erase":
        marked = _refuse(domain, user, request.get("password"))
        if marked is not None:
            mark_erased(domain, marked[0], origin=marked[1])
            log.debug("git: credential refused; the next get is a retry")
        return 0
    if action == "store":
        password = request.get("password")
        if password is None:
            return 0
        _engine().put(domain, user, password, works=True, known=True)
        return 0
    from .refusals import origin, signal_user

    signal = take_erased(domain, user or "")
    if signal is not None:
        log.debug("git: the previous credential was refused: retry")
        user = signal_user(signal, user)
    engine = _engine()
    result = engine.get(
        domain, user, retry=signal is not None, refused_from=origin(signal)
    )
    if not result.ok:
        log.debug("git: %s", result.message)
        return 0
    cred_user, password = result.credential
    if any(c in s for s in (cred_user, password) for c in "\n\0"):
        log.error("git: the credential contains a newline; not given")
        return 0
    engine.remember_given()
    out.write(f"username={cred_user}\npassword={password}\n")
    out.flush()
    return 0


#: What ``--help`` prints.
USAGE = """\
usage: git-credential-sesscred get|store|erase
       git-credential-sesscred --help | --version

git's credential helper: git runs it, and writes the request on its standard
input. To use it for a host, or for every host:

  git config --global credential.https://git.example.com.helper sesscred
  git config --global credential.helper sesscred

$SESSCRED_CONFIG names another configuration file; SESSCRED_VERBOSE=1
explains on stderr what happens. Exit status: 0 also without a credential
(git then asks itself), 1 interrupted, 2 no action given.
"""


def main(argv=None):
    """Entry point of ``git-credential-sesscred ACTION``.

    Hardens the process like the command does. Unknown actions are
    ignored, as git requires of helpers; ``--help`` (``-h``) and
    ``--version`` (``-V``) are answered when they are the only argument.

    Args:
        argv: Arguments without the program name; default
            ``sys.argv[1:]``.

    Returns:
        int: 0, or 2 without an action.
    """
    from .cli import env_flag, print_information, setup_logging
    from .errors import SesscredError
    from .hardening import Terminated, harden

    argv = sys.argv[1:] if argv is None else argv
    if print_information(argv, "git-credential-sesscred", USAGE):
        return 0
    harden()
    setup_logging(env_flag(os.environ.get("SESSCRED_VERBOSE")))
    if not argv:
        sys.stderr.write("usage: git-credential-sesscred get|store|erase\n")
        return 2
    if argv[0] not in ACTIONS:
        return 0
    try:
        text = sys.stdin.read(MAX_INPUT)
        return run(argv[0], text, sys.stdout)
    except (SesscredError, OSError) as e:
        log.error("%s", e)
        return 0
    except (Terminated, KeyboardInterrupt):
        return 1


if __name__ == "__main__":
    sys.exit(main())
