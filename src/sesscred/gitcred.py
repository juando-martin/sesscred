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
    sources or dialog, for the domain ``host`` (with ``:port`` when git
    gives one) and the user ``username``. Nothing printed means "none":
    git then asks in its own way.
``store``
    git used the credential and the server accepted it. If it is the
    one sesscred has cached (it gave it to git), a save waiting for
    evidence ("when it works") is written now. git sends ``store`` to
    every helper, also for credentials another helper gave (GitHub
    CLI's token, say): those are ignored, never cached or offered.
``erase``
    The server refused the credential. The next ``get`` for the same
    domain and user is a retry: sesscred forgets the cached entry, asks
    for the password, and offers to update the stored item it came
    from.

The requester sesscred shows is git itself (the helper's parent). Only
requests with a ``host`` are handled (not ``protocol=cert``).
"""

import json
import logging
import os
import sys
import time

log = logging.getLogger("sesscred")

#: The actions git sends.
ACTIONS = ("get", "store", "erase")
#: File, in the runtime directory, of the credentials git refused.
ERASED = "git-erased.json"
#: Seconds an ``erase`` marks the next ``get`` as a retry.
ERASED_FOR = 600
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
    git gives it), or None without one."""
    host = request.get("host", "").strip()
    return host or None


def _erased_path():
    from .runtime import runtime_dir

    return runtime_dir() / ERASED


def _read_erased(now):
    """The erase records still in force: ``[domain, user, time]``."""
    from .runtime import read_private

    try:
        raw = read_private(_erased_path())
        records = json.loads(raw) if raw else []
    except (ValueError, OSError):
        return []
    if not isinstance(records, list):
        return []
    return [
        r
        for r in records
        if isinstance(r, list)
        and len(r) == 3
        and isinstance(r[0], str)
        and isinstance(r[1], str)
        and isinstance(r[2], (int, float))
        and now - r[2] < ERASED_FOR
    ]


def _write_erased(records):
    from .runtime import write_private

    write_private(_erased_path(), json.dumps(records).encode())


def mark_erased(domain, user, now=None):
    """Record that git's server refused the credential (``erase``)."""
    now = time.time() if now is None else now
    records = [r for r in _read_erased(now) if r[:2] != [domain, user]]
    records.append([domain, user, now])
    _write_erased(records)


def take_erased(domain, user, now=None):
    """True (once) if the credential was refused recently: the next
    ``get`` is then a retry."""
    now = time.time() if now is None else now
    records = _read_erased(now)
    keep = [r for r in records if not (r[0] == domain and r[1] in (user, ""))]
    if len(keep) == len(records):
        return False
    _write_erased(keep)
    return True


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
        mark_erased(domain, user or "")
        log.debug("git: credential refused; the next get is a retry")
        return 0
    if action == "store":
        password = request.get("password")
        if password is None:
            return 0
        _engine().put(domain, user, password, works=True, known=True)
        return 0
    retry = take_erased(domain, user or "")
    if retry:
        log.debug("git: the previous credential was refused: retry")
    result = _engine().get(domain, user, retry=retry)
    if not result.ok:
        log.debug("git: %s", result.message)
        return 0
    cred_user, password = result.credential
    if any(c in s for s in (cred_user, password) for c in "\n\0"):
        log.error("git: the credential contains a newline; not given")
        return 0
    out.write(f"username={cred_user}\npassword={password}\n")
    out.flush()
    return 0


def main(argv=None):
    """Entry point of ``git-credential-sesscred ACTION``.

    Hardens the process like the command does. Unknown actions are
    ignored, as git requires of helpers.

    Args:
        argv: Arguments without the program name; default
            ``sys.argv[1:]``.

    Returns:
        int: 0, or 2 without an action.
    """
    from .cli import env_flag, setup_logging
    from .errors import SesscredError
    from .hardening import Terminated, harden

    harden()
    argv = sys.argv[1:] if argv is None else argv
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
