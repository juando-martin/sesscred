# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Process hardening for the command and the askpass helper (§12.10).

:func:`harden` makes the process unable to leak secrets through core
dumps or a same-user debugger, makes its files private, and turns
SIGTERM and SIGHUP into an exception so dialogs started as children are
killed rather than left on screen. :func:`restore` undoes what would
otherwise reach the command that ``sesscred run`` starts.

Not used by the library: it must not change its host process.
"""

import ctypes
import os
import resource
import signal

#: ``prctl`` option number of ``PR_SET_DUMPABLE``.
PR_SET_DUMPABLE = 4
#: Signals turned into :class:`Terminated`.
TERMINATING = (signal.SIGTERM, signal.SIGHUP)
#: Signals CPython ignores at startup, which ``exec`` would pass on
#: (``subprocess`` resets the same ones for its children).
PYTHON_IGNORED = tuple(
    getattr(signal, name)
    for name in ("SIGPIPE", "SIGXFZ", "SIGXFSZ")
    if hasattr(signal, name)
)

_saved = None
#: Marks a variable whose initial value could not be read.
_UNKNOWN = object()


class Terminated(BaseException):
    """Raised on SIGTERM/SIGHUP so that dialogs get cleaned up."""


def _terminate(signum, frame):
    """Signal handler raising :class:`Terminated`."""
    raise Terminated(signum)


def harden():
    """Harden the current process.

    - ``umask 077``: files created are private.
    - ``RLIMIT_CORE`` soft limit 0: no core dumps.
    - ``prctl(PR_SET_DUMPABLE, 0)``: no core dumps, and processes of the
      same user cannot attach a debugger or read ``/proc/self/mem``.
    - SIGTERM and SIGHUP raise :class:`Terminated`, unless they were
      inherited as ignored (``nohup``), which stays so.

    Failures of individual steps are ignored. The previous settings are
    saved for :func:`restore`.
    """
    global _saved
    old_umask = os.umask(0o077)
    try:
        old_core = resource.getrlimit(resource.RLIMIT_CORE)
        resource.setrlimit(resource.RLIMIT_CORE, (0, old_core[1]))
    except (ValueError, OSError):
        old_core = None
    old_handlers = {sig: signal.getsignal(sig) for sig in TERMINATING}
    # Read before PR_SET_DUMPABLE, which makes /proc/self/environ
    # unreadable.
    lc_ctype = initial_variable("LC_CTYPE")
    _saved = (old_umask, old_core, old_handlers, lc_ctype)
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
    except (OSError, AttributeError):
        pass
    for sig, old in old_handlers.items():
        if old is not signal.SIG_IGN:
            signal.signal(sig, _terminate)


def restore():
    """Undo what :func:`harden` did that would survive ``exec``.

    Restores the umask, the core-dump limit and the inherited SIGTERM
    and SIGHUP dispositions, resets the signals CPython ignores
    (SIGPIPE, SIGXFSZ) to their defaults, and undoes Python's C-locale
    coercion (PEP 538: started under the C or POSIX locale, CPython
    sets ``LC_CTYPE`` in its environment, which ``exec`` would pass
    on), so a command run by ``sesscred run`` behaves as if started
    directly. ``PR_SET_DUMPABLE`` is reset by ``exec`` itself. Does
    nothing if :func:`harden` was not called.
    """
    if _saved is None:
        return
    old_umask, old_core, old_handlers, lc_ctype = _saved
    os.umask(old_umask)
    if old_core is not None:
        try:
            resource.setrlimit(resource.RLIMIT_CORE, old_core)
        except (ValueError, OSError):
            pass
    for sig, old in old_handlers.items():
        ignored = old is signal.SIG_IGN
        signal.signal(sig, signal.SIG_IGN if ignored else signal.SIG_DFL)
    for sig in PYTHON_IGNORED:
        signal.signal(sig, signal.SIG_DFL)
    # sesscred never sets LC_CTYPE itself: put back the initial value.
    if lc_ctype is None:
        os.environ.pop("LC_CTYPE", None)
    elif lc_ctype is not _UNKNOWN:
        os.environ["LC_CTYPE"] = lc_ctype


def for_child():
    """What :func:`restore` would put back, for a program started in the
    background without running Python code in the child (unsafe with
    threads): ``(env, umask, core)``.

    ``env`` is the environment without Python's locale coercion;
    ``umask`` the octal umask found at start, or None; ``core`` the
    core-dump soft limit as ``ulimit -c`` takes it, ``"0"`` or
    ``"unlimited"``, or None for any other value (shells disagree on
    its unit). Signals need nothing: handlers reset at ``exec``, and
    ``subprocess`` resets the ones CPython ignores.
    """
    env = dict(os.environ)
    if _saved is None:
        return env, None, None
    old_umask, old_core, _, lc_ctype = _saved
    if lc_ctype is None:
        env.pop("LC_CTYPE", None)
    elif lc_ctype is not _UNKNOWN:
        env["LC_CTYPE"] = lc_ctype
    core = None
    if old_core is not None:
        soft = old_core[0]
        if soft == resource.RLIM_INFINITY:
            core = "unlimited"
        elif soft == 0:
            core = "0"
    return env, f"{old_umask:04o}", core


def initial_variable(name, initial="/proc/self/environ"):
    """Return an environment variable as the process was started with it.

    ``os.environ`` reflects changes made since, such as Python's own
    C-locale coercion; ``/proc/self/environ`` does not.

    Args:
        name: The variable.
        initial: File holding the initial environment.

    Returns:
        str or None: The value; None if it was not set; an internal
        marker if the file cannot be read.
    """
    try:
        with open(initial, "rb") as f:
            items = f.read().split(b"\0")
    except OSError:
        return _UNKNOWN
    prefix = os.fsencode(name) + b"="
    value = None
    for item in items:
        if item.startswith(prefix):
            value = os.fsdecode(item[len(prefix) :])
    return value
