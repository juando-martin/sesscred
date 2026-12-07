# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Exceptions raised by sesscred.

All derive from :class:`SesscredError`. Messages are meant for the user
and never contain secrets. Each class carries, as ``exit_status``, the
status the ``sesscred`` command exits with when it is not handled.

"No credential" (not found, cancelled, refused) is not an error: the
library returns ``None`` and the command exits with status 1.
"""


class SesscredError(Exception):
    """Base class of all sesscred errors.

    Attributes:
        exit_status (int): Exit status of the command for this error.
    """

    exit_status = 3


class UsageError(SesscredError, ValueError):
    """A request or a command line is invalid.

    For example an empty domain, a user with control characters, or an
    invalid cache name. Also a :class:`ValueError`, so library callers
    can treat it as bad input.
    """

    exit_status = 2


class ConfigError(SesscredError):
    """The configuration file is missing, unsafe or invalid.

    Raised with *every* problem found, so the user can fix them all at
    once.

    Args:
        problems: One message, or a list of messages, each naming where
            the problem is (``[defaults].cache: ...``).
        path: The file concerned, if any.

    Attributes:
        problems (list): The problem messages.
        path: The file concerned, or ``None``.
    """

    exit_status = 2

    def __init__(self, problems, path=None):
        from .values import display  # which imports this module

        if isinstance(problems, str):
            problems = [problems]
        # They quote names and paths, which may hold escape sequences.
        self.problems = [display(p, 2000) for p in problems]
        self.path = path
        where = f"{display(str(path), 1000)}: " if path else ""
        if len(self.problems) == 1:
            text = where + self.problems[0]
        else:
            text = (
                where
                + f"{len(self.problems)} problems:\n"
                + "\n".join("  " + p for p in self.problems)
            )
        super().__init__(text)


class SessionError(SesscredError):
    """The session cache cannot be used in this process.

    For example, the process has no session keyring of its own (the
    kernel's fallback would outlive the session), the kernel keyring is
    not available (a container blocking ``keyctl``), or a private
    runtime directory is not private.
    """


class BackendError(SesscredError):
    """The cache backend failed: kernel key quota exceeded, a credential
    too large, or an unexpected kernel error."""


class StoreUnavailable(SesscredError):
    """A password store cannot be used right now.

    Raised by stores (KeePassXC not running, database locked,
    connection not approved). The query logs it as a warning and goes
    on with the next store; callers of the library never see it. Its
    message is the reason shown to the user, in the typing dialog and
    in the result's message (which a caller may print): it must hold
    no secret.
    """


class StoreNotRunning(StoreUnavailable):
    """A store's program is not running (KeePassXC closed): its
    ``start`` command, if set, may start it."""


class StoreLocked(StoreUnavailable):
    """A store waited for the user to unlock it, in its own dialog,
    which may still be open (KeePassXC's cannot be closed from outside).

    Before showing a typing dialog, which would take keystrokes meant
    for that one, the query asks whether to try again; unless no
    unlock dialog was asked for (``waited`` false). Either way the
    store is not offered to save what is typed: it likely holds it.
    """

    def __init__(self, message="", waited=True):
        super().__init__(message)
        #: An unlock dialog was asked for, and waited for.
        self.waited = waited


#: Old name of :class:`StoreUnavailable` (before 0.6).
SourceUnavailable = StoreUnavailable
