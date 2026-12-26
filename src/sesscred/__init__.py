# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""sesscred: a session-scoped credential store for Linux.

Library use::

    from sesscred import get_credentials

    cred = get_credentials("example.com")
    if cred is not None:
        user, password = cred

The functions below are the public library interface, provisional during
0.x (see the manual's API page). They read the configuration, identify
the calling process as the requester, and may show dialogs or ask
KeePassXC, exactly as the ``sesscred`` command does. They never print,
never exit, and never change process settings. Log messages go to the
``sesscred`` logger, silent unless the application configures logging.

Importing the package has no side effects beyond defining names.
"""

import logging

__version__ = "0.12.2"

from .cache import EntryInfo  # noqa: E402
from .engine import Credential  # noqa: E402
from .errors import (  # noqa: E402
    BackendError,
    ConfigError,
    SesscredError,
    SessionError,
    UsageError,
)

logging.getLogger("sesscred").addHandler(logging.NullHandler())

__all__ = [
    "__version__",
    "get_credentials",
    "list_credentials",
    "forget_credentials",
    "save_credential",
    "Credential",
    "EntryInfo",
    "SesscredError",
    "ConfigError",
    "SessionError",
    "BackendError",
    "UsageError",
]


def _engine(config, name, start_pid=None):
    """Create the Engine for a library call; the requester is the
    calling process itself."""
    import os

    from .config import check_cache_name, load
    from .engine import Engine

    cfg = load(config)
    if name is not None:
        check_cache_name(name)
    return Engine(
        cfg,
        name=name,
        start_pid=start_pid or os.getpid(),
        guess_retries=True,
    )


def get_credentials(
    domain, user=None, *, retry=False, interactive=True, config=None, name=None
):
    """Obtain a credential, asking the user at most once per session.

    Looks in the session cache, then the configured password stores,
    then asks the user, applying the configured policy (rules,
    confirmation, caching).

    Args:
        domain: What the credential is for (``str`` or UTF-8 ``bytes``),
            e.g. ``"example.com"`` or ``"myhost[sudo]"``.
        user: The user, or None to let the configuration, the store or
            the user choose.
        retry: The credential returned last time was wrong: forget it,
            skip the stores and ask the user to type it. Without it, a
            second request for the same credential within 60 seconds
            asks the user whether the last one was wrong; if it was and
            nothing can be typed (``interactive`` False, or typing
            disabled), None is returned instead of it. A
            password refused once is not taken from a store again this
            session, until the cache is cleared.
        interactive: False never asks the user to type it. Confirmations
            the configuration requires are still asked, and so is
            whether the last password was wrong (see ``retry``); with no
            way to show one, the answer is no.
        config: Configuration file to use instead of
            ``$SESSCRED_CONFIG`` or ``~/.config/sesscred/config.toml``.
        name: Cache name instead of ``session.name``.

    Returns:
        Credential or None: None when there is no credential: not found,
        the user cancelled, or the release was refused.

    Raises:
        UsageError: Invalid domain, user or cache name.
        ConfigError: The configuration file is invalid or unsafe.
        SessionError: The session cache cannot be used in this process
            (for example, no session keyring of its own).
    """
    return (
        _engine(config, name)
        .get(domain, user, retry=retry, interactive=interactive)
        .credential
    )


def list_credentials(*, config=None, name=None):
    """List the cached entries. Never returns passwords.

    Args:
        config: Configuration file, as for :func:`get_credentials`.
        name: Cache name instead of ``session.name``.

    Returns:
        list: :class:`EntryInfo` tuples sorted by domain then user.

    Raises:
        UsageError: Invalid cache name.
        ConfigError: The configuration file is invalid or unsafe.
        SessionError: The session cache cannot be used here.
    """
    return _engine(config, name).entries()


def forget_credentials(
    domain=None, user=None, *, all=False, config=None, name=None
):
    """Remove cached entries.

    Forgets (domain, user), every user of ``domain`` when no user is
    given, or every entry with ``all=True``.

    Args:
        domain: The domain.
        user: The user, or None for every user of the domain.
        all: Remove every entry of the cache.
        config: Configuration file, as for :func:`get_credentials`.
        name: Cache name instead of ``session.name``.

    Returns:
        int: The number of entries removed.

    Raises:
        ValueError: Neither a domain nor ``all=True`` was given, or
            both were.
        UsageError: Invalid domain, user or cache name.
        ConfigError: The configuration file is invalid or unsafe.
        SessionError: The session cache cannot be used here.
    """
    if (domain is None) == (not all):
        raise ValueError("give a domain or all=True, not both")
    return _engine(config, name).forget(domain, user, everything=all)


def save_credential(domain, user=None, *, to=None, config=None, name=None):
    """Save a cached credential in a password store, after asking.

    Shows the store's save form (sesscred's own dialog); nothing is
    written unless the user chooses *Save*. Use it once a credential is
    known to work, for example after a successful login.

    Args:
        domain: The domain of the cached credential.
        user: The user, or None for the domain's cached entry.
        to: The store to save it in, e.g. ``"secretservice"``;
            default the ``save`` stores of the domain's policy, or any
            that can save if it has none. With several, the user is
            asked which.
        config: Configuration file, as for :func:`get_credentials`.
        name: Cache name instead of ``session.name``.

    Returns:
        str or None: The store it was stored in, or None: not cached,
        cancelled, no store can save it, or the store refused (the
        reason is logged).

    Raises:
        UsageError: Invalid domain, user or cache name.
        ConfigError: The configuration file is invalid or unsafe.
        SessionError: The session cache cannot be used here.
    """
    result = _engine(config, name).save(domain, user, to=to)
    return result.source if result.ok else None
