# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Session cache: interface (DESIGN §6) and backend selection.

A cache holds one :class:`Entry` per (domain, user) for as long as the
session lasts. Backends implement :class:`Cache`; :func:`open_cache`
selects one by its configuration name. The kernel keyring backend
(:mod:`sesscred.cache.keyring`) is the only one used by the command;
:mod:`sesscred.cache.memory` exists for tests and embedding.

Cache contents are internal: their storage layout may change between
versions, so other programs should use ``sesscred list`` or
:func:`sesscred.list_credentials` rather than read it directly.
"""

import abc
import time
from dataclasses import dataclass, field
from typing import NamedTuple, Optional

#: Most requesters one entry remembers as allowed for the session.
MAX_ALLOWED = 16


@dataclass(frozen=True)
class Entry:
    """A cached credential with its metadata.

    The password is left out of ``repr()`` so that it does not end up in
    logs or tracebacks.
    """

    #: The domain.
    domain: str
    #: The user (may be empty).
    user: str
    #: The secret.
    password: str = field(repr=False)
    #: Where it came from (a store name, or ``"prompt"`` if typed).
    source: str = "prompt"
    #: The store's label for it (a KeePassXC entry title), or None.
    entry: Optional[str] = None
    #: When it was stored, in seconds since the epoch.
    stored: float = 0.0
    #: When it expires, in seconds since the epoch, or None (session).
    expires: Optional[float] = None
    #: The store's handle of the item (see
    #: :attr:`sesscred.stores.Found.ref`), so a wrong password can be
    #: corrected in the same item; or None.
    ref: Optional[str] = None
    #: A save the user approved, waiting for evidence that the password
    #: works (DESIGN §7a): a JSON-compatible ``dict`` with no secrets,
    #: or None.
    pending: Optional[dict] = None
    #: Requester fingerprints allowed "for this session" (DESIGN §7.1):
    #: hex digests, no command lines; at most :data:`MAX_ALLOWED`.
    allowed: tuple = ()

    def info(self):
        """Return the entry without its password, as :class:`EntryInfo`."""
        return EntryInfo(
            self.domain,
            self.user,
            self.source,
            self.entry,
            self.stored,
            self.expires,
            (self.pending or {}).get("to"),
            self.ref is not None,
            len(self.allowed),
        )


class EntryInfo(NamedTuple):
    """A cached entry without its password, as listed.

    Returned by :func:`sesscred.list_credentials` and shown by
    ``sesscred list``. Fields as in :class:`sesscred.cache.Entry`.
    """

    #: The domain.
    domain: str
    #: The user.
    user: str
    #: Store name, or ``"prompt"``.
    source: str
    #: Store's entry label, or None.
    entry: Optional[str]
    #: Storage time (seconds since the epoch).
    stored: float
    #: Expiry time (seconds since the epoch), or None.
    expires: Optional[float]
    #: The store a pending save will store it in, or None.
    pending: Optional[str] = None
    #: True if the entry knows its item in the store, so a wrong
    #: password can be corrected in that same item.
    linked: bool = False
    #: How many requesters are allowed it for this session.
    allowed: int = 0


class Cache(abc.ABC):
    """One session cache.

    Implementations must keep entries only for the session, readable by
    the owning user's processes in that session only, and must never
    write passwords to disk. Every method may raise
    :class:`sesscred.errors.BackendError` when the storage fails.
    Expired entries are never returned.
    """

    @abc.abstractmethod
    def lock_id(self):
        """Return a text identifying this cache instance in this session.

        Used to name the lock file that serialises "miss, ask, store"
        between processes (DESIGN §12.5). Two processes using the same
        cache must get the same text. May create the cache's storage.

        Returns:
            str: A file-name-safe identifier.
        """

    @abc.abstractmethod
    def get(self, domain, user=None) -> Optional[Entry]:
        """Look up an entry.

        Args:
            domain: The domain.
            user: The user, or None for "any user of the domain".

        Returns:
            Entry or None: The entry for (domain, user); with no user,
            the most recently stored entry of the domain.
        """

    @abc.abstractmethod
    def put(self, entry, ttl=None):
        """Store an entry, replacing any entry for the same (domain, user).

        Args:
            entry: The :class:`Entry`.
            ttl: Seconds to keep it, or None for the whole session. A
                replaced entry's expiry does not carry over.
        """

    @abc.abstractmethod
    def remove(self, domain, user=None) -> int:
        """Remove entries.

        Args:
            domain: The domain.
            user: The user, or None for every user of the domain.

        Returns:
            int: The number of entries removed.
        """

    @abc.abstractmethod
    def clear(self) -> int:
        """Remove every entry.

        Returns:
            int: The number of entries removed.
        """

    @abc.abstractmethod
    def entries(self) -> list:
        """Return every entry as :class:`EntryInfo`, sorted by domain then
        user. Passwords are read internally but not returned."""

    def keys(self):
        """Return the (domain, user) pairs present, sorted.

        Unlike :meth:`entries`, a backend should answer this without
        reading passwords; shell completion uses it. The default
        implementation falls back to :meth:`entries`.

        Returns:
            list: ``(domain, user)`` tuples.
        """
        return [(e.domain, e.user) for e in self.entries()]

    @abc.abstractmethod
    def secret(self):
        """Return the random 32-byte key of the refused passwords'
        digests, made on first use; it lives as long as the cache, and
        clearing the cache removes it."""


def make_entry(domain, user, password, source, entry=None, ttl=None, ref=None):
    """Create an :class:`Entry` stored now.

    Args:
        domain: The domain.
        user: The user.
        password: The secret.
        source: Store name, or ``"prompt"``.
        entry: Store's label for it, or None.
        ttl: Seconds until it expires, or None for the session.
        ref: The store's handle of the item, or None.

    Returns:
        Entry: With ``stored`` set to now and ``expires`` computed.
    """
    now = time.time()
    return Entry(
        domain=domain,
        user=user,
        password=password,
        source=source,
        entry=entry,
        stored=now,
        expires=now + ttl if ttl else None,
        ref=ref,
    )


def open_cache(backend, name):
    """Open a session cache.

    Opening checks that the cache can be used in this process but
    creates nothing: storage is created on the first store.

    Args:
        backend: Backend name (``session.backend``): ``"keyring"``.
        name: Cache name (``session.name`` or ``-n``).

    Returns:
        Cache: The cache.

    Raises:
        sesscred.errors.SessionError: Unknown backend, or the backend
            cannot be used here (for example, no session keyring of the
            process's own).
    """
    if backend == "keyring":
        from .keyring import KeyringCache

        return KeyringCache(name)
    from ..errors import SessionError

    raise SessionError(f'unknown cache backend "{backend}"')
