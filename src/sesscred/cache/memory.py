# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""In-process cache, for tests and embedding.

Not shared between processes and gone when the object is, so it never
satisfies "once per session" on its own; the command never uses it.
Pass one to :class:`sesscred.engine.Engine` to run queries without
touching the kernel keyring.
"""

import itertools
import secrets
import time

from . import Cache

_ids = itertools.count(1)


class MemoryCache(Cache):
    """A :class:`~sesscred.cache.Cache` kept in a dictionary.

    Attributes:
        puts (list): Every ``(entry, ttl)`` passed to :meth:`put`, for
            tests to inspect.
    """

    def __init__(self):
        self._entries = {}
        self._id = f"memory-{next(_ids)}"
        self._secret = secrets.token_bytes(32)
        self.puts = []

    def _live(self):
        """Drop expired entries; return the dictionary."""
        now = time.time()
        for key, e in list(self._entries.items()):
            if e.expires is not None and e.expires <= now:
                del self._entries[key]
        return self._entries

    def lock_id(self):
        """Return an identifier unique to this object."""
        return self._id

    def get(self, domain, user=None):
        """Look up an entry; see :meth:`sesscred.cache.Cache.get`."""
        live = self._live()
        if user is not None:
            return live.get((domain, user))
        candidates = [e for (d, _), e in live.items() if d == domain]
        return max(candidates, key=lambda e: e.stored, default=None)

    def put(self, entry, ttl=None):
        """Store an entry. Expiry follows ``entry.expires``; ``ttl`` is
        only recorded in :attr:`puts`."""
        self.puts.append((entry, ttl))
        self._entries[(entry.domain, entry.user)] = entry

    def remove(self, domain, user=None):
        """Remove entries; see :meth:`sesscred.cache.Cache.remove`."""
        live = self._live()
        keys = [
            k
            for k in live
            if k[0] == domain and (user is None or k[1] == user)
        ]
        for k in keys:
            del live[k]
        return len(keys)

    def clear(self):
        """Remove every entry; return the count."""
        n = len(self._live())
        self._entries.clear()
        self._secret = secrets.token_bytes(32)
        return n

    def entries(self):
        """Return every live entry as EntryInfo, sorted."""
        return sorted(
            (e.info() for e in self._live().values()),
            key=lambda i: (i.domain, i.user),
        )

    def secret(self):
        """Return this cache's random refusal-digest key."""
        return self._secret
