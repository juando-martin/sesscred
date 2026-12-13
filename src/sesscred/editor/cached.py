# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The Cached page of the editor, without a toolkit (DESIGN §8.11).

It lists the session cache's entries by domain and user, from the key
descriptions only (:meth:`sesscred.cache.Cache.keys`), so the window never
holds a password, and forgets them.
"""

from .files import Refused
from ..errors import SesscredError


class Cached:
    """The entries of one cache."""

    def __init__(self, cfg, name=None, opener=None):
        """Args:
        cfg: The configuration: its backend and cache name.
        name: Another cache name (``-n``), or None.
        opener: Function (backend, name) opening a cache; by default
            :func:`sesscred.cache.open_cache`.
        """
        self.backend = cfg.backend
        self.name = name or cfg.name
        self.opener = opener

    def _cache(self):
        opener = self.opener
        if opener is None:
            from ..cache import open_cache as opener
        try:
            return opener(self.backend, self.name)
        except SesscredError as e:
            raise Refused(str(e)) from None

    def keys(self):
        """The (domain, user) pairs cached, sorted; no password is read.

        Raises:
            sesscred.editor.files.Refused: The cache cannot be read here.
        """
        cache = self._cache()
        try:
            return sorted(cache.keys(), key=lambda k: (k[0], k[1] or ""))
        except SesscredError as e:
            raise Refused(str(e)) from None

    def forget(self, pairs):
        """Forget some entries.

        Args:
            pairs: (domain, user) pairs, as :meth:`keys` gives them.

        Returns:
            int: How many were forgotten (others were gone already).

        Raises:
            sesscred.editor.files.Refused: The cache cannot be changed here.
        """
        cache = self._cache()
        try:
            # A user, even "", names one entry: None would mean all.
            return sum(cache.remove(d, u if u is not None else "")
                       for d, u in pairs)  # fmt: skip
        except SesscredError as e:
            raise Refused(str(e)) from None

    def forget_all(self):
        """Forget every entry of the cache.

        Returns:
            int: How many.

        Raises:
            sesscred.editor.files.Refused: The cache cannot be changed here.
        """
        cache = self._cache()
        try:
            return cache.clear()
        except SesscredError as e:
            raise Refused(str(e)) from None
