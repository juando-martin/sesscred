# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""What the editor reads, without a toolkit (DESIGN §8.8).

A :class:`Model` is the configuration and the recorded requests. Nothing
here uses the cache, the stores or the session lock.
"""

import time
from pathlib import Path

from .. import recent
from ..config import config_path, load
from ..errors import ConfigError, SesscredError
from ..values import display


class Model:
    """The configuration and the recorded requests."""

    def __init__(self, config=None):
        """Load them.

        Args:
            config: Configuration file, as for :func:`sesscred.config.load`.
        """
        self.config = config
        self.seen = []
        #: Why the recorded requests could not be read last time, or "".
        self.seen_error = ""
        self.reload()

    def reload(self):
        """Read everything again."""
        self.path, _ = config_path(self.config)
        #: The problem of the configuration, or "". Nothing can then be
        #: changed: a bad file stops sesscred, and must not be added to.
        self.error = ""
        # The recorded requests are kept if they cannot be read again.
        self.cfg, self.text = None, ""
        try:
            self.cfg = load(self.config)
            if self.cfg.path is not None:
                self.text = Path(self.path).read_bytes().decode("utf-8")
        except (ConfigError, OSError, UnicodeDecodeError) as e:
            self.error = str(e)
            self.cfg, self.seen, self.seen_error = None, [], ""
            return
        self._load_seen()

    def _load_seen(self):
        """Read the recorded requests; if that fails, keep those read, and
        say why in :attr:`seen_error`. Either way only those that
        ``remember_requests`` allows are kept: erasing the others may have
        failed (it says nothing)."""
        mode, keep = self.cfg.remember_requests, self.cfg.keep_requests
        try:
            recent.purge(mode=mode, keep=keep)
            self.seen = recent.load(keep=keep)
        except (SesscredError, OSError) as e:
            self.seen_error = str(e) or type(e).__name__
        else:
            self.seen_error = ""
        if mode == "none":
            self.seen = []
        elif mode == "saved":
            self.seen = [s for s in self.seen if s.saved]
        else:
            oldest = time.time() - recent._limits(keep)[1]
            self.seen = [s for s in self.seen if s.saved or s.time > oldest]


def who(seen):
    """The user and program of a recorded request, for display."""
    user = f"({display(seen.user, 40)}) " if seen.user else ""
    return user + display(seen.words, 100)
