# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Password sources and their plug-in registry (DESIGN §12.7).

A *source* produces credentials without asking the user: a password
manager, a secrets service. sesscred asks the sources listed in the
policy's ``sources`` setting, in order, on a cache miss.

Writing a source plug-in
------------------------

Derive from :class:`Source`, and register the class under the entry
point group ``sesscred.sources`` in the plug-in's ``pyproject.toml``::

    [project.entry-points."sesscred.sources"]
    vault = "sesscred_vault:VaultSource"

The entry-point name (``vault``) is the source's name in the
configuration: ``[source.vault]`` holds its settings, checked against
:attr:`Source.SETTINGS`, and ``vault = ...`` in a ``[[credential]]``
block holds a per-domain lookup, checked by :meth:`Source.check_lookup`.
For example::

    from sesscred.schema import Setting, nonempty_string
    from sesscred.sources import Found, Source, SourceUnavailable

    class VaultSource(Source):
        SETTINGS = {"address": Setting(nonempty_string, None, "Server.")}

        @classmethod
        def check_lookup(cls, value):
            return nonempty_string(value)      # vault = "secret/path"

        def find(self, domain, user, lookup):
            secret = ...                       # ask the server
            if secret is None:
                return None
            return Found(user or secret.user, secret.password, lookup)

Contract for :meth:`Source.find`:

- return ``None`` when the source has nothing for the request;
- raise :class:`~sesscred.errors.SourceUnavailable` when it cannot
  be used now (not running, locked); sesscred logs the message and
  asks the next source;
- never print, never ask on the terminal, never log secrets;
- a source may show its *own* dialogs (KeePassXC's approval, say), and
  should give up after ``context.timeout`` seconds.

Any other exception is treated as unavailability and logged without its
message, in case it contains secrets. Status of this interface:
provisional during 0.x.
"""

import abc
import importlib
import logging
from dataclasses import dataclass, field
from importlib import metadata
from typing import Any, Callable, ClassVar, Dict, Optional

from ..errors import SourceUnavailable
from ..schema import Setting

__all__ = [
    "Found",
    "Source",
    "SourceContext",
    "SourceUnavailable",
    "registry",
    "register",
    "unregister",
]

#: Entry-point group of source plug-ins.
GROUP = "sesscred.sources"
#: Built-in sources, used even when the entry points are not installed
#: (running from a source tree).
BUILTIN = {"keepassxc": "sesscred.sources.keepassxc:KeePassXCSource"}

#: Names a source may not take, since they are keys of ``[[credential]]``.
RESERVED = {
    "domain", "user", "cache", "confirm", "trusted", "blocked", "input",
    "sources",
}  # fmt: skip

log = logging.getLogger("sesscred")


@dataclass(frozen=True)
class Found:
    """A credential found by a source.

    The password is left out of ``repr()``.
    """

    #: The user to return. Use the requested user when one was given.
    user: str
    #: The secret.
    password: str = field(repr=False)
    #: A label for the source's entry (shown in dialogs and ``list``),
    #: or None. Must not contain secrets.
    entry: Optional[str] = None


@dataclass
class SourceContext:
    """What sesscred gives a source when creating it."""

    #: Seconds the source may wait for its own user interface.
    timeout: int
    #: Returns a private persistent directory (``pathlib.Path``), for
    #: data such as pairing keys. Created on first call.
    state_dir: Callable[[], Any]
    #: Returns the private runtime directory, for lock files.
    runtime_dir: Callable[[], Any]


class Source(abc.ABC):
    """Base class of password sources.

    sesscred creates a source only when a request needs it, uses it for
    at most one query, then calls :meth:`close`.

    Args:
        settings: The checked ``[source.NAME]`` table, with defaults.
        context: A :class:`SourceContext`.

    Attributes:
        settings (dict): The ``settings`` argument.
        context (SourceContext): The ``context`` argument.
    """

    #: Name in the configuration; set from the entry-point name.
    name: ClassVar[str] = ""
    #: Schema of the ``[source.NAME]`` table
    #: (key to :class:`~sesscred.schema.Setting`).
    SETTINGS: ClassVar[Dict[str, Setting]] = {}

    @classmethod
    def check_lookup(cls, value):
        """Validate the value of ``NAME = ...`` in a ``[[credential]]``.

        Called while the configuration is checked. The default refuses
        any lookup.

        Args:
            value: The TOML value.

        Returns:
            The normalised value, later passed to :meth:`find`.

        Raises:
            ValueError: With a message for the user.
        """
        raise ValueError(f"the {cls.name} source takes no lookup")

    def __init__(self, settings, context):
        self.settings = settings
        self.context = context

    @abc.abstractmethod
    def find(self, domain, user, lookup) -> Optional[Found]:
        """Look up a credential.

        Args:
            domain: The requested domain.
            user: The requested user (or the block's ``user``), or None
                when the caller did not name one.
            lookup: The value returned by :meth:`check_lookup` for the
                matching block, or None.

        Returns:
            Found or None: The credential, or None if this source has
            none for the request.

        Raises:
            SourceUnavailable: The source cannot be used now.
        """

    def close(self):
        """Release connections. Called once after the query."""


@dataclass
class Registered:
    """A registry entry: an installed source or why it cannot load."""

    #: Source name.
    name: str
    #: ``module:attribute`` of the class.
    target: str
    #: The class, once loaded successfully.
    cls: Optional[type] = None
    #: Why it is not usable, or None.
    error: Optional[str] = None


def _load(target):
    """Import ``module:attribute``."""
    module_name, _, attr = target.partition(":")
    module = importlib.import_module(module_name)
    return getattr(module, attr)


_registry: Optional[Dict[str, Registered]] = None


def registry(reload=False):
    """Return the installed sources.

    On first use, reads the ``sesscred.sources`` entry points, adds
    :data:`BUILTIN`, and imports each class. A plug-in that fails to
    import, is not a :class:`Source`, or uses a :data:`RESERVED` name is
    kept with an ``error`` so ``config check`` can explain it.

    Args:
        reload: Read the entry points again.

    Returns:
        dict: Source name to :class:`Registered`.
    """
    global _registry
    if _registry is not None and not reload:
        return _registry
    found = {}
    try:
        for ep in metadata.entry_points(group=GROUP):
            found.setdefault(ep.name, Registered(ep.name, ep.value))
    except Exception as e:  # broken metadata must not stop sesscred
        log.debug("cannot read entry points: %s", e)
    for name, target in BUILTIN.items():
        found.setdefault(name, Registered(name, target))
    for reg in found.values():
        if reg.name in RESERVED:
            reg.error = f'"{reg.name}" is a reserved name'
            continue
        try:
            cls = _load(reg.target)
            if not (isinstance(cls, type) and issubclass(cls, Source)):
                raise TypeError(f"{reg.target} is not a Source subclass")
            reg.cls = cls
            cls.name = reg.name
        except Exception as e:
            reg.error = f"cannot load {reg.target}: {e}"
    _registry = found
    return found


def register(name, cls):
    """Register a source class without an entry point.

    For tests and for programs embedding sesscred. Replaces a source of
    the same name.

    Args:
        name: Source name in the configuration.
        cls: A :class:`Source` subclass; its :attr:`Source.name` is set.

    Raises:
        ValueError: ``name`` is :data:`RESERVED` (a key of
            ``[[credential]]`` blocks).
        TypeError: ``cls`` is not a :class:`Source` subclass.
    """
    if name in RESERVED:
        raise ValueError(f'"{name}" is a reserved name')
    if not (isinstance(cls, type) and issubclass(cls, Source)):
        raise TypeError(f"{cls!r} is not a Source subclass")
    reg = registry()
    cls.name = name
    reg[name] = Registered(name, f"{cls.__module__}:{cls.__name__}", cls)


def unregister(name):
    """Remove a source registered with :func:`register` (or installed)."""
    registry().pop(name, None)
