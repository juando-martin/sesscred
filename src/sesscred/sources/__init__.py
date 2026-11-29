# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Password sources and their plug-in registry (DESIGN §12.7).

A *source* is a backend holding credentials: a password manager, a
secrets service. sesscred asks the sources listed in the policy's
``sources`` setting, in order, on a cache miss. A source may be able to
read credentials (:class:`Reader`), store them (:class:`Writer`), or
both.

Types and instances
-------------------

A plug-in package installs a source *type*: a class registered under
the entry point group ``sesscred.sources``. The configuration uses
source *instances*: ``[source.NAME]`` creates the instance ``NAME`` of
the type given by its ``type`` key, or of the type ``NAME`` when it has
no ``type``. Every installed type is also an instance of the same name,
with its default settings, so ``sources = ["keepassxc"]`` needs no
table. Two instances of one type have their own settings and their own
state directory (:attr:`SourceContext.state_dir`).

Writing a source plug-in
------------------------

Derive from :class:`Reader` (and/or :class:`Writer`), and register the
class in the plug-in's ``pyproject.toml``::

    [project.entry-points."sesscred.sources"]
    vault = "sesscred_vault:VaultSource"

The entry-point name (``vault``) is the type name. ``[source.vault]``
holds the settings of the instance ``vault``, checked against
:attr:`Source.SETTINGS`, and ``vault = ...`` in a ``[[credential]]``
block holds a per-domain lookup, checked by :meth:`Source.check_lookup`.
For example::

    from sesscred.schema import Setting, nonempty_string
    from sesscred.sources import Found, Reader, SourceUnavailable

    class VaultSource(Reader):
        SETTINGS = {"address": Setting(nonempty_string, None, "Server.")}

        @classmethod
        def check_lookup(cls, value):
            return nonempty_string(value)      # vault = "secret/path"

        def find(self, domain, user, lookup):
            secret = ...                       # ask the server
            if secret is None:
                return None
            return Found(user or secret.user, secret.password, lookup)

Contract for :meth:`Reader.find`:

- return ``None`` when the source has nothing for the request;
- raise :class:`~sesscred.errors.SourceUnavailable` when it cannot
  be used now (not running, locked); sesscred logs the message and
  asks the next source;
- never print, never ask on the terminal, never log secrets;
- a source may show its *own* dialogs (KeePassXC's approval, say), and
  should give up after ``context.timeout`` seconds.

Any other exception is treated as unavailability and logged without its
message, in case it contains secrets. A class written for sesscred 0.1
(derived from :class:`Source` with a ``find`` method) is still accepted
as a reader. Status of this interface: provisional during 0.x.
"""

import abc
import importlib
import logging
from dataclasses import dataclass, field
from importlib import metadata
from typing import Any, Callable, ClassVar, Dict, Optional, Tuple

from ..errors import SourceUnavailable
from ..prompt import CHOICE, INFO, TEXT, Field
from ..schema import Setting

__all__ = [
    "CHOICE",
    "Conflict",
    "Field",
    "Found",
    "INFO",
    "Reader",
    "Saved",
    "Source",
    "SourceContext",
    "SourceUnavailable",
    "TEXT",
    "Writer",
    "capabilities",
    "registry",
    "register",
    "unregister",
]

#: Entry-point group of source plug-ins.
GROUP = "sesscred.sources"
#: Built-in sources, used even when the entry points are not installed
#: (running from a source tree).
BUILTIN = {
    "keepassxc": "sesscred.sources.keepassxc:KeePassXCSource",
    "secretservice": "sesscred.sources.secretservice:SecretServiceSource",
}

#: Names a source may not take, since they are keys of ``[[credential]]``.
RESERVED = {
    "domain", "user", "cache", "confirm", "trusted", "blocked", "input",
    "sources", "save",
}  # fmt: skip

#: Key of ``[source.NAME]`` naming the instance's type; no source type
#: may use it as a setting.
TYPE_KEY = "type"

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
    #: An opaque, non-secret handle of the item (a D-Bus object path, a
    #: KeePassXC UUID), so a :class:`Writer` can update the same item
    #: later; or None.
    ref: Optional[str] = None


@dataclass(frozen=True)
class Saved:
    """What a :class:`Writer` stored."""

    #: Handle of the stored item (as :attr:`Found.ref`), or None.
    ref: Optional[str] = None
    #: A label for the stored entry, or None. Must not contain secrets.
    entry: Optional[str] = None


class Conflict(SourceUnavailable):
    """The store already has a different item, not created by sesscred,
    for the credential; a :class:`Writer` never overwrites it."""


@dataclass
class SourceContext:
    """What sesscred gives a source when creating it."""

    #: Seconds the source may wait for its own user interface.
    timeout: int
    #: Returns a private persistent directory (``pathlib.Path``), for
    #: data such as pairing keys. Created on first call. Each instance
    #: has its own: the state directory itself for the instance named
    #: like its type (as in sesscred 0.1), a subdirectory for others.
    state_dir: Callable[[], Any]
    #: Returns the private runtime directory, for lock files.
    runtime_dir: Callable[[], Any]
    #: The instance name (the ``NAME`` of ``[source.NAME]``).
    name: str = ""


class Source(abc.ABC):
    """Base class of password sources: what every source has.

    A usable source also derives from :class:`Reader`, :class:`Writer`
    or both. sesscred creates a source only when a request needs it,
    uses it for at most one query, then calls :meth:`close`.

    Args:
        settings: The checked ``[source.NAME]`` table, with defaults.
        context: A :class:`SourceContext`.

    Attributes:
        settings (dict): The ``settings`` argument.
        context (SourceContext): The ``context`` argument.
    """

    #: Type name; set from the entry-point name.
    type: ClassVar[str] = ""
    #: The type name on the class; the instance name on each object
    #: (set by sesscred also when a subclass does not call this
    #: ``__init__``).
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
            The normalised value, later passed to :meth:`Reader.find`.

        Raises:
            ValueError: With a message for the user.
        """
        raise ValueError(f"the {cls.type or cls.name} source takes no lookup")

    def __init__(self, settings, context):
        self.settings = settings
        self.context = context
        if getattr(context, "name", ""):
            self.name = context.name

    def close(self):
        """Release connections. Called once after the query."""


class Reader(Source):
    """A source that can look credentials up."""

    @abc.abstractmethod
    def find(self, domain, user, lookup) -> Optional[Found]:
        """Look up a credential.

        Args:
            domain: The requested domain.
            user: The requested user (or the block's ``user``), or None
                when the caller did not name one.
            lookup: The value returned by :meth:`~Source.check_lookup`
                for the matching block, or None.

        Returns:
            Found or None: The credential, or None if this source has
            none for the request.

        Raises:
            SourceUnavailable: The source cannot be used now.
        """


class Writer(Source):
    """A source that can store credentials.

    sesscred calls these methods only after the user said yes, in a
    sesscred dialog of the same query, to storing the credential here:
    a save form built from :meth:`save_fields` (for :meth:`save`), or an
    update question (for :meth:`update`).
    """

    def save_fields(self, domain, user, lookup):
        """Return the fields of the save form, pre-filled.

        Everything that matters for the new item (a label, a group),
        as :class:`~sesscred.prompt.Field` objects; the password is
        never one of them. May contact the store (to list its groups)
        and raise :class:`~sesscred.errors.SourceUnavailable`. The
        default asks nothing.

        Args:
            domain: The requested domain.
            user: The user just typed (may be empty).
            lookup: The block's lookup for this source, or None.

        Returns:
            list: Fields; their values reach :meth:`save` as ``values``.
        """
        return []

    @abc.abstractmethod
    def save(self, domain, user, password, lookup, values) -> Saved:
        """Store a credential.

        Creates the item, or replaces the one sesscred created for
        (``domain``, ``user``).

        Args:
            domain: The requested domain.
            user: The user (may be empty).
            password: The secret.
            lookup: The block's lookup for this source, or None.
            values: The save form's answers, by field key.

        Raises:
            Conflict: A different item, not created by sesscred, holds
                the credential; it is left alone.
            SourceUnavailable: The source cannot be used now.
        """

    @abc.abstractmethod
    def update(self, ref, domain, user, password, lookup) -> Saved:
        """Replace the secret of the item ``ref`` (from :attr:`Found.ref`).

        Args:
            ref: The item's handle.
            domain: The requested domain.
            user: The user.
            password: The new secret.
            lookup: The block's lookup for this source, or None.

        Raises:
            Conflict: The item no longer describes (``domain``, ``user``).
            SourceUnavailable: The source cannot be used now.
        """

    def delete(self, ref) -> bool:
        """Delete an item sesscred created. By default: not supported.

        Raises:
            SourceUnavailable: Always, unless overridden.
        """
        raise SourceUnavailable(f"{self.name} cannot delete")


def _legacy_reader(cls):
    """True for a sesscred 0.1 source: a :class:`Source` with ``find``
    that does not derive from :class:`Reader`."""
    return not issubclass(cls, Reader) and callable(getattr(cls, "find", None))


def capabilities(cls) -> Tuple[str, ...]:
    """Return what a source class can do: ``"read"`` and/or ``"write"``."""
    caps = []
    if issubclass(cls, Reader) or _legacy_reader(cls):
        caps.append("read")
    if issubclass(cls, Writer):
        caps.append("write")
    return tuple(caps)


def notes(cls) -> Tuple[str, ...]:
    """Return remarks about a usable source class, for ``config check``."""
    if _legacy_reader(cls):
        return (
            "derives from Source with find(): accepted as a reader; "
            "derive from sesscred.sources.Reader instead",
        )
    return ()


def _check_class(cls, target):
    """Raise TypeError unless ``cls`` is a usable source class."""
    if not (isinstance(cls, type) and issubclass(cls, Source)):
        raise TypeError(f"{target} is not a Source subclass")
    if not capabilities(cls):
        raise TypeError(f"{target} can neither read nor write")
    if TYPE_KEY in cls.SETTINGS:
        raise TypeError(f'{target} has a setting named "{TYPE_KEY}"')


@dataclass
class Registered:
    """A registry entry: an installed source type or why it cannot load."""

    #: Type name.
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


def _adopt(cls, name):
    """Give a registered class its type name."""
    cls.type = name
    cls.name = name


_registry: Optional[Dict[str, Registered]] = None


def registry(reload=False):
    """Return the installed source types.

    On first use, reads the ``sesscred.sources`` entry points, adds
    :data:`BUILTIN`, and imports each class. A plug-in that fails to
    import, is not a usable source, or uses a :data:`RESERVED` name is
    kept with an ``error`` so ``config check`` can explain it.

    Args:
        reload: Read the entry points again.

    Returns:
        dict: Type name to :class:`Registered`.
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
            _check_class(cls, reg.target)
            reg.cls = cls
            _adopt(cls, reg.name)
        except Exception as e:
            reg.error = f"cannot load {reg.target}: {e}"
    _registry = found
    return found


def register(name, cls):
    """Register a source type without an entry point.

    For tests and for programs embedding sesscred. Replaces a type of
    the same name.

    Args:
        name: Type name in the configuration.
        cls: A :class:`Reader` and/or :class:`Writer` subclass; its
            :attr:`Source.type` is set.

    Raises:
        ValueError: ``name`` is :data:`RESERVED` (a key of
            ``[[credential]]`` blocks).
        TypeError: ``cls`` is not a usable source class.
    """
    if name in RESERVED:
        raise ValueError(f'"{name}" is a reserved name')
    target = (
        f"{getattr(cls, '__module__', '?')}:{getattr(cls, '__name__', cls)}"
    )
    _check_class(cls, target)
    reg = registry()
    _adopt(cls, name)
    reg[name] = Registered(name, target, cls)


def unregister(name):
    """Remove a type registered with :func:`register` (or installed)."""
    registry().pop(name, None)
