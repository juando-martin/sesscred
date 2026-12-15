# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Password stores and their plug-in registry (DESIGN §12.7).

A *store* is a backend holding credentials: a password manager, a
secrets service. sesscred asks the stores listed in the policy's
``stores`` setting, in order, on a cache miss. A store may be able to
read credentials (:class:`Reader`), store them (:class:`Writer`), or
both.

Types and instances
-------------------

A plug-in package installs a store *type*: a class registered under
the entry point group ``sesscred.stores``. The configuration uses
store *instances*: ``[store.NAME]`` creates the instance ``NAME`` of
the type given by its ``type`` key, or of the type ``NAME`` when it has
no ``type``. Every installed type is also an instance of the same name,
with its default settings, so ``stores = ["keepassxc"]`` needs no
table. Two instances of one type have their own settings and their own
state directory (:attr:`StoreContext.state_dir`).

Writing a store plug-in
------------------------

Derive from :class:`Reader` (and/or :class:`Writer`), and register the
class in the plug-in's ``pyproject.toml``::

    [project.entry-points."sesscred.stores"]
    vault = "sesscred_vault:VaultStore"

The entry-point name (``vault``) is the type name. ``[store.vault]``
holds the settings of the instance ``vault``, checked against
:attr:`Store.SETTINGS`, and ``vault = ...`` in a ``[[credential]]``
block holds a per-domain lookup, checked by :meth:`Store.check_lookup`.
For example::

    from sesscred.schema import Setting, nonempty_string
    from sesscred.stores import Found, Reader, StoreUnavailable

    class VaultStore(Reader):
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

- return ``None`` when the store has nothing for the request;
- raise :class:`~sesscred.errors.StoreUnavailable` when it cannot
  be used now (not running, locked); sesscred logs the message,
  asks the next store, and shows the message as the reason (so it
  holds no secret);
- never print, never ask on the terminal, never log secrets;
- a store may show its *own* dialogs (KeePassXC's approval, say), and
  should give up after ``context.timeout`` seconds.

Any other exception is treated as unavailability and logged without its
message, in case it contains secrets. A class written for sesscred 0.1
(derived from :class:`Store` with a ``find`` method) is still accepted
as a reader. Status of this interface: provisional during 0.x.
"""

import abc
import importlib
import logging
from dataclasses import dataclass, field
from importlib import metadata
from typing import Any, Callable, ClassVar, Dict, Optional, Tuple

from ..errors import StoreUnavailable
from ..prompt import CHOICE, INFO, TEXT, Field
from ..schema import Setting, list_of, nonempty_string

__all__ = [
    "CHOICE",
    "Conflict",
    "Field",
    "Found",
    "INFO",
    "Reader",
    "Saved",
    "Store",
    "StoreContext",
    "StoreUnavailable",
    "TEXT",
    "Writer",
    "capabilities",
    "registry",
    "register",
    "unregister",
]

#: Entry-point group of store plug-ins.
GROUP = "sesscred.stores"
#: Its old name (before 0.6), still read.
OLD_GROUP = "sesscred.sources"
#: Built-in stores, used even when the entry points are not installed
#: (running from a source tree).
BUILTIN = {
    "keepassxc": "sesscred.stores.keepassxc:KeePassXCStore",
    "secretservice": "sesscred.stores.secretservice:SecretServiceStore",
    "command": "sesscred.stores.command:CommandStore",
}

#: Names a store may not take, since they are keys of ``[[credential]]``.
RESERVED = {
    "domain", "user", "cache", "confirm", "trusted", "blocked", "input",
    "stores", "sources", "save",
}  # fmt: skip

#: Key of ``[store.NAME]`` naming the instance's type; no store type
#: may use it as a setting.
TYPE_KEY = "type"

#: Key of ``[store.NAME]``, for a store of any type, with the command
#: that starts it; no store type may use it as a setting.
START_KEY = "start"


def _command(value):
    """Check function for ``start``: a command, as a list of words (or
    one word)."""
    if isinstance(value, str) and len(value.split()) > 1:
        raise ValueError('give a list of words, as ["program", "argument"]')
    words = list_of(nonempty_string, allow_single=True)(value)
    if not words:
        raise ValueError("must name a command")
    return words


#: The ``start`` setting: when the store is not running and nothing
#: else gave the credential, sesscred offers to run it (DESIGN §12.7).
START_SETTING = Setting(
    _command,
    None,
    "Command that starts the store, as a list of words (for example"
    ' ["keepassxc"]); offered when it is not running.',
    dangerous=True,
)

log = logging.getLogger("sesscred")


@dataclass(frozen=True)
class Found:
    """A credential found by a store.

    The password is left out of ``repr()``.
    """

    #: The user to return. Use the requested user when one was given.
    user: str
    #: The secret.
    password: str = field(repr=False)
    #: A label for the store's entry (shown in dialogs and ``list``),
    #: or None. Must not contain secrets.
    entry: Optional[str] = None
    #: An opaque, non-secret handle of the item (a D-Bus object path, a
    #: KeePassXC UUID), so a :class:`Writer` can update the same item
    #: later; or None.
    ref: Optional[str] = None


@dataclass(frozen=True)
class Match:
    """An entry a store has for a lookup, shown for the user to pick
    (:meth:`Reader.matches`). No secret."""

    #: The entry's title, or None.
    entry: Optional[str]
    #: The entry's user, ``""`` if it has none.
    user: str
    #: The lookup, as written in a ``[[credential]]`` block (a TOML
    #: value), that finds exactly this entry for the request.
    lookup: Any


@dataclass(frozen=True)
class Saved:
    """What a :class:`Writer` stored."""

    #: Handle of the stored item (as :attr:`Found.ref`), or None.
    ref: Optional[str] = None
    #: A label for the stored entry, or None. Must not contain secrets.
    entry: Optional[str] = None


class Conflict(StoreUnavailable):
    """The store already has a different item, not created by sesscred,
    for the credential; a :class:`Writer` never overwrites it."""


@dataclass
class StoreContext:
    """What sesscred gives a store when creating it."""

    #: Seconds the store may wait for its own user interface.
    timeout: int
    #: Returns a private persistent directory (``pathlib.Path``), for
    #: data such as pairing keys. Created on first call. Each instance
    #: has its own: the state directory itself for the instance named
    #: like its type (as in sesscred 0.1), a subdirectory for others.
    state_dir: Callable[[], Any]
    #: Returns the private runtime directory, for lock files.
    runtime_dir: Callable[[], Any]
    #: The instance name (the ``NAME`` of ``[store.NAME]``).
    name: str = ""


class Store(abc.ABC):
    """Base class of password stores: what every store has.

    A usable store also derives from :class:`Reader`, :class:`Writer`
    or both. sesscred creates a store only when a request needs it,
    uses it for at most one query, then calls :meth:`close`.

    Args:
        settings: The checked ``[store.NAME]`` table, with defaults.
        context: A :class:`StoreContext`.

    Attributes:
        settings (dict): The ``settings`` argument.
        context (StoreContext): The ``context`` argument.
    """

    #: Type name; set from the entry-point name.
    type: ClassVar[str] = ""
    #: The type name on the class; the instance name on each object
    #: (set by sesscred also when a subclass does not call this
    #: ``__init__``).
    name: ClassVar[str] = ""
    #: Schema of the ``[store.NAME]`` table
    #: (key to :class:`~sesscred.schema.Setting`).
    SETTINGS: ClassVar[Dict[str, Setting]] = {}
    #: True for a type that works only as a configured instance (it has
    #: required settings): no instance of its own name exists without a
    #: ``[store.NAME]`` table.
    NEEDS_TABLE: ClassVar[bool] = False
    #: The type's name for the user ("KeePassXC"), shown for an instance
    #: of the type's own name; empty: the type name.
    TITLE: ClassVar[str] = ""
    #: What to type to point to an entry, in a lookup of text ("Use a
    #: stored entry", DESIGN §7.1b); empty for a general hint.
    LOOKUP_HINT: ClassVar[str] = ""
    #: Said when such a lookup finds nothing, with ``{store}`` and
    #: ``{text}`` replaced; empty for a general message.
    LOOKUP_MISSING: ClassVar[str] = ""

    @classmethod
    def check_settings(cls, settings):
        """Check the settings of an instance as a whole, after each was
        checked by :attr:`SETTINGS`. The default accepts anything.

        Raises:
            ValueError: With a message for the user.
        """

    @classmethod
    def writable(cls, settings):
        """True if an instance with these settings can store credentials
        (for a :class:`~sesscred.stores.Writer` whose writing needs a
        setting)."""
        return True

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
        raise ValueError(f"the {cls.type or cls.name} store takes no lookup")

    def __init__(self, settings, context):
        self.settings = settings
        self.context = context
        if getattr(context, "name", ""):
            self.name = context.name

    def close(self):
        """Release connections. Called once after the query."""


class Reader(Store):
    """A store that can look credentials up."""

    @abc.abstractmethod
    def find(self, domain, user, lookup) -> Optional[Found]:
        """Look up a credential.

        Args:
            domain: The requested domain.
            user: The requested user (or the block's ``user``), or None
                when the caller did not name one.
            lookup: The value returned by :meth:`~Store.check_lookup`
                for the matching block, or None.

        Returns:
            Found or None: The credential, or None if this store has
            none for the request.

        Raises:
            StoreUnavailable: The store cannot be used now.
        """

    def matches(self, domain, user, lookup) -> Optional[list]:
        """The entries a lookup the user typed finds, to pick one
        ("Use a stored entry", DESIGN §7.1b).

        Optional: the default, None, means the store cannot list them;
        then :meth:`find` with the lookup is used as it is.

        Args:
            domain: The requested domain.
            user: The requested user, or None.
            lookup: The checked lookup (:meth:`~Store.check_lookup` of
                what the user typed).

        Returns:
            list or None: :class:`Match` objects, possibly none.

        Raises:
            StoreUnavailable: The store cannot be used now.
        """
        return None


class Writer(Store):
    """A store that can save credentials.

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
        and raise :class:`~sesscred.errors.StoreUnavailable`. The
        default asks nothing.

        Args:
            domain: The requested domain.
            user: The user just typed (may be empty).
            lookup: The block's lookup for this store, or None.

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
            lookup: The block's lookup for this store, or None.
            values: The save form's answers, by field key.

        Raises:
            Conflict: A different item, not created by sesscred, holds
                the credential; it is left alone.
            StoreUnavailable: The store cannot be used now.
        """

    @abc.abstractmethod
    def update(self, ref, domain, user, password, lookup) -> Saved:
        """Replace the secret of the item ``ref`` (from :attr:`Found.ref`).

        Args:
            ref: The item's handle.
            domain: The requested domain.
            user: The user.
            password: The new secret.
            lookup: The block's lookup for this store, or None.

        Raises:
            Conflict: The item no longer describes (``domain``, ``user``).
            StoreUnavailable: The store cannot be used now.
        """

    def delete(self, ref) -> bool:
        """Delete an item sesscred created. By default: not supported.

        Raises:
            StoreUnavailable: Always, unless overridden.
        """
        raise StoreUnavailable(f"{self.name} cannot delete")


def _legacy_reader(cls):
    """True for a sesscred 0.1 store: a :class:`Store` with ``find``
    that does not derive from :class:`Reader`."""
    return not issubclass(cls, Reader) and callable(getattr(cls, "find", None))


def capabilities(cls, settings=None) -> Tuple[str, ...]:
    """Return what a store class can do: ``"read"`` and/or ``"write"``.

    Args:
        cls: The store class.
        settings: An instance's settings; with them, ``"write"`` also
            needs :meth:`Store.writable`.
    """
    caps = []
    if issubclass(cls, Reader) or _legacy_reader(cls):
        caps.append("read")
    if issubclass(cls, Writer) and (
        settings is None or cls.writable(settings)
    ):
        caps.append("write")
    return tuple(caps)


def notes(cls) -> Tuple[str, ...]:
    """Return remarks about a usable store class, for ``config check``."""
    if _legacy_reader(cls):
        return (
            "derives from Store with find(): accepted as a reader; "
            "derive from sesscred.stores.Reader instead",
        )
    return ()


def _check_class(cls, target):
    """Raise TypeError unless ``cls`` is a usable store class."""
    if not (isinstance(cls, type) and issubclass(cls, Store)):
        raise TypeError(f"{target} is not a Store subclass")
    if not capabilities(cls):
        raise TypeError(f"{target} can neither read nor write")
    for key in (TYPE_KEY, START_KEY):
        if key in cls.SETTINGS:
            raise TypeError(f'{target} has a setting named "{key}"')


@dataclass
class Registered:
    """A registry entry: an installed store type or why it cannot load."""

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
    """Return the installed store types.

    On first use, reads the ``sesscred.stores`` entry points (and those
    of the old group, ``sesscred.sources``), adds :data:`BUILTIN`, and
    imports each class. A plug-in that fails to import, is not a usable
    store, or uses a :data:`RESERVED` name is kept with an ``error`` so
    ``config check`` can explain it.

    Args:
        reload: Read the entry points again.

    Returns:
        dict: Type name to :class:`Registered`.
    """
    global _registry
    if _registry is not None and not reload:
        return _registry
    found = {}

    def add(group):
        try:
            for ep in metadata.entry_points(group=group):
                found.setdefault(ep.name, Registered(ep.name, ep.value))
        except Exception as e:  # broken metadata must not stop sesscred
            log.debug("cannot read entry points: %s", e)

    add(GROUP)
    for name, target in BUILTIN.items():
        found.setdefault(name, Registered(name, target))
    add(OLD_GROUP)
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
    """Register a store type without an entry point.

    For tests and for programs embedding sesscred. Replaces a type of
    the same name.

    Args:
        name: Type name in the configuration.
        cls: A :class:`Reader` and/or :class:`Writer` subclass; its
            :attr:`Store.type` is set.

    Raises:
        ValueError: ``name`` is :data:`RESERVED` (a key of
            ``[[credential]]`` blocks).
        TypeError: ``cls`` is not a usable store class.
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
