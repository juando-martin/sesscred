# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The General page of the editor, without a toolkit (DESIGN §8.11).

Every setting that is not a credential block or a requester: the
top-level keys, ``[defaults]``, ``[prompt]``, ``[session]`` and each
store's ``[store.NAME]``. The forms are made from the settings' own
schemas (:class:`sesscred.schema.Setting`), so a new setting, or one of a
store plug-in, appears by itself. Nothing here reads a password.
"""

import re
import tomllib
from dataclasses import dataclass, field

from ..config import POLICY, PROMPT, SESSION, TOP_SETTINGS
from ..define import Refused
from ..values import format_duration
from .credentials import OLD_NAMES, Change, _names, policy_value
from .labels import SECTIONS
from .mainfile import MainFile, same, toml_value


@dataclass(frozen=True)
class Section:
    """A table of the file, as the page shows it."""

    #: Its title.
    title: str
    #: Where it is, as ``()`` for the top level or ``("prompt",)``.
    where: tuple
    #: Key to :class:`~sesscred.schema.Setting`.
    schema: dict
    #: The store's name, for a store; else "".
    store: str = ""
    #: Whether the store exists without its table, so that removing
    #: the table resets it to its defaults.
    resets: bool = False


def kind(setting):
    """How a setting is typed: ``"bool"``, ``"text"``, ``"int"``,
    ``"choice"``, ``"list"``, ``"cache"``, or ``"toml"`` (any value, as
    TOML)."""
    return getattr(setting.check, "kind", "toml")


def options(setting):
    """The values a setting can take, for a list to choose from; empty
    if any."""
    check = setting.check
    if kind(setting) == "bool":
        return ("true", "false")
    if kind(setting) == "choice":
        return tuple(str(o) for o in check.options)
    return ()


def _plain_names(value):
    """True if a list can be typed as ``a, b``."""
    return all(
        isinstance(v, str)
        and v
        and v == v.strip()
        and "," not in v
        and not v.startswith("[")
        for v in value
    )


def text_of(setting, value):
    """A value of the file as its field shows it; "" for not set."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    if kind(setting) == "list" and isinstance(value, list):
        if not value:
            return "[]"
        if _plain_names(value):
            return ", ".join(value)
    return toml_value(value)


def value_of(setting, text, old=None):
    """The value of what was typed in a field.

    Args:
        setting: Its :class:`~sesscred.schema.Setting`.
        text: What was typed; blank for not set.
        old: The value in the file, kept if the text says the same.

    Returns:
        The value, or None if not set. A wrong one is left for the
        configuration's check to refuse, with its own words.

    Raises:
        sesscred.define.Refused: A text meant as TOML is not valid TOML.
    """
    if old is not None and text_of(setting, old) == text:
        return old
    if not text.strip():
        return None
    k = kind(setting)
    stripped = text.strip()
    if getattr(setting.check, "legacy_booleans", False):
        if stripped in ("true", "false"):
            return stripped == "true"
    if k == "bool" or (k == "cache" and stripped in ("true", "false")):
        return {"true": True, "false": False}.get(stripped, stripped)
    if k in ("int", "cache") and re.fullmatch("-?[0-9]+", stripped):
        return int(stripped)
    if k == "list" and not stripped.startswith("["):
        return _names(stripped)
    if k in ("list", "toml"):
        try:
            return tomllib.loads(f"x = {stripped}")["x"]
        except tomllib.TOMLDecodeError as e:
            if k == "list" or stripped[:1] in "[{":
                raise Refused(f"not valid TOML: {e}") from None
            return stripped  # a plain text
    return stripped


def default_text(setting):
    """What applies when a setting is not set, as text."""
    value = setting.default
    if setting is TOP_SETTINGS["requester_dir"]:
        return "requesters.d beside the default file"
    if value is None:
        return "nothing"
    if isinstance(value, tuple):
        value = list(value)
    if (
        isinstance(value, int)
        and not isinstance(value, bool)
        and (kind(setting) == "cache")
    ):
        return format_duration(value)
    if isinstance(value, dict):  # as checked: drop what TOML cannot have
        value = {
            k: list(v) if isinstance(v, tuple) else v
            for k, v in value.items()
            if v is not None
        }
    try:
        return text_of(setting, value) or '""'
    except Refused:
        return "(see the manual)"


def default_words(setting):
    """The default in words for a hint beside a form control."""
    if setting is TOP_SETTINGS["requester_dir"]:
        return default_text(setting)
    value = setting.default
    if kind(setting) == "cache":
        if value is True:
            return "until logout"
        if value is False:
            return "never"
    if isinstance(value, (list, tuple)) and not value:
        return "none"
    if value is None:
        return "nothing"
    return default_text(setting)


def sections(cfg, data, added=()):
    """The sections of the page.

    Args:
        cfg: The configuration.
        data: The main file's data.
        added: (name, type) of stores being added.
    """
    out = [
        Section(SECTIONS[()][0], (), TOP_SETTINGS),
        Section(SECTIONS[("defaults",)][0], ("defaults",), POLICY),
        Section(SECTIONS[("prompt",)][0], ("prompt",), PROMPT),
        Section(SECTIONS[("session",)][0], ("session",), SESSION),
    ]
    stores = list(cfg.store_instances())
    seen = {name for name, _, _ in stores}
    from ..stores import START_KEY, START_SETTING, registry

    for name, type_name in added:
        if name not in seen:
            reg = registry().get(type_name)
            if reg is not None and reg.cls is not None:
                stores.append((name, type_name, reg.cls))
    old = data.get("source", {})
    new = data.get("store", {})
    for name, type_name, cls in stores:
        table = "store"
        if isinstance(old, dict) and name in old and name not in new:
            table = "source"  # the old name of [store.NAME]
        title = f"[{table}.{name}]"
        if type_name != name:
            title += f": a {type_name} store"
        resets = type_name == name and not cls.NEEDS_TABLE
        schema = {**cls.SETTINGS, START_KEY: START_SETTING}  # any type's
        out.append(Section(title, (table, name), schema, name, resets))
    return out


def store_types():
    """The names of the installed store types."""
    from ..stores import registry

    return sorted(n for n, r in registry().items() if r.cls is not None)


def _at(data, where):
    for part in where:
        if not isinstance(data, dict):
            return {}
        data = data.get(part, {})
    return data if isinstance(data, dict) else {}


@dataclass
class GeneralDraft:
    """The page's form: a text per setting, empty for not set."""

    #: The :class:`~sesscred.editor.model.Model`.
    model: object
    #: The main file's data.
    data: dict = field(default_factory=dict)
    #: (where, key) to text.
    fields: dict = field(default_factory=dict)
    #: (name, type) of stores being added.
    added: list = field(default_factory=list)
    #: Names of stores whose table is to be removed.
    removed: list = field(default_factory=list)

    @classmethod
    def of(cls, model):
        """The form of the configuration as read."""
        d = cls(model, MainFile(model.text).data)
        for s in d.sections():
            d._fill(s)
        return d

    def _fill(self, section):
        for key, setting in section.schema.items():
            self.fields.setdefault(
                (section.where, key),
                text_of(setting, self.old(section.where, key)),
            )

    def sections(self):
        """The :class:`Section` list."""
        return sections(self.model.cfg, self.data, self.added)

    def old(self, where, key):
        """The value in the file, or None; a policy setting of
        ``[defaults]`` is read under its old name too."""
        table = _at(self.data, where)
        if where == ("defaults",):
            return policy_value(table, key)
        return table.get(key)

    def has_table(self, section):
        """True if a store's table is in the file, or being added."""
        tables = _at(self.data, section.where[:1])
        return section.store in tables or section.store in dict(self.added)

    def add_store(self, name, type_name):
        """Add a store's table to the form.

        Raises:
            sesscred.define.Refused: The name is not valid, or taken.
        """
        from ..config import _name

        try:
            _name(name)
        except ValueError as e:
            raise Refused(f"store name: {e}") from None
        if name in {s.store for s in self.sections()} or name in (
            n for n, _ in self.added
        ):
            raise Refused(f"there is already a store {name}")
        if type_name not in store_types():
            raise Refused(f"no store type {type_name}")
        self.added.append((name, type_name))
        for s in self.sections():
            if s.store == name:
                self._fill(s)

    def remove_store(self, name):
        """Mark a store's table to be removed; one being added is just
        dropped."""
        added = [a for a in self.added if a[0] == name]
        if added:
            self.added.remove(added[0])
            for key in [k for k in self.fields if k[0][1:] == (name,)]:
                del self.fields[key]
        elif name not in self.removed:
            self.removed.append(name)

    def keep_store(self, name):
        """Undo :meth:`remove_store` of a store of the file."""
        if name in self.removed:
            self.removed.remove(name)

    def _ops(self):
        """The changes, as (what, where, key, value, setting): what is
        "set", "unset" or "remove" (a store's table, ``key`` its name)."""
        types = dict(self.added)
        for s in self.sections():
            if s.store and s.store in self.removed:
                if s.store in _at(self.data, s.where[:1]):
                    yield "remove", s.where[:1], s.store, None, s
                continue
            if s.store in types:
                yield "set", s.where, "type", types[s.store], None
            raw = _at(self.data, s.where)
            for key, setting in s.schema.items():
                text = self.fields.get((s.where, key), "")
                old = self.old(s.where, key)
                value = value_of(setting, text, old)
                alias = (
                    OLD_NAMES.get(key) if s.where == ("defaults",) else None
                )
                legacy = alias is not None and key not in raw and alias in raw
                if value is None:
                    if old is not None:
                        yield "unset", s.where, (
                            alias if legacy else key
                        ), None, setting
                elif old is None or not same(value, old):
                    if legacy:
                        yield "unset", s.where, alias, None, setting
                    yield "set", s.where, key, value, setting

    def apply(self, f):
        """Make the changes to a
        :class:`~sesscred.editor.mainfile.MainFile`."""
        for what, where, key, value, _ in self._ops():
            if what == "set":
                f.set(where, key, value)
            else:
                f.unset(where, key)

    def dangerous_changes(self):
        """The dangerous settings it changes, as ``[table] key``; a store
        removed counts if it sets one.

        Raises:
            sesscred.define.Refused: As :meth:`change`.
        """
        out = []
        for what, where, key, value, about in self._ops():
            if what == "remove":
                table = _at(self.data, where).get(key, {})
                names = [
                    k for k, s in about.schema.items()
                    if s.dangerous and k in table
                ]  # fmt: skip
                if names:
                    out.append(f"[{where[0]}.{key}] ({', '.join(names)})")
            elif about is not None and about.dangerous:
                place = ".".join(where)
                out.append(f"[{place}] {key}" if place else key)
        return list(dict.fromkeys(out))

    def change(self):
        """The :class:`~sesscred.editor.credentials.Change` that writes it.

        Raises:
            sesscred.define.Refused: It cannot be made.
        """
        return Change(self.model, self.apply)

    def unchanged(self):
        """True if it would write nothing."""
        try:
            return self.change().file.text == self.model.text
        except Refused:
            return False
