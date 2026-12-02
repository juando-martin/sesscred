# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The ``[[credential]]`` blocks in the editor, without a toolkit
(DESIGN §8.10).

A :class:`Change` is the main file with one change: a block added,
changed, removed or moved. It says what the change would mean before it
is written: the configuration must be valid, and what it loosens is
listed. Nothing here reads a password, asks a store or uses the cache.
"""

import tomllib
from dataclasses import dataclass, field
from typing import Optional

from ..config import POLICY, explain
from ..define import Refused
from ..policy import Decision
from ..values import Pattern, display, format_duration
from .mainfile import BLOCKS, MainFile, toml_value
from .model import ruling, who

#: Shown for a setting that is not set.
NOT_SET = ""
#: Choices of the settings that have a few values.
CHOICES = {
    "otherwise": ("ask", "allow", "deny"),
    "input": ("true", "false"),
    "allow_session": ("true", "false"),
}
#: Settings that are lists of names.
LISTS = ("stores", "trusted", "blocked", "save")
#: How much a decision gives, from least to most.
_RANK = {Decision.DENY: 0, Decision.ASK: 1, Decision.ALLOW: 2}
_OTHERWISE = {"deny": 0, "ask": 1, "allow": 2}


@dataclass(frozen=True)
class Block:
    """A credential block, as listed."""

    #: Its place, counting from 0.
    index: int
    #: Its domains and user, for display.
    title: str
    #: True if an earlier block takes every request it could have.
    hidden: bool = False


def value_text(value):
    """A value of the file as a form shows it."""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return "[]" if not value else ", ".join(value)
    return toml_value(value)


#: Old names of policy settings (before 0.6), by their new name. A file
#: may still use them; they are kept until the setting is changed.
OLD_NAMES = {"stores": "sources", "otherwise": "confirm"}


def policy_value(table, key):
    """A policy setting of a table, read under its old name if the table
    uses that; None if not set."""
    if key in table:
        return table[key]
    old = OLD_NAMES.get(key)
    if old is None or old not in table:
        return None
    value = table[old]
    if key == "otherwise" and isinstance(value, bool):
        return "allow" if value is False else "ask"
    return value


def dangerous_keys(table):
    """The dangerous policy settings a table sets (old names read)."""
    return [
        k for k, s in POLICY.items()
        if s.dangerous and policy_value(table, k) is not None
    ]  # fmt: skip


def user_text(user):
    """A user as the form shows it: ``""`` for an empty one, nothing
    for none (any user)."""
    if user is None:
        return ""
    return '""' if user == "" else user


def try_user(text):
    """The user typed in a form, as typed: None if nothing (any user),
    ``""`` for ``\"\"`` (an empty one)."""
    if text == "":
        return None
    return "" if text == '""' else text


def _names(text):
    """A list of names typed as ``a, b``; ``[]`` for none."""
    text = text.strip()
    if text in ("[]", "-"):
        return []
    return [n.strip() for n in text.split(",") if n.strip()]


def form_value(key, text, old=None):
    """The value of a setting typed in a form.

    Args:
        key: The setting, or a store's name for its lookup.
        text: What was typed; empty for not set. The user and lookups
            are taken as typed, spaces included; ``""`` is an empty user
            (:func:`user_text`).
        old: The value in the file, kept if the text says the same.

    Returns:
        The value, or None if not set.

    Raises:
        sesscred.define.Refused: A lookup starting with ``{`` is not a
            valid inline table.
    """
    if key == "user":
        if old is not None and user_text(old) == text:
            return old
        return try_user(text)
    if old is not None and value_text(old) == text:
        return old
    if not text.strip():
        return None
    if key not in POLICY and key != "domain":  # a lookup
        if text.lstrip()[:1] == "{":  # an inline table: { url = "..." }
            try:
                return tomllib.loads(f"x = {text}")["x"]
            except tomllib.TOMLDecodeError as e:
                raise Refused(f"{key}: not a valid {{ table }}: {e}") from None
        return text
    text = text.strip()
    if key in LISTS:
        return _names(text)
    if key == "domain":
        names = _names(text)
        return names[0] if len(names) == 1 else names
    if key in ("input", "allow_session") or (
        key == "cache" and text in ("true", "false")
    ):
        return {"true": True, "false": False}.get(text, text)
    if key == "cache" and text.isascii() and text.isdigit():
        return int(text)  # seconds
    return text


def _probes(cfg, seen):
    """(domain, user) pairs to compare two configurations with."""
    out = {("other.example", None)}
    for b in cfg.blocks:
        for p in b.domains:
            out.add((p.text.replace("*", "x"), b.user))
            out.add((p.text.replace("*", "x"), None))
    for s in seen:
        if s.domain:
            out.add((s.domain, s.user))
    return sorted(out, key=lambda x: (x[0], x[1] or ""))


def loosened(before, after, seen):
    """What a configuration gives that another did not, as lines.

    Args:
        before: The configuration now.
        after: The one with the change.
        seen: The recorded requests.
    """
    out = []
    probes = _probes(before, seen) + _probes(after, seen)
    for domain, user in dict.fromkeys(probes):
        a = before.resolve(domain, user).policy
        b = after.resolve(domain, user).policy
        what = []
        if _OTHERWISE[b.otherwise] > _OTHERWISE[a.otherwise]:
            what.append(f"otherwise {a.otherwise} → {b.otherwise}")
        for name in sorted(set(b.trusted) - set(a.trusted)):
            what.append(f"trusts {name}")
        for name in sorted(set(a.blocked) - set(b.blocked)):
            what.append(f"no longer blocks {name}")
        if b.input and not a.input:
            what.append("may ask you to type it")
        if b.allow_session and not a.allow_session:
            what.append('offers "this session"')
        saved = set(before.writers(a.save))
        for name in after.writers(b.save):
            if name not in saved:
                what.append(f"may save typed ones in {name}")
        if a.cache is False and b.cache is not False:
            what.append("is cached")
        elif _seconds(b.cache) > _seconds(a.cache):
            what.append(f"cached longer ({_cache(a)} → {_cache(b)})")
        if what:
            name = display(domain, 60) + (
                f" ({display(user, 40)})" if user else ""
            )
            out.append(f"{name}: {', '.join(what)}")
    for s in seen:
        if not s.domain:
            continue
        old, new = ruling(before, s), ruling(after, s)
        if _RANK[new.decision] > _RANK[old.decision]:
            out.append(
                f"{display(s.domain, 60)} {who(s)}: {old.decision.value} → "
                f"{new.decision.value}"
            )
    return list(dict.fromkeys(out))


def _seconds(cache):
    if cache is True:
        return float("inf")
    return 0 if cache is False else cache


def _cache(policy):
    c = policy.cache
    if isinstance(c, bool):
        return "until logout" if c else "never"
    return format_duration(c)


def hidden(cfg):
    """The indexes (from 0) of the blocks that certainly never match:
    an earlier one takes every request they could have."""
    out = set()
    for i, b in enumerate(cfg.blocks):
        for earlier in cfg.blocks[:i]:
            if earlier.user is not None and earlier.user != b.user:
                continue
            if all(_covers(earlier.domains, p) for p in b.domains):
                out.add(i)
                break
    return out


def _covers(patterns, pattern):
    """True if ``patterns`` match whatever ``pattern`` matches."""
    for p in patterns:
        if p.text == pattern.text or p.text == "*":
            return True
        if "*" not in pattern.text and p.match(pattern.text):
            return True
    return False


def blocks(cfg):
    """The blocks (:class:`Block`) of a valid configuration."""
    gone = hidden(cfg)
    out = []
    for i, b in enumerate(cfg.blocks):
        title = ", ".join(display(p.text, 60) for p in b.domains)
        if b.user is not None:
            title += f"  ({display(b.user, 40) or 'no user'})"
        out.append(Block(i, title, i in gone))
    return out


class Change:
    """The main file with one change, not yet written."""

    def __init__(self, model, what):
        """Args:
            model: The :class:`~sesscred.editor.model.Model`.
            what: Function making the change to a
                :class:`~sesscred.editor.mainfile.MainFile`.

        Raises:
            sesscred.define.Refused: It cannot be made.
        """
        self.model = model
        self.file = MainFile(model.text)
        what(self.file)

    def config(self):
        """The configuration after it.

        Raises:
            sesscred.define.Refused: It would be invalid, and why.
        """
        return self.file.config(self.model.path)

    def loosened(self):
        """What it gives that was not given, as lines.

        Raises:
            sesscred.define.Refused: As :meth:`config`.
        """
        return loosened(self.model.cfg, self.config(), self.model.seen)

    def rulings(self):
        """The permission of each recorded request, before and after,
        as in :meth:`sesscred.editor.model.Draft.rulings`."""
        after = self.config()
        return [
            (s, ruling(self.model.cfg, s), ruling(after, s), ())
            for s in self.model.seen
            if s.domain
        ]

    def diff(self):
        """The change, whole, as lines of a diff."""
        return self.file.diff(self.model.path)

    def save(self):
        """Write it, if the file is still what was read.

        Raises:
            sesscred.define.Changed: It is not.
            sesscred.define.Refused: It cannot be written.
        """
        self.file.save(self.model.path)


@dataclass
class BlockDraft:
    """A block being written or changed. Its fields are what the form
    shows: texts, empty for not set."""

    #: The :class:`~sesscred.editor.model.Model`.
    model: object
    #: Its place, None for a new one (added last).
    index: Optional[int] = None
    #: The table as in the file; empty for a new one.
    base: dict = field(default_factory=dict)
    #: The domains, as ``a, *.b``.
    domain: str = ""
    #: The user.
    user: str = ""
    #: Policy setting to its text.
    policy: dict = field(default_factory=dict)
    #: Store name to the text of its lookup.
    lookups: dict = field(default_factory=dict)

    @classmethod
    def of(cls, model, index=None):
        """The draft of a block of the file, or a new one."""
        base = {}
        if index is not None:
            base = MainFile(model.text).data[BLOCKS][index]
        d = cls(model, index, base)
        d.domain = value_text(base.get("domain", ""))
        d.user = user_text(base.get("user"))
        d.policy = {}
        for k in POLICY:
            v = policy_value(base, k)
            d.policy[k] = value_text("" if v is None else v)
        d.lookups = {n: value_text(base.get(n, "")) for n in d.stores()}
        return d

    def stores(self):
        """The names of the stores a lookup can be given for."""
        names = [n for n, _, _ in self.model.cfg.store_instances()]
        names += [
            k
            for k in self.base
            if k not in POLICY
            and k not in ("domain", "user")
            and k not in OLD_NAMES.values()
        ]
        return list(dict.fromkeys(names))

    def default(self, key):
        """What a policy setting is when not set: ``[defaults]``'s, else
        the built-in one, as text."""
        cfg = self.model.cfg
        if key in cfg.defaults:
            value = cfg.defaults[key]
            where = "[defaults]"
        else:
            value, where = POLICY[key].default, "built-in"
        if isinstance(value, tuple):
            value = list(value)
        if isinstance(value, int) and not isinstance(value, bool):
            value = format_duration(value)
        return f"{value_text(value)} ({where})"

    def table(self):
        """The block's table, keys in the file's order, then new ones."""
        out = {}
        fields = {"domain": self.domain, "user": self.user}
        fields.update(self.policy)
        fields.update(self.lookups)
        for key in self.base:
            if key not in fields and key not in OLD_NAMES.values():
                out[key] = self.base[key]  # not shown: kept
        for key, text in fields.items():
            old = self.base.get(key)
            if key in POLICY:
                old = policy_value(self.base, key)
            value = form_value(key, text, old)
            if value is None:
                continue
            alias = OLD_NAMES.get(key)
            if key not in self.base and alias in self.base and value is old:
                out[alias] = self.base[alias]  # unchanged: its old name
            else:
                out[key] = value
        order = [k for k in self.base if k in out]
        order += [k for k in out if k not in self.base]
        return {k: out[k] for k in order}

    def dangerous_changes(self):
        """The dangerous settings it changes, by name.

        Raises:
            sesscred.define.Refused: As :meth:`table`.
        """
        table = self.table()
        return [
            k for k, s in POLICY.items()
            if s.dangerous and not _same_value(
                policy_value(self.base, k), policy_value(table, k)
            )
        ]  # fmt: skip

    def unchanged(self):
        """True if it would write the block as it is (a new one is
        never unchanged)."""
        if self.index is None:
            return False
        try:
            return self.table() == self.base
        except Refused:
            return False

    def change(self):
        """The :class:`Change` that writes it.

        Raises:
            sesscred.define.Refused: It cannot be made.
        """
        table = self.table()
        if not str(table.get("domain", "")).strip():
            raise Refused("give at least one domain")
        if self.index is None:
            return Change(self.model, lambda f: f.add_block(table))

        def apply(f):
            place = (BLOCKS, self.index)
            for key in self.base:
                if key not in table:
                    f.unset(place, key)
            for key, value in table.items():
                f.set(place, key, value)

        return Change(self.model, apply)


def _same_value(a, b):
    from .mainfile import same

    return (a is None and b is None) or (
        a is not None and b is not None and same(a, b)
    )


def removal(model, index):
    """The :class:`Change` removing a block."""
    return Change(model, lambda f: f.remove_block(index))


def move(model, index, to):
    """The :class:`Change` moving a block."""
    return Change(model, lambda f: f.move_block(index, to))


def explained(cfg, domain, user=None):
    """How a request would be handled, as lines (``config explain``).

    Raises:
        sesscred.define.Refused: The domain or user is not valid.
    """
    from ..errors import UsageError
    from ..values import check_domain, check_user

    try:
        return explain(cfg, check_domain(domain), check_user(user))
    except (UsageError, ValueError) as e:
        raise Refused(str(e)) from None
