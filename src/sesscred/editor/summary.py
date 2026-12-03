# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""What a change to a configuration file changes, in words (DESIGN §8.12).

The save dialog shows this first; the exact change to the file is one
click away. Both files must be valid TOML: the editor checks a change
before showing it.
"""

import difflib
import json
import tomllib

from ..values import display
from .credentials import value_text
from .labels import setting

#: Longest value shown whole; the exact file change shows any value.
LONGEST = 200

#: What the tables are called, by their name in the file.
TABLES = {
    "defaults": "Defaults",
    "prompt": "Dialogs",
    "session": "Cache",
    "look": "Look",
}
#: The tables holding named ones, and what each one is called.
NAMED = {"requester": "Requester", "store": "Store"}
#: The array of credential blocks.
BLOCKS = "credential"


def _value(value):
    """A value as the summary shows it."""
    if value is None:
        return "not set"
    if isinstance(value, list) and not value:
        return "none"
    if isinstance(value, dict) and value:
        return display(
            ", ".join(f"{k} {value_text(v)}" for k, v in value.items()),
            LONGEST,
        )
    return display(value_text(value), LONGEST)


def _settings(where, before, after):
    """Lines for the settings of one table that changed."""
    out = []
    for key in dict.fromkeys([*before, *after]):
        old, new = before.get(key), after.get(key)
        if old == new:
            continue
        name = display(setting(key, where), 60)
        out.append(f"{where}: {name} {_value(old)} → {_value(new)}")
    return out


def _block_name(number, block):
    """How a block is called: its number, domains and user."""
    domains = block.get("domain", [])
    if isinstance(domains, str):
        domains = [domains]
    text = ", ".join(display(str(d), 60) for d in domains)
    if len(text) > 80:
        text = text[:79] + "…"
    user = block.get("user")
    if isinstance(user, str):
        text += f", user {display(user, 40) or '(none)'}"
    return f"Block #{number} ({text})"


def _key(block):
    """A block, comparable."""
    return json.dumps(block, sort_keys=True, default=str)


def _blocks(before, after):
    """Lines for the credential blocks that were added, removed, moved
    or changed."""
    out, gone, new = [], [], []
    old_keys, new_keys = [_key(b) for b in before], [_key(b) for b in after]
    matcher = difflib.SequenceMatcher(None, old_keys, new_keys, False)
    for op, i1, i2, j1, j2 in matcher.get_opcodes():
        if op == "equal":
            continue
        pairs = min(i2 - i1, j2 - j1) if op == "replace" else 0
        for k in range(pairs):
            old, block = before[i1 + k], after[j1 + k]
            where = _block_name(j1 + k + 1, block)
            if i1 + k != j1 + k:
                where += f", was #{i1 + k + 1}"
            out += _settings(where, old, block)
        gone += range(i1 + pairs, i2)
        new += range(j1 + pairs, j2)
    for j in list(new):
        for i in gone:
            if old_keys[i] == new_keys[j]:
                out.append(f"{_block_name(j + 1, after[j])}: moved from "
                           f"#{i + 1}")  # fmt: skip
                gone.remove(i)
                new.remove(j)
                break
    for j in list(new):  # the same domains, other settings: changed
        for i in gone:
            if before[i].get("domain") == after[j].get("domain"):
                where = _block_name(j + 1, after[j])
                if i != j:
                    where += f", was #{i + 1}"
                out += _settings(where, before[i], after[j])
                gone.remove(i)
                new.remove(j)
                break
    out += [f"{_block_name(i + 1, before[i])}: removed" for i in gone]
    out += [
        f"{_block_name(j + 1, after[j])}: added"
        f"{_contents(after[j], _block_name(j + 1, after[j]))}"
        for j in new
    ]
    return out


def _contents(table, where=""):
    """The settings of an added table, after a colon; "" if none."""
    parts = [
        f"{display(setting(k, where), 60)} {_value(v)}"
        for k, v in table.items()
        if k != "domain"
    ]  # fmt: skip
    return f": {'; '.join(parts)}" if parts else ""


def changes(old, new):
    """What changes from one text of a configuration file to another, as
    lines: one per setting, block or table added, removed or changed.

    Args:
        old: The text now ("" for no file).
        new: The text after the change.
    """
    a, b = tomllib.loads(old or ""), tomllib.loads(new)
    out = _settings("General", _top(a), _top(b))
    for name in dict.fromkeys([*a, *b]):
        old_value, new_value = a.get(name), b.get(name)
        if name == BLOCKS:
            out += _blocks(old_value or [], new_value or [])
        elif name in NAMED:
            out += _named(NAMED[name], old_value or {}, new_value or {})
        elif name in TABLES:  # always there, at its defaults if absent
            out += _settings(TABLES[name], old_value or {}, new_value or {})
        elif isinstance(old_value, dict) or isinstance(new_value, dict):
            out += _table(f"[{display(name, 60)}]", old_value, new_value)
    return out


def _top(data):
    """The settings at the top of a file, before any table."""
    return {
        k: v for k, v in data.items()
        if k != BLOCKS and not isinstance(v, dict)
    }  # fmt: skip


def _table(where, before, after):
    """Lines for a table that was added, removed or changed."""
    if before is None:
        return [f"{where}: added{_contents(after, where)}"]
    if after is None:
        return [f"{where}: removed"]
    return _settings(where, before, after)


def _named(kind, before, after):
    """Lines for the named tables of a kind (requesters, stores)."""
    out = []
    for name in dict.fromkeys([*before, *after]):
        where = f'{kind} "{display(name, 60)}"'
        old, new = before.get(name), after.get(name)
        if old != new:
            out += _table(where, old, new)
    return out
