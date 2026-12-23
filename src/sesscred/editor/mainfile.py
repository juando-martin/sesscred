# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Changes to the main configuration file that keep its comments
(DESIGN §8.9).

A key that is there is changed with ``tomlkit``, given just its line. All
else is done on the text, by tables: with the whole file, ``tomlkit``
takes the comments above a table for the end of the one before, and moves
credential blocks that other tables separate. Whatever the way, a change
is refused unless the result parses to the old data with exactly that
change, and the comments that should stay are there, in order.
"""

import copy
import datetime
import difflib
import math
import re
import tomllib
from dataclasses import dataclass

from ..config import parse
from .files import Refused, inline as _inline, write
from ..errors import ConfigError, SesscredError
from ..values import display

#: The table array of the credential blocks.
BLOCKS = "credential"
#: What may happen to the comments in a change.
ALL, FEWER, MOVED = "all", "fewer", "moved"
#: Kinds of lines.
BLANK, COMMENT, HEADER, OTHER = "blank", "comment", "header", "other"

_BARE = re.compile(r"[A-Za-z0-9_-]+")
#: A string of one line.
_STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"|' r"'[^'\n]*'")
#: The end of a string of several lines, by its quotes.
_END = {
    '"""': re.compile(r'(?:[^"\\]|\\.|"(?!""))*"""(?:"{0,2})', re.S),
    "'''": re.compile(r"(?:[^']|'(?!''))*'''(?:'{0,2})", re.S),
}


# TOML ---------------------------------------------------------------------


def toml_key(key):
    """Write a key as TOML.

    Raises:
        sesscred.editor.files.Refused: It is not a string.
    """
    if not isinstance(key, str):
        raise Refused(f"a key cannot be a {type(key).__name__}")
    return key if _BARE.fullmatch(key) else toml_value(key)


def toml_value(value):
    """Write a value as TOML, tables inline.

    Raises:
        sesscred.editor.files.Refused: TOML has no such value.
    """
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if math.isnan(value):
            return "nan"
        if math.isinf(value):
            return "inf" if value > 0 else "-inf"
        return repr(value)
    if isinstance(value, datetime.time) and value.tzinfo is not None:
        raise Refused("a time of day with a time zone cannot be written")
    if isinstance(value, (datetime.date, datetime.time)):
        return value.isoformat()
    if isinstance(value, dict):
        inner = ", ".join(
            f"{toml_key(k)} = {toml_value(v)}" for k, v in value.items()
        )
        return "{ " + inner + " }" if inner else "{}"
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(map(toml_value, value)) + "]"
    if not isinstance(value, str):
        raise Refused(f"a {type(value).__name__} cannot be written in TOML")
    out = ""
    for ch in str(value):
        if ch in '"\\':
            out += "\\" + ch
        elif ch < " " or ch == "\x7f":
            out += f"\\u{ord(ch):04x}"
        else:
            out += ch
    return f'"{out}"'


def toml_table(where, table):
    """Write a table as TOML, for example to be pasted by hand.

    Args:
        where: Its path, as for :class:`MainFile`.
        table: Its keys and values.
    """
    names = [p for p in where if isinstance(p, str)]
    header = ".".join(map(toml_key, names))
    if len(where) == 2 and isinstance(where[1], int):
        header = f"[[{header}]]\n"
    else:
        header = f"[{header}]\n" if names else ""
    return header + "".join(
        f"{toml_key(k)} = {toml_value(v)}\n" for k, v in table.items()
    )


def order_kept(a, b):
    """True if the tables that two tables share are in the same order,
    in them and in the tables inside them: the order of ``[store.NAME]``
    tables, for one, counts. Other values, and lists, may move."""
    if not (isinstance(a, dict) and isinstance(b, dict)):
        return True
    shared = [
        k for k in a if isinstance(a[k], dict) and isinstance(b.get(k), dict)
    ]
    return shared == [k for k in b if k in shared] and all(
        order_kept(a[k], b[k]) for k in shared
    )


def same(a, b):
    """True if two values are the same TOML (``1`` is not ``true``)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(same(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(map(same, a, b))
    if isinstance(a, float) and math.isnan(a):
        return math.isnan(b)
    return a == b


# The text -----------------------------------------------------------------


def scan(text):
    """Split TOML text, which must be valid, into lines.

    Returns:
        tuple: (list of (line, kind), list of the comments).
    """
    out, comments, i = [], [], 0
    while i < len(text):
        start, depth = i, 0
        while i < len(text):  # a line, or all those of a value
            ch = text[i]
            if ch == "\n":
                i += 1
                if depth == 0:
                    break
                continue
            if ch == "#":
                end = text.find("\n", i)
                end = len(text) if end < 0 else end
                comments.append(text[i:end].strip())
                i = end
                continue
            quotes = text[i : i + 3]
            if quotes in _END:
                m = _END[quotes].match(text, i + 3)
            elif ch in "\"'":
                m = _STRING.match(text, i)
            else:
                depth += (ch in "[{") - (ch in "]}")
                i += 1
                continue
            if m is None:
                raise Refused("the file cannot be understood")
            i = m.end()
        line = text[start:i]
        first = line.lstrip(" \t\r\n")[:1]
        kind = {"": BLANK, "#": COMMENT, "[": HEADER}.get(first, OTHER)
        out.append((line, kind))
    return out, comments


@dataclass
class Section:
    """A part of the file: a table, or what is before the first one."""

    #: Its path; empty for what is before the first table.
    path: tuple = ()
    #: True for one of an array (``[[...]]``).
    array: bool = False
    #: The comments directly above its header.
    lead: str = ""
    #: The header, to the last key and any comment directly below.
    body: str = ""
    #: The blank lines, and comments between them, up to the next one.
    #: They stay where they are when the section is moved or removed.
    gap: str = ""


def _header(line):
    """The (path, array) of a header."""
    data, path = tomllib.loads(line), []
    while data:
        ((key, data),) = data.items()
        path.append(key)
        if isinstance(data, list):
            return tuple(path), True
    return tuple(path), False


def sections(text):
    """Split TOML text into :class:`Section`; their parts, in order, are
    the text."""
    out, lines = [Section()], []

    def close(section, lines):
        """Give a section its lines."""
        last = max(
            (n for n, (_, kind) in enumerate(lines) if kind is OTHER),
            default=-1,
        )
        # Comments directly below belong to it, if there is anything.
        if section.path or last >= 0:
            while last + 1 < len(lines) and lines[last + 1][1] is COMMENT:
                last += 1
        section.body += "".join(line for line, _ in lines[: last + 1])
        section.gap = "".join(line for line, _ in lines[last + 1 :])

    for line, kind in scan(text)[0]:
        if kind is not HEADER:
            lines.append((line, kind))
            continue
        lead = []
        while lines and lines[-1][1] is COMMENT:
            lead.insert(0, lines.pop()[0])
        close(out[-1], lines)
        lines = []
        out.append(Section(*_header(line), "".join(lead), line))
    close(out[-1], lines)
    return out


def _join(parts):
    return "".join(s.lead + s.body + s.gap for s in parts)


def _groups(parts, name=BLOCKS):
    """The credential blocks, as (first, end) in ``parts``: with their
    sub-tables, if these follow."""
    out = []
    for i, s in enumerate(parts):
        if s.path == (name,) and s.array:
            out.append((i, i + 1))
        elif s.path[:1] == (name,) and out and out[-1][1] == i:
            out[-1] = (out[-1][0], i + 1)
    return out


def _blank_end(text):
    return not text or re.search(r"(?:^|\n)[ \t\r]*\n$", text) is not None


def _without(parts, first, end):
    """The text without some sections; the last one's gap stays."""
    before, after = _join(parts[:first]), _join(parts[end:])
    gap = parts[end - 1].gap
    if _blank_end(before):  # not twice
        gap = re.sub(r"\A(?:[ \t\r]*\n)+", "", gap)
    out = before + gap + after
    return (
        out
        if after or gap.strip()
        else out.rstrip() + "\n" * bool(out.strip())
    )


# The changes --------------------------------------------------------------


class MainFile:
    """The main configuration file being changed.

    Nothing is written before :meth:`save`. A change that is refused
    leaves things as they were.

    The place of a key is a tuple: ``()`` for the top, ``("defaults",)``,
    ``("store", "NAME")``, ``("requester", "NAME")``, and for the
    credential blocks, counting from 0, ``("credential", 0)``.
    """

    #: The table array whose tables are blocks that can be added,
    #: removed and moved.
    BLOCKS = BLOCKS

    def __init__(self, text):
        """Args:
            text: What was read from the file, ``""`` if there is none.

        Raises:
            sesscred.editor.files.Refused: It is not valid TOML.
        """
        #: What was read.
        self.old = text
        #: The text, and its data, with the changes.
        self.text = text
        try:
            self.data = tomllib.loads(text)
        except (tomllib.TOMLDecodeError, RecursionError) as e:
            raise Refused(f"invalid TOML: {e}") from None

    # Each change is made to a copy of the data too, and they must agree.

    def _accept(self, make, data, comments=ALL):
        """Take a changed text, if it is as it must be.

        Args:
            make: Function returning it.
            data: The data that it must have.
            comments: :data:`ALL`, they must be the same; :data:`FEWER`,
                some may be gone; :data:`MOVED`, the order may change.
        """
        try:
            text = make()
            # What was added has plain newlines.
            if "\r\n" in self.text and not re.search(r"(?<!\r)\n", self.text):
                text = re.sub(r"(?<!\r)\n", "\r\n", text)
            text.encode("utf-8")
            result = tomllib.loads(text)
            before, after = scan(self.text)[1], scan(text)[1]
        except Refused:
            raise
        except Exception as e:  # tomlkit has its own, and bugs
            raise Refused(
                f"the file cannot be changed: {type(e).__name__}"
            ) from None
        if not same(result, data):
            raise Refused("the changed file would not be what was intended")
        if not order_kept(self.data, result):
            raise Refused(
                "the changed file would have tables in another order"
            )
        if comments is FEWER:
            rest = iter(before)
            kept = all(c in rest for c in after)
        elif comments is MOVED:
            kept = sorted(after) == sorted(before)
        else:
            kept = after == before
        if not kept:
            raise Refused("comments of the file would be lost or misplaced")
        self.text, self.data = text, data

    @staticmethod
    def _at(data, where):
        """The table at a place, or None."""
        for p in where:
            if isinstance(p, int) and p < 0:
                return None
            try:
                data = data[p]
            except (KeyError, IndexError, TypeError):
                return None
        return data if isinstance(data, dict) else None

    def _section(self, parts, where):
        """The index of the section of a place; None if it has none."""
        path = tuple(p for p in where if isinstance(p, str))
        first, end = 0, len(parts)
        if where[:1] == (self.BLOCKS,):
            if len(where) < 2 or not isinstance(where[1], int):
                return None
            groups = _groups(parts, self.BLOCKS)
            blocks = self.data.get(self.BLOCKS, ())
            if len(groups) != len(blocks) or not 0 <= where[1] < len(groups):
                return None
            first, end = groups[where[1]]
        found = [i for i in range(first, end) if parts[i].path == path]
        return found[0] if len(found) == 1 else None

    def set(self, where, key, value):
        """Set a key, making its table if there is none.

        Raises:
            sesscred.editor.files.Refused: It cannot be done.
        """
        _check_place(where)
        value = _plain(value)
        table = self._at(self.data, where)
        if table is not None and key in table:
            if same(table[key], value):
                return
            data = copy.deepcopy(self.data)
            self._at(data, where)[key] = value
            old = table[key]
            if self._table_header(where, key, old):

                def again():
                    f, inner = MainFile(self.text), (*where, key)
                    if not isinstance(value, dict):
                        f.unset(where, key)  # it is a table no more
                        f.set(where, key, value)
                        return f.text
                    for k in old:
                        if k not in value:
                            f.unset(inner, k)
                    for k, v in value.items():
                        f.set(inner, k, v)
                    return f.text

                self._accept(again, data, FEWER)
                return

            def make():
                tomlkit = _tomlkit()

                def put(node):
                    node[key] = _inline(tomlkit, value)

                return self._in_line(where, key, put)

            # Those inside a list are gone with it.
            inside = isinstance(old, (list, dict))
            self._accept(make, data, FEWER if inside else ALL)
            return
        data = copy.deepcopy(self.data)
        node = data
        for p in where:
            if isinstance(p, int):
                if not (isinstance(node, list) and 0 <= p < len(node)):
                    raise Refused("there is no such block")
                node = node[p]
            elif isinstance(node, dict):
                node = node.setdefault(p, {})
            else:
                raise Refused("there is no such table")
            if not isinstance(node, (dict, list)):
                raise Refused(f"{p} is not a table")
        if not isinstance(node, dict):
            raise Refused(f"{where[-1]} is not a table")
        node[key] = value
        line = f"{toml_key(key)} = {toml_value(value)}\n"
        self._accept(lambda: self._added(where, table, key, value, line), data)

    def _added(self, where, table, key, value, line):
        """The text with a new key."""
        text = _ended(self.text)
        parts = sections(text)
        i = self._section(parts, where)
        if i is not None:
            s = parts[i]
            # A comment directly above the first table is that table's,
            # even at the top of the file: the key goes above it.
            if not s.path and not s.body:  # the first key of the file
                s.gap += line + ("\n" if parts[1:] else "")
            else:
                s.body += line
            return _join(parts)
        table_text = toml_table(where, {key: value})
        last = self._last_of(parts, where)
        if last is not None:  # after the tables it belongs to
            s = parts[last]
            s.body += "\n" + table_text
            if last + 1 < len(parts) and not s.gap.startswith(("\n", "\r")):
                s.gap = "\n" + s.gap
            new = _join(parts)
        elif where[:1] == (self.BLOCKS,):
            raise Refused("there is no such block")
        else:
            sep = "" if _blank_end(text) else "\n"
            new = text + sep + table_text
        if table is None:
            return new
        tomlkit = _tomlkit()

        def put(node):
            node[key] = _inline(tomlkit, value)

        try:  # an inline table, or a.b = ... keys
            return self._in_line(where, None, put)
        except Refused:
            return new  # only its sub-tables have a header

    def _last_of(self, parts, where):
        """The index of the last section that a new table at ``where``
        must follow: the last of its nearest parent that has a header,
        or of the credential block it is in; None if there is none."""
        if where[:1] == (self.BLOCKS,):
            if self._section(parts, where[:2]) is None:
                return None
            return _groups(parts, self.BLOCKS)[where[1]][1] - 1
        for k in range(len(where) - 1, 0, -1):
            i = self._section(parts, where[:k])
            if i is not None:
                path = parts[i].path
                while (
                    i + 1 < len(parts)
                    and parts[i + 1].path[: len(path)] == path
                ):
                    i += 1
                return i
        return None

    def _in_line(self, where, key, change):
        """The text with a change in the line of a key.

        Args:
            where: The place.
            key: The key; None for the only line of the place itself.
            change: Function changing the table in what tomlkit made of
                the line; None to take the line out.
        """
        parts = sections(_ended(self.text))
        full = where if key is None else (*where, key)
        for k in range(len(where), -1, -1):
            i = self._section(parts, where[:k])
            if i is not None:
                break
        else:
            raise Refused("the place of the key cannot be found")
        rest = full[k:]
        lines = [line for line, _ in scan(parts[i].body)[0]]
        found = [
            n
            for n, line in enumerate(lines)
            if not line.lstrip().startswith(("[", "#"))
            and _has(tomllib.loads(line), rest)
        ]
        if len(found) != 1:
            raise Refused("the place of the key cannot be found")
        n = found[0]
        if change is None and len(rest) == 1:
            del lines[n]
        else:
            tomlkit = _tomlkit()
            doc = tomlkit.parse(lines[n])
            node = doc
            for p in where[k:]:
                node = node[p]
            if change is None:
                del node[key]
            else:
                change(node)
            lines[n] = _ended(tomlkit.dumps(doc))
        parts[i].body = "".join(lines)
        return _join(parts)

    def unset(self, where, key):
        """Take a key out, if it is there.

        Raises:
            sesscred.editor.files.Refused: It cannot be done.
        """
        _check_place(where)
        table = self._at(self.data, where)
        if table is None or key not in table:
            return
        data = copy.deepcopy(self.data)
        del self._at(data, where)[key]
        if self._table_header(where, key, table[key]):

            def make():
                return self._taken_out((*where, key))

            try:
                self._accept(make, data, FEWER)
            except Refused:
                # Its parent had nothing else, and no header: it is gone.
                if not self._prune(data, where):
                    raise
                self._accept(make, data, FEWER)
            return

        def make():
            return self._in_line(where, key, None)

        try:
            self._accept(make, data, FEWER)
        except Refused:
            # The only a.b = ... key: the table is gone with it.
            if not self._prune(data, where):
                raise
            self._accept(make, data, FEWER)

    def _prune(self, data, where):
        """Take out of ``data`` the tables at ``where`` and above it that
        are left empty and have no header; True if any."""
        parts, done = sections(_ended(self.text)), False
        while where and isinstance(where[-1], str):
            table = self._at(data, where)
            if table != {} or self._section(parts, where) is not None:
                break
            parent = self._at(data, where[:-1])
            if parent is None:
                break
            del parent[where[-1]]
            where, done = where[:-1], True
        return done

    def _table_header(self, where, key, value):
        """True if a key is a table that has a header."""
        if not isinstance(value, dict):
            return False
        parts = sections(_ended(self.text))
        return self._section(parts, (*where, key)) is not None

    def _taken_out(self, where):
        """The text without a table that has a header."""
        parts = sections(_ended(self.text))
        first = self._section(parts, where)
        path, end = parts[first].path, first + 1
        while end < len(parts) and parts[end].path[: len(path)] == path:
            end += 1
        return _without(parts, first, end)

    def _blocks(self):
        """The (sections, credential blocks).

        Raises:
            sesscred.editor.files.Refused: They are not all ``[[credential]]``.
        """
        parts = sections(_ended(self.text))
        groups = _groups(parts, self.BLOCKS)
        blocks = self.data.get(self.BLOCKS, [])
        if not isinstance(blocks, list) or len(groups) != len(blocks):
            raise Refused("the file has credentials that are not blocks")
        return parts, groups

    def add_block(self, table, index=None):
        """Add a credential block.

        Args:
            table: Its keys and values.
            index: Its place, counting from 0; by default, the last.

        Raises:
            sesscred.editor.files.Refused: It cannot be done.
        """
        table = _plain(table)
        parts, groups = self._blocks()
        index = len(groups) if index is None else index
        if not 0 <= index <= len(groups):
            raise Refused("there is no such place")
        data = copy.deepcopy(self.data)
        data.setdefault(self.BLOCKS, []).insert(index, table)
        block = toml_table((self.BLOCKS, index), table)
        if index < len(groups):
            s = parts[groups[index][0]]
            s.lead = block + "\n" + s.lead
        elif groups:
            parts[groups[-1][1] - 1].body += "\n" + block
        else:
            s = parts[-1]
            s.gap += ("" if _blank_end(_join(parts)) else "\n") + block
        self._accept(lambda: _join(parts), data)

    def remove_block(self, index):
        """Remove a credential block, with the comments directly above.

        Raises:
            sesscred.editor.files.Refused: It cannot be done.
        """
        parts, groups = self._blocks()
        if not 0 <= index < len(groups):
            raise Refused("there is no such block")
        data = copy.deepcopy(self.data)
        del data[self.BLOCKS][index]
        if not data[self.BLOCKS]:
            del data[self.BLOCKS]
        self._accept(lambda: _without(parts, *groups[index]), data, FEWER)

    def move_block(self, index, to):
        """Move a credential block, with the comments directly above.

        Args:
            index: Its place, counting from 0.
            to: Its new place.

        Raises:
            sesscred.editor.files.Refused: It cannot be done.
        """
        parts, groups = self._blocks()
        order = list(range(len(groups)))
        if index not in order or to not in order:
            raise Refused("there is no such block")
        order.insert(to, order.pop(index))
        data = copy.deepcopy(self.data)
        data[self.BLOCKS] = [data[self.BLOCKS][i] for i in order]
        texts = []
        for first, end in groups:
            whole = _join(parts[first:end])
            texts.append(whole[: len(whole) - len(parts[end - 1].gap)])
        text, done = "", 0
        for (first, end), i in zip(groups, order):
            text += _join(parts[done:first]) + texts[i] + parts[end - 1].gap
            done = end
        text += _join(parts[done:])
        self._accept(lambda: text, data, MOVED)

    # The whole ------------------------------------------------------------

    def config(self, path):
        """The configuration with the changes.

        Args:
            path: The file, whose requester files count too.

        Raises:
            sesscred.editor.files.Refused: It would be invalid, and why.
        """
        try:
            return parse(self.text, path, rule_files=True)
        except ConfigError as e:
            raise Refused("; ".join(e.problems)) from None

    def diff(self, path):
        """The changes, whole, as lines of a diff, for display."""
        name = display(str(path), 300)
        return [
            display(line, 1 << 30)
            for line in difflib.unified_diff(
                self.old.splitlines(), self.text.splitlines(),
                name if self.old else "(no file)", name,
                lineterm="",
            )
        ]  # fmt: skip

    def save(self, path):
        """Write the file, if it is still what was read.

        Raises:
            sesscred.editor.files.Changed: It is not.
            sesscred.editor.files.Refused: It would be invalid, or it cannot be
                written.
        """
        self.config(path)
        if self.text == self.old:
            return
        try:
            write(path, self.old, self.text)
        except Refused:
            raise
        except (SesscredError, OSError, UnicodeDecodeError) as e:
            raise Refused(f"cannot write {path}: {e}") from None
        self.old = self.text


def _check_place(where):
    """Refuse a place with a negative index.

    Raises:
        sesscred.editor.files.Refused: It has one.
    """
    if any(isinstance(p, int) and p < 0 for p in where):
        raise Refused("there is no such block")


def _ended(text):
    """The text, with a newline at the end of the last line."""
    if not text or text.endswith("\n"):
        return text
    return text + ("\r\n" if "\r\n" in text else "\n")


def _has(data, path):
    """True if there is something at a path."""
    for p in path:
        try:
            data = data[p]
        except (KeyError, IndexError, TypeError):
            return False
    return True


def _plain(value):
    """A value as TOML has it."""
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    return value


def _tomlkit():
    """The tomlkit module.

    Raises:
        sesscred.editor.files.Refused: It is missing.
    """
    try:
        import tomlkit
    except ImportError:
        raise Refused(
            "changing the file needs tomlkit; install sesscred[edit]"
        ) from None
    return tomlkit


class RulesFile(MainFile):
    """``rules.toml`` being changed, keeping its comments, as
    :class:`MainFile` does the configuration file: its blocks are the
    ``[[rule]]`` tables, and places are ``("program", "NAME")``,
    ``("approved",)``, ``()`` for ``otherwise``, and ``("rule", 0)``.
    """

    BLOCKS = "rule"

    def config(self, path):
        """The rules with the changes, with the package files beside
        ``path``.

        Returns:
            sesscred.rulefiles.RuleSet: The rules.

        Raises:
            sesscred.editor.files.Refused: They would be invalid, and why.
        """
        from pathlib import Path

        from .. import rulefiles

        problems = []
        rules = rulefiles.load(
            Path(path).parent, problems, main_data=self.text.encode("utf-8")
        )
        if problems:
            raise Refused("; ".join(problems))
        return rules

    def save(self, path):
        """Write the file under the rules lock, if it is still what was
        read (:func:`sesscred.rulefiles.change`).

        Raises:
            sesscred.editor.files.Changed: It is not.
            sesscred.editor.files.Refused: It would be invalid, or it
                cannot be written.
        """
        from pathlib import Path

        from .. import rulefiles
        from .files import Changed

        self.config(path)
        if self.text == self.old:
            return
        path = Path(path)
        try:
            raw = rulefiles.read_main(path)
        except ValueError as e:
            raise Refused(str(e)) from None
        now = "" if raw is None else raw.decode("utf-8", "replace")
        if now != self.old:
            raise Changed(f"{path} changed meanwhile; nothing written")
        expected = None if raw is None else rulefiles.digest(raw)
        data = tomllib.loads(self.text)
        try:
            rulefiles.change(
                path.parent,
                lambda _: copy.deepcopy(data),
                expected,
                edit_text=lambda _: self.text,
            )
        except rulefiles.Stale as e:
            raise Changed(str(e)) from None
        except (SesscredError, OSError) as e:  # invalid, locked, unreadable
            raise Refused(str(e)) from None
        self.old = self.text
