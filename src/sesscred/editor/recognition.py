# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The Recognize page and a request's processes, without a toolkit
(DESIGN §8.8).

What sesscred takes each process for comes from ``[recognize.NAME]`` in
``config.toml`` and the shipped entries (DESIGN §8.3). Here: the list of
both, a draft of one entry, what a change would decide differently for
the recorded requests, and a recorded request's processes, each with
what it is taken for and an entry to start from.
"""

import os
import re
import tomllib
from dataclasses import dataclass, field

from .. import recognize as R
from ..values import display
from .credentials import Change
from .files import Refused
from .mainfile import MainFile, toml_value

#: The statuses of a row of the list.
YOURS, REPLACES, OFF, SHIPPED = (
    "yours", "replaces shipped", "turned off", "shipped",
)  # fmt: skip
#: The roles in words.
ROLE_WORDS = {
    R.RUNS: "runs a program it is given",
    R.WRAPPER: "looked through",
    R.TOOL: "asks for another program (a tool)",
    R.ORIGIN: "where requests start",
}
#: The keys of a ``runs`` entry besides the path.
RUNS_KEYS = (
    "program", "value_options", "no_program", "attached", "flags", "shell",
)  # fmt: skip
#: The decisions, from the narrowest.
_RANK = {"deny": 0, "ask": 1, "allow": 2}


def shipped_tables():
    """The shipped file's tables, NAME to table, in its order."""
    from importlib.resources import files

    text = files("sesscred").joinpath(R.SHIPPED).read_text("utf-8")
    return tomllib.loads(text)["recognize"]


def _yours(model):
    """The ``[recognize]`` tables of ``config.toml``, as read."""
    tables = MainFile(model.text).data.get("recognize", {})
    return tables if isinstance(tables, dict) else {}


def matches_text(table):
    """What an entry matches, in words."""
    if "regex" in table:
        return f"regex {table['regex']}"
    path = table.get("path", "")
    text = ", ".join(path) if isinstance(path, list) else str(path)
    return text + (" (with a version)" if table.get("versions") else "")


#: What an entry says, briefly, for the list.
_SHORT = {R.RUNS: "interpreter", R.WRAPPER: "looked through",
          R.TOOL: "tool", R.ORIGIN: "start"}  # fmt: skip


def short_role(table):
    """What an entry says, in a word or two."""
    if table.get("off") is True:
        return "off"
    role = table.get("role", "")
    words = _SHORT.get(role, str(role))
    if role == R.ORIGIN and table.get("origin"):
        words += f": {table['origin']}"
    return words


def role_text(table):
    """What an entry says, in words."""
    if table.get("off") is True:
        return "turned off"
    role = table.get("role", "")
    words = ROLE_WORDS.get(role, str(role))
    if role == R.ORIGIN and table.get("origin"):
        words += f": {table['origin']}"
    return words


@dataclass(frozen=True)
class Row:
    """A row of the Recognize page's list."""

    #: The NAME.
    name: str
    #: :data:`YOURS`, :data:`REPLACES`, :data:`OFF` or :data:`SHIPPED`.
    status: str
    #: What it says, in words.
    role: str
    #: What it matches, in words.
    matches: str
    #: What it says, in a word or two.
    short: str = ""

    @property
    def shipped(self):
        """True if sesscred ships an entry of this NAME."""
        return self.status != YOURS


def rows(model):
    """The list: your entries in file order (tried first), then the
    shipped ones in use."""
    shipped = shipped_tables()
    mine = _yours(model)
    out = []
    for name, table in mine.items():
        if not isinstance(table, dict):
            continue
        if name in shipped:
            status = OFF if table.get("off") is True else REPLACES
        else:
            status = YOURS
        shown = shipped[name] if status == OFF else table
        out.append(Row(name, status, role_text(table), matches_text(shown),
                       short_role(table)))  # fmt: skip
    for name, table in shipped.items():
        if name not in mine:
            words = role_text(table), matches_text(table), short_role(table)
            out.append(Row(name, SHIPPED, *words))
    return out


# A draft of one entry ---------------------------------------------------


def _list_text(value):
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    return "" if value is None else str(value)


def _program_text(value):
    if isinstance(value, dict) and len(value) == 1:
        key, word = next(iter(value.items()))
        return f"{key} {word}"
    return "" if value in (None, R.FIRST) else str(value)


def _items(text):
    return [t.strip() for t in text.split(",") if t.strip()]


_NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")


@dataclass
class EntryDraft:
    """The form of one ``[recognize.NAME]``: a text per key."""

    #: The :class:`~sesscred.editor.model.Model`.
    model: object
    #: Its NAME ("" for a new one not named yet).
    name: str = ""
    #: The table in ``config.toml`` as read, or None if there is none.
    base: object = None
    #: True if a NAME may still be chosen (a new entry).
    new: bool = True
    #: The text of each key (``path``, ``regex``, ``versions`` as "true"
    #: or "",
    #: ``role``, ``origin``, ``program``, ``value_options``,
    #: ``no_program``, ``attached``, ``flags``, ``shell``).
    fields: dict = field(default_factory=dict)

    @classmethod
    def of(cls, model, name=None, table=None):
        """The form of an entry: yours as read, else the shipped one of
        that NAME (saving it replaces that), else ``table`` (a
        suggestion), else empty."""
        mine = _yours(model)
        base = mine.get(name) if name else None
        start = base
        if start is None or start.get("off") is True:
            start = table or shipped_tables().get(name) or {}
        d = cls(model, name or "", base, new=base is None and (
            not name or name not in shipped_tables()))  # fmt: skip
        d.fill(start)
        return d

    def fill(self, table):
        """Put a table in the fields."""
        self.fields = {
            "path": _list_text(table.get("path")),
            "regex": str(table.get("regex", "")),
            "versions": "true" if table.get("versions") else "",
            "role": str(table.get("role", R.ORIGIN)),
            "origin": str(table.get("origin", R.DESKTOP)),
            "program": _program_text(table.get("program")),
            "value_options": _list_text(table.get("value_options")),
            "no_program": _list_text(table.get("no_program")),
            "attached": _list_text(table.get("attached")),
            "flags": _list_text(table.get("flags")),
            "shell": "true" if table.get("shell") else "",
        }

    @property
    def shipped(self):
        """True if sesscred ships an entry of this NAME."""
        return self.name in shipped_tables()

    def table(self):
        """The table the form says.

        Raises:
            sesscred.editor.files.Refused: It is not valid, and why.
        """
        f = self.fields
        if not _NAME.fullmatch(self.name or ""):
            raise Refused(
                "a name of letters, digits, '.', '_' or '-' is needed"
            )
        if self.new and (self.shipped or self.name in _yours(self.model)):
            raise Refused(
                f"there is already an entry {self.name}: select it in the "
                "list to change it, or choose another name"
            )
        out = {}
        paths = _items(f["path"])
        if f["regex"].strip():
            if paths:
                raise Refused("give a path or a regex, not both")
            out["regex"] = f["regex"].strip()
        elif paths:
            out["path"] = paths[0] if len(paths) == 1 else paths
            if f["versions"] == "true":
                out["versions"] = True
        out["role"] = f["role"]
        if f["role"] == R.ORIGIN:
            out["origin"] = f["origin"]
        if f["role"] == R.RUNS:
            words = f["program"].split()
            if len(words) == 2 and words[0] in (R.OPTION, R.AFTER):
                out["program"] = {words[0]: words[1]}
            elif words and words != [R.FIRST]:
                raise Refused('program: "first", "option -jar" or "after run"')
            for key in ("value_options", "no_program", "attached", "flags"):
                if _items(f[key]):
                    out[key] = _items(f[key])
            if f["shell"] == "true":
                out["shell"] = True
        try:
            R.check_entry(self.name, out)
        except ValueError as e:
            raise Refused(str(e)) from None
        return out

    def apply(self, f):
        """Write it into a :class:`~sesscred.editor.mainfile.MainFile`."""
        table = self.table()
        where = ("recognize", self.name)
        for key in list((self.base or {}).keys()):
            if key not in table:
                f.unset(where, key)
        for key, value in table.items():
            f.set(where, key, value)

    def change(self):
        """The :class:`RecognizeChange` that writes it.

        Raises:
            sesscred.editor.files.Refused: It cannot be made.
        """
        return RecognizeChange(self.model, self.apply)

    def unchanged(self):
        """True if it would write nothing."""
        try:
            return self.change().file.text == self.model.text
        except Refused:
            return False

    def dangerous_changes(self):
        """Why the change needs "Allow dangerous changes": it changes a
        shipped entry, or makes something looked through or a tool, so
        that it is no longer a program rules can name."""
        out = []
        if self.shipped:
            out.append(f"[recognize.{self.name}] changes a shipped entry")
        role = self.fields.get("role")
        if role in (R.WRAPPER, R.TOOL) and (
            self.base is None or self.base.get("role") != role
        ):
            out.append(f"[recognize.{self.name}] role = {role}")
        return out


def turning_off(model, name):
    """The change writing ``off = true`` for a shipped entry."""

    def apply(f):
        where = ("recognize", name)
        for key in list(_yours(model).get(name, {}).keys()):
            if key != "off":
                f.unset(where, key)
        f.set(where, "off", True)

    return RecognizeChange(model, apply)


def removal(model, name):
    """The change taking your ``[recognize.NAME]`` out (a shipped entry
    of that NAME is then in use again)."""
    return RecognizeChange(model, lambda f: f.unset(("recognize",), name))


# What a change decides differently --------------------------------------


@dataclass(frozen=True)
class Difference:
    """A recorded request the change would treat differently."""

    #: The :class:`~sesscred.recent.Seen`.
    seen: object
    #: Its programs before and after (names, nearest first).
    before: tuple
    after: tuple
    #: The decisions before and after, as text (``"allow (rule 2)"``).
    was: str
    now: str
    #: True if it gives more than before.
    wider: bool


def _decision(cfg, facts, seen):
    from ..rules import Request, decide

    rs = cfg.rules
    ruling = decide(rs.rules, rs.programs,
                    Request(facts, seen.domain, seen.user or None),
                    rs.otherwise)  # fmt: skip
    where = ruling.rule.where() if ruling.rule else "otherwise"
    return ruling.decision.value, f"{ruling.decision.value} ({where})"


def differences(before, after, seen):
    """The recorded requests whose programs or decision would change.

    Args:
        before: The configuration now.
        after: The configuration with the change.
        seen: The recorded requests.
    """
    out = []
    for s in seen:
        fb, fa = s.facts(before.table), s.facts(after.table)
        b = tuple(st.name for st in fb.steps)
        a = tuple(st.name for st in fa.steps)
        db, was = _decision(before, fb, s)
        da, now = _decision(after, fa, s)
        if b != a or was != now or fb.origin != fa.origin:
            out.append(Difference(s, b, a, was, now, _RANK[da] > _RANK[db]))
    return out


def _request_words(s):
    who = display(s.domain, 60)
    if s.user:
        who = f"{display(s.user, 30)} @ {who}"
    return f"{who}, by {display(s.words, 80)}"


class RecognizeChange(Change):
    """A change of ``[recognize]``: also what it does to the recorded
    requests."""

    def differences(self):
        """The :class:`Difference` list.

        Raises:
            sesscred.editor.files.Refused: The change is not valid.
        """
        return differences(self.model.cfg, self.config(), self.model.seen)

    def loosened(self):
        """What it gives that was not given, as lines: also the recorded
        requests decided more widely.

        Raises:
            sesscred.editor.files.Refused: The change is not valid.
        """
        out = super().loosened()
        for d in self.differences():
            if d.wider:
                out.append(f"{_request_words(d.seen)}: {d.was} → {d.now}")
        return out

    def summary(self):
        """What it changes, in words: also the recorded requests it
        changes."""
        out = list(super().summary())
        diffs = self.differences()
        if diffs:
            out.append("Recorded requests it changes:")
            for d in diffs:
                line = f"  {_request_words(d.seen)}"
                if d.was != d.now:
                    line += f": {d.was} → {d.now}"
                if d.before != d.after:
                    line += "; programs " + _programs(d.before) + " → "
                    line += _programs(d.after)
                out.append(line)
        elif self.model.seen:
            out.append("No recorded request is decided differently.")
        return out


def _programs(names):
    if not names:
        return "none"
    return ", ".join(display(os.path.basename(n) or n, 40) for n in names)


# A request's processes --------------------------------------------------


@dataclass(frozen=True)
class ChainRow:
    """A process of a recorded request, as the Requests page shows it."""

    #: Its executable (or the name it gave itself).
    name: str
    #: Its arguments, as text.
    args: str
    #: "you", or "another user" (set-uid or a daemon).
    owner: str
    #: What it is taken for, in words.
    taken: str
    #: Which entry said so, as ``shipped: nice`` or ``yours: mywm``; "".
    by: str
    #: True if it is in the request (not above where it started).
    inside: bool
    #: The process (:class:`~sesscred.process.Process`), or None for an
    #: older record, which kept only its programs.
    process: object = None
    #: What it was taken for (:class:`~sesscred.recognize.Recognized`).
    recognized: object = None


def _by(r):
    if not r.by:
        return ""
    if r.by.startswith("builtin:"):
        return "shipped: " + r.by.removeprefix("builtin:")
    return "yours: " + r.by


def _taken(r, inside):
    if not inside:
        if r.role == R.ORIGIN:
            return f"where it started ({r.origin})"
        return "outside the request"
    if r.role == R.TOOL:
        return "the tool asking"
    if r.role == R.RUNS:
        if r.inferred:
            return f"probably runs {display(r.name, 80)} (inferred)"
        return f"runs {display(r.name, 80)}"
    if r.role == R.WRAPPER:
        return "looked through"
    if r.role == "looked through":
        return "looked through (nothing to name)"
    return "a program of the request" + ("" if r.verified else
                                         " (name not verified)")  # fmt: skip


def chain(seen, table=None):
    """The processes of a recorded request, nearest first, and a note
    ("" or why some are missing)."""
    if seen.chain:
        f = seen.facts(table)
        out = []
        for p, r, inside in f.annotated:
            own = p.argv[0] if p.argv else p.comm
            name = p.exe or own
            if (
                p.exe
                and "/" not in own
                and own.lstrip("-") != os.path.basename(p.exe)
            ):
                name += f" (as {own})"  # it renamed itself
            out.append(ChainRow(
                display(name, 200), display(" ".join(p.argv[1:]), 300),
                "another user" if p.foreign else "you", _taken(r, inside),
                _by(r), inside, p, r,
            ))  # fmt: skip
        return out, ""
    out = [
        ChainRow(display(p.path, 200), display(p.args, 300), "",
                 "a program of the request", "", True)  # fmt: skip
        for p in seen.processes
    ]
    return out, (
        "Recorded by an older version, or with a very long command line: "
        "only the programs of the request were kept."
    )


def _entry_name(text, taken):
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", os.path.basename(text))
    base = base.strip("-")[:56] or "program"
    name, n = base, 2
    while name in taken:
        name, n = f"{base}-{n}", n + 1
    return name


def suggestion(model, row):
    """An entry to start from for a process of a request: (NAME, table,
    note). The entry that decided it, if there is one (yours, or the
    shipped one to change or turn off); else a new one."""
    r, p = row.recognized, row.process
    if r is not None and r.by and not r.by.startswith("builtin:"):
        name = r.by
        return name, None, f"Your entry {name} decides it."
    if r is not None and r.by and r.by.startswith("builtin:"):
        name = r.by.removeprefix("builtin:")
        if name in shipped_tables():
            return name, None, (
                f"The shipped entry {name} decides it: saving it changes "
                "that entry, Turn off takes it away."
            )  # fmt: skip
    if p is None:
        name = os.path.basename(row.name) or row.name
        table = {"path": name, "role": R.WRAPPER}
        note = "Only its name was recorded."
    else:
        verified = p.exe is not None
        path = p.exe if verified else os.path.basename(p.argv[0] or p.comm)
        table = {"path": path}
        cgroup = p.cgroup or ""
        if (
            verified
            and path.startswith("/usr/")
            and "/session-" in cgroup
            and cgroup.endswith(".scope")
        ):
            table.update(role=R.ORIGIN, origin=R.DESKTOP)
            note = (
                "A program of the system in your login session: perhaps "
                "part of the desktop."
            )
        else:
            table["role"] = R.WRAPPER
            note = "Choose what it is."
        if not verified:
            note += " Its name was not verified: a name, not a path."
    taken = set(_yours(model)) | set(shipped_tables())
    return _entry_name(table["path"], taken), table, note


def table_text(table):
    """A table as TOML lines, for a note."""
    return [f"{k} = {toml_value(v)}" for k, v in table.items()]
