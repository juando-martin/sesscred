# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The Rules, Requests and Programs pages, without a toolkit (DESIGN
§8.8).

A :class:`RulesEditor` holds ``rules.toml`` as it is being changed
(:class:`~sesscred.editor.mainfile.RulesFile`, which keeps comments), the
rules as they would be, and the recorded requests. Every change is made
to the text and refused unless the result is exactly what was meant and
valid with the package files; nothing is written before
:meth:`RulesEditor.save`.
"""

import copy
import difflib
import json
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .. import rulefiles
from ..recognize import ORIGINS
from ..rules import NONE, Decision, Request, decide, own, user_words
from ..rules import warnings
from ..values import display
from .files import Refused
from .mainfile import RulesFile

#: Keys of a rule the form changes; any other (``id``, ``type`` and a
#: kind's own) is kept as it is.
FORM_KEYS = ("program", "args", "under", "only", "tool", "command", "from",
             "domain", "user", "action", "note")  # fmt: skip
#: Keys of a program the Programs page changes.
PROGRAM_KEYS = ("label", "path", "name", "args", "text")
#: What a decision is called in the pages' words.
WORDS = {
    Decision.ALLOW: "given without asking",
    Decision.ASK: "asks you",
    Decision.DENY: "refused",
}


@dataclass(frozen=True)
class Row:
    """One row of the Rules page, as a sentence in columns."""

    #: ``"rule"`` (of ``rules.toml``), ``"package"`` (read-only) or
    #: ``"otherwise"`` (the last row).
    kind: str
    #: The rule's index in ``rules.toml``, from 0; None for the others.
    index: Optional[int]
    #: Where it is, as :meth:`sesscred.rules.Rule.where` says.
    where: str
    #: Who asks, in words (the program, what runs it, where from).
    who: str
    #: How it asks, in words (the tool and its command).
    how: str
    #: Which password, in words (the user and the domains).
    what: str
    #: ``allow``, ``ask`` or ``deny``, as it counts (a package file's
    #: allow asks until approved).
    action: str
    #: The warnings about it (earlier rules that hide it), as text.
    warnings: tuple = ()
    #: Its note, or "".
    note: str = ""
    #: The rule itself (:class:`sesscred.rules.Rule`), or None.
    rule: object = field(default=None, compare=False)


def columns(rule, programs):
    """(who, how, what) of a rule, in words."""
    if rule.program == NONE:
        who = "no program of yours"
    elif rule.program is not None:
        program = own(programs, rule).get(rule.program)
        who = display(program.title if program else rule.program, 60)
        if rule.args is not None:
            who += f" {display(str(rule.args), 60)}"
    else:
        who = "any program"
    if rule.under is not None:
        who += f", run by {display(rule.under[0], 60)}"
    if rule.only:
        who += ", alone"
    if rule.origins is not None:
        who += ", from " + "/".join(rule.origins)
    if rule.tool == NONE:
        how = "asking itself"
    elif rule.tool is not None:
        how = display(rule.tool, 30)
        if rule.command is not None:
            how += f" {display(str(rule.command), 60)}"
    else:
        how = "any way"
    what = "any password"
    if rule.domains is not None:
        what = ", ".join(display(str(d), 60) for d in rule.domains)
    if rule.user is not None:
        what = f"{user_words(rule.user)} @ {what}"
    if rule.type is not None:
        what += f" [{display(rule.type, 30)}]"
    return who, how, what


@dataclass
class Form:
    """A rule as the form shows it: every field a string, a choice or a
    tick. Empty means "any" (the key is not set)."""

    #: ``""`` any program, ``"none"``, or a program's name.
    program: str = ""
    #: The arguments, ``""`` for any, a pattern (``"--mount *"``), or TOML
    #: (``["-a", "..."]``, ``{ exact = [...] }``).
    args: str = ""
    #: The program that runs it, a name, or ``""``.
    under: str = ""
    only: bool = False
    #: ``""`` any way, ``"none"`` asking itself, or a tool (``"sudo"``).
    tool: str = ""
    #: The tool's command, as :attr:`args`.
    command: str = ""
    #: The origins ticked; none means any.
    origins: tuple = ()
    #: A pattern, or TOML (a list of them).
    domain: str = ""
    #: A pattern, or TOML (``{ exact = "..." }``; ``""``: no user).
    user: str = ""
    action: str = "ask"
    note: str = ""


def _text(value):
    """A value of a rule as a form field."""
    if value is None:
        return ""
    if value == "":
        return "[]"  # no arguments at all: an empty field means any
    if isinstance(value, str):
        return value
    from .mainfile import toml_value

    return toml_value(value)


def _value(text, what):
    """A form field as the value of a rule: TOML when it starts with
    ``[`` or ``{``, else the text.

    Raises:
        Refused: It is not valid TOML.
    """
    text = text.strip()
    if not text.startswith(("[", "{")):
        return text
    try:
        return tomllib.loads(f"v = {text}")["v"]
    except tomllib.TOMLDecodeError as e:
        raise Refused(f"{what}: not valid: {e}") from None


def form_of(table):
    """The :class:`Form` of a rule's table (as ``tomllib`` gives it)."""
    under = table.get("under")
    if isinstance(under, dict):
        under = under.get("program")
    origins = table.get("from", ())
    if isinstance(origins, str):
        origins = (origins,)
    return Form(
        program=table.get("program", ""),
        args=_text(table.get("args")),
        under=under or "",
        only=table.get("only") is True,
        tool=table.get("tool", ""),
        command=_text(table.get("command")),
        origins=tuple(o for o in ORIGINS if o in origins),
        domain=_text(table.get("domain")),
        user=_text(table.get("user")),
        action=table.get("action", "ask"),
        note=table.get("note", ""),
    )


def table_of(form, old=None):
    """A rule's table from a :class:`Form`: the keys it fills, and those
    of ``old`` it does not manage.

    Raises:
        Refused: A field is not valid TOML.
    """
    out = {k: v for k, v in (old or {}).items() if k not in FORM_KEYS}
    if form.program:
        out["program"] = form.program
    if form.args.strip():
        out["args"] = _value(form.args, "Arguments")
    if form.under:
        old_under = (old or {}).get("under")
        if isinstance(old_under, dict) and old_under.get("program") == (
            form.under
        ):
            out["under"] = old_under  # its arguments kept
        else:
            out["under"] = form.under
    if form.only:
        out["only"] = True
    if form.tool:
        out["tool"] = form.tool
    if form.command.strip():
        out["command"] = _value(form.command, "Command")
    if form.origins:
        out["from"] = (
            form.origins[0] if len(form.origins) == 1 else list(form.origins)
        )
    if form.domain.strip():
        out["domain"] = _value(form.domain, "Password")
    if form.user.strip():
        out["user"] = _value(form.user, "User")
    out["action"] = form.action
    if form.note.strip():
        out["note"] = form.note.strip()
    return out


class RulesEditor:
    """``rules.toml`` being changed, and what it would decide.

    Args:
        model: The :class:`~sesscred.editor.model.Model` (configuration
            and recorded requests).
    """

    def __init__(self, model):
        self.model = model
        self.reload()

    # Reading ---------------------------------------------------------------

    def reload(self):
        """Read the rules file again; changes not saved are lost.

        Raises:
            Refused: It cannot be read.
        """
        cfg = self.model.cfg
        base = cfg.rules_dir if cfg is not None else None
        if base is None:
            base = Path(self.model.path).parent
        self.path = Path(base) / rulefiles.RULES_FILE
        try:
            raw = rulefiles.read_main(self.path)
        except ValueError as e:
            raise Refused(f"{self.path}: {e}") from None
        text = "" if raw is None else raw.decode("utf-8", "replace")
        file = RulesFile(text)
        saved = file.config(self.path)  # nothing is changed if it fails
        self.file = file
        #: The rules as they are on disk.
        self.saved = saved
        #: The rules with the changes.
        self.rules = saved

    @property
    def data(self):
        """The file's data with the changes."""
        return self.file.data

    def dirty(self):
        """True if there are changes not saved."""
        return self.file.text != self.file.old

    def table(self, index):
        """A rule's table, a copy."""
        return copy.deepcopy(self.data.get("rule", [])[index])

    def rows(self):
        """The rows of the Rules page: the rules of ``rules.toml``, the
        package files' (read-only), and ``otherwise``."""
        rs = self.rules
        warned = {}
        for w in warnings(rs.rules, rs.programs):
            warned.setdefault(id(w.rule), []).append(display(str(w), 300))
        out = []
        for rule in rs.rules:
            who, how, what = columns(rule, rs.programs)
            mine = rule.file is None
            out.append(Row(
                "rule" if mine else "package",
                rule.index - 1 if mine else None,
                rule.where(), who, how, what, rule.decision.value,
                tuple(warned.get(id(rule), ())),
                display(rule.note or "", 200), rule,
            ))  # fmt: skip
        out.append(Row(
            "otherwise", None, "otherwise", "anything else", "", "",
            rs.otherwise,
        ))  # fmt: skip
        return out

    def program_names(self):
        """The names of the programs ``rules.toml`` defines."""
        return list(self.data.get("program", {}))

    def programs(self):
        """(name, table) of each program of ``rules.toml``, and how many
        rules name it."""
        used = {}
        for t in self.data.get("rule", []):
            for name in (t.get("program"), _under(t)):
                if name:
                    used[name] = used.get(name, 0) + 1
        return [
            (name, dict(table), used.get(name, 0))
            for name, table in self.data.get("program", {}).items()
        ]

    # Changing ---------------------------------------------------------------

    def _try(self, change):
        """Make a change to a copy of the file; keep it if the rules are
        valid."""
        before = (self.file.text, self.file.data)
        try:
            change(self.file)
            self.rules = self.file.config(self.path)
        except Refused:
            self.file.text, self.file.data = before
            raise

    def update(self, index, table):
        """Make rule ``index`` this table, key by key (its comments stay).

        Raises:
            Refused: It cannot be done, or the rules would be invalid.
        """
        old = self.table(index)

        def change(f):
            where = ("rule", index)
            for key in old:
                if key not in table:
                    f.unset(where, key)
            for key, value in table.items():
                if old.get(key) != value:
                    f.set(where, key, value)

        self._try(change)

    def add(self, table, index=None):
        """Add a rule, by default last."""
        self._try(lambda f: f.add_block(table, index))

    def remove(self, index):
        """Remove a rule, with the comments directly above it."""
        self._try(lambda f: f.remove_block(index))

    def move(self, index, to):
        """Move a rule, with its comments."""
        self._try(lambda f: f.move_block(index, to))

    def duplicate(self, index):
        """Add a copy of a rule after it, without its ``id``."""
        table = {k: v for k, v in self.table(index).items() if k != "id"}
        self.add(table, index + 1)

    def set_otherwise(self, action):
        """Set what decides when no rule fits."""
        if action == self.rules.otherwise and "otherwise" in self.data:
            return
        self._try(lambda f: f.set((), "otherwise", action))

    def set_program(self, name, table):
        """Add or change ``[program.NAME]``: the keys of ``table`` set,
        the others of :data:`PROGRAM_KEYS` unset."""
        old = dict(self.data.get("program", {}).get(name, {}))

        def change(f):
            where = ("program", name)
            for key in PROGRAM_KEYS:
                if key in old and key not in table:
                    f.unset(where, key)
            for key, value in table.items():
                if old.get(key) != value:
                    f.set(where, key, value)

        self._try(change)

    def remove_program(self, name):
        """Remove ``[program.NAME]``; refused while a rule names it."""
        for _, _, used in [p for p in self.programs() if p[0] == name]:
            if used:
                raise Refused(f"{used} rules name {name}: change them first")
        self._try(lambda f: f.unset(("program",), name))

    def revert(self):
        """Forget the changes, and read the file again (it may have
        changed meanwhile).

        Raises:
            Refused: It cannot be read.
        """
        self.reload()
        self.rules = self.saved

    def save(self):
        """Write the changes (under the rules lock, if the file is still
        what was read), then read it again.

        Raises:
            sesscred.editor.files.Changed: It changed meanwhile.
            Refused: It cannot be written.
        """
        self.file.save(self.path)
        self.reload()

    def diff(self):
        """The change to the file, as diff lines."""
        return self.file.diff(self.path)

    # Requests ---------------------------------------------------------------

    def ruling(self, seen, rules=None):
        """The :class:`~sesscred.rules.Ruling` of a recorded request with
        the rules as changed (or ``rules``)."""
        rs = rules or self.rules
        ruling = decide(rs.rules, rs.programs,
                        Request(self.facts(seen), seen.domain, seen.user),
                        rs.otherwise)  # fmt: skip
        return ruling.lower() if seen.changed else ruling

    def facts(self, seen):
        """The facts of a recorded request, with the recognition of the
        configuration."""
        cfg = self.model.cfg
        return seen.facts(cfg.table if cfg is not None else None)

    def test(self, facts, domain, user):
        """The ruling of a request: those facts, for that password."""
        rs = self.rules
        return decide(rs.rules, rs.programs, Request(facts, domain, user),
                      rs.otherwise)  # fmt: skip

    def rule_for(self, seen):
        """The narrowest rule for a recorded request, as (table without
        its action, program to add as (name, table) or None, the index
        to put it at): above the rule that decides it now, if that rule
        is in ``rules.toml``, else last.

        Raises:
            Refused: No rule can be made for it, and why.
        """
        from ..always import CannotPropose, narrowest

        if seen.changed:
            raise Refused(
                "the processes of this request changed or could not all be "
                "read: it may not say who asked"
            )
        try:
            table, program = narrowest(
                self.facts(seen), seen.domain, seen.user, self.data
            )
        except CannotPropose as e:
            raise Refused(str(e)) from None
        table["note"] = table["note"].replace(
            "from a dialog", "from a request"
        )
        deciding = self.ruling(seen).rule
        index = len(self.data.get("rule", []))
        if deciding is not None and deciding.file is None:
            index = deciding.index - 1
        return table, program, index

    def add_rule_for(self, seen, action):
        """Add the narrowest rule for a recorded request (:meth:`rule_for`)
        with an action, and its program if new; returns its index."""
        table, program, index = self.rule_for(seen)

        def change(f):
            if program is not None:
                for key, value in program[1].items():
                    f.set(("program", program[0]), key, value)
            f.add_block({**table, "action": action}, index)

        self._try(change)
        return index

    # What a change does ------------------------------------------------------

    def changes(self):
        """What the changes do, in words, as (lines, gives): the rules
        added, removed, moved and changed, and the recorded requests
        whose decision changes; ``gives`` is True if some request would
        be given a password without asking that was not before."""
        old = tomllib.loads(self.file.old or "")
        new = self.data
        lines = []
        if old.get("otherwise", "ask") != new.get("otherwise", "ask"):
            lines.append(
                f"Anything else: {old.get('otherwise', 'ask')} → "
                f"{new.get('otherwise', 'ask')}"
            )
        lines += _rule_changes(old.get("rule", []), new.get("rule", []))
        lines += _program_changes(old.get("program", {}),
                                  new.get("program", {}))  # fmt: skip
        packages = any(
            r.file is not None and r.decision is Decision.ALLOW
            for r in self.rules.rules
        )
        gives = _widens(old, new, packages)
        for seen in self.model.seen:
            before = self.ruling(seen, self.saved).decision
            after = self.ruling(seen).decision
            if before is after:
                continue
            gives = gives or after is Decision.ALLOW
            who = display(seen.words, 80)
            what = display(seen.domain, 60)
            user = "no user" if seen.user is None else display(seen.user, 40)
            lines.append(f"{what} ({user}), {who}: "
                         f"{WORDS[after]} (was: {WORDS[before]})")  # fmt: skip
        if new.get("otherwise") == "allow" != old.get("otherwise"):
            gives = True
        return lines, gives


def _widens(old, new, packages=False):
    """True if the change may give a password without asking where it
    was not given before, whatever was recorded: an allow rule added or
    changed; or, while something allows (an allow rule, ``otherwise``, or
    an approved package file's allow rule, ``packages``), a rule that
    asks or denies removed, changed or now after an allow rule it was
    before, or a program changed that any rule names. Notes do not
    count."""

    def key(rule):
        return _key({k: v for k, v in rule.items() if k not in ("note", "id")})

    def allows(rule):
        return rule.get("action") == "allow"

    old_rules, new_rules = old.get("rule", []), new.get("rule", [])
    before = {key(r) for r in old_rules if allows(r)}
    if any(key(r) not in before for r in new_rules if allows(r)):
        return True
    something_allows = (
        packages
        or any(allows(r) for r in new_rules)
        or new.get("otherwise") == "allow"
    )
    if something_allows:
        # A rule that asks or denies is the same rule whichever of the
        # two it does.
        def skey(rule):
            return key(rule) if allows(rule) else key({**rule, "action": ""})

        old_keys = [skey(r) for r in old_rules]
        new_keys = [skey(r) for r in new_rules]
        for i, r in enumerate(old_rules):
            if allows(r):
                continue
            if old_keys[i] not in new_keys:
                return True  # removed, or what it fits changed
            # An allow rule it came before now comes before it.
            ahead = {k for k, a in zip(old_keys[:i], old_rules) if allows(a)}
            at = new_keys.index(old_keys[i])
            for k, a in zip(new_keys[:at], new_rules):
                if allows(a) and k not in ahead:
                    return True
    # A program an allow rule names changed: it may fit more. One that a
    # rule that asks or denies names: it may fit less, letting requests
    # through to whatever allows.
    named = set()
    for r in old_rules + new_rules:
        if allows(r) or something_allows:
            named.update(n for n in (r.get("program"), _under(r)) if n)
    old_p, new_p = old.get("program", {}), new.get("program", {})
    return any(old_p.get(n) != new_p.get(n) for n in named)


def _under(table):
    under = table.get("under")
    return under.get("program") if isinstance(under, dict) else under


def _key(table):
    return json.dumps(table, sort_keys=True, default=str)


def _short(table):
    """A rule's table in a few words."""
    parts = [f"{k} = {_text(v)}" for k, v in table.items() if k != "id"]
    return display(", ".join(parts), 160)


def _rule_changes(old, new):
    """Lines saying which rules were added, removed, moved or changed."""
    a, b = [_key(t) for t in old], [_key(t) for t in new]
    out = []
    matcher = difflib.SequenceMatcher(None, a, b, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        if tag == "replace" and i2 - i1 == j2 - j1:
            for i, j in zip(range(i1, i2), range(j1, j2)):
                keys = sorted(set(old[i]) | set(new[j]))
                said = [
                    f"{k}: {_text(old[i].get(k)) or '(any)'} → "
                    f"{_text(new[j].get(k)) or '(any)'}"
                    for k in keys if old[i].get(k) != new[j].get(k)
                ]  # fmt: skip
                out.append(f"Rule {j + 1}: " + display("; ".join(said), 300))
            continue
        removed = [(i, old[i]) for i in range(i1, i2)]
        added = [(j, new[j]) for j in range(j1, j2)]
        for i, t in removed:
            moved = [j for j, u in enumerate(new) if _key(u) == _key(t)]
            if moved and a.count(_key(t)) == 1:
                out.append(f"Rule {i + 1}: moved to {moved[0] + 1}")
            else:
                out.append(f"Rule {i + 1} removed: {_short(t)}")
        for j, t in added:
            if a.count(_key(t)) == 1 and _key(t) in a:
                continue  # said as moved
            out.append(f"Rule {j + 1} added: {_short(t)}")
    return out


def _program_changes(old, new):
    out = []
    for name in new:
        if name not in old:
            out.append(f"Program {display(name, 60)} added")
        elif old[name] != new[name]:
            out.append(f"Program {display(name, 60)} changed")
    for name in old:
        if name not in new:
            out.append(f"Program {display(name, 60)} removed")
    return out


def walk_lines(rules, ruling):
    """The walk of a ruling as lines, as ``sesscred rule explain`` shows
    it: each rule looked at and why, the one that decides, the result."""
    from ..rules import MAYBE, describe_rule

    out = []
    for rule, fit in ruling.walk:
        mark = "?" if fit.result == MAYBE else "-"
        out.append(f"  {mark} {describe_rule(rule, rules.programs)}")
        out.append(f"      {display(fit.reason, 100)}")
    if ruling.rule is not None:
        out.append(f"  > {describe_rule(ruling.rule, rules.programs)}")
    else:
        out.append(f"  > otherwise: {rules.otherwise}")
    out.append(f"Permission: {ruling.decision.value} ({ruling.explain()})")
    if len(ruling.possible) > 1:
        words = sorted(d.value for d in ruling.possible)
        out.append("  for an unknown user; decided again when it is known, "
                   f"possibly: {', '.join(words)}")  # fmt: skip
    return out
