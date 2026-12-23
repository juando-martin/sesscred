# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Rules made from a confirmation: "Always…" (DESIGN §7.1a, §7b.10).

Until sesscred has its own dialog, "Always…" proposes the narrowest
rule for the request: its outermost program with exactly its arguments,
the tool with exactly its command, the origin, the domain and the user.
The rule goes just above the rule that decided the request, or at the
end of ``rules.toml`` when that rule is in a package file or none did.
It is shown, with any warning, before it is added, and added only by a
click on "Always allow" or "Always deny".
"""

import logging
import os
import time
from dataclasses import dataclass
from typing import Callable

from . import rulefiles
from .errors import SesscredError
from .rules import NONE, Request, decide, describe_rule, warnings
from .values import display

log = logging.getLogger("sesscred")


class CannotPropose(SesscredError):
    """No rule can be made for this request; the message says why."""


@dataclass(frozen=True)
class Proposal:
    """A rule to add, shown before it is."""

    #: The lines the second dialog shows (where the rule goes, the rule
    #: and any warning), sanitised.
    lines: tuple
    #: Add the rule with an action (``"allow"`` or ``"deny"``); returns
    #: what to tell the user. Raises
    #: :class:`~sesscred.errors.SesscredError` if it cannot.
    add: Callable[[str], str]


def _text(value):
    """A pattern value for a literal text: itself, or ``{ exact = ... }``
    when it holds a ``*``."""
    return {"exact": value} if "*" in value else value


def _program(step, data):
    """The name of a ``[program.NAME]`` of the rules file for a step,
    and its table if it must be added."""
    r = step.recognized
    if r.inferred:
        raise CannotPropose(
            f"{display(r.name, 60)} was inferred from the name the "
            "process gave itself, not verified"
        )
    if not r.verified:
        raise CannotPropose(
            f"the name of {display(r.name, 60)} is not verified"
        )
    if not r.name.startswith("/"):
        raise CannotPropose(f"{display(r.name, 60)} is not a full path")
    tables = data.get("program", {})
    for name, table in tables.items():
        if set(table) <= {"path", "label", "text"} and table.get("path") in (
            r.name,
            {"exact": r.name},
        ):
            return name, None
    base = (
        "".join(
            c if c.isalnum() or c in "._-" else "-"
            for c in os.path.basename(r.name)
        ).strip("-")[:56]
        or "program"
    )
    name, n = base, 2
    while name in tables or name == NONE:
        name, n = f"{base}-{n}", n + 1
    return name, {"path": _text(r.name)}


def narrowest(facts, domain, user, data):
    """The narrowest rule for a request (without its action), and the
    program table to add as (name, table) or None.

    Args:
        facts: The request's :class:`~sesscred.recognize.Facts`.
        domain: The domain.
        user: The user, ``""`` for a password without one, or None when
            not known (the rule is then for any user).
        data: The rules file's current data (a dict).
    """
    rule = {}
    new = None
    if facts.steps:
        step = facts.steps[-1]  # the program you or cron started
        name, table = _program(step, data)
        if table is not None:
            new = (name, table)
        rule["program"] = name
        rule["args"] = {"exact": list(step.recognized.args)}
    else:
        rule["program"] = NONE
    if facts.tool is not None:
        rule["tool"] = facts.tool
        rule["command"] = {"exact": list(facts.command)}
    else:
        rule["tool"] = NONE
    rule["from"] = facts.origin
    rule["domain"] = _text(domain)
    if user is not None:
        rule["user"] = _text(user) if user else {"exact": ""}
    rule["note"] = "made from a dialog on " + time.strftime("%Y-%m-%d")
    return rule, new


def _insert(data, rule, program, position):
    """``data`` with the rule at ``position`` (from 0) of its rules and
    the program added."""
    data = dict(data)
    if program is not None:
        programs = dict(data.get("program", {}))
        programs[program[0]] = program[1]
        data["program"] = programs
    rules = list(data.get("rule", []))
    rules.insert(position, rule)
    data["rule"] = rules
    return data


def _edit_text(text, rule, program, position):
    """The same change as :func:`_insert`, to the file's text, keeping
    its comments (:class:`~sesscred.editor.mainfile.RulesFile`)."""
    from .editor.mainfile import RulesFile

    f = RulesFile(text)
    if program is not None:
        for key, value in program[1].items():
            f.set(("program", program[0]), key, value)
    f.add_block(rule, position)
    return f.text


def propose(cfg, requester, domain, user, ruling):
    """The :class:`Proposal` for a request that was asked about.

    Args:
        cfg: The :class:`~sesscred.config.Config` that decided.
        requester: The :class:`~sesscred.requester.Requester`.
        domain: The domain.
        user: The user, or None/``""`` as for :func:`narrowest`.
        ruling: The :class:`~sesscred.rules.Ruling` that asked.

    Raises:
        CannotPropose: No rule can be made, or the rules changed.
    """
    base = cfg.rules_dir
    if base is None:
        raise CannotPropose("there is no rules file")
    path = base / rulefiles.RULES_FILE
    try:
        raw = rulefiles.read_main(path)
    except ValueError as e:
        raise CannotPropose(f"{path}: {e}") from None
    expected = None if raw is None else rulefiles.digest(raw)
    if expected != cfg.rules.digest:
        raise CannotPropose("rules.toml changed since this request was asked")
    data = rulefiles._parse(raw) if raw else {}
    rule, program = narrowest(requester.facts, domain, user, data)
    deciding = ruling.rule
    own = len(data.get("rule", []))
    if deciding is not None and deciding.file is None:
        position, where = deciding.index - 1, f"before {deciding.where()}"
    else:
        position, where = own, "at the end of rules.toml"
    # The rules as they would be, to check the rule decides this request
    # and to find what it hides or is hidden by.
    trial = _insert(data, {**rule, "action": "deny"}, program, position)
    problems = []
    rs = rulefiles.load(
        base, problems, main_data=rulefiles.dump(trial).encode("utf-8")
    )
    if problems:
        raise CannotPropose(problems[0])
    added = next(r for r in rs.rules if r.file is None and r.index == position
                 + 1)  # fmt: skip
    check = decide(rs.rules, rs.programs, Request(
        requester.facts, domain, user), rs.otherwise)  # fmt: skip
    if check.rule is not added:
        raise CannotPropose("a rule for it would not decide it")
    text = describe_rule(added, rs.programs).split(": ", 1)[1]
    text = text.rsplit(" -> ", 1)[0]
    lines = [f"Add a rule to rules.toml, {where}:", f"  {text}"]
    if program is not None:
        path = requester.facts.steps[-1].recognized.name
        lines.append(
            f"  (a new program, {display(program[0], 60)}:"
            f" {display(path, 200)})"
        )
    for w in warnings(rs.rules, rs.programs):
        if w.rule is added or w.by is added:
            lines.append(f"Warning: {display(str(w), 200)}")
    if not rulefiles.keeps_comments(
        raw, lambda text: _edit_text(text, {**rule, "action": "deny"},
                                     program, position), trial,
    ):  # fmt: skip
        lines.append(
            "Warning: the comments of rules.toml cannot be kept; the file "
            "as it is now will be kept as "
            + rulefiles.backup_path(base / rulefiles.RULES_FILE, raw).name
        )

    def add(action):
        def edit(current):
            return _insert(current, {**rule, "action": action}, program,
                           position)  # fmt: skip

        try:
            new = rulefiles.change(base, edit, expected,
                                   edit_text=lambda text: _edit_text(
                                       text, {**rule, "action": action},
                                       program, position))  # fmt: skip
        except rulefiles.Stale:
            raise SesscredError(
                "rules.toml changed meanwhile; nothing was added"
            ) from None
        lost = rulefiles.comments_lost(new)
        if lost:
            log.warning("%s", lost)
        return f"Rule added: always {action} ({text})"

    return Proposal(tuple(lines), add)
