# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Programs and rules: who may have which credential (DESIGN §7b).

- A *program* (``[program.NAME]``) names something that asks: a path or
  a recognised name, optionally its arguments, and a label for dialogs.
- A *rule* (``[[rule]]``) says: this program, asking this way, for this
  credential, gets ``allow``, ``ask`` or ``deny``.
- The *rule list* is ordered, the user's rules file first, then the
  package files by name; the first rule that fits decides, and
  ``otherwise`` when none does.

A rule may have a ``type``: a *kind* (:class:`Kind`) that adds a
condition. Matching who and what stays here, so that the warnings,
package limits and "explain" work for every kind.

Everything here is pure: reading and writing the files is
:mod:`sesscred.rulefiles`.
"""

import enum
import os
import pwd
import re
import secrets
from dataclasses import dataclass, field
from typing import Optional

from .recognize import ORIGINS
from .values import Pattern, check_user, display

#: The actions, strictest first.
ACTIONS = ("deny", "ask", "allow")
#: ``program`` and ``tool`` value meaning "there is none".
NONE = "none"
#: At the end of an argument list, any more arguments.
MORE = "..."
#: Keys of a ``[[rule]]`` table; a kind's keys may not be these.
RULE_KEYS = (
    "id", "program", "args", "tool", "command", "from", "under", "only",
    "domain", "user", "action", "note", "type",
)  # fmt: skip
PROGRAM_KEYS = ("label", "path", "name", "args", "text")
_ID = re.compile(r"[A-Za-z0-9_-]{1,32}")
_PROGRAM_NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")


class Decision(enum.Enum):
    """The three permissions."""

    #: Release without asking.
    ALLOW = "allow"
    #: Release only after an explicit "yes" in a dialog.
    ASK = "ask"
    #: Refuse without asking.
    DENY = "deny"


#: The permissions, strictest first.
STRICTEST = (Decision.DENY, Decision.ASK, Decision.ALLOW)


# Values ------------------------------------------------------------------


@dataclass(frozen=True)
class Text:
    """A text value of a rule: a pattern, where ``*`` is a wildcard, or
    an exact value (``{ exact = "..." }``), where it is not."""

    #: The pattern or the exact text.
    text: str
    #: True for an exact value.
    exact: bool = False

    def match(self, value):
        """Return True if ``value`` (a string) fits; None never does."""
        if value is None:
            return False
        if self.exact:
            return value == self.text
        return Pattern(self.text).match(value)

    def match_path(self, path, verified=True):
        """As :meth:`sesscred.values.Pattern.match_path`."""
        if self.exact:
            if "/" in self.text:
                return verified and path == self.text
            return path is not None and path.rsplit("/", 1)[-1] == self.text
        return Pattern(self.text).match_path(path, verified)

    def __str__(self):
        return f"exactly {self.text!r}" if self.exact else self.text


def home():
    """Your home directory, from the password database: never from
    ``$HOME``, which the program asking can set for ``sesscred-askpass``.
    """
    return pwd.getpwuid(os.getuid()).pw_dir


def expand_home(text):
    """``~/x`` (or ``~``) with your home directory in place of ``~``."""
    if text == "~" or text.startswith("~/"):
        return home().rstrip("/") + text[1:]
    return text


def resolved(path):
    """A path, and where its symbolic links lead if that differs.

    Only full paths are resolved; a name, or a pattern with ``*``, stays
    as it is.
    """
    if not path or not path.startswith("/") or "*" in path:
        return (path,)
    real = os.path.realpath(path)
    return (path,) if real == path else (path, real)


@dataclass(frozen=True)
class Args:
    """Arguments a rule or program wants.

    Written as a string (a pattern matched against the arguments joined
    by spaces), as a list of patterns (one per argument; ``"..."`` at the
    end for any more), or as ``{ exact = ["a", "b"] }`` (exactly these,
    compared as they are).
    """

    #: ``"joined"``, ``"list"`` or ``"exact"``.
    form: str
    #: A :class:`Text` for ``"joined"``; a tuple of strings for the
    #: others (``"list"`` may end with :data:`MORE`).
    value: object

    def match(self, args):
        """Return True if the arguments (a tuple of strings) fit."""
        if self.form == "exact":
            return tuple(args) == self.value
        if self.form == "joined":
            return self.value.match(" ".join(args))
        patterns = self.value
        if patterns and patterns[-1] == MORE:
            patterns = patterns[:-1]
            args = args[: len(patterns)]
        return len(patterns) == len(args) and all(
            a == "" if p == "" else Pattern(p).match(a)
            for p, a in zip(patterns, args)
        )

    def __str__(self):
        if self.form == "joined":
            return str(self.value)
        words = " ".join(repr(a) for a in self.value)
        return f"exactly [{words}]" if self.form == "exact" else f"[{words}]"


# Programs and rules -----------------------------------------------------


@dataclass(frozen=True)
class Program:
    """A ``[program.NAME]`` table."""

    #: The NAME.
    name: str
    #: What it is, a path pattern (``path``) or a recognised name
    #: (``name``, such as ``flatpak:org.example.App``), a :class:`Text`.
    path: Optional[Text] = None
    ident: Optional[Text] = None
    #: Its arguments, if they tell it apart (:class:`Args`), or None.
    args: Optional[Args] = None
    #: Shown in dialogs instead of its path.
    label: Optional[str] = None
    #: Shown in dialogs instead of what it does; ``{command}`` in it
    #: becomes that.
    text: Optional[str] = None
    #: The file it is in (a ``pathlib.Path``), or None.
    file: object = None

    @property
    def title(self):
        """The label, or the name."""
        return self.label or self.name

    def fits(self, step):
        """Return every argument list that goes with a step the program
        fits (a tuple of them, empty if it does not fit).

        A step fits by its recognised name with its recognised arguments,
        or by its own executable with all its arguments: a rule written
        before a ``[recognize]`` entry existed keeps working, and a deny
        for ``java`` still covers every jar. Both may fit, so a rule's own
        ``args`` are to be tried against each.
        """
        r = step.recognized
        tries = []
        if self.ident is not None:
            # A recogniser's identity, or a verified name: not one a
            # process gave itself, nor one inferred from it.
            # A script is a file, not an identity: only if its place is
            # sure.
            p = step.process
            script = r.name.startswith("/") or (
                p.kind == "script" and r.name == p.path
            )
            given = r.by is not None and not script
            sure = (r.verified or given) and not r.inferred
            tries.append((sure and self.ident.match(r.name), r.args))
        else:
            tries.append((self._path_fits(r.name, r.verified), r.args))
            p = step.process
            exe = p.exe if p.exe is not None else (p.argv[0] if p.argv else "")
            tries.append(
                (self._path_fits(exe, p.exe is not None), step.raw_args)
            )
        out = []
        for ok, args in tries:
            if (
                ok
                and args not in out
                and (self.args is None or self.args.match(args))
            ):
                out.append(args)
        return tuple(out)

    def _path_fits(self, path, verified):
        """True if ``path`` fits :attr:`path`, either of them with its
        symbolic links resolved (DESIGN §7b.2)."""
        if not path:
            return False
        mine = [self.path]
        if not self.path.exact or "/" in self.path.text:
            mine += [
                Text(real, self.path.exact)
                for real in resolved(self.path.text)[1:]
            ]
        # Only a path the kernel gave can be resolved: a name a process
        # gave itself is a claim.
        theirs = resolved(path) if verified else (path,)
        return any(m.match_path(c, verified) for m in mine for c in theirs)

    def describe(self):
        """The program in words, for messages."""
        what = str(self.ident if self.ident is not None else self.path)
        if self.args is not None:
            what += f" with arguments {self.args}"
        return what


@dataclass(frozen=True)
class Rule:
    """One ``[[rule]]`` table."""

    #: Its ``id``: records and a kind's memory go by it. None until the
    #: file is next saved, for a rule typed by hand.
    id: Optional[str]
    #: ``allow``, ``ask`` or ``deny``.
    action: str
    #: A program name, :data:`NONE` (no program), or None (any).
    program: Optional[str] = None
    args: Optional[Args] = None
    #: A tool name, :data:`NONE` (no tool), or None (any).
    tool: Optional[str] = None
    command: Optional[Args] = None
    #: Origins (a tuple of :data:`~sesscred.recognize.ORIGINS`), or None.
    origins: Optional[tuple] = None
    #: (program name, :class:`Args` or None), or None.
    under: Optional[tuple] = None
    only: bool = False
    #: :class:`Text` objects, or None (any domain).
    domains: Optional[tuple] = None
    #: A :class:`Text` (exactly ``""``: no user), or None (any user).
    user: Optional[Text] = None
    note: Optional[str] = None
    #: The kind's name, or None for a plain rule.
    type: Optional[str] = None
    #: The kind's own settings, checked.
    settings: dict = field(default_factory=dict, compare=False)
    #: The file it is in (a ``pathlib.Path``), None for the rules file.
    file: object = field(default=None, compare=False)
    #: Its position in that file, from 1.
    index: int = field(default=0, compare=False)
    #: False in a package file not approved, where ``allow`` decides
    #: ``ask``.
    approved: bool = field(default=True, compare=False)

    @property
    def decision(self):
        """What the rule decides (an unapproved allow is an ask)."""
        if self.action == "allow" and not self.approved:
            return Decision.ASK
        return Decision(self.action)

    def where(self):
        """Where the rule is, for messages: ``rule 3`` or ``rule 2 of
        50-backup.toml``."""
        if self.file is None:
            return f"rule {self.index}"
        return f"rule {self.index} of {display(self.file.name, 80)}"


# Checking tables ----------------------------------------------------------


def new_id():
    """A new rule ``id``."""
    return secrets.token_hex(4)


def _string(value, what):
    if not isinstance(value, str) or not value:
        raise ValueError(f"{what}: expected a non-empty string")
    if any(ord(c) < 32 or c == "\x7f" for c in value):
        raise ValueError(f"{what}: must not contain control characters")
    return value


def check_text(value, what, exact_ok=True):
    """Check a pattern or ``{ exact = "..." }``; return a :class:`Text`."""
    if isinstance(value, dict) and exact_ok:
        if set(value) != {"exact"}:
            raise ValueError(
                f'{what}: expected a pattern or {{ exact = "..." }}'
            )
        return Text(_string(value["exact"], what), exact=True)
    Pattern(_string(value, what))  # checks it
    return Text(value)


def check_args(value, what):
    """Check an ``args`` or ``command``; return an :class:`Args`."""
    if isinstance(value, str):
        if value == "":
            return Args("list", ())
        return Args("joined", check_text(value, what))
    if isinstance(value, dict):
        items = value.get("exact")
        if set(value) != {"exact"} or not isinstance(items, list):
            raise ValueError(f"{what}: expected {{ exact = [...] }}")
        for item in items:
            if not isinstance(item, str):
                raise ValueError(f"{what}: exact arguments must be strings")
        return Args("exact", tuple(items))
    if isinstance(value, list):
        out = []
        for i, item in enumerate(value):
            if not isinstance(item, str):
                raise ValueError(f"{what}, item {i + 1}: expected a string")
            if item == MORE and i != len(value) - 1:
                raise ValueError(f'{what}: "..." is only allowed at the end')
            if item not in ("", MORE):
                check_text(item, f"{what}, item {i + 1}", False)
            out.append(item)
        if out and out[-1] == "":
            raise ValueError(
                f'{what}: "" cannot be the last: empty arguments at the end '
                "of a command line are not seen"
            )
        return Args("list", tuple(out))
    raise ValueError(
        f"{what}: expected a pattern, a list of patterns or "
        "{ exact = [...] }"
    )


def check_program(name, table, file=None):
    """Check a ``[program.NAME]`` table; return a :class:`Program`.

    Raises:
        ValueError: With a message for the user.
    """
    from .schema import suggestion

    if not _PROGRAM_NAME.fullmatch(name) or name == NONE:
        raise ValueError(
            "expected a name of letters, digits, '.', '_' or '-' (at most "
            f'64), not "{NONE}"'
        )
    if not isinstance(table, dict):
        raise ValueError("must be a table")
    for key in table:
        if key not in PROGRAM_KEYS:
            raise ValueError(
                f'unknown key "{key}"' + suggestion(key, PROGRAM_KEYS)
            )
    if ("path" in table) == ("name" in table):
        raise ValueError(
            'needs one of "path" (a file or program name) or "name"'
        )
    kw = {}
    if "path" in table:
        path = check_text(table["path"], "path")
        kw["path"] = Text(expand_home(path.text), path.exact)
    else:
        kw["ident"] = check_text(table["name"], "name")
    if "args" in table:
        kw["args"] = check_args(table["args"], "args")
    for key in ("label", "text"):
        if key in table:
            kw[key] = _string(table[key], key)
    return Program(name, file=file, **kw)


def _one_or_list(value, what, check):
    if isinstance(value, list):
        if not value:
            raise ValueError(f"{what}: expected at least one")
        return tuple(check(v, what) for v in value)
    return (check(value, what),)


def check_rule(table, kinds=None, file=None, index=0):
    """Check a ``[[rule]]`` table; return a :class:`Rule`.

    Program names are checked later, against the programs of the files
    (:func:`check_names`).

    Args:
        table: The table.
        kinds: Kind name to :class:`Kind` subclass; default
            :data:`KINDS`.
        file: The file, for :attr:`Rule.file`.
        index: Its position.

    Raises:
        ValueError: With a message for the user.
    """
    from .schema import check_table, suggestion

    kinds = KINDS if kinds is None else kinds
    if not isinstance(table, dict):
        raise ValueError("must be a table")
    kind = None
    if "type" in table:
        name = table["type"]
        if not isinstance(name, str) or name not in kinds:
            raise ValueError(
                f'type: no kind of rule "{name}" is installed'
                + suggestion(str(name), kinds)
            )
        kind = kinds[name]
    own = set(kind.SETTINGS) if kind else set()
    for key in table:
        if key not in RULE_KEYS and key not in own:
            raise ValueError(
                f'unknown key "{key}"' + suggestion(key, (*RULE_KEYS, *own))
            )
    if "action" not in table:
        raise ValueError('missing required key "action"')
    action = table["action"]
    if action not in ACTIONS:
        raise ValueError('action: expected "allow", "ask" or "deny"')
    kw = {"action": action}
    if "id" in table:
        if not isinstance(table["id"], str) or not _ID.fullmatch(table["id"]):
            raise ValueError("id: expected up to 32 letters, digits, - or _")
    kw["id"] = table.get("id")
    for key in ("program", "tool"):
        if key in table:
            kw[key] = _string(table[key], key)
    for key in ("args", "command"):
        if key in table:
            kw[key] = check_args(table[key], key)
    if "args" in table and kw.get("program", NONE) == NONE:
        raise ValueError("args: needs a program")
    if "command" in table and kw.get("tool", NONE) == NONE:
        raise ValueError("command: needs a tool")
    if "from" in table:

        def origin(v, what):
            if v not in ORIGINS:
                raise ValueError(
                    f"{what}: expected one of "
                    + ", ".join(f'"{o}"' for o in ORIGINS)
                )
            return v

        kw["origins"] = _one_or_list(table["from"], "from", origin)
    if "under" in table:
        under = table["under"]
        if isinstance(under, str):
            kw["under"] = (_string(under, "under"), None)
        elif isinstance(under, dict) and set(under) <= {"program", "args"} \
                and "program" in under:  # fmt: skip
            args = under.get("args")
            kw["under"] = (
                _string(under["program"], "under.program"),
                None if args is None else check_args(args, "under.args"),
            )
        else:
            raise ValueError(
                'under: expected a program name or { program = "...", '
                'args = "..." }'
            )
        if kw.get("program", NONE) == NONE:
            raise ValueError("under: needs a program")
    if "only" in table:
        if not isinstance(table["only"], bool):
            raise ValueError("only: expected true or false")
        kw["only"] = table["only"]
        if kw["only"] and kw.get("program", NONE) == NONE:
            raise ValueError("only: needs a program")
    if "domain" in table:
        kw["domains"] = _one_or_list(table["domain"], "domain", check_text)
    if "user" in table:
        value = table["user"]
        if value == {"exact": ""}:
            text = Text("", exact=True)  # a password without a user
        elif isinstance(value, dict):
            text = check_text(value, "user")
        else:
            check_user(_string(value, "user"))
            text = check_text(value, "user")
        kw["user"] = text
    if "note" in table:
        kw["note"] = _string(table["note"], "note")
    if kind is not None:
        problems = []
        body = {k: v for k, v in table.items() if k in own}
        kw["settings"] = check_table(body, kind.SETTINGS, "", problems)
        if problems:
            raise ValueError(problems[0].lstrip(": ").lstrip("."))
        kw["type"] = table["type"]
    return Rule(file=file, index=index, **kw)


def check_names(rules, programs, problems, local=None):
    """Check the program names rules use.

    Args:
        rules: :class:`Rule` objects.
        programs: Name to :class:`Program`.
        problems: List of messages, extended.
        local: For a package file, its own program names: its rules may
            only name those, and they must be full paths without ``*``.
    """
    from .schema import suggestion

    for rule in rules:
        names = []
        if rule.program not in (None, NONE):
            names.append(("program", rule.program))
        if rule.under is not None:
            names.append(("under", rule.under[0]))
        for key, name in names:
            where = rule.where()
            if name not in programs:
                problems.append(
                    f"{where}: {key}: no [program.{name}] is defined"
                    + suggestion(name, programs)
                )
            elif local is not None and name not in local:
                problems.append(
                    f"{where}: {key}: a package file may only name its own "
                    "programs"
                )
        if local is not None and rule.program in (None, NONE):
            problems.append(
                f"{rule.where()}: a rule of a package file must name one "
                "of its programs"
            )
    if local is not None:
        for name in local:
            program = programs[name]
            path = program.path
            if (
                path is None
                or "/" not in path.text
                or (not path.exact and "*" in path.text)
            ):
                problems.append(
                    f"[program.{name}]: a package file's program needs a "
                    'full path without "*"'
                )


# Kinds --------------------------------------------------------------------


@dataclass(frozen=True)
class Holds:
    """A kind's answer: the condition holds."""

    reason: str = ""


@dataclass(frozen=True)
class Ignore:
    """A kind's answer: the condition does not hold; next rule."""

    reason: str = ""


@dataclass(frozen=True)
class DependsOnUser:
    """A kind's answer while the user is not known."""

    reason: str = ""


class Kind:
    """A kind of rule, which adds a condition (DESIGN §7b.8).

    Subclasses set :attr:`TITLE` and :attr:`SETTINGS` (as
    :attr:`sesscred.stores.Store.SETTINGS`) and implement :meth:`check`.
    The plug-in group ``sesscred.rules`` is not open yet: kinds are
    added to :data:`KINDS`.

    Args:
        settings: The rule's own settings, checked.
    """

    #: The kind in words, for the editor.
    TITLE = "Kind of rule"
    #: Its keys (:class:`sesscred.schema.Setting`); not those of
    #: :data:`RULE_KEYS`.
    SETTINGS = {}

    def __init__(self, settings):
        self.settings = settings

    def check(self, request, memory):
        """Say whether the condition holds for a request.

        It must have no side effects: a request is decided more than
        once, and "explain" runs rules on recorded requests.

        Args:
            request: The :class:`Request`.
            memory: What sesscred keeps for this rule (a dict; read
                only here).

        Returns:
            Holds, Ignore or DependsOnUser.
        """
        raise NotImplementedError

    def decided(self, request, outcome, memory):
        """Called once per request the rule decided, when it is over.

        Args:
            request: The :class:`Request`.
            outcome: ``"allowed"``, ``"denied"`` or ``"refused"`` (the
                user said no).
            memory: What sesscred keeps for this rule: a dict this may
                change, saved afterwards.
        """

    def describe(self):
        """The condition in words, for the editor's row."""
        return self.TITLE


#: Kind name to :class:`Kind` subclass.
KINDS = {}


# Deciding -----------------------------------------------------------------


@dataclass(frozen=True)
class Request:
    """What a rule is matched against."""

    #: The :class:`~sesscred.recognize.Facts`.
    facts: object
    domain: str
    #: The user, or None while it is not known.
    user: Optional[str]


#: How a rule fits a request.
FITS, NO, MAYBE = "fits", "no", "maybe"


@dataclass(frozen=True)
class Fit:
    """Whether a rule fits, and why not."""

    #: :data:`FITS`, :data:`NO` or :data:`MAYBE` (it depends on the
    #: user, not yet known).
    result: str
    #: Why it does not fit, or what it depends on; for a kind, its
    #: reason.
    reason: str = ""
    #: The indexes of the steps it named, (program, under).
    named: tuple = ()


def own(programs, rule):
    """The programs a rule may name: those of its own file.

    Args:
        programs: File (a path, None for the rules file) to program name
            to :class:`Program`.
        rule: The :class:`Rule`.
    """
    return programs.get(rule.file, {})


def _args_fit(wanted, found):
    """True if a program fitted (``found``: :meth:`Program.fits`) with
    arguments a rule wants (an :class:`Args`, or None for any)."""
    return any(wanted is None or wanted.match(args) for args in found)


def _steps_for(rule, programs, steps):
    """The (program index, under index or None) pairs fitting a rule."""
    if rule.program is None:
        return [(None, None)]
    if rule.program == NONE:
        return [(None, None)] if not steps else []
    programs = own(programs, rule)
    program = programs[rule.program]
    out = []
    for i, step in enumerate(steps):
        if not _args_fit(rule.args, program.fits(step)):
            continue
        if rule.under is None:
            if not rule.only or len(steps) == 1:
                out.append((i, None))
            continue
        outer = programs[rule.under[0]]
        for j in range(i + 1, len(steps)):
            if not _args_fit(rule.under[1], outer.fits(steps[j])):
                continue
            if not rule.only or len(steps) == 2:
                out.append((i, j))
    return out


def fit(rule, programs, request, memory=None, kinds=None):
    """Return how a rule fits a request (a :class:`Fit`).

    Args:
        rule: The :class:`Rule`.
        programs: File to program name to :class:`Program` (see
            :func:`own`).
        request: The :class:`Request`.
        memory: Rule id to what sesscred keeps for it, for kinds.
        kinds: Kind name to class; default :data:`KINDS`.
    """
    f = request.facts
    if rule.tool is not None:
        if rule.tool == NONE:
            if f.tool is not None:
                return Fit(NO, f"asked through {f.tool}")
        elif f.tool != rule.tool:
            return Fit(NO, f"not through {rule.tool}")
        elif rule.command is not None and not rule.command.match(f.command):
            return Fit(NO, "another command")
    if rule.origins is not None and f.origin not in rule.origins:
        return Fit(NO, f"started from {f.origin}")
    if rule.domains is not None and not any(
        d.match(request.domain) for d in rule.domains
    ):
        return Fit(NO, "another domain")
    pairs = _steps_for(rule, programs, f.steps)
    if not pairs:
        if rule.program == NONE:
            return Fit(NO, "a program of yours is asking")
        if rule.under is not None:
            return Fit(NO, f"{rule.program} not run by {rule.under[0]}")
        return Fit(NO, f"not {rule.program}")
    named = tuple(i for i in pairs[0] if i is not None)
    result = FITS
    reason = ""
    if rule.user is not None:
        if request.user is None:
            result, reason = MAYBE, "the user is not known yet"
        elif not rule.user.match(request.user):
            return Fit(NO, "another user")
    if rule.type is not None:
        kinds = KINDS if kinds is None else kinds
        kind = kinds[rule.type](rule.settings)
        mem = dict((memory or {}).get(rule.id, {}))
        answer = kind.check(request, mem)
        if isinstance(answer, Ignore):
            return Fit(NO, answer.reason or "its condition does not hold")
        if isinstance(answer, DependsOnUser):
            if request.user is not None:
                raise ValueError(
                    f"{rule.where()}: kind {rule.type} said it depends on "
                    "the user, who is known"
                )
            result, reason = MAYBE, answer.reason
        elif not isinstance(answer, Holds):
            raise ValueError(
                f"{rule.where()}: kind {rule.type} gave no answer"
            )
        elif result == FITS:
            reason = answer.reason
    return Fit(result, reason, named)


#: Why an allow is an ask when the chain changed or is not whole.
UNREAD = "the processes asking changed or could not all be read"


@dataclass(frozen=True)
class Ruling:
    """What :func:`decide` decided, and why."""

    #: The permission.
    decision: Decision
    #: The rule that decided, or None (``otherwise``).
    rule: Optional[Rule] = None
    #: The steps that rule named, as indexes into the facts' steps.
    named: tuple = ()
    #: Each rule tried before it, with its :class:`Fit`.
    walk: tuple = ()
    #: The decisions possible once the user is known (a frozenset).
    possible: frozenset = frozenset()
    #: ``otherwise``, as decided.
    otherwise: str = "ask"
    #: The rule's reason from its kind, if any.
    reason: str = ""
    #: The :class:`Program` the rule named, for dialogs; or None.
    program: Optional[Program] = None
    #: Why the rule's allow became an ask, or "".
    lowered: str = ""
    #: How the rule's kind failed, when that denied the request, or "".
    failed: str = ""

    def lower(self, why=UNREAD):
        """This ruling with an allow made an ask, saying why."""
        if self.decision is not Decision.ALLOW:
            return self
        from dataclasses import replace

        return replace(self, decision=Decision.ASK, lowered=why,
                       possible=self.possible | {Decision.ASK})  # fmt: skip

    @property
    def provisional(self):
        """Whether this is a deny that knowing the user could lift. The
        caller must then decide again when the user is known."""
        return self.decision is Decision.DENY and self.possible != {
            Decision.DENY
        }

    def explain(self):
        """The reason, as text for messages and commands."""
        if self.rule is None:
            text = f'no rule covers it; otherwise = "{self.otherwise}"'
        elif self.failed:
            text = (
                f"{self.rule.where()} could not be checked "
                f"({display(self.failed, 100)}): deny"
            )
        else:
            text = f"{self.rule.where()} says {self.rule.action}"
            if self.rule.decision.value != self.rule.action:
                text += " (its file is not approved yet: ask)"
            if self.reason:
                text += f" ({display(self.reason, 100)})"
            if self.rule.note:
                text += f". Note: {display(self.rule.note, 200)}"
        if self.lowered:
            text += f"; ask, since {self.lowered}"
        return text


def decide(rules, programs, request, otherwise="ask", memory=None,
           kinds=None):  # fmt: skip
    """Walk the rules for a request (DESIGN §7b.5).

    The first rule that fits decides. While the user is not known, a
    rule that depends on it is passed over but remembered: the request
    may be refused early only if no rule before the deciding one may
    fit (:attr:`Ruling.provisional`).

    Args:
        rules: The :class:`Rule` objects, in order.
        programs: File to program name to :class:`Program` (see
            :func:`own`).
        request: The :class:`Request`.
        otherwise: ``"ask"``, ``"allow"`` or ``"deny"``.
        memory: Rule id to what sesscred keeps for it.
        kinds: Kind name to class; default :data:`KINDS`.

    A kind that fails denies the request, naming the rule: passing it
    over could lose a deny (DESIGN §7b.8).

    Returns:
        Ruling: The decision.
    """
    walk, maybe = [], set()
    for rule in rules:
        try:
            f = fit(rule, programs, request, memory, kinds)
        except Exception as e:  # noqa: BLE001 - a kind: deny, never skip
            if rule.type is None:
                raise
            deny = Decision.DENY
            return Ruling(
                deny, rule, (), tuple(walk), frozenset({deny}), otherwise,
                failed=f"its kind {rule.type} failed: {type(e).__name__}",
            )  # fmt: skip
        if f.result == FITS:
            program = None
            if rule.program not in (None, NONE):
                program = own(programs, rule).get(rule.program)
            return Ruling(
                rule.decision, rule, f.named, tuple(walk),
                frozenset(maybe | {rule.decision}), otherwise, f.reason,
                program,
            )  # fmt: skip
        walk.append((rule, f))
        if f.result == MAYBE:
            maybe.add(rule.decision)
    decision = Decision(otherwise)
    return Ruling(decision, None, (), tuple(walk),
                  frozenset(maybe | {decision}), otherwise)  # fmt: skip


# Describing ---------------------------------------------------------------

#: The rules file example (``sesscred rule example``).
EXAMPLE = """\
# sesscred rules: ~/.config/sesscred/rules.toml
# Who gets which credential. The first rule that fits a request decides;
# when none does, otherwise does. Dialogs and the editor write this file
# (comments are not kept: use note). Check it with: sesscred config check
# See which rule decides a request with: sesscred rule explain DOMAIN

otherwise = "ask"          # allow, ask or deny

# Programs: what asks. A path with "/" is a file (a script or program),
# a name without one matches that program anywhere. See what sesscred
# makes of a request with: sesscred requester

[program.nas]
label = "NAS mount script"         # shown in dialogs
path = "~/bin/nas.sh"

[program.backup]
path = "~/bin/backup.sh"

[program.rsync]
path = "rsync"

# Rules: everything left out fits anything.

[[rule]]                   # nas.sh may sudo mount /mnt/..., from cron
program = "nas"
tool = "sudo"
command = "mount /mnt/*"
from = "cron"
domain = "myhost[sudo]"
action = "allow"

[[rule]]                   # anything else nas.sh does with sudo: ask
program = "nas"
domain = "myhost[sudo]"
action = "ask"
note = "check the mount point"

[[rule]]                   # rsync, but only when backup.sh runs it
program = "rsync"
under = "backup"
tool = "ssh"
domain = "nas[ssh]"
action = "allow"

[[rule]]                   # sudo apt typed in a terminal: ask
program = "none"
tool = "sudo"
command = "apt *"
from = "terminal"
action = "ask"
"""


def _quoted(text, limit=60):
    return '"' + display(text, limit) + '"'


def user_words(user):
    """A rule's user (a :class:`Text`), for messages."""
    if user.exact and not user.text:
        return "no user"
    return display(str(user), 40)


def describe_rule(rule, programs):
    """A rule in one line, for ``config explain`` and messages."""
    parts = []
    if rule.program == NONE:
        parts.append("no program of yours")
    elif rule.program is not None:
        program = own(programs, rule).get(rule.program)
        name = display(program.title if program else rule.program, 60)
        if rule.args is not None:
            name += f" {display(str(rule.args), 60)}"
        if rule.under is not None:
            name += f" run by {display(rule.under[0], 60)}"
        if rule.only:
            name += " alone"
        parts.append(name)
    else:
        parts.append("any program")
    if rule.tool == NONE:
        parts.append("asking itself")
    elif rule.tool is not None:
        tool = f"through {display(rule.tool, 30)}"
        if rule.command is not None:
            tool += f" {display(str(rule.command), 60)}"
        parts.append(tool)
    if rule.origins is not None:
        parts.append("from " + "/".join(rule.origins))
    what = "any credential"
    if rule.domains is not None:
        what = ", ".join(_quoted(str(d)) for d in rule.domains)
    if rule.user is not None:
        what = f"{user_words(rule.user)} @ {what}"
    parts.append(what)
    if rule.type is not None:
        parts.append(f"[{display(rule.type, 30)}]")
    text = f"{rule.where()}: " + ", ".join(parts) + f" -> {rule.action}"
    if rule.decision.value != rule.action:
        text += " (file not approved: ask)"
    if rule.note:
        text += f"  ({display(rule.note, 80)})"
    return text


# Warnings (DESIGN §7b.7) ------------------------------------------------


def _star_covers(a, b):
    """True if every text the pattern ``b`` matches, ``a`` matches too.

    ``b``'s stars are taken for a character no literal equals, which
    only a star of ``a`` can take; sound for ``*``-only patterns."""
    marker = "\x00"
    return Pattern(a).match(b.replace("*", marker))


def _star_meets(a, b):
    """True if some text both patterns match (``*``-only patterns)."""
    if "*" not in a:
        return Pattern(b).match(a)
    if "*" not in b:
        return Pattern(a).match(b)
    pa, sa = a.split("*")[0], a.split("*")[-1]
    pb, sb = b.split("*")[0], b.split("*")[-1]
    return (pa.startswith(pb) or pb.startswith(pa)) and (
        sa.endswith(sb) or sb.endswith(sa)
    )


def _text_covers(a, b):
    if a is None:
        return True
    if b is None:
        return False
    if a.exact:
        return b.exact and a.text == b.text
    if b.exact:
        return Pattern(a.text).match(b.text)
    return _star_covers(a.text, b.text)


def _text_meets(a, b):
    if a is None or b is None:
        return True
    if a.exact and b.exact:
        return a.text == b.text
    if a.exact:
        return Pattern(b.text).match(a.text)
    if b.exact:
        return Pattern(a.text).match(b.text)
    return _star_meets(a.text, b.text)


def _args_covers(a, b):
    if a is None:
        return True
    if b is None:
        return False
    if a == b:
        return True
    if a.form == "joined":
        if b.form == "joined":
            return _text_covers(a.value, b.value)
        if b.form == "exact":
            return a.value.match(" ".join(b.value))
    return False


def _args_meets(a, b):
    if a is None or b is None or a == b:
        return True
    if a.form == "exact" and b.form == "exact":
        return a.value == b.value
    if a.form == "exact":
        return b.match(a.value)
    if b.form == "exact":
        return a.match(b.value)
    if a.form == "joined" and b.form == "joined":
        return _text_meets(a.value, b.value)
    return True


def _domains_cover(a, b):
    if a is None:
        return True
    if b is None:
        return False
    return all(any(_text_covers(x, y) for x in a) for y in b)


def _domains_meet(a, b):
    if a is None or b is None:
        return True
    return any(_text_meets(x, y) for x in a for y in b)


def covers(a, b):
    """True if every request rule ``b`` fits, rule ``a`` fits too.

    A rule with a kind may not apply, so it covers nothing. Program
    names are compared by name: two programs whose paths happen to
    match the same files are not taken for one.
    """
    if a.type is not None:
        return False
    if a.program is not None and (
        a.program != b.program or (a.program != NONE and a.file != b.file)
    ):
        return False
    if not _args_covers(a.args, b.args):
        return False
    if a.tool is not None and a.tool != b.tool:
        return False
    if not _args_covers(a.command, b.command):
        return False
    if a.origins is not None and (
        b.origins is None or not set(b.origins) <= set(a.origins)
    ):
        return False
    if a.under is not None and (
        b.under is None
        or a.under[0] != b.under[0]
        or a.file != b.file
        or not _args_covers(a.under[1], b.under[1])
    ):
        return False
    if a.only and not (b.only and a.under == b.under):
        return False
    if not _domains_cover(a.domains, b.domains):
        return False
    return _text_covers(a.user, b.user)


def meets(a, b, programs):
    """True if some request may fit both rules (conservative: when it
    cannot be told, they may)."""
    if a.program is not None and b.program is not None:
        if (a.program == NONE) != (b.program == NONE):
            return False
        if a.program != b.program or a.file != b.file:
            pa = own(programs, a).get(a.program)
            pb = own(programs, b).get(b.program)
            if pa is not None and pb is not None and pa.path and pb.path \
                    and not _text_meets(pa.path, pb.path):  # fmt: skip
                return False
    same = a.program == b.program and a.file == b.file
    if same and not _args_meets(a.args, b.args):
        return False
    if a.tool is not None and b.tool is not None and a.tool != b.tool:
        return False
    if a.tool == b.tool and not _args_meets(a.command, b.command):
        return False
    if (
        a.origins is not None
        and b.origins is not None
        and not (set(a.origins) & set(b.origins))
    ):
        return False
    if not _domains_meet(a.domains, b.domains):
        return False
    return _text_meets(a.user, b.user)


@dataclass(frozen=True)
class Warning:
    """Something the editor and ``config check`` point out about a rule."""

    #: The rule it is about.
    rule: Rule
    #: ``"never"`` (it never applies) or ``"partly"`` (an earlier rule
    #: with another action takes part of it).
    kind: str
    #: The earlier rule.
    by: Rule

    def __str__(self):
        if self.kind == "never":
            return (
                f"{self.rule.where()} never applies: {self.by.where()} "
                "already matches all of it"
            )
        return (
            f"{self.rule.where()} is partly overridden: {self.by.where()} "
            f"({self.by.action}) comes first for some requests"
        )


def warnings(rules, programs):
    """Return the :class:`Warning` objects for a rule list, in order.

    Rules are compared one pair at a time: a rule covered only by
    several earlier ones together is not found.
    """
    out = []
    for k, rule in enumerate(rules):
        partly = None
        for earlier in rules[:k]:
            if covers(earlier, rule):
                out.append(Warning(rule, "never", earlier))
                partly = None
                break
            if (
                partly is None
                and earlier.action != rule.action
                and meets(earlier, rule, programs)
            ):
                partly = earlier
        if partly is not None:
            out.append(Warning(rule, "partly", partly))
    return out
