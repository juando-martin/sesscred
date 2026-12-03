# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""What the requester editor does, without a toolkit (DESIGN §8.8).

A :class:`Model` is the configuration and the recorded requests; a
:class:`Draft` is a requester being defined from a request, or one of a
requester file being changed. Nothing here uses the cache, the stores or
the session lock. A recorded request proves nothing (any program of the
user's could have written it): a draft starts with no permission.
"""

import difflib
import os
import re
import tempfile
import time
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Optional

from .. import recent, reqfiles
from ..config import (
    _is_standard,
    _name,
    config_path,
    load,
    parse,
    standard_path,
)
from ..define import (
    ANY_ARGS,
    EXACT,
    Changed,
    Refused,
    _problem,
    build_chain,
    preview,
    running,
    unsure,
    warnings,
    write,
)
from ..errors import ConfigError, SesscredError
from ..policy import Decision, decide
from ..process import Process
from ..recent import SeenProcess
from ..requester import (
    AGENTS,
    DEFAULT_PRIORITY,
    PERMISSIONS,
    SHOW_COMMAND,
    SHOW_LABEL,
    Requester,
    matching,
)
from ..values import cut, display
from ..wording import short
from .mainfile import MainFile, toml_table

#: A TOML string of one line.
_STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"|' r"'[^'\n]*'")
#: Commands shown of those running now that a draft matches.
SHOWN_RUNNING = 5


def toml_file(name, table):
    """The text of a requester file (a ``[requester.NAME]`` table)."""
    return toml_table(("requester", name), table)


def has_comments(text):
    """True if TOML text has a comment, or may have: with a string of
    several lines, any ``#`` counts."""
    if '"""' in text or "'''" in text:
        return "#" in text
    return "#" in _STRING.sub("", text)


#: Nanoseconds after a file's state is first seen that it must be read
#: again, unchanged, before that state is trusted without reading it.
SETTLED = 2_000_000_000

#: The clock for :data:`SETTLED`: the local one, never the file's.
_clock = time.monotonic_ns


def check_unchanged(path, text):
    """Check that a file is still what was read.

    Args:
        path: The file.
        text: What was read, ``""`` if there was none.

    Raises:
        sesscred.define.Changed: It changed.
    """
    try:
        now = Path(path).read_bytes().decode("utf-8")
    except FileNotFoundError:
        now = ""
    except (OSError, UnicodeDecodeError):
        now = None
    if now != text:
        raise Changed(f"{path} changed meanwhile")


def prepare(main, main_text, file, name, table, new=True):
    """Check a requester file to be written, and the configuration with
    it.

    Args:
        main: The main configuration file.
        main_text: What was read from it.
        file: The file to write (a ``pathlib.Path``).
        name: The requester's name.
        table: Its table.
        new: It is a new requester, in a new file.

    Returns:
        tuple: (the file's text, the configuration with it).

    Raises:
        sesscred.define.Refused: It cannot be written, and why.
    """
    check_unchanged(main, main_text)
    if new:
        try:
            _name(name)
        except ValueError as e:
            raise Refused(f"the name: {e}") from None
        if name.startswith("."):
            raise Refused("the name: files starting with . are ignored")
        if os.path.lexists(file):
            raise Refused(f"{file} already exists")
    text = toml_file(name, table)
    try:
        size = len(text.encode("utf-8"))
        same = tomllib.loads(text) == {"requester": {name: table}}
    except UnicodeEncodeError:
        raise Refused("something is not valid UTF-8") from None
    except tomllib.TOMLDecodeError:
        same = False
    if not same:
        raise Refused("the file would not be what was intended")
    if size > reqfiles.MAX_SIZE:
        raise Refused("the file would be too large")
    try:
        cfg = parse(main_text, main, True, {str(file): {name: table}})
    except ConfigError as e:
        raise Refused("; ".join(e.problems)) from None
    return text, cfg


@dataclass(frozen=True)
class Item:
    """A requester of the configuration."""

    #: Its name.
    name: str
    #: Its priority.
    priority: int
    #: Its file, or None if in the main one.
    path: Optional[Path]
    #: Why the editor cannot change it; empty if it can.
    read_only: str
    #: True if it has a ``final`` deny.
    final: bool = False


@dataclass
class Row:
    """A process of a draft."""

    #: The process (:class:`~sesscred.recent.SeenProcess`).
    process: SeenProcess
    #: True if the chain names it.
    ticked: bool
    #: :data:`~sesscred.define.EXACT`, :data:`~sesscred.define.ANY_ARGS`,
    #: or a pattern.
    args: object = EXACT


class Model:
    """The configuration and the recorded requests."""

    def __init__(self, config=None):
        """Load them.

        Args:
            config: Configuration file, as for :func:`sesscred.config.load`.
        """
        self.config = config
        self.seen = []
        #: Why the recorded requests could not be read last time, or "".
        self.seen_error = ""
        self.reload()

    def reload(self):
        """Read everything again."""
        self._running = None
        self.path, _ = config_path(self.config)
        #: The problem of the configuration, or "". Nothing can then be
        #: changed: a bad file stops sesscred, and must not be added to.
        self.error = ""
        # The recorded requests are kept if they cannot be read again.
        self.cfg, self.text = None, ""
        try:
            self.cfg = load(self.config)
            if self.cfg.path is not None:
                self.text = Path(self.path).read_bytes().decode("utf-8")
        except (ConfigError, OSError, UnicodeDecodeError) as e:
            self.error = str(e)
            self.cfg, self.seen, self.seen_error = None, [], ""
            return
        self._load_seen()

    def _load_seen(self):
        """Read the recorded requests; if that fails, keep those read, and
        say why in :attr:`seen_error`. Either way only those that
        ``remember_requests`` allows are kept: erasing the others may have
        failed (it says nothing)."""
        mode = self.cfg.remember_requests
        try:
            recent.purge(mode=mode)
            self.seen = recent.load()
        except (SesscredError, OSError) as e:
            self.seen_error = str(e) or type(e).__name__
        else:
            self.seen_error = ""
        if mode == "none":
            self.seen = []
        elif mode == "saved":
            self.seen = [s for s in self.seen if s.saved]
        else:
            oldest = time.time() - recent.MAX_AGE
            self.seen = [s for s in self.seen if s.saved or s.time > oldest]

    @property
    def running(self):
        """The requester chains of the running processes, read once."""
        if self._running is None:
            self._running = running(self.cfg.wrappers)
        return self._running

    def directory(self):
        """The directory for requester files; it may not exist yet.

        Raises:
            sesscred.define.Refused: The configuration has none.
        """
        if self.cfg.requester_dir is not None:
            return self.cfg.requester_dir
        try:
            if _is_standard(self.path):
                return standard_path().parent / reqfiles.DIRECTORY
        except OSError:
            pass
        raise Refused(
            f"{self.path} has no directory of requester files: add "
            'requester_dir = "PATH" before its first [table]'
        )

    def items(self):
        """The requesters (:class:`Item`), by priority, then name."""
        out = []
        if self.cfg is None:
            return out
        for d in self.cfg.definitions:
            path = self.cfg.requester_files.get(d.name)
            reason = ""  # changed in the main file, comments kept
            if path is not None:
                _, _, reason = self._file(d.name, path)
            final = d.final
            out.append(Item(d.name, d.priority, path, reason, final))
        return sorted(out, key=lambda i: (-i.priority, i.name))

    def related_requesters(self, seen):
        """Requester names matching a recorded request.

        Returns ``(matching, deciding)``. ``deciding`` is the requester
        that the policy says decides, if any.
        """
        if self.cfg is None:
            return (), None
        matched = matching(self.cfg.definitions, seen.processes)
        deciding = ruling(self.cfg, seen).requester if seen.domain else None
        # A requester with a chain match but no target for this domain is
        # still a useful relation. Only a verdict/blocked/trusted ruling can
        # be the deciding requester.
        return tuple(d.name for d in matched), (
            deciding.name if deciding is not None else None
        )

    def related_requests(self, item):
        """Indexes of recorded requests whose chain matches ``item``."""
        if self.cfg is None:
            return ()
        definition = next(
            (d for d in self.cfg.definitions if d.name == item.name), None
        )
        if definition is None:
            return ()
        return tuple(
            i
            for i, seen in enumerate(self.seen)
            if definition.match(seen.processes)
        )

    def _file(self, name, path):
        """Return (text, table, why it cannot be changed or "")."""
        try:
            text = path.read_bytes().decode("utf-8")
            tables = tomllib.loads(text).get("requester", {})
            table = tables[name]
        except (OSError, ValueError, KeyError, RecursionError):
            return "", {}, "its file cannot be read"
        if len(tables) > 1:
            return text, table, "its file has several requesters"
        if has_comments(text):
            return text, table, "its file has comments, which would be lost"
        return text, table, ""

    def config_with(self, files):
        """The configuration with some requester files replaced.

        Args:
            files: File path to its requester tables, or None to leave
                the file out.

        Raises:
            sesscred.errors.ConfigError: It would be invalid.
        """
        return parse(self.text, self.path, True, files)

    def from_request(self, seen):
        """A :class:`Draft` for a recorded request."""
        rows = [
            Row(p, p.script or i == 0) for i, p in enumerate(seen.processes)
        ]
        return Draft(self, seen=seen, rows=rows)

    def from_item(self, item):
        """A :class:`Draft` to change a requester of a file.

        Raises:
            sesscred.define.Refused: It cannot be changed.
        """
        if item.read_only:
            raise Refused(f"{item.name}: {item.read_only}")
        if item.path is None:
            table = self._main_table(item.name)
            draft = Draft(
                self, name=item.name, base=table, file=self.path,
                old_text=self.text, in_main=True,
            )  # fmt: skip
            draft.take(table)
            return draft
        text, table, reason = self._file(item.name, item.path)
        if reason:  # when it was listed there was none
            raise Changed(f"{item.name} changed meanwhile: {reason}")
        draft = Draft(
            self, name=item.name, base=table, file=item.path, old_text=text
        )
        draft.take(table)
        return draft

    def _main_table(self, name):
        """The table of a requester of the main file, as read.

        Raises:
            sesscred.define.Refused: It is not there.
        """
        try:
            return MainFile(self.text).data["requester"][name]
        except (KeyError, TypeError):
            raise Changed(
                f"[requester.{name}] is not in {self.path}"
            ) from None

    def remove_requests(self, records):
        """Erase some recorded requests, and read the others again.

        Returns:
            int: How many were not found: erased, expired or saved
            meanwhile.

        Raises:
            sesscred.define.Refused: They may still be there, and why.
        """
        try:
            missing = recent.remove(records)
        except SesscredError as e:
            raise Refused(str(e)) from None
        # Only those erased leave the list: one not found may have been
        # saved meanwhile, and is still there if it cannot be read again.
        kept = {id(s) for s in missing}
        gone = {id(s) for s in records if id(s) not in kept}
        self.seen = [s for s in self.seen if id(s) not in gone]
        self._load_seen()
        return len(missing)

    def removal(self, item):
        """What removing a requester would change, as text lines.

        Raises:
            sesscred.define.Refused: It cannot be removed.
        """
        if item.read_only:
            raise Refused(f"{item.name}: {item.read_only}")
        check_unchanged(self.path, self.text)
        if item.path is None:
            self._main_table(item.name)  # Changed, said as such
            try:
                after = self._without(item.name).config(self.path)
            except Refused as e:
                raise Refused(f"without it, {e}") from None
            return self._changes(after)
        try:
            after = self.config_with({str(item.path): None})
        except ConfigError as e:
            raise Refused(f"without it, {e}") from None
        return self._changes(after)

    def _without(self, name):
        """The main file without a requester (a :class:`MainFile`)."""
        f = MainFile(self.text)
        self._main_table(name)
        f.unset(("requester",), name)
        return f

    def remove_item(self, item):
        """Remove a requester's file.

        Raises:
            sesscred.define.Refused: It cannot be removed, or changed
                since it was read.
        """
        self.removal(item)
        if item.path is None:
            self._without(item.name).save(self.path)
            return
        _, table, reason = self._file(item.name, item.path)
        if reason or not self._as_loaded(item, table):
            raise Changed(f"{item.path} changed meanwhile; not removed")
        try:
            os.unlink(item.path)
        except OSError as e:
            raise Refused(f"cannot remove it: {e.strerror}") from None

    def _as_loaded(self, item, table):
        """True if a table is the definition that was loaded."""
        try:
            cfg = self.config_with({str(item.path): {item.name: table}})
        except ConfigError:
            return False
        return cfg.requesters[item.name] == self.cfg.requesters[item.name]

    def _changes(self, after):
        """Lines for the recorded requests whose permission changes."""
        out = []
        for s in self.seen:
            if not s.domain:
                continue
            old, new = ruling(self.cfg, s), ruling(after, s)
            if old.decision is not new.decision:
                out.append(
                    f"{display(s.domain, 60)} {who(s)}: "
                    f"{old.decision.value} → {new.decision.value}"
                )
        return out


def who(seen):
    """The user and program of a recorded request, for display."""
    user = f"({display(seen.user, 40)}) " if seen.user else ""
    return user + display(seen.words, 100)


def ruling(cfg, seen):
    """The :class:`~sesscred.policy.Ruling` for a recorded request, by
    its recorded processes."""
    return decide(
        cfg.resolve(seen.domain, seen.user).policy,
        matching(cfg.definitions, seen.processes),
        seen.domain,
        seen.user,
    )


def _process(index, p):
    """A process to show a recorded one in a dialog."""
    exe = None
    if p.verified:
        exe = "/bin/sh" if p.script else p.path
    arguments = p.arg_list
    if arguments is None:
        arguments = tuple((p.args or "").split())
    return Process(
        pid=index + 1, ppid=0, start=0, comm=p.name[:15], exe=exe,
        argv=(p.path, *arguments), cwd=None, tty_nr=0, path=p.path,
        args=p.args or "", kind="script" if p.script else "program",
        arg_list=arguments,
    )  # fmt: skip


@dataclass
class Draft:
    """A requester being written. Its fields are what the view edits."""

    #: The :class:`Model`.
    model: Model
    #: The request it comes from, or None for one being changed.
    seen: Optional[recent.Seen] = None
    #: The processes of the request, nearest first (:class:`Row`).
    rows: list = field(default_factory=list)
    #: Name, and label ("" for none).
    name: str = ""
    label: str = ""
    #: ``"deny"``, ``"ask"``, ``"allow"``, or "" for none.
    permission: str = ""
    #: The permission is only for the request's user.
    this_user: bool = True
    #: Priority, as typed.
    priority: str = str(DEFAULT_PRIORITY)
    #: No priority beats its deny.
    final: bool = False
    #: ``show`` ("" if not set).
    show: str = ""
    #: ``text`` ("" if not set).
    text: str = ""
    #: The program asking for a marked script, or "".
    agent: str = ""
    #: The table, file and text as read of one being changed.
    base: Optional[dict] = None
    file: Optional[Path] = None
    old_text: str = ""
    #: The permission of one being changed is too complex for the editor
    #: and is kept as it is.
    kept: bool = False
    #: It is in the main file (``file``), which is changed in place.
    in_main: bool = False
    #: The file's state when last found unchanged, when that state was
    #: first seen, and whether it is trusted (see ``_check_file``;
    #: writing checks the file anyway).
    checked: Optional[tuple] = field(default=None, repr=False)

    def take(self, table):
        """Take the fields from the table of an existing requester."""
        self.label = table.get("label", "")
        self.priority = str(table.get("priority", DEFAULT_PRIORITY))
        self.final = table.get("final", False)
        self.show = table.get("show", "")
        self.text = table.get("text", "")
        found = [(p, t) for p in PERMISSIONS for t in table.get(p, [])]
        self.kept = len(found) > 1
        if len(found) == 1:
            self.permission = found[0][0]

    @property
    def target(self):
        """The credential the permission is for, as TOML, or None."""
        if self.base is not None:
            for p in PERMISSIONS:
                for t in self.base.get(p, []):
                    return t
            return None
        if not self.seen.domain:
            return None
        if self.this_user and self.seen.user is not None:
            return {"domain": self.seen.domain, "user": self.seen.user}
        return self.seen.domain

    @property
    def processes(self):
        """The processes the chain is made from, nearest first."""
        near = ()
        if self.agent:
            near = (SeenProcess(self.agent, None, False),)
        return (*near, *(r.process for r in self.rows))

    @property
    def choices(self):
        """Index in :attr:`processes` to the arguments choice."""
        first = 1 if self.agent else 0
        out = {0: ANY_ARGS} if self.agent else {}
        for i, row in enumerate(self.rows):
            if row.ticked:
                out[first + i] = row.args
        return out

    def agents(self):
        """The choices of :attr:`agent`; empty if it makes no sense."""
        if self.seen is None or not self.seen.marked:
            return ()
        return ("", *sorted(AGENTS))

    def chain(self):
        """The ``chain`` value.

        Raises:
            sesscred.define.Refused: It cannot be written.
        """
        if self.base is not None:
            return self.base["chain"]
        if not any(r.ticked for r in self.rows):
            raise Refused("select at least one process")
        for row in self.rows:
            if row.ticked and row.args == "":
                raise Refused(
                    f"{display(row.process.name, 60)}: type a pattern for "
                    "its arguments"
                )
            problem = row.ticked and _problem(row.process, row.args)
            if problem:
                raise Refused(f"{display(row.process.name, 60)}: {problem}")
        return build_chain(self.processes, self.choices)

    def shows(self):
        """The possible values of :attr:`show`."""
        try:
            names = [
                os.path.basename(e if isinstance(e, str) else e["path"])
                for e in self.chain()
                if e != "..."
            ]
        except Refused:
            names = []
        names = [n for n in dict.fromkeys(names) if "*" not in n]
        out = ["", SHOW_LABEL, *(SHOW_COMMAND + n for n in names)]
        return out if self.show in out else [*out, self.show]

    def table(self):
        """The ``[requester.NAME]`` table.

        Raises:
            sesscred.define.Refused: It cannot be made, and why.
        """
        try:
            priority = int(self.priority)
        except ValueError:
            raise Refused("the priority must be a number") from None
        out = {"label": self.label} if self.label.strip() else {}
        out["chain"] = self.chain()
        if priority != DEFAULT_PRIORITY:
            out["priority"] = priority
        if self.kept:
            for p in PERMISSIONS:
                if p in self.base:
                    out[p] = self.base[p]
        elif self.permission:
            target = self.target
            if target is None:
                raise Refused("there is no domain for the permission")
            # Those of a request are literal; those of a file are not.
            if self.base is None and "*" in self.seen.domain:
                raise Refused("the domain contains *, a wildcard")
            out[self.permission] = [target]
        if self.final:
            out["final"] = True
        if self.show:
            out["show"] = self.show
        if self.text.strip():
            out["text"] = self.text
        return out

    def path(self):
        """The file to write.

        Raises:
            sesscred.define.Refused: There is no place for it.
        """
        if self.file is not None:
            return self.file
        return self.model.directory() / f"{self.name}.toml"

    def _check_file(self):
        """Check that the file is still what was read, reading it again
        unless its state (device, inode, size and times; as git does, the
        change time too, which no user can set back) is trusted. A state
        is trusted once the file was read again, unchanged, at least
        :data:`SETTLED` after the state was first seen: a write within
        the file system's clock step, which keeps the state, is then
        caught. Only the local clock is used, so a file system whose clock
        is behind changes nothing."""
        try:
            st = os.stat(self.file)
            key = (
                st.st_dev,
                st.st_ino,
                st.st_size,
                st.st_mtime_ns,
                st.st_ctime_ns,
            )
        except OSError:
            key = None
        now = _clock()
        first = now
        if self.checked is not None and key == self.checked[0]:
            if self.checked[2]:
                return
            first = self.checked[1]
        check_unchanged(self.file, self.old_text)
        if key is None:
            self.checked = None
        else:
            self.checked = (key, first, now - first >= SETTLED)

    def _prepare(self):
        if self.file is None and self.name in self.model.cfg.requesters:
            raise Refused(f"[requester.{self.name}] already exists")
        if self.file is not None:
            self._check_file()
        if self.in_main:
            f = MainFile(self.old_text)
            f.set(("requester",), self.name, self.table())
            return f.text, f.config(self.model.path)
        return prepare(
            self.model.path,
            self.model.text,
            self.path(),
            self.name,
            self.table(),
            self.file is None,
        )

    def toml(self):
        """The text of the file.

        Raises:
            sesscred.define.Refused: It cannot be made or the
                configuration would be invalid, and why.
        """
        return self._prepare()[0]

    def config(self):
        """The configuration with this requester.

        Raises:
            sesscred.define.Refused: As :meth:`toml`.
        """
        return self._prepare()[1]

    def problem(self):
        """Why it cannot be saved; empty if it can."""
        try:
            self.config()
        except Refused as e:
            return str(e)
        return ""

    def matches(self):
        """Lines about what the chain matches."""
        try:
            chain = self.chain()
        except Refused:
            return []
        seen, commands = preview(chain, self._records(), self.model.running)
        out = [f"Matches {len(seen)} of {len(self.model.seen)} recorded"]
        if not commands:
            out.append("Running now: none")
        for command in commands[:SHOWN_RUNNING]:
            out.append("Running now: " + display(command, 120))
        if len(commands) > SHOWN_RUNNING:
            out.append(f"… and {len(commands) - SHOWN_RUNNING} more")
        return out

    def notes(self):
        """Remarks on what the definition means."""
        if self.base is not None:
            return (
                ["its permissions can only be changed in the file"]
                if self.kept
                else []
            )
        try:
            chain = self.chain()
        except Refused:
            return []
        out = warnings(self.processes, self.choices, chain)
        if chain[-1] == "..." and min(self.choices) > 0:
            out.append("it also means anything these run")
        if not self.seen.domain:
            out.append("the request has no domain, so it can only be defined")
        return out

    def _records(self):
        """The recorded requests; the draft's own with the program that
        asks for it, if any, as the real one will have it."""
        return [
            replace(s, processes=self.processes) if s is self.seen else s
            for s in self.model.seen
        ]

    def rulings(self):
        """The permission of each recorded request, before and after.

        Returns:
            list: (:class:`~sesscred.recent.Seen`, ruling before, ruling
            after, names that may change it), of those with a domain.

        Raises:
            sesscred.define.Refused: As :meth:`config`.
        """
        after = self.config()
        return [
            (
                s,
                ruling(self.model.cfg, s),
                ruling(after, s),
                unsure(after, s),
            )
            for s in self._records()
            if s.domain
        ]

    def overrides(self):
        """The denies of others that its allow lifts, as text lines.

        Raises:
            sesscred.define.Refused: As :meth:`config`.
        """
        out = []
        after = self.config()
        for s in self._records():
            if not s.domain:
                continue
            # Also the users that definitions name: an allow for any
            # user covers them.
            users = {u for d in after.definitions for u in d.users(s.domain)}
            for user in (s.user, *sorted(users - {s.user})):
                one = replace(s, user=user)
                now = ruling(after, one)
                if (
                    now.decision is not Decision.ALLOW
                    or now.requester is None
                    or now.requester.name != self.name
                ):
                    continue
                denied = [
                    d.name
                    for d in now.overridden
                    if d.verdict(s.domain, user) == "deny"
                ]
                if denied:
                    out.append(
                        f"{display(s.domain, 60)} {who(one)}: allowed over "
                        f"the deny of {', '.join(denied)}"
                    )
        return list(dict.fromkeys(out))

    def dialog(self):
        """The text of the dialog for the request, as it would appear.

        Raises:
            sesscred.define.Refused: As :meth:`config`.
        """
        if self.seen is None:
            return []
        after = self.config()
        seen = self.seen
        chain = tuple(_process(i, p) for i, p in enumerate(self.processes))
        what = f"the password for {cut(seen.domain or '(a domain)', 120)}"
        if seen.user:
            what = f"the password of {cut(seen.user, 60)} for "
            what += cut(seen.domain or "(a domain)", 120)
        matched = tuple(matching(after.definitions, self.processes))
        policy = after.resolve(seen.domain, seen.user).policy
        decided = decide(policy, matched, seen.domain, seen.user)
        return short(Requester(chain, matched), what, decided)

    def summary(self):
        """What it changes, in words (:func:`.summary.changes`)."""
        from .summary import changes

        return changes(self.old_text, self.toml())

    def diff(self):
        """The change to the file, as lines of a diff."""
        path = display(str(self.path()), 300)
        return [
            display(line, 1 << 30)  # whole: it is what is confirmed
            for line in difflib.unified_diff(
                self.old_text.splitlines(),
                self.toml().splitlines(),
                path if self.old_text else "(no file)",
                path,
                lineterm="",
            )
        ]

    def save(self):
        """Write the file.

        Returns:
            The file (a ``pathlib.Path``).

        Raises:
            sesscred.define.Refused: It cannot be written, and why.
        """
        self.config()
        path, text = self.path(), self.toml()
        try:
            if self.file is not None:
                write(path, self.old_text, text)
                return path
            directory = path.parent
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            bad = reqfiles.problem(os.stat(directory), directory, "directory")
            if bad:
                raise Refused(f"{directory}: {bad}")
            create(path, text)
        except OSError as e:
            raise Refused(f"cannot write {path}: {e.strerror}") from None
        return path


def create(path, text):
    """Write a new private file at once, never replacing one.

    Raises:
        sesscred.define.Refused: The file exists.
        OSError: It cannot be written.
    """
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(text.encode("utf-8"))
            f.flush()
            os.fsync(f.fileno())
        try:
            os.link(tmp, path)  # fails if it exists
        except FileExistsError:
            raise Refused(f"{path} already exists") from None
    finally:
        os.unlink(tmp)
