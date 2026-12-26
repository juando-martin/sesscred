# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""What each process of a request is (DESIGN §8.2, DESIGN §8.3).

A process is not always the program the user knows: ``python3 backup.py``
is backup.py, ``timeout 60 rsync`` is rsync. This module turns the chain
of processes that asked for a credential into the facts rules are
matched against (:class:`Facts`):

- the *tool*, when the nearest process asks on behalf of others (sudo,
  ssh...), and its arguments, the *command*;
- the *steps*: the other programs and scripts, nearest first, each as a
  :class:`Step` with what it was recognised as;
- the *origin*: where the chain starts (a terminal, the desktop, cron, a
  service, an ssh login, or unknown).

What a process is comes from one table of :class:`Entry` objects: the
user's ``[recognize.NAME]`` tables first, then recognizers (plug-ins
reading what a command line cannot tell), then the built-in entries. A
process nothing recognises is itself the program, with all its
arguments: sesscred never guesses which argument is the program.

Like all of DESIGN §8 this is advisory: a process can forge its command
line.
"""

import os
import re
from dataclasses import dataclass, field
from typing import Optional

from .errors import SesscredError
from .process import _MULTICALL, INLINE, UNKNOWN_OPTION, scan
from .process import is_user_service_manager
from .values import Pattern

#: An interpreter, whose program is what it runs.
RUNS = "runs"
#: Looked through, like ``nice``.
WRAPPER = "wrapper"
#: Asks on behalf of another program, like ``sudo``.
TOOL = "tool"
#: Where requests start, like a session manager.
ORIGIN = "origin"
#: What an entry may say a process is.
ROLES = (RUNS, WRAPPER, TOOL, ORIGIN)
#: The role of ``off = true``, a shipped entry turned off (not one of
#: :data:`ROLES`).
OFF = "off"
#: Where a chain may start.
ORIGINS = ("terminal", "desktop", "cron", "service", "ssh", "unknown")
#: Keys of a ``[recognize.NAME]`` table.
ENTRY_KEYS = frozenset(
    {"off", "path", "regex", "versions", "role", "program",
     "value_options", "no_program", "attached", "flags", "shell",
     "origin"}
)  # fmt: skip
TERMINAL, DESKTOP, CRON, SERVICE, SSH, UNKNOWN = ORIGINS
#: sudo's other name, for ``sudo -e``.
SUDOEDIT = "sudoedit"
#: How a ``runs`` entry finds the program among the arguments.
FIRST, OPTION, AFTER = "first", "option", "after"

#: Where tools that can be read must be (a script of the user's called
#: ``sudo`` is not one).
TOOL_DIRS = ("/usr/", "/bin/", "/sbin/")
#: The file of entries sesscred has without configuration, in the
#: package.
SHIPPED = "recognize.toml"


@dataclass(frozen=True)
class Entry:
    """One row of the table: what processes it is about, and what they
    are.

    A user's entry is ``[recognize.NAME]`` in the configuration::

        [recognize.java]
        path = "java"
        role = "runs"
        program = { option = "-jar" }
        value_options = ["-cp", "-classpath"]
    """

    #: The NAME of ``[recognize.NAME]``, or ``builtin:NAME`` for one of
    #: the shipped file (:data:`SHIPPED`).
    name: str
    #: What processes it is about, by their executable (or ``argv[0]``):
    #: :class:`~sesscred.values.Pattern` objects, any of which matches;
    #: empty with :attr:`regex`.
    paths: tuple
    #: One of :data:`ROLES`.
    role: str
    #: For :data:`RUNS`: :data:`FIRST`, or (:data:`OPTION`, "-jar"), or
    #: (:data:`AFTER`, "run").
    program: object = FIRST
    #: For :data:`RUNS`: options taking a value.
    value_options: frozenset = frozenset()
    #: For :data:`RUNS`: options meaning "nothing to name" (``-c``).
    no_program: frozenset = frozenset()
    #: For :data:`RUNS`: short options whose value can only be attached.
    attached: frozenset = frozenset()
    #: For :data:`RUNS`: long options without a value (their ``--no-``
    #: forms too). After any other, nothing is taken for the program.
    flags: frozenset = frozenset()
    #: For :data:`ORIGIN`: one of :data:`ORIGINS`.
    origin: Optional[str] = None
    #: In place of :attr:`paths`: a regular expression the whole name
    #: (the executable's, or ``argv[0]``, without its directory) matches.
    regex: Optional[re.Pattern] = field(default=None, compare=False)
    #: For :data:`RUNS`: a shell, which reads ``+o`` as an option too.
    shell: bool = False

    @property
    def builtin(self):
        """True for the entries sesscred has without configuration."""
        return self.name.startswith("builtin:")

    def matches(self, p):
        """Return True if the entry is about process ``p``."""
        return self.how(p) is not None

    def how(self, p):
        """Return how the entry is about process ``p``: ``"exe"`` (by its
        executable), ``"argv0"`` (by the name it gave itself), ``"comm"``
        (by its kernel name), or None.

        The executable is tried first, then ``argv[0]`` (a ``#!`` script's
        executable is its interpreter); a leading ``-`` (a login shell) is
        ignored. ``argv[0]`` is the process's own word, so it matches only
        patterns without ``/``. A process of another user whose
        executable cannot be read (root's cron, sshd) may rewrite its
        command line (``/usr/sbin/CRON -f``, ``sshd: alice@pts/0``): a
        full-path pattern whose last part is a plain name then matches its
        kernel name (cut at 15 characters, as the kernel does).
        """
        argv0 = p.argv[0] if p.argv else None
        for candidate, how in ((p.exe, "exe"), (argv0, "argv0")):
            if not candidate:
                continue
            base = os.path.basename(candidate).lstrip("-") or candidate
            if self.regex is not None:
                if self.regex.fullmatch(base):
                    return how
            for path in self.paths:
                if path.is_path:
                    if how == "exe" and path.match(candidate):
                        return how
                elif path.match(base):
                    return how
        if p.exe is None and p.foreign and self.regex is None:
            for path in self.paths:
                last = os.path.basename(path.text)
                if (
                    path.is_path
                    and not path.versions
                    and "*" not in last
                    and last[:15] == p.comm
                ):
                    return "comm"
        return None

    def matches_name(self, name):
        """True if the entry is about a program called ``name`` (no
        directory): by a pattern without ``/``, or its regex."""
        base = name.lstrip("-") or name
        if self.regex is not None:
            return bool(self.regex.fullmatch(base))
        return any(not p.is_path and p.match(base) for p in self.paths)


@dataclass(frozen=True)
class Recognized:
    """What a process was taken for."""

    #: :data:`RUNS` (it ran a program it was given), :data:`WRAPPER`,
    #: :data:`TOOL`, :data:`ORIGIN`, ``"program"`` (it is the program) or
    #: ``"looked through"`` (an interpreter with nothing to name).
    role: str
    #: The program's name, a path or a plug-in's name such as
    #: ``flatpak:org.example.App``, or the process's own executable.
    name: str
    #: Its arguments, one by one.
    args: tuple
    #: True if ``name`` is not the process's own word (its ``argv[0]``).
    verified: bool
    #: The entry or recognizer that said so, or None (nothing did).
    by: Optional[str] = None
    #: For :data:`ORIGIN`: which one.
    origin: Optional[str] = None
    #: True if ``name`` was inferred for an interpreter that renamed
    #: itself (:attr:`sesscred.process.Process.inferred`).
    inferred: bool = False


class Recognizer:
    """A plug-in that tells what a process is from what a command line
    cannot say: the application of a flatpak, the unit of a service.

    Subclasses set :attr:`NAME` and implement :meth:`recognize`. They
    must be fast, have no side effects and never see a password. They
    get the :class:`~sesscred.process.Process` as read once for the
    request, so that every recognizer sees the same facts.
    """

    #: The recognizer's name, shown by ``sesscred requester``.
    NAME = "recognizer"

    def recognize(self, process):
        """Return what ``process`` is, or None to leave it to the next.

        Returns:
            Recognized or None: With ``by`` left empty: it is filled in.
        """
        raise NotImplementedError


#: Recognizers in use. The plug-in group ``sesscred.recognizers`` is not
#: open yet (DESIGN §8.3): tests and built-in code add to this.
RECOGNIZERS = []


def _shipped_entries():
    """The entries of the shipped file (:data:`SHIPPED`), in its order.

    Raises:
        RuntimeError: The file is missing or wrong: sesscred is broken.
    """
    import tomllib
    from importlib.resources import files

    try:
        text = files(__package__).joinpath(SHIPPED).read_text("utf-8")
        tables = tomllib.loads(text)["recognize"]
        return tuple(
            check_entry(name, table, f"builtin:{name}")
            for name, table in tables.items()
        )
    except (OSError, KeyError, ValueError, TypeError) as e:
        raise RuntimeError(f"sesscred's {SHIPPED} is broken: {e}") from e


class _Family:
    """The parts of an entry :func:`~sesscred.process.scan`
    reads."""

    def __init__(self, entry):
        self.name = "shell" if entry.shell else entry.name
        self.with_value = entry.value_options
        self.no_script = entry.no_program
        self.attached = entry.attached
        self.flags = entry.flags


def shipped_interpreter(name):
    """What :func:`~sesscred.process.scan` needs to know of a
    shipped ``runs`` entry about a program called ``name`` (taking the
    first argument that is not an option), or None."""
    for entry in BUILTIN:
        if (
            entry.role == RUNS
            and entry.program == FIRST
            and entry.matches_name(name)
        ):
            return _Family(entry)
    return None


def _located(p, path):
    """Where a program path of process ``p`` leads: (the path made
    absolute, True if that is sure). The program of an entry of the
    user's (a jar) is only sure if the process is still in the directory
    it was started in."""
    if os.path.isabs(path):
        return path, True
    if path == p.script_arg:
        return p.path, p.placed is not False
    if not p.cwd:
        return path, False
    path = os.path.normpath(os.path.join(p.cwd, path))
    return path, p.moved is not True


def _find(entry, args):
    """Return (the index of the program among ``args`` or None, why as
    :func:`~sesscred.process.scan` says or None)."""
    family = _Family(entry)
    spec = entry.program
    if spec == FIRST:
        return scan(family, args)
    kind, word = spec
    if kind == OPTION:
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "--":
                return None, None
            if arg == word:
                if i + 1 < len(args) and args[i + 1]:
                    return i + 1, None
                return None, None
            if arg.startswith(word + "="):
                return ("=", i), None
            if arg in entry.no_program:
                return None, None
            i += 2 if arg in entry.value_options else 1
        return None, None
    # AFTER: the subcommand, then the first argument that is not an
    # option.
    i, why = scan(family, args)
    if i is None or args[i] != word:
        return None, why
    rest, why = scan(family, args[i + 1 :])
    return (None, why) if rest is None else (i + 1 + rest, None)


def _runs(entry, p):
    """What a process of a :data:`RUNS` entry ran: ((its path as given,
    its arguments) or None, why not, as :func:`_find`)."""
    argv = list(p.argv)
    rest = argv[1:]
    if p.exe and os.path.basename(p.exe) in _MULTICALL:
        if argv and os.path.basename(argv[0]) in _MULTICALL and rest:
            rest = rest[1:]
    where, why = _find(entry, rest)
    if where is None:
        return None, why
    if isinstance(where, tuple):  # --option=value
        i = where[1]
        name = rest[i].split("=", 1)[1]
        return ((name, tuple(rest[i + 1 :])) if name else None), None
    return (rest[where], tuple(rest[where + 1 :])), None


def _is_user_systemd(p):
    """True for the user's ``systemd --user``
    (:func:`~sesscred.process.is_user_service_manager`)."""
    return is_user_service_manager(p)


def _own(p, by=None):
    """A process that is itself the program."""
    if p.exe is not None:
        return Recognized("program", p.exe, tuple(p.argv[1:]), True, by)
    name = p.argv[0] if p.argv else p.comm
    return Recognized("program", name, tuple(p.argv[1:]), False, by)


def _parts(p):
    """A process's own name, arguments and whether the name is sure."""
    r = _own(p)
    return r.name, r.args, r.verified


def _believed(entry, p):
    """True if an entry is about process ``p`` by a name it can trust.

    A process names itself in ``argv[0]``: a program of the user's can
    call itself ``sudo`` or ``nice``. So a tool, a wrapper or an origin
    goes by that name only when the executable cannot be read because
    the process runs as another user (a set-uid program such as
    ``sudo``, root's cron); one that can be read must match, and one of
    ours that hid its executable (``PR_SET_DUMPABLE``) is not believed.
    An interpreter may go by it, marked unverified (:meth:`Table._apply`).
    """
    how = entry.how(p)
    if how is None:
        return False
    if how == "exe" or entry.role == RUNS:
        return True
    return p.exe is None and p.foreign is not False


def _tool_ok(p):
    """A built-in tool that can be read must be a program of the
    system."""
    return p.exe is None or p.exe.startswith(TOOL_DIRS)


class Table:
    """The recognition table: the user's entries, recognizers, then the
    shipped ones (:data:`BUILTIN`) the user did not replace or turn off.

    Args:
        entries: The user's :class:`Entry` objects, in file order. One
            with the NAME of a shipped entry replaces it; one with role
            :data:`OFF` only takes it away.
        recognizers: :class:`Recognizer` objects; default
            :data:`RECOGNIZERS`.
    """

    def __init__(self, entries=(), recognizers=None):
        entries = tuple(entries)
        mine = {e.name for e in entries}
        self.entries = tuple(e for e in entries if e.role != OFF)
        #: The shipped entries in use.
        self.shipped = tuple(
            e for e in BUILTIN if e.name.removeprefix("builtin:") not in mine
        )
        self.recognizers = tuple(
            RECOGNIZERS if recognizers is None else recognizers
        )

    def recognize(self, p):
        """Return what process ``p`` is (a :class:`Recognized`).

        The first entry or recognizer that recognises it decides. A
        :data:`RUNS` entry that cannot tell which argument is the
        program (an option it does not know, ``-c``) leaves the process
        as it is: an interpreter running inline code is looked through,
        anything else is itself the program.
        """
        if _is_user_systemd(p):
            return Recognized(ORIGIN, "systemd --user", (), True,
                              "builtin:systemd", SERVICE)  # fmt: skip
        for entry in self.entries:
            if _believed(entry, p):
                if (
                    entry.role == TOOL
                    and entry.name in _SHIPPED_TOOLS
                    and not _tool_ok(p)
                ):
                    continue  # a copy of a shipped tool: same check
                return self._apply(entry, p)
        for r in self.recognizers:
            try:
                found = r.recognize(p)
            except Exception as e:  # noqa: BLE001 - refuse, do not skip
                raise RecognizerError(r.NAME, e) from e
            if found is not None:
                return Recognized(
                    found.role, found.name, tuple(found.args),
                    found.verified, r.NAME, found.origin,
                )  # fmt: skip
        for entry in self.shipped:
            if _believed(entry, p):
                if entry.role == TOOL and not _tool_ok(p):
                    continue
                return self._apply(entry, p)
        return _own(p)

    def _apply(self, entry, p):
        """What an entry makes of a process it is about."""
        if entry.role == WRAPPER:
            return Recognized(WRAPPER, *_parts(p), entry.name)
        if entry.role == TOOL:
            name, args, verified = _parts(p)
            if is_sudoedit(p):
                args = ("-e", *args)
            return Recognized(TOOL, name, args, verified, entry.name)
        if entry.role == ORIGIN:
            return Recognized(ORIGIN, *_parts(p), entry.name,
                              entry.origin)  # fmt: skip
        found, why = _runs(entry, p)
        if found is None and getattr(p, "inferred", None):
            # The name and PATH are the process's own word: shown, and
            # matched by a name pattern, never as a verified path.
            return Recognized(RUNS, p.inferred, tuple(p.argv[1:]), False,
                              entry.name, inferred=True)  # fmt: skip
        if found is None:
            if why == INLINE or (
                why != UNKNOWN_OPTION and self._inline(entry, p)
            ):
                return Recognized("looked through", *_parts(p),
                                  entry.name)  # fmt: skip
            return _own(p, entry.name)
        name, args = found
        name, sure = _located(p, name)
        # A script is sure only if a real interpreter runs it (not a
        # program that called itself "python") and its place is known.
        verified = sure and entry.how(p) == "exe"
        return Recognized(RUNS, name, args, verified, entry.name)

    @staticmethod
    def _inline(entry, p):
        """True if an interpreter has nothing to name: inline code, a
        module, standard input, or nothing at all (an interactive
        shell)."""
        rest = list(p.argv[1:])
        if not rest:
            return True
        for arg in rest:
            if arg in entry.no_program:
                return True
            if (
                len(arg) > 1
                and arg[0] == "-"
                and not arg.startswith("--")
                and any("-" + c in entry.no_program for c in arg[1:])
            ):
                return True
        return all(a.startswith(("-", "+")) for a in rest)


class RecognizerError(SesscredError):
    """A recognizer failed: the request is refused."""

    def __init__(self, name, error):
        super().__init__(f"recognizer {name} failed: {type(error).__name__}")
        self.name = name


@dataclass(frozen=True)
class Step:
    """One program of a request."""

    #: The process.
    process: object
    #: What it was taken for (:class:`Recognized`).
    recognized: Recognized

    @property
    def name(self):
        """The recognised name (a path, or a plug-in's name)."""
        return self.recognized.name

    @property
    def args(self):
        """The recognised arguments, one by one."""
        return self.recognized.args

    @property
    def exe(self):
        """The process's own executable (or ``argv[0]``)."""
        p = self.process
        return p.exe if p.exe is not None else (p.argv[0] if p.argv else "")

    @property
    def raw_args(self):
        """The process's own arguments, one by one."""
        return tuple(self.process.argv[1:])


@dataclass(frozen=True)
class Facts:
    """What rules are matched against (DESIGN §7b.2)."""

    #: The tool's name (``"sudo"``), or None.
    tool: Optional[str]
    #: The tool's :class:`Step`, or None.
    tool_step: Optional[Step]
    #: The other programs, nearest first (:class:`Step` objects).
    steps: tuple
    #: One of :data:`ORIGINS`.
    origin: str
    #: Every process read, nearest first, with what it was taken for
    #: and whether it is in the request's scope: (process,
    #: :class:`Recognized`, in scope).
    annotated: tuple = ()
    #: True if the chain was cut at a process seen to be outside the
    #: request (another terminal, or an origin of the user's): what is
    #: further out, read or not, changes nothing.
    cut: bool = False

    @property
    def command(self):
        """The tool's arguments, one by one (empty without a tool)."""
        return self.tool_step.args if self.tool_step else ()


def is_sudoedit(p):
    """True if ``p``, a tool, is ``sudoedit``: a link to ``sudo``, which
    goes by the name it was called by. Its executable says ``sudo`` where
    it can be read (sesscred run by root)."""
    names = {os.path.basename(p.exe or "sudo")}
    names.add(os.path.basename(p.argv[0]) if p.argv else "")
    return SUDOEDIT in names and names <= {"sudo", SUDOEDIT}


def tool_name(path):
    """The name rules give a tool: its file's, but ``sudo`` for
    ``sudoedit``, which is ``sudo -e`` (:meth:`Table.recognize` gives it
    that option, so a rule about a command to run is not about it)."""
    name = os.path.basename(path)
    return "sudo" if name == SUDOEDIT else name


def _login(raw, i, found):
    """What ``raw[i]`` is: part of an ssh login if it is the login's own
    ``sshd``, which runs as the user, below root's. Its executable cannot
    be read, and only sshd's own processes are children of root's. Not
    with a terminal: a request typed there starts from the terminal."""
    p, r = raw[i], found[i]
    if (
        not raw[0].tty_nr
        and p.exe is None
        and p.foreign is False
        and i + 1 < len(raw)
        and raw[i + 1].foreign
        and found[i + 1].role == ORIGIN
        and found[i + 1].origin == SSH
    ):
        return Recognized(ORIGIN, *_parts(p), found[i + 1].by, SSH)
    return r


def _in_run(raw, i, r):
    """What ``raw[i]`` is, for a process of another user with one of ours
    above it: only a shipped tool goes by its name there (``sudo``,
    ``firejail``...); any other name it gives cannot make the request a
    cron job or name a wrapper. Where the system begins, it can."""
    p = raw[i]
    if (
        not p.foreign
        or p.exe is not None
        or not any(not q.foreign for q in raw[i + 1 :])
        or r.role == "program"
        or (r.role == TOOL and (r.by or "").removeprefix("builtin:")
            in _SHIPPED_TOOLS)
    ):  # fmt: skip
        return r
    return _own(p)


def _system(raw, i):
    """True if ``raw[i]`` is where the system begins (:func:`facts`):
    the first of the run of other users' processes ending the chain, not
    the nearest process."""
    return i > 0 and all(p.foreign for p in raw[i:])


def _same_name(outer, step):
    """True if two processes with one command line are the same program:
    a fork, or one name that does not rest on a guessed directory."""
    if step.process.forked:
        return True
    guessed = (
        step.recognized.role == RUNS
        and step.process.exe is not None
        and not step.recognized.verified
        and not step.recognized.inferred
    )
    return outer.name == step.name and not guessed


def facts(raw, table=None):
    """Work out the facts of a request from its process chain.

    The chain is cut where the request comes from: at the first process
    an entry calls an origin (``systemd --user`` is a service), or, when
    the nearest process has a terminal, at the first that does not (the
    terminal emulator, or tmux, is outside), or else where the system
    begins: at the first of the run of other users' processes that ends
    the chain, not the nearest (origin unknown unless an entry names it;
    a set-uid program we started, such as ``su``, has ours above it).
    Inside, wrappers and interpreters with nothing to name are looked
    through, and a process running exactly its parent's command (a
    subshell) is kept once, unless it is another script of that name.

    Args:
        raw: The process chain, nearest first
            (:func:`sesscred.process.process_chain`).
        table: The :class:`Table`; default: built-in entries only.

    Returns:
        Facts: The facts.

    Raises:
        RecognizerError: A recognizer failed.
    """
    table = table or Table()
    tty = raw[0].tty_nr if raw else 0
    origin, scope, annotated = UNKNOWN, len(raw), []
    cut = False
    found = [_in_run(raw, i, table.recognize(p)) for i, p in enumerate(raw)]
    found = [_login(raw, i, found) for i in range(len(raw))]
    for i, (p, r) in enumerate(zip(raw, found)):
        if r.role == ORIGIN:
            origin, scope = r.origin, i
            cut = not p.foreign
            break
        if tty and p.tty_nr != tty:
            origin, scope = TERMINAL, i
            cut = True
            break
        if _system(raw, i):
            scope = i
            break
    else:
        if tty:  # all of it in the terminal: still typed there
            origin = TERMINAL
    kept = []
    for i, (p, r) in enumerate(zip(raw, found)):
        annotated.append((p, r, i < scope))
        if i >= scope or r.role in (WRAPPER, ORIGIN, "looked through"):
            continue
        kept.append(Step(p, r))
    # A subshell: a child with exactly its parent's command; keep the
    # outer one (later in nearest-first order). Not another script of the
    # same relative name (./build.sh running ./build.sh elsewhere).
    steps = []
    for k, step in enumerate(kept):
        outer = kept[k + 1] if k + 1 < len(kept) else None
        if (
            outer is not None
            and tuple(outer.process.argv) == tuple(step.process.argv)
            and outer.process.exe == step.process.exe
            and _same_name(outer, step)
        ):
            continue
        steps.append(step)
    tool_step = None
    if steps and steps[0].recognized.role == TOOL:
        tool_step, steps = steps[0], steps[1:]
    tool = tool_name(tool_step.exe) if tool_step else None
    return Facts(tool, tool_step, tuple(steps), origin, tuple(annotated), cut)


# Checking [recognize.NAME] tables ----------------------------------------


def _string_set(value, key):
    """A list of non-empty strings, as a frozenset."""
    if not isinstance(value, list) or not all(
        isinstance(v, str) and v for v in value
    ):
        raise ValueError(f"{key}: expected a list of options")
    return frozenset(value)


def _flag(table, key):
    """A true/false setting, False when absent."""
    value = table.get(key, False)
    if not isinstance(value, bool):
        raise ValueError(f"{key}: expected true or false")
    return value


def _paths(table, versions):
    """The patterns of ``path``: one, or a list."""
    from .rules import expand_home

    value = table["path"]
    items = value if isinstance(value, list) else [value]
    if not items or not all(isinstance(v, str) for v in items):
        raise ValueError("path: expected a pattern or a list of patterns")
    return tuple(Pattern(expand_home(v), versions=versions) for v in items)


def _regex(value):
    """A regular expression for names."""
    if not isinstance(value, str) or not value:
        raise ValueError("regex: expected a regular expression")
    if "/" in value:
        raise ValueError("regex: matches names, without a directory")
    try:
        return re.compile(value)
    except re.error as e:
        raise ValueError(f"regex: {e}") from None


def _off(name, table, entry_name):
    """``off = true``: a shipped entry turned off."""
    if table["off"] is not True:
        raise ValueError("off: expected true (or leave it out)")
    if set(table) != {"off"}:
        raise ValueError(
            "off = true takes nothing else: to change the shipped entry, "
            "leave off out and give it all"
        )
    if entry_name is not None or not any(
        e.name == f"builtin:{name}" for e in BUILTIN
    ):
        raise ValueError(f'off: sesscred has no entry "{name}" to turn off')
    return Entry(name, (), OFF)


def check_entry(name, table, entry_name=None):
    """Check one ``[recognize.NAME]`` table.

    Args:
        name: Its NAME.
        table: The table.
        entry_name: The name the :class:`Entry` gets; default ``name``.

    Returns:
        Entry: The entry.

    Raises:
        ValueError: With a message for the user.
    """
    from .schema import suggestion

    if not isinstance(table, dict):
        raise ValueError("must be a table")
    if "off" in table:
        return _off(name, table, entry_name)
    for key in table:
        if key not in ENTRY_KEYS:
            raise ValueError(
                f'unknown key "{key}"' + suggestion(key, ENTRY_KEYS)
            )
    if ("path" in table) == ("regex" in table):
        raise ValueError('expected "path" or "regex", one of them')
    regex, paths = None, ()
    if "regex" in table:
        if "versions" in table:
            raise ValueError('versions: only with "path"')
        regex = _regex(table["regex"])
    else:
        paths = _paths(table, _flag(table, "versions"))
    role = table.get("role")
    if role not in ROLES:
        raise ValueError(
            "role: expected " + ", ".join(f'"{r}"' for r in ROLES)
        )
    kw = {"regex": regex}
    extra = set(table) - {"path", "regex", "versions", "role"}
    if role == RUNS:
        spec = table.get("program", FIRST)
        if spec == FIRST:
            kw["program"] = FIRST
        elif (
            isinstance(spec, dict)
            and len(spec) == 1
            and next(iter(spec)) in (OPTION, AFTER)
            and isinstance(next(iter(spec.values())), str)
            and next(iter(spec.values()))
        ):
            kw["program"] = next(iter(spec.items()))
        else:
            raise ValueError(
                'program: expected "first", { option = "-jar" } or '
                '{ after = "run" }'
            )
        for key in ("value_options", "no_program", "attached", "flags"):
            if key in table:
                kw[key] = _string_set(table[key], key)
        kw["shell"] = _flag(table, "shell")
        extra -= {"program", "value_options", "no_program", "attached",
                  "flags", "shell"}  # fmt: skip
    elif role == ORIGIN:
        if table.get("origin") not in ORIGINS[:-1]:
            raise ValueError(
                "origin: expected " + ", ".join(f'"{o}"' for o in ORIGINS[:-1])
            )
        kw["origin"] = table["origin"]
        extra -= {"origin"}
    if extra:
        raise ValueError(f'{sorted(extra)[0]}: not a setting of role "{role}"')
    return Entry(entry_name or name, paths, role, **kw)


#: The entries sesscred has without configuration.
BUILTIN = _shipped_entries()
#: The names of the shipped tools (``sudo``...).
TOOLS = tuple(p.text for e in BUILTIN if e.role == TOOL for p in e.paths)
#: The NAMEs of the shipped tool entries: one of the user's with such a
#: NAME replaces it, and keeps its check of system directories.
_SHIPPED_TOOLS = frozenset(
    e.name.removeprefix("builtin:") for e in BUILTIN if e.role == TOOL
)
