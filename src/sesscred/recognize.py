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
from .process import _FAMILIES, _MULTICALL, _SHELLS, find_script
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
#: Where a chain may start.
ORIGINS = ("terminal", "desktop", "cron", "service", "ssh", "unknown")
TERMINAL, DESKTOP, CRON, SERVICE, SSH, UNKNOWN = ORIGINS
#: How a ``runs`` entry finds the program among the arguments.
FIRST, OPTION, AFTER = "first", "option", "after"

#: Built-in wrappers, looked through.
WRAPPERS = (
    "env", "nice", "ionice", "nohup", "setsid", "stdbuf", "timeout",
    "time", "flock", "xargs", "chrt", "taskset",
)  # fmt: skip
#: Built-in tools, programs that ask on behalf of another one.
TOOLS = ("sudo", "su", "doas", "pkexec", "ssh", "git")
#: Where tools that can be read must be (a script of the user's called
#: ``sudo`` is not one).
TOOL_DIRS = ("/usr/", "/bin/", "/sbin/")
#: Session and window managers, desktop shells and panels, which are
#: the desktop where requests start (a menu entry, a keyboard shortcut).
#: Full paths, so a script of the user's called ``backup-session`` is
#: not one.
DESKTOPS = tuple(
    f"/usr/*{name}"
    for name in (
        "-session", "-session-binary", "/ksmserver", "/plasma_session",
        "/lxsession", "/gnome-shell", "/plasmashell", "/kwin_x11",
        "/kwin_wayland", "/mutter", "/marco", "/metacity", "/xfwm4",
        "/openbox", "/fluxbox", "/icewm", "/i3", "/sway", "/Hyprland",
        "/awesome", "/bspwm", "/dwm", "/labwc", "/wayfire", "/river",
        "/weston", "/cinnamon", "/muffin", "/budgie-wm", "/gala",
        "/mate-panel", "/xfce4-panel", "/lxpanel", "/lxqt-panel",
    )
)  # fmt: skip
#: Built-in origins other than the desktop, full paths again.
OTHER_ORIGINS = (
    ("/usr/sbin/cron", CRON), ("/usr/sbin/crond", CRON),
    ("/usr/sbin/anacron", CRON), ("/usr/bin/crond", CRON),
    ("/usr/sbin/atd", SERVICE), ("/usr/sbin/sshd", SSH),
    ("/usr/bin/sshd", SSH), ("/usr/lib/openssh/sshd-session", SSH),
    ("/usr/libexec/openssh/sshd-session", SSH),
)  # fmt: skip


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

    #: The NAME of ``[recognize.NAME]``, or ``builtin:...``.
    name: str
    #: What processes it is about, by their executable (or ``argv[0]``),
    #: matched with :meth:`~sesscred.values.Pattern.match_path`.
    path: Optional[Pattern]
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
    #: For :data:`ORIGIN`: one of :data:`ORIGINS`.
    origin: Optional[str] = None
    #: Built-in families match by a regular expression on the name.
    regex: Optional[re.Pattern] = field(default=None, compare=False)
    #: Built-in shells read ``+o`` as an option too.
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
            elif self.path is not None:
                if self.path.is_path:
                    if how == "exe" and self.path.match(candidate):
                        return how
                elif self.path.match(base):
                    return how
        if (
            p.exe is None
            and p.foreign
            and self.regex is None
            and self.path is not None
            and self.path.is_path
            and "*" not in os.path.basename(self.path.text)
            and os.path.basename(self.path.text)[:15] == p.comm
        ):
            return "comm"
        return None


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


def _builtin_entries():
    """The table sesscred has without configuration."""
    out = []
    shell = _FAMILIES[0]
    for name in sorted(_SHELLS):
        out.append(Entry(
            f"builtin:{name}", Pattern(name), RUNS,
            value_options=shell.with_value, no_program=shell.no_script,
            attached=shell.attached, shell=True,
        ))  # fmt: skip
    for family in _FAMILIES[1:]:
        out.append(Entry(
            f"builtin:{family.name}", None, RUNS,
            value_options=family.with_value, no_program=family.no_script,
            attached=family.attached, regex=family.regex,
        ))  # fmt: skip
    for name in WRAPPERS:
        out.append(Entry(f"builtin:{name}", Pattern(name), WRAPPER))
    for name in TOOLS:
        out.append(Entry(f"builtin:{name}", Pattern(name), TOOL))
    for path in DESKTOPS:
        out.append(Entry(f"builtin:{path}", Pattern(path), ORIGIN,
                         origin=DESKTOP))  # fmt: skip
    for path, origin in OTHER_ORIGINS:
        out.append(Entry(f"builtin:{path}", Pattern(path), ORIGIN,
                         origin=origin))  # fmt: skip
    return tuple(out)


#: The entries sesscred has without configuration.
BUILTIN = _builtin_entries()


class _Family:
    """The parts of an entry :func:`~sesscred.process.find_script`
    reads."""

    def __init__(self, entry):
        self.name = "shell" if entry.shell else entry.name
        self.with_value = entry.value_options
        self.no_script = entry.no_program
        self.attached = entry.attached


def _absolute(path, cwd):
    """A program path made absolute with the working directory."""
    if os.path.isabs(path) or not cwd:
        return path
    return os.path.normpath(os.path.join(cwd, path))


def _find(entry, args):
    """Return the index of the program among ``args``, or None."""
    family = _Family(entry)
    spec = entry.program
    if spec == FIRST:
        return find_script(family, args)
    kind, word = spec
    if kind == OPTION:
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "--":
                return None
            if arg == word:
                return i + 1 if i + 1 < len(args) and args[i + 1] else None
            if arg.startswith(word + "="):
                return ("=", i)
            if arg in entry.no_program:
                return None
            i += 2 if arg in entry.value_options else 1
        return None
    # AFTER: the subcommand, then the first argument that is not an
    # option.
    i = find_script(family, args)
    if i is None or args[i] != word:
        return None
    rest = find_script(family, args[i + 1 :])
    return None if rest is None else i + 1 + rest


def _runs(entry, p):
    """What a process of a :data:`RUNS` entry ran, or None."""
    argv = list(p.argv)
    rest = argv[1:]
    if p.exe and os.path.basename(p.exe) in _MULTICALL:
        if argv and os.path.basename(argv[0]) in _MULTICALL and rest:
            rest = rest[1:]
    where = _find(entry, rest)
    if where is None:
        return None
    if isinstance(where, tuple):  # --option=value
        i = where[1]
        name = rest[i].split("=", 1)[1]
        if not name:
            return None
        return _absolute(name, p.cwd), tuple(rest[i + 1 :])
    return _absolute(rest[where], p.cwd), tuple(rest[where + 1 :])


def _is_user_systemd(p):
    """True for the user's ``systemd --user``: by its executable when it
    can be read, as :func:`_believed` goes; else by its names, unless it
    runs as us (a program that hid its executable)."""
    if "--user" not in p.argv[1:]:
        return False
    if p.exe is not None:
        return os.path.basename(p.exe) == "systemd"
    if p.foreign is False:
        return False
    first = p.argv[0] if p.argv else ""
    return "systemd" in {os.path.basename(n) for n in (first, p.comm) if n}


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
    built-in ones (:data:`BUILTIN`).

    Args:
        entries: The user's :class:`Entry` objects, in file order.
        recognizers: :class:`Recognizer` objects; default
            :data:`RECOGNIZERS`.
    """

    def __init__(self, entries=(), recognizers=None):
        self.entries = tuple(entries)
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
        for entry in BUILTIN:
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
            return Recognized(TOOL, *_parts(p), entry.name)
        if entry.role == ORIGIN:
            return Recognized(ORIGIN, *_parts(p), entry.name,
                              entry.origin)  # fmt: skip
        found = _runs(entry, p)
        if found is None:
            if self._inline(entry, p):
                return Recognized("looked through", *_parts(p),
                                  entry.name)  # fmt: skip
            return _own(p, entry.name)
        name, args = found
        # A script is sure only if a real interpreter runs it: not a
        # program that called itself "python".
        verified = entry.how(p) == "exe"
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

    @property
    def command(self):
        """The tool's arguments, one by one (empty without a tool)."""
        return self.tool_step.args if self.tool_step else ()


def facts(raw, table=None):
    """Work out the facts of a request from its process chain.

    The chain is cut where the request comes from: at the first process
    an entry calls an origin (``systemd --user`` is a service), or, when
    the nearest process has a terminal, at the first that does not (the
    terminal emulator, or tmux, is outside). Inside, wrappers and
    interpreters with nothing to name are looked through, and a process
    running exactly its parent's command (a subshell) is kept once.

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
    found = [table.recognize(p) for p in raw]
    for i, (p, r) in enumerate(zip(raw, found)):
        if r.role == ORIGIN:
            origin, scope = r.origin, i
            break
        if tty and p.tty_nr != tty:
            origin, scope = TERMINAL, i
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
    # outer one (later in nearest-first order).
    steps = []
    for k, step in enumerate(kept):
        outer = kept[k + 1] if k + 1 < len(kept) else None
        if (
            outer is not None
            and tuple(outer.process.argv) == tuple(step.process.argv)
            and outer.process.exe == step.process.exe
        ):
            continue
        steps.append(step)
    tool_step = None
    if steps and steps[0].recognized.role == TOOL:
        tool_step, steps = steps[0], steps[1:]
    tool = os.path.basename(tool_step.exe) if tool_step else None
    return Facts(tool, tool_step, tuple(steps), origin, tuple(annotated))


# Checking [recognize.NAME] tables ----------------------------------------


def _string_set(value, key):
    """A list of non-empty strings, as a frozenset."""
    if not isinstance(value, list) or not all(
        isinstance(v, str) and v for v in value
    ):
        raise ValueError(f"{key}: expected a list of options")
    return frozenset(value)


def check_entry(name, table):
    """Check one ``[recognize.NAME]`` table.

    Returns:
        Entry: The entry.

    Raises:
        ValueError: With a message for the user.
    """
    from .schema import suggestion

    if not isinstance(table, dict):
        raise ValueError("must be a table")
    keys = {"path", "role", "program", "value_options", "no_program",
            "origin"}  # fmt: skip
    for key in table:
        if key not in keys:
            raise ValueError(f'unknown key "{key}"' + suggestion(key, keys))
    if "path" not in table:
        raise ValueError('missing required key "path"')
    if not isinstance(table["path"], str):
        raise ValueError("path: expected a pattern")
    from .rules import expand_home

    path = Pattern(expand_home(table["path"]))
    role = table.get("role")
    if role not in ROLES:
        raise ValueError(
            "role: expected " + ", ".join(f'"{r}"' for r in ROLES)
        )
    kw = {}
    extra = set(table) - {"path", "role"}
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
        for key in ("value_options", "no_program"):
            if key in table:
                kw[key] = _string_set(table[key], key)
        extra -= {"program", "value_options", "no_program"}
    elif role == ORIGIN:
        if table.get("origin") not in ORIGINS[:-1]:
            raise ValueError(
                "origin: expected " + ", ".join(f'"{o}"' for o in ORIGINS[:-1])
            )
        kw["origin"] = table["origin"]
        extra -= {"origin"}
    if extra:
        raise ValueError(f'{sorted(extra)[0]}: not a setting of role "{role}"')
    return Entry(name, path, role, **kw)
