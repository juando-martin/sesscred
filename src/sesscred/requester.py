# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Requester definitions and how they match a chain (DESIGN §8.4).

A requester definition (``[requester.NAME]`` in the configuration)
names a pattern over the requester chain, so that policies can trust or
block it and dialogs can show a friendly label::

    [requester.mount-nas]
    label = "NAS mount script"
    chain = ["mount-nas.sh", "sudo"]

The chain is written *outermost first*: "mount-nas.sh runs sudo, which
asks sesscred". Its last element must match the nearest meaningful
process, the one before it the next, and so on; processes further out
are ignored. :data:`ANY` (``"..."``) stands for any number of
processes. Matching is a safety check, not authentication (DESIGN §2).
"""

import hashlib
import json
import os
import shlex
from dataclasses import dataclass
from typing import Optional

from .process import controlling_tty
from .values import Pattern, cut, display

#: Chain element meaning "any number of processes, including none".
ANY = "..."
#: How many processes dialogs show before cutting the chain.
SHOWN_PROCESSES = 4
#: Characters of arguments shown of the nearest process and of the others
#: when asked for everything; the dialog must still fit the screen.
WHOLE = (800, 200)
#: Session and window managers, which the scope of a request stops below
#: (DESIGN §8.5). Full paths, so that a script of the user's that
#: happens to be called ``backup-session`` is not one of them. The
#: ``scope_limits`` setting adds to these.
SCOPE_LIMITS = tuple(
    f"/usr/*{name}"
    for name in (
        "-session", "-session-binary", "/ksmserver", "/plasma_session",
        "/lxsession", "/gnome-shell", "/plasmashell", "/kwin_x11",
        "/kwin_wayland", "/mutter", "/marco", "/metacity", "/xfwm4",
        "/openbox", "/fluxbox", "/icewm", "/i3", "/sway", "/Hyprland",
        "/awesome", "/bspwm", "/dwm", "/labwc", "/wayfire", "/river",
        "/weston",
    )
)  # fmt: skip


def _patterns(texts):
    return tuple(Pattern(t) for t in texts)


_BUILTIN_LIMITS = _patterns(SCOPE_LIMITS)


def _user_systemd(p):
    """True for the user's ``systemd --user``."""
    first = p.argv[0] if p.argv else ""
    names = {os.path.basename(n) for n in (p.exe, first, p.comm) if n}
    return "systemd" in names and "--user" in p.argv[1:]


def _is_limit(p, limits):
    """True if the scope of a request stops below ``p``: it matches a
    limit by its executable or script, or it is ``systemd --user``."""
    return _user_systemd(p) or any(
        m.match_path(p.path, p.verified) or m.match_path(p.exe)
        for m in (*_BUILTIN_LIMITS, *limits)
    )


def request_scope(raw, limits=()):
    """Return the processes of a chain that belong to the request.

    Those below the first limit: a session or window manager
    (:data:`SCOPE_LIMITS` and ``limits``) or ``systemd --user``. With a
    controlling terminal (that of the nearest process), only those
    attached to it, up to the interactive shell; the terminal emulator
    and what is above it are outside. With neither: the whole chain.

    Args:
        raw: The process chain, nearest first.
        limits: Extra limits (:class:`~sesscred.values.Pattern`).

    Returns:
        tuple: The processes in scope, nearest first.
    """
    if not raw:
        return ()
    tty = raw[0].tty_nr
    out = []
    for p in raw:
        if (tty and p.tty_nr != tty) or _is_limit(p, limits):
            break
        out.append(p)
    return tuple(out)


def in_scope(processes, raw=(), limits=()):
    """Return the processes of ``processes`` inside the request's scope.

    Args:
        processes: The requester chain, nearest first.
        raw: The whole process chain; empty means ``processes``.
        limits: As for :func:`request_scope`.
    """
    scope = request_scope(raw or processes, limits)
    inside = {(p.pid, p.start) for p in scope}
    return tuple(p for p in processes if (p.pid, p.start) in inside)


def fingerprint(processes, raw=(), limits=()):
    """Identify a requester for "Allow for this session" (DESIGN §8.5).

    The meaningful processes (``processes``) inside the request's scope
    (:func:`request_scope` of ``raw``), each as path, arguments and
    whether the path was verified, and whether the request came from a
    terminal; no PIDs, no terminal device.

    Args:
        processes: The requester chain, nearest first.
        raw: The whole process chain; empty means ``processes``.
        limits: As for :func:`request_scope`.

    Returns:
        str or None: A hex SHA-256 digest, or None when there is no
        process to identify.
    """
    chosen = in_scope(processes, raw, limits)
    if not chosen:
        return None
    # Whether a terminal was involved is part of it: the same command
    # from a terminal and from a launcher are different requesters.
    data = json.dumps(
        [
            bool((raw or processes)[0].tty_nr),
            [
                [
                    p.path,
                    p.args if p.arg_list is None else p.arg_list,
                    p.verified,
                ]
                for p in chosen
            ],
        ],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(data.encode("utf-8", "surrogatepass")).hexdigest()


@dataclass(frozen=True)
class Element:
    """One process pattern of a chain.

    Written ``"PATTERN"`` or ``{ path = "PATTERN", args = "PATTERN" }``
    in the configuration; ``args`` may be a list of patterns.
    """

    #: Matched with :meth:`~sesscred.values.Pattern.match_path`.
    path: Pattern
    #: Matched against the joined arguments; None matches any, ``""``
    #: only a process without arguments. A tuple is matched one by one:
    #: a :class:`~sesscred.values.Pattern` or ``""`` (an empty argument)
    #: for each, and :data:`ANY` at the end for any more.
    args: object = None

    def match(self, process, unsure=False):
        """Return True if ``process`` (a :class:`~sesscred.process.Process`)
        matches the path and, if given, the arguments. If these are not
        known, ``unsure`` is returned."""
        if not self.path.match_path(process.path, process.verified):
            return False
        if self.args is None:
            return True
        if isinstance(self.args, tuple):
            if process.arg_list is None:
                return unsure
            return self._match_list(process.arg_list)
        if process.args is None:
            return unsure
        if self.args == "":
            return process.args == ""
        return self.args.match(process.args)

    def _match_list(self, arguments):
        """Match the ``args`` tuple."""
        patterns = self.args
        if patterns and patterns[-1] == ANY:
            patterns = patterns[:-1]
            arguments = arguments[: len(patterns)]
        return len(patterns) == len(arguments) and all(
            a == "" if p == "" else p.match(a)
            for p, a in zip(patterns, arguments)
        )

    def __str__(self):
        if self.args is None:
            return self.path.text
        if self.args in ("", ()):
            return f"{self.path.text} (no arguments)"
        if isinstance(self.args, tuple):
            words = [getattr(a, "text", a) for a in self.args]
            return f"{self.path.text} [{', '.join(map(repr, words))}]"
        return f"{self.path.text} {self.args.text}"


@dataclass(frozen=True)
class Target:
    """What a permission is about: an item of ``deny``, ``ask`` or
    ``allow``, written ``"DOMAIN"`` or ``{ domain = "DOMAIN", user =
    "USER" }`` in the configuration."""

    #: Domain pattern.
    domain: Pattern
    #: The only user it is about (literal), or None for every user.
    user: Optional[str] = None

    def match(self, domain, user):
        """Return True if it is about this credential. With a user, it
        is not while the requested one is unknown (None)."""
        return self.domain.match(domain) and self.user in (None, user)

    def __str__(self):
        if self.user is None:
            return self.domain.text
        return f"{self.user}@{self.domain.text}"


#: The ``show`` setting: hide what the request is for, or show what the
#: process named after this prefix does.
SHOW_LABEL, SHOW_COMMAND = "label", "command of "
#: In ``text``, what the nearest process does.
COMMAND = "{command}"
#: The permissions of a definition, strictest first.
PERMISSIONS = ("deny", "ask", "allow")
#: Priority of a definition that sets none.
DEFAULT_PRIORITY = 50


@dataclass(frozen=True)
class Definition:
    """A named requester definition."""

    #: The NAME of ``[requester.NAME]``, used in ``trusted``/``blocked``.
    name: str
    #: :class:`Element` objects and :data:`ANY`, outermost first.
    chain: tuple
    #: Text shown in dialogs; None means the name.
    label: Optional[str] = None
    #: Of the matching definitions, the highest priority decides.
    priority: int = DEFAULT_PRIORITY
    #: :class:`Target` objects this requester is refused.
    deny: tuple = ()
    #: :class:`Target` objects to ask the user about.
    ask: tuple = ()
    #: :class:`Target` objects released without asking.
    allow: tuple = ()
    #: No priority beats its ``deny``.
    final: bool = False
    #: :data:`SHOW_LABEL`, :data:`SHOW_COMMAND` with a name, or None
    #: (what the nearest process does), what dialogs show with its label.
    show: Optional[str] = None
    #: Text shown instead of that, with :data:`COMMAND` replaced.
    text: Optional[str] = None

    def verdict(self, domain, user):
        """Return what it says about a credential.

        Args:
            domain: The domain.
            user: The user, or None while unknown.

        Returns:
            str or None: The strictest of ``"deny"``, ``"ask"`` and
            ``"allow"`` that mentions it; None if none does.
        """
        for name in PERMISSIONS:
            if any(t.match(domain, user) for t in getattr(self, name)):
                return name
        return None

    def mentions(self, domain):
        """Return its targets matching a domain, whatever their user, as
        (permission, :class:`Target`) pairs, strictest first."""
        return [
            (name, t)
            for name in PERMISSIONS
            for t in getattr(self, name)
            if t.domain.match(domain)
        ]

    def users(self, domain):
        """Return the users named in its permissions on a domain."""
        return {t.user for _, t in self.mentions(domain) if t.user is not None}

    @property
    def title(self):
        """The label, or the name when there is none."""
        return self.label or self.name

    def match(self, processes):
        """Return True if the definition matches a requester chain.

        Args:
            processes: The requester chain, nearest first (see
                :func:`sesscred.process.requester_chain`).
        """
        pattern = tuple(reversed(self.chain))  # nearest first, like processes
        return _match(pattern, 0, processes, 0)

    def named(self, processes):
        """Return the processes a match names, as indexes.

        Those matched by an element, not by ``"..."``: the last one plus
        one is how many processes the match covers. An outermost
        ``"..."`` covers none, so that dialogs still say who started the
        rest.

        Args:
            processes: The requester chain, nearest first.

        Returns:
            tuple: The indexes of the longest such match, ascending;
            empty if it does not match.
        """
        pattern = tuple(reversed(self.chain))
        while pattern and pattern[-1] == ANY:
            pattern = pattern[:-1]
        return _longest(pattern, 0, processes, 0) or ()

    def literal_names(self):
        """Return the program names its chain contains literally."""
        return {
            os.path.basename(e.path.text)
            for e in self.chain
            if e != ANY and "*" not in os.path.basename(e.path.text)
        }

    def may_match(self, processes):
        """Return True if it matches a chain, or could match: further
        processes, unknown here, may have started the outermost one, and
        arguments that are not known may be any."""
        pattern = tuple(reversed(self.chain))
        return _match(pattern, 0, processes, 0, more=True)


def _match(pattern, pi, processes, ci, more=False):
    """Match ``pattern[pi:]`` against ``processes[ci:]``, anchored at
    ``ci``, with :data:`ANY` backtracking. With ``more``, unknown
    processes follow the last one and match anything."""
    if pi == len(pattern):
        return True
    element = pattern[pi]
    if element == ANY:
        return any(
            _match(pattern, pi + 1, processes, k, more)
            for k in range(ci, len(processes) + 1)
        )
    if ci == len(processes):
        return more
    return element.match(processes[ci], more) and _match(
        pattern, pi + 1, processes, ci + 1, more
    )


def _longest(pattern, pi, processes, ci):
    """The indexes named by the match of ``pattern[pi:]`` at ``ci`` that
    reaches furthest, or None (see :func:`_match`)."""
    if pi == len(pattern):
        return ()
    if pattern[pi] == ANY:
        ends = [
            _longest(pattern, pi + 1, processes, k)
            for k in range(ci, len(processes) + 1)
        ]
        ends = [e for e in ends if e is not None]
        return max(ends, key=lambda e: e[-1:], default=None)
    if ci == len(processes) or not pattern[pi].match(processes[ci]):
        return None
    rest = _longest(pattern, pi + 1, processes, ci + 1)
    return None if rest is None else (ci, *rest)


def matching(definitions, processes):
    """Return the definitions that match a requester chain.

    Args:
        definitions: :class:`Definition` objects.
        processes: The requester chain, nearest first.

    Returns:
        list: The matching definitions, in their original order.
    """
    return [d for d in definitions if d.match(processes)]


def argument_text(p):
    """The arguments of a process for display, quoted as in a shell where
    needed (not sanitised); joined if not known one by one."""
    return p.args if p.arg_list is None else shlex.join(p.arg_list)


def describe_process(p, limit=80):
    """Return one display line for a process: path, arguments (at most
    ``limit`` characters) and PID, sanitised."""
    text = display(p.path, max(120, limit))
    if p.args:
        text += " " + cut(argument_text(p), limit)
    return f"{text}  (pid {p.pid})"


#: The programs that ask on behalf of another one, described as
#: "through NAME".
AGENTS = frozenset({"sudo", "su", "doas", "pkexec", "ssh"})
#: Where the programs that can be read must be to be agents.
AGENT_DIRS = ("/usr/", "/bin/", "/sbin/")


#: Characters of a path shown in words; the end, with the name, is kept.
PATH_SHOWN = 60


def short_path(path):
    """Return a path for display: sanitised, home as ``~``, and if long
    its end, saying how much is missing."""
    home = os.path.expanduser("~")
    if home != "/" and path.startswith(home + "/"):
        path = "~" + path[len(home) :]
    text = display(path, 1 << 30)
    if len(text) <= PATH_SHOWN:
        return text
    missing = len(text) - PATH_SHOWN
    return f"({missing}\u00a0cut)…{text[-PATH_SHOWN:]}"


def is_agent(p):
    """Return True for a program asking on behalf of another one.

    Set-uid ones cannot be verified and go by name. One that can be read
    must be a program of the system: not a script or a program of the
    user's called ``sudo``, nor one that renamed itself.
    """
    if p.name not in AGENTS or p.kind != "program":
        return False
    if p.exe is None:
        return True
    return p.name_verified and p.path.startswith(AGENT_DIRS)


def _actor(p):
    """A process in words: "the script ~/bin/x" or a program's name."""
    if p.kind == "script":
        text = f"the script {short_path(p.path)}"
        return text if p.name_verified else text + " (unverified)"
    text = display(p.name, 60)
    sure = p.name_verified or is_agent(p)
    return text if sure else text + " (unverified)"


def summary(processes, raw=(), limits=()):
    """Say in words who is asking, e.g. ``the script ~/bin/mount-nas.sh,
    through sudo (run from a terminal)`` (DESIGN §8.6).

    Args:
        processes: The requester chain, nearest first.
        raw: The whole process chain; empty means ``processes``.
        limits: As for :func:`request_scope`.

    Returns:
        str: The text, sanitised; empty when nothing is known.
    """
    raw = tuple(raw or processes)
    scope = request_scope(raw, limits)
    chosen = list(in_scope(processes, raw, limits))
    in_terminal = bool(scope and scope[0].tty_nr)
    agents = []
    while len(chosen) > 1 and is_agent(chosen[0]):
        agents.append(display(chosen.pop(0).name, 30))
    if not chosen:
        return "a shell in a terminal" if in_terminal else ""
    text = _actor(chosen[0])
    if agents:
        text += ", through " + " and ".join(reversed(agents))
    if in_terminal:
        return text + " (run from a terminal)"
    if len(scope) < len(raw):  # stopped at the session boundary
        service = _user_systemd(raw[len(scope)])
        where = "run from a service" if service else "run from the desktop"
        return f"{text} ({where})"
    return text


def describe(processes, matched=(), limit=SHOWN_PROCESSES, tty=None,
             words="", whole=False):  # fmt: skip
    """Return the lines dialogs show about who is asking (DESIGN §8.4).

    Args:
        processes: The requester chain, nearest first.
        matched: Matching definitions; their titles head the text.
        limit: Maximum number of processes listed.
        tty: The controlling terminal; default: that of the nearest
            process of ``processes`` having one.
        words: The :func:`summary`, shown when no definition matches.
        whole: Show the arguments whole, or nearly (:data:`WHOLE`).

    Returns:
        list: ``Requested by: ...``, one line per process, and the
        controlling terminal if known. All text is sanitised.
    """
    lines = []
    if matched:
        titles = ", ".join(display(d.title, 60) for d in matched)
        lines.append(f"Requested by: {titles}")
    else:
        lines.append(f"Requested by: {words}" if words else "Requested by:")
    shown = processes[:limit]
    if not shown:
        lines.append("  (unknown process)")
    for i, p in enumerate(shown):
        most = WHOLE[min(i, 1)] if whole else 80
        lines.append("  " + describe_process(p, most))
    if len(processes) > limit:
        lines.append("  …")
    if tty is None:
        tty = controlling_tty(processes)
    if tty:
        lines.append(f"Terminal: {tty}")
    return lines


@dataclass(frozen=True)
class Requester:
    """Who is asking in one query: its chain and matching definitions."""

    #: The requester chain (:class:`~sesscred.process.Process`), nearest
    #: first.
    processes: tuple
    #: The matching :class:`Definition` objects.
    matched: tuple
    #: The whole process chain it was taken from (nearest first), whose
    #: looked-through processes (the shell holding the terminal, say)
    #: still tell the terminal; empty means ``processes``.
    raw: tuple = ()
    #: Scope limits besides :data:`SCOPE_LIMITS` (``scope_limits``).
    limits: tuple = ()

    @property
    def names(self):
        """The names of the matching definitions (a set)."""
        return {d.name for d in self.matched}

    @property
    def fingerprint(self):
        """The requester's identity for session allows (see
        :func:`fingerprint`), or None."""
        return fingerprint(self.processes, self.raw, self.limits)

    @property
    def scoped(self):
        """The requester chain inside the scope; see :func:`in_scope`."""
        return in_scope(self.processes, self.raw, self.limits)

    @property
    def defined(self):
        """True if a matching definition, not just the one that dialogs
        name, covers every process in scope: nothing is left to define
        from this request."""
        inside = len(self.scoped)
        return any(
            (d.named(self.processes) or (-1,))[-1] + 1 >= inside
            for d in self.matched
        )

    def describe(self, whole=False):
        """The lines dialogs show; see :func:`describe`."""
        # "" (no terminal) keeps describe() from looking again.
        return describe(
            self.processes,
            self.matched,
            tty=self.tty or "",
            words=self.words,
            whole=whole,
        )

    @property
    def words(self):
        """Who is asking, in words; see :func:`summary`."""
        return summary(self.processes, self.raw, self.limits)

    @property
    def tty(self):
        """The controlling terminal of the nearest process having one,
        looked-through processes included, or None."""
        return controlling_tty(self.raw or self.processes)
