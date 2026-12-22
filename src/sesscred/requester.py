# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Who is asking, from the facts of a request (DESIGN §7b.2, §8.3).

What the rules match is worked out by :mod:`sesscred.recognize`; this
module says it in words for dialogs and records, and identifies the
requester for "Allow for this session". Matching is a safety check, not
authentication (DESIGN §2).
"""

import hashlib
import json
import os
import shlex
from dataclasses import dataclass

from .process import controlling_tty
from .recognize import RUNS, TOOL
from .values import cut, display

#: How many processes dialogs show before cutting the chain.
SHOWN_PROCESSES = 4
#: Characters of arguments shown of the nearest process and of the others
#: when asked for everything; the dialog must still fit the screen.
WHOLE = (800, 200)
#: In a program's ``text``: what the process does.
COMMAND = "{command}"
#: Characters of a path shown in words; the end, with the name, is kept.
PATH_SHOWN = 60
#: Where a request came from, in words.
FROM = {
    "terminal": "run from a terminal",
    "desktop": "run from the desktop",
    "cron": "run by cron",
    "service": "run from a service",
    "ssh": "run from an ssh login",
}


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
    return f"({missing} cut)…{text[-PATH_SHOWN:]}"


def actor(step):
    """A step in words: "the script ~/bin/x" or a program's name."""
    r = step.recognized
    if r.role == RUNS and r.inferred:
        return f"probably the script {short_path(r.name)} (inferred)"
    if r.role == RUNS:
        text = f"the script {short_path(r.name)}"
    elif "/" in r.name:
        text = display(os.path.basename(r.name), 60)
    else:
        text = display(r.name, 60)
    return text if r.verified or r.role == TOOL else text + " (unverified)"


def summary(facts):
    """Say in words who is asking, e.g. ``the script ~/bin/nas.sh,
    through sudo (run by cron)`` (DESIGN §8.6).

    Returns:
        str: The text, sanitised; empty when nothing is known.
    """
    where = FROM.get(facts.origin)
    if facts.steps:
        text = actor(facts.steps[0])
    elif facts.tool is not None:
        text = display(facts.tool, 30)
        if facts.origin == "terminal":
            return text + " typed in a terminal"
    elif facts.origin == "terminal":
        return "a command typed in a terminal"
    else:
        return ""
    if facts.steps and facts.tool is not None:
        text += ", through " + display(facts.tool, 30)
    return f"{text} ({where})" if where else text


def fingerprint(facts):
    """Identify a requester for "Allow for this session" (DESIGN
    §8.5): the tool and its command, each program with its arguments,
    whether each name is sure, and the origin; no PIDs, no terminal.

    Returns:
        str or None: A hex SHA-256 digest, or None when there is nothing
        to identify.
    """
    if not facts.steps and facts.tool is None:
        return None
    data = json.dumps(
        [
            facts.origin,
            facts.tool,
            facts.tool_step.recognized.verified if facts.tool_step else None,
            list(facts.command),
            [
                [s.name, list(s.args), s.recognized.verified]
                for s in facts.steps
            ],
        ],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(data.encode("utf-8", "surrogatepass")).hexdigest()


@dataclass(frozen=True)
class Requester:
    """Who is asking in one query."""

    #: The :class:`~sesscred.recognize.Facts`.
    facts: object
    #: The whole process chain it was taken from (nearest first), which
    #: still tells the terminal.
    raw: tuple = ()
    #: True if a process went away or was replaced while the chain was
    #: read, or not all of it could be read: an allow is then only an ask.
    changed: bool = False

    @property
    def processes(self):
        """The tool and the programs, nearest first (processes)."""
        f = self.facts
        tool = (f.tool_step.process,) if f.tool_step else ()
        return tool + tuple(s.process for s in f.steps)

    @property
    def scoped(self):
        """As :attr:`processes`: only what is inside the scope is kept."""
        return self.processes

    @property
    def fingerprint(self):
        """The requester's identity for session allows, or None. None
        too when the chain changed while it was read (:attr:`changed`):
        it may not be what asked, so it gets no session allow, and
        matches none."""
        return None if self.changed else fingerprint(self.facts)

    @property
    def words(self):
        """Who is asking, in words; see :func:`summary`."""
        return summary(self.facts)

    @property
    def tty(self):
        """The controlling terminal of the nearest process having one,
        looked-through processes included, or None."""
        return controlling_tty(self.raw or self.processes)

    def describe(self, whole=False, title=None):
        """Return the lines dialogs show about who is asking.

        Args:
            whole: Show the arguments whole, or nearly (:data:`WHOLE`).
            title: The program's label, if a rule named one.

        Returns:
            list: ``Requested by: ...``, one line per process, where it
            came from, and the controlling terminal if known. All text is
            sanitised.
        """
        head = display(title, 60) if title else self.words
        lines = [f"Requested by: {head}" if head else "Requested by:"]
        processes = self.processes
        shown = processes[:SHOWN_PROCESSES]
        if not shown:
            lines.append("  (unknown process)")
        for i, p in enumerate(shown):
            most = WHOLE[min(i, 1)] if whole else 80
            lines.append("  " + describe_process(p, most))
        if len(processes) > SHOWN_PROCESSES:
            lines.append("  …")
        lines.append(f"Started from: {self.facts.origin}")
        tty = self.tty
        if tty:
            lines.append(f"Terminal: {tty}")
        return lines
