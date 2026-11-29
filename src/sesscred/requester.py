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

from dataclasses import dataclass
from typing import Optional

from .process import controlling_tty
from .values import Pattern, display

#: Chain element meaning "any number of processes, including none".
ANY = "..."
#: How many processes dialogs show before cutting the chain.
SHOWN_PROCESSES = 4


@dataclass(frozen=True)
class Element:
    """One process pattern of a chain.

    Written ``"PATTERN"`` or ``{ path = "PATTERN", args = "PATTERN" }``
    in the configuration.
    """

    #: Matched with :meth:`~sesscred.values.Pattern.match_path`.
    path: Pattern
    #: Matched against the joined arguments; None matches any.
    args: Optional[Pattern] = None

    def match(self, process):
        """Return True if ``process`` (a :class:`~sesscred.process.Process`)
        matches the path and, if given, the arguments."""
        if not self.path.match_path(process.path, process.verified):
            return False
        return self.args is None or self.args.match(process.args)

    def __str__(self):
        if self.args is None:
            return self.path.text
        return f"{self.path.text} {self.args.text}"


@dataclass(frozen=True)
class Definition:
    """A named requester definition."""

    #: The NAME of ``[requester.NAME]``, used in ``trusted``/``blocked``.
    name: str
    #: :class:`Element` objects and :data:`ANY`, outermost first.
    chain: tuple
    #: Text shown in dialogs; None means the name.
    label: Optional[str] = None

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


def _match(pattern, pi, processes, ci):
    """Match ``pattern[pi:]`` against ``processes[ci:]``, anchored at
    ``ci``, with :data:`ANY` backtracking."""
    if pi == len(pattern):
        return True
    element = pattern[pi]
    if element == ANY:
        return any(
            _match(pattern, pi + 1, processes, k)
            for k in range(ci, len(processes) + 1)
        )
    if ci == len(processes):
        return False
    return element.match(processes[ci]) and _match(
        pattern, pi + 1, processes, ci + 1
    )


def matching(definitions, processes):
    """Return the definitions that match a requester chain.

    Args:
        definitions: :class:`Definition` objects.
        processes: The requester chain, nearest first.

    Returns:
        list: The matching definitions, in their original order.
    """
    return [d for d in definitions if d.match(processes)]


def describe_process(p):
    """Return one display line for a process: path, arguments and PID,
    sanitised with :func:`~sesscred.values.display`."""
    text = display(p.path, 120)
    if p.args:
        text += " " + display(p.args, 80)
    return f"{text}  (pid {p.pid})"


def describe(processes, matched=(), limit=SHOWN_PROCESSES, tty=None):
    """Return the lines dialogs show about who is asking (DESIGN §8.4).

    Args:
        processes: The requester chain, nearest first.
        matched: Matching definitions; their titles head the text.
        limit: Maximum number of processes listed.
        tty: The controlling terminal; default: that of the nearest
            process of ``processes`` having one.

    Returns:
        list: ``Requested by: ...``, one line per process, and the
        controlling terminal if known. All text is sanitised.
    """
    lines = []
    if matched:
        titles = ", ".join(display(d.title, 60) for d in matched)
        lines.append(f"Requested by: {titles}")
    else:
        lines.append("Requested by:")
    shown = processes[:limit]
    if not shown:
        lines.append("  (unknown process)")
    for p in shown:
        lines.append("  " + describe_process(p))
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

    @property
    def names(self):
        """The names of the matching definitions (a set)."""
        return {d.name for d in self.matched}

    def describe(self):
        """The lines dialogs show; see :func:`describe`."""
        # "" (no terminal) keeps describe() from looking again.
        return describe(self.processes, self.matched, tty=self.tty or "")

    @property
    def tty(self):
        """The controlling terminal of the nearest process having one,
        looked-through processes included, or None."""
        return controlling_tty(self.raw or self.processes)
