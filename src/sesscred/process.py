# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Reading the process tree from /proc (DESIGN §8.1–8.3, §12.6).

sesscred walks from the process that asked for a credential up to PID 1,
works out what each process *is* (a script, a program, or a bare shell)
and keeps the meaningful ones: the *requester chain*, which prompts show
and requester definitions match.

Everything here is advisory: a process can forge its command line, so
the result is used for display and for the safety-check policy, never
as proof of identity. Only ``/proc`` is read; nothing is written.
"""

import os
import re
from dataclasses import dataclass
from typing import NamedTuple, Optional

from .values import Pattern

#: Maximum number of processes walked up from the requester.
MAX_HOPS = 32

_SHELLS = {
    "sh", "ash", "bash", "dash", "zsh", "ksh", "ksh93", "mksh", "pdksh",
    "fish", "tcsh", "csh", "yash", "hush",
}  # fmt: skip

#: Multi-call executables, which run the applet named by ``argv[0]``
#: (or by ``argv[1]`` when ``argv[0]`` is their own name).
_MULTICALL = {"busybox", "toybox"}


class _Family(NamedTuple):
    """An interpreter family, for :func:`find_script`."""

    #: Family name; ``"shell"`` matches the names in ``_SHELLS``.
    name: str
    #: Regular expression for the executable's basename (None for shells).
    regex: Optional[re.Pattern]
    #: Options taking a value, attached (``-Idir``) or as the next
    #: argument (``-I dir``).
    with_value: frozenset
    #: Options meaning "no script file": inline code, a module, or
    #: standard input.
    no_script: frozenset
    #: Short options whose optional value can only be attached
    #: (``perl -i.bak``): the rest of a cluster is their value. Options
    #: taking only digits (``perl -l0``, ``-0777``) need not be listed.
    attached: frozenset = frozenset()


_FAMILIES = (
    _Family(
        "shell",
        None,
        frozenset({"-o", "+o", "-O", "+O", "--rcfile", "--init-file"}),
        frozenset({"-c", "-s", "-"}),
    ),
    _Family(
        "python",
        re.compile(r"(python|pypy)[0-9.]*"),
        frozenset({"-W", "-X", "--check-hash-based-pycs"}),
        frozenset({"-c", "-m", "-"}),
    ),
    _Family(
        "perl",
        re.compile(r"perl[0-9.]*"),
        frozenset({"-I", "-M", "-m"}),
        frozenset({"-e", "-E", "-"}),
        frozenset({"-i", "-C", "-d", "-D", "-x", "-F", "-V"}),
    ),
    _Family(
        "ruby",
        re.compile(r"ruby[0-9.]*"),
        frozenset({"-r", "-I", "-C", "-E"}),
        frozenset({"-e", "-"}),
        frozenset({"-F", "-i", "-K", "-T", "-W", "-x"}),
    ),
    _Family(
        "node",
        re.compile(r"node(js)?"),
        frozenset({"-r", "--require", "--import", "--loader"}),
        frozenset({"-e", "--eval", "-p", "--print", "-"}),
    ),
    _Family(
        "php",
        re.compile(r"php[0-9.]*"),
        frozenset({"-c", "-d", "-z"}),
        frozenset({"-r", "-a", "-"}),
    ),
    _Family(
        "lua",
        re.compile(r"lua(jit)?[0-9.]*"),
        frozenset({"-l"}),
        frozenset({"-e", "-i", "-"}),
    ),
    _Family(
        "tcl",
        re.compile(r"(tclsh|wish)[0-9.]*"),
        frozenset(),
        frozenset({"-"}),
    ),
)

#: Programs always looked through when finding the requester; the
#: ``wrappers`` setting adds more.
BUILTIN_WRAPPERS = tuple(
    Pattern(name)
    for name in (
        "env", "nice", "ionice", "nohup", "setsid", "stdbuf", "timeout",
        "time", "flock", "xargs", "chrt", "taskset",
    )
)  # fmt: skip


@dataclass(frozen=True)
class Process:
    """One process, as far as /proc lets us see it.

    Built by :func:`read_process`; see :func:`describe_command` for how
    ``path``, ``args`` and ``kind`` are derived.
    """

    #: Process ID.
    pid: int
    #: Parent process ID.
    ppid: int
    #: Start time in clock ticks since boot (``stat`` field 22); with
    #: the PID it identifies the process even after PID reuse.
    start: int
    #: Kernel command name (``stat`` field 2, at most 15 characters).
    comm: str
    #: Executable from ``/proc/PID/exe``, or None when it cannot be
    #: read (other users' and set-uid processes, such as ``sudo``).
    exe: Optional[str]
    #: Command line as a tuple of strings.
    argv: tuple
    #: Working directory, or None when it cannot be read.
    cwd: Optional[str]
    #: Controlling terminal device number (``stat`` field 7), 0 if none.
    tty_nr: int
    #: Identity used for matching and display (the script for an
    #: interpreter running one, else the executable, else ``argv[0]``).
    path: str
    #: The arguments after the script or program, space-joined.
    args: str
    #: ``"script"``, ``"program"``, or ``"interpreter"`` (a shell or
    #: interpreter with no script file: interactive, ``-c``, stdin).
    kind: str
    #: The arguments one by one, a tuple; None if not known. Empty ones
    #: at the end cannot be told from padding and are left out.
    arg_list: Optional[tuple] = None

    @property
    def verified(self):
        """True if the executable was read from /proc/PID/exe."""
        return self.exe is not None

    @property
    def name_verified(self):
        """True if :attr:`path` does not rest on ``argv[0]``, which a
        program chooses: it is the executable itself, or a script run by
        a real interpreter. (Its arguments are its own word anyway.)"""
        if self.exe is None:
            return False
        if self.kind != "script":
            return self.path == self.exe
        return (
            os.path.basename(self.exe) in _MULTICALL
            or interpreter_family(self.exe, None) is not None
        )

    @property
    def name(self):
        """The basename of :attr:`path`."""
        return os.path.basename(self.path) or self.path

    def same_command(self, other):
        """True if ``other`` runs exactly the same command (a subshell).

        Args:
            other: Another :class:`Process`.
        """
        return (self.path, self.args, self.argv) == (
            other.path,
            other.args,
            other.argv,
        )


def interpreter_family(exe, argv0):
    """Recognise a shell or script interpreter.

    The executable is tried first, then ``argv[0]``, so ``#!`` scripts
    (whose executable is the interpreter) are recognised. A leading
    ``-`` (login shells) is ignored.

    Args:
        exe: Executable path, or None.
        argv0: The process's ``argv[0]``.

    Returns:
        tuple or None: The internal family description, or None for a
        program that is not an interpreter.
    """
    for candidate in (exe, argv0):
        if not candidate:
            continue
        base = os.path.basename(candidate)
        if base.startswith("-"):  # login shell: argv[0] is "-bash"
            base = base[1:]
        if base in _SHELLS:
            return _FAMILIES[0]
        for family in _FAMILIES[1:]:
            if family.regex.fullmatch(base):
                return family
    return None


def find_script(family, args):
    """Find the script file among an interpreter's arguments.

    The script is the first argument that is not an option, skipping the
    values of options that take one (``bash -o pipefail x.sh``) and
    understanding clustered short options (``bash -ec``, ``perl -ne``).
    This is a heuristic covering common invocations, not a full option
    parser.

    Args:
        family: Result of :func:`interpreter_family`.
        args: The command line without ``argv[0]``.

    Returns:
        int or None: The index of the script in ``args``, or None when
        the interpreter runs inline code, a module, standard input, or
        nothing at all.
    """
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            return i + 1 if i + 1 < len(args) and args[i + 1] else None
        if arg in family.no_script:
            return None
        if arg in family.with_value:
            i += 2
            continue
        if arg.startswith("--"):
            i += 1
            continue
        if len(arg) > 1 and (
            arg[0] == "-" or (family.name == "shell" and arg[0] == "+")
        ):
            # Clustered short options, e.g. "bash -ec 'cmd'", "bash -eo
            # pipefail x.sh", "python -uc 'code'", "perl -ne 'code'".
            step = 1
            for k, flag in enumerate(arg[1:], start=1):
                option = arg[0] + flag
                if option in family.no_script:
                    return None
                if option in family.with_value:
                    if k == len(arg) - 1:
                        step = 2  # "-o pipefail": the next argument
                    break  # "-Idir": the rest is the value
                if option in family.attached:
                    break  # "-i.bak"
            i += step
            continue
        return i if arg else None
    return None


def identify(exe, argv, cwd):
    """Work out what a process is (DESIGN §8.2).

    - An interpreter running a script is identified by the script,
      made absolute with the working directory.
    - An interpreter whose ``argv[0]`` is not an interpreter name has
      renamed itself (``setproctitle``); ``argv[0]`` identifies it.
    - Other interpreters (an interactive shell, ``bash -c``) have kind
      ``"interpreter"`` and are later looked through.
    - Anything else is identified by its executable, or ``argv[0]``
      when the executable cannot be read.
    - A multi-call executable (BusyBox) runs the applet ``argv[0]``
      names, so the applet is judged by that name instead.

    Args:
        exe: Executable path, or None.
        argv: Command line (a non-empty sequence).
        cwd: Working directory, or None.

    Returns:
        tuple: ``(path, arguments, kind)``: :attr:`Process.path`,
        :attr:`Process.arg_list` and :attr:`Process.kind`.
    """
    argv0 = argv[0] if argv else ""
    rest = list(argv[1:])
    if exe and os.path.basename(exe) in _MULTICALL:
        if os.path.basename(argv0) in _MULTICALL and rest:
            argv0, rest = rest[0], rest[1:]  # "busybox APPLET ARGS"
        family = interpreter_family(None, argv0)
        if family is None:
            return argv0, tuple(rest), "program"
    else:
        family = interpreter_family(exe, argv0)
    if family is not None:
        index = find_script(family, rest)
        if index is None:
            if argv0 and interpreter_family(None, argv0) is None:
                # The process renamed itself (setproctitle): its name
                # is more telling than the interpreter's.
                return argv0, tuple(rest), "program"
            return exe or argv0, tuple(rest), "interpreter"
        script = rest[index]
        if not os.path.isabs(script) and cwd:
            script = os.path.normpath(os.path.join(cwd, script))
        return script, tuple(rest[index + 1 :]), "script"
    return exe or argv0, tuple(rest), "program"


def describe_command(exe, argv, cwd):
    """As :func:`identify`, with the arguments joined by spaces."""
    path, arguments, kind = identify(exe, argv, cwd)
    return path, " ".join(arguments), kind


def _read(path):
    """Read a whole /proc file as bytes."""
    with open(path, "rb") as f:
        return f.read()


def _readlink(path):
    """Read a /proc symlink without " (deleted)"; None if unreadable."""
    try:
        target = os.readlink(path)
    except OSError:
        return None
    if target.endswith(" (deleted)"):
        target = target[: -len(" (deleted)")]
    return target


def read_process(pid, proc="/proc"):
    """Read one process from /proc.

    ``stat`` is parsed after the last ``)``, since the command name may
    contain spaces and parentheses. Trailing empty arguments (padding
    left by processes that rewrote their command line) are dropped.

    Args:
        pid: Process ID.
        proc: The proc file system root (tests use a fake tree).

    Returns:
        Process or None: None if the process does not exist or its
        ``stat`` or ``cmdline`` cannot be read.
    """
    base = os.path.join(proc, str(pid))
    try:
        # The command name need not be valid UTF-8 (the kernel cuts it
        # at 15 bytes, possibly inside a character): decode like argv.
        stat = _read(os.path.join(base, "stat")).decode(
            "utf-8", "surrogateescape"
        )
        raw_argv = _read(os.path.join(base, "cmdline"))
    except OSError:
        return None
    try:
        comm = stat[stat.index("(") + 1 : stat.rindex(")")]
        fields = stat[stat.rindex(")") + 2 :].split()
        ppid = int(fields[1])
        tty_nr = int(fields[4])
        start = int(fields[19])
    except (ValueError, IndexError):
        return None
    parts = raw_argv.split(b"\0") if raw_argv else []
    while parts and parts[-1] == b"":
        parts.pop()  # final NUL, or padding left by a renamed process
    argv = tuple(p.decode("utf-8", "surrogateescape") for p in parts)
    exe = _readlink(os.path.join(base, "exe"))
    cwd = _readlink(os.path.join(base, "cwd"))
    if not argv:
        argv = (comm,)
    path, arguments, kind = identify(exe, argv, cwd)
    return Process(
        pid=pid,
        ppid=ppid,
        start=start,
        comm=comm,
        exe=exe,
        argv=argv,
        cwd=cwd,
        tty_nr=tty_nr,
        path=path,
        args=" ".join(arguments),
        kind=kind,
        arg_list=arguments,
    )


def process_chain(start_pid, proc="/proc", max_hops=MAX_HOPS):
    """Read the processes from ``start_pid`` up the tree.

    Stops at PID 1 (not included), at a process that cannot be read,
    after ``max_hops`` processes, or on a cycle. Processes may exit
    meanwhile; the chain is a best-effort snapshot.

    Args:
        start_pid: First process: the parent of the ``sesscred``
            command, or the calling process for the library.
        proc: The proc file system root.
        max_hops: Maximum number of processes.

    Returns:
        list: :class:`Process` objects, nearest first.
    """
    chain = []
    seen = set()
    pid = start_pid
    while pid > 1 and pid not in seen and len(chain) < max_hops:
        seen.add(pid)
        info = read_process(pid, proc)
        if info is None:
            break
        chain.append(info)
        pid = info.ppid
    return chain


def annotate(processes, wrappers=()):
    """Explain which processes of a chain are meaningful (DESIGN §8.3).

    Looked through: interpreters without a script, wrappers
    (:data:`BUILTIN_WRAPPERS` and ``wrappers``), and a process with the
    same command as the next meaningful one (a subshell such as
    ``$(...)``; the outer one is kept).

    Args:
        processes: Chain from :func:`process_chain`, nearest first.
        wrappers: Extra wrapper patterns
            (:class:`~sesscred.values.Pattern`).

    Returns:
        list: ``(process, reason)`` pairs in the same order; ``reason``
        is None for meaningful processes, else a short explanation
        (shown by ``sesscred requester``).
    """
    patterns = BUILTIN_WRAPPERS + tuple(wrappers)
    out = []
    for p in processes:
        if p.kind == "interpreter":
            out.append((p, "shell or interpreter without a script"))
        elif any(w.match_path(p.path, p.verified) for w in patterns):
            out.append((p, "wrapper"))
        else:
            out.append((p, None))
    # A subshell appears as a child with its parent's exact command;
    # keep the outer one (the later one in nearest-first order).
    kept = [i for i, (_, reason) in enumerate(out) if reason is None]
    for inner, outer in zip(kept, kept[1:]):
        if out[outer][0].same_command(out[inner][0]):
            out[inner] = (out[inner][0], "subshell of the next process")
    return out


def requester_chain(processes, wrappers=()):
    """Return the meaningful processes of a chain (the requester chain).

    Args:
        processes: Chain from :func:`process_chain`, nearest first.
        wrappers: Extra wrapper patterns.

    Returns:
        list: The processes :func:`annotate` keeps, nearest first.
    """
    return [p for p, reason in annotate(processes, wrappers) if reason is None]


def tty_name(tty_nr):
    """Name a terminal from its device number.

    Args:
        tty_nr: ``stat`` field 7 (major and minor numbers encoded as
            the kernel does).

    Returns:
        str or None: ``/dev/pts/N``, ``/dev/ttyN``, ``/dev/ttySN`` or
        ``tty MAJOR:MINOR``; None for no terminal.
    """
    if tty_nr <= 0:
        return None
    major = (tty_nr >> 8) & 0xFFF
    minor = (tty_nr & 0xFF) | ((tty_nr >> 12) & 0xFFF00)
    if 136 <= major <= 143:
        return f"/dev/pts/{(major - 136) * 256 + minor}"
    if major == 4 and minor < 64:
        return f"/dev/tty{minor}"
    if major == 4:
        return f"/dev/ttyS{minor - 64}"
    return f"tty {major}:{minor}"


def controlling_tty(processes):
    """Return the terminal of the nearest process that has one.

    Args:
        processes: :class:`Process` objects, nearest first.

    Returns:
        str or None: As :func:`tty_name`.
    """
    for p in processes:
        name = tty_name(p.tty_nr)
        if name:
            return name
    return None


def is_alive(pid, start, proc="/proc"):
    """Check that a process still exists and is the same process.

    Args:
        pid: Process ID.
        start: Its recorded start time (:attr:`Process.start`); a
            different value means the PID was reused.
        proc: The proc file system root.

    Returns:
        bool: True if it exists with that start time.
    """
    info = read_process(pid, proc)
    return info is not None and info.start == start


def is_interactive_shell(proc):
    """True if ``proc`` is an interactive shell on a terminal: a shell
    with no script and no ``-c`` command, with a controlling terminal.

    Args:
        proc: A :class:`Process`.
    """
    if proc.kind != "interpreter" or not proc.tty_nr:
        return False
    name = os.path.basename(proc.exe or (proc.argv[0] if proc.argv else ""))
    if name.lstrip("-") not in _SHELLS:
        return False
    for arg in proc.argv[1:]:
        if arg == "--command" or (
            arg.startswith("-") and not arg.startswith("--") and "c" in arg
        ):
            return False
    return True
