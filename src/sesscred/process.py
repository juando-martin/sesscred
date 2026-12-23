# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Reading the process tree from /proc (DESIGN §8.1–8.3, §12.6).

sesscred walks from the process that asked for a credential up to PID 1,
works out what each process *is* (a script, a program, or a bare shell)
and keeps the meaningful ones: the *requester chain*, which prompts show
and rules are matched against (:mod:`sesscred.recognize`).

Everything here is advisory: a process can forge its command line, so
the result is used for display and for the safety-check policy, never
as proof of identity. Only ``/proc`` is read; nothing is written.
"""

import os
from dataclasses import dataclass, replace
from typing import Optional

#: Maximum number of processes walked up from the requester.
MAX_HOPS = 32

#: Multi-call executables, which run the applet named by ``argv[0]``
#: (or by ``argv[1]`` when ``argv[0]`` is their own name).
_MULTICALL = {"busybox", "toybox"}

#: Where shells keep the script they read open: bash at 255, dash,
#: BusyBox and others at the first free one from 10.
_SCRIPT_FDS = (255, 10, 11, 12)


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
    #: True if it runs as another user (its effective user ID, from
    #: ``status``, is not ours): a set-uid program such as ``sudo``, or
    #: root's cron. False if it runs as us, or that cannot be read; None
    #: if not known (built in tests).
    foreign: Optional[bool] = None
    #: Its control group (``/proc/PID/cgroup``: the unified hierarchy's,
    #: else systemd's), such as ``/user.slice/.../session-2.scope``; None
    #: if not known. A hint only: the user can move their processes.
    cgroup: Optional[str] = None
    #: For an interpreter of ours that renamed itself (``python3``
    #: calling itself ``cinnamon-launcher``): the program it runs, found
    #: by that name in its ``PATH`` and checked by its ``#!`` line
    #: (:func:`infer_program`); else None.
    inferred: Optional[str] = None
    #: For a script given by a relative path, that path as given; else
    #: None. :attr:`path` is where it was found (DESIGN §8.2).
    script_arg: Optional[str] = None
    #: With :attr:`script_arg`: True if :attr:`path` is confirmed, False
    #: if it is only the likely place; None if not known (built in tests,
    #: or recorded before 0.12.2).
    placed: Optional[bool] = None
    #: True unless it is known to be still in the directory it was
    #: started in: a relative path among its arguments may then mean
    #: another file. None if not looked at.
    moved: Optional[bool] = None
    #: Where its arguments are in memory (``stat`` field 48), 0 if not
    #: known. A fork keeps it; a program started anew gets another.
    arg_start: int = 0
    #: True if it is its parent, forked (a subshell), not a program
    #: started with the same command line.
    forked: bool = False

    @property
    def verified(self):
        """True if the executable was read from /proc/PID/exe."""
        return self.exe is not None

    @property
    def name_verified(self):
        """True if :attr:`path` does not rest on ``argv[0]``, which a
        program chooses: it is the executable itself, or a script run by
        a real interpreter. (Its arguments are its own word anyway.)"""
        if self.exe is None or self.placed is False:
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
        object or None: What :func:`scan` needs to know of it,
        from the shipped ``runs`` entries
        (:data:`sesscred.recognize.SHIPPED`); None for a program that is
        not an interpreter.
    """
    from .recognize import shipped_interpreter

    for candidate in (exe, argv0):
        if not candidate:
            continue
        # A login shell's argv[0] is "-bash": the "-" is ignored.
        family = shipped_interpreter(os.path.basename(candidate))
        if family is not None:
            return family
    return None


#: Why :func:`scan` found no script: inline code, a module or standard
#: input; nothing given; or an option it does not know, whose value may
#: be what looks like the script.
INLINE, NOTHING, UNKNOWN_OPTION = "inline", "nothing", "unknown option"


def scan(family, args):
    """Find the script file among an interpreter's arguments.

    The script is the first argument that is not an option, skipping the
    values of options that take one (``bash -o pipefail x.sh``) and
    understanding clustered short options (``bash -ec``, ``perl -ne``).
    After a long option that is not known, an argument that is not an
    option may be its value: then nothing is guessed. This is a heuristic
    covering common invocations, not a full option parser.

    Args:
        family: Result of :func:`interpreter_family`.
        args: The command line without ``argv[0]``.

    Returns:
        tuple: (the index of the script in ``args``, None), or (None,
        why): :data:`INLINE`, :data:`NOTHING` or :data:`UNKNOWN_OPTION`.
    """
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            if i + 1 < len(args) and args[i + 1]:
                return i + 1, None
            return None, NOTHING
        if arg in family.no_script:
            return None, INLINE
        if arg in family.with_value:
            i += 2
            continue
        if arg.startswith("--"):
            name, joined, _ = arg.partition("=")
            if joined and name in family.no_script:
                return None, INLINE  # "--eval=code"
            if (
                not joined
                and not _is_flag(family, arg)
                and i + 1 < len(args)
                and not (args[i + 1][:1] == "-" and args[i + 1] != "-")
            ):
                return None, UNKNOWN_OPTION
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
                    return None, INLINE
                if option in family.with_value:
                    if k == len(arg) - 1:
                        step = 2  # "-o pipefail": the next argument
                    break  # "-Idir": the rest is the value
                if option in family.attached:
                    break  # "-i.bak"
            i += step
            continue
        return (i, None) if arg else (None, NOTHING)
    return None, NOTHING


def _is_flag(family, option):
    """True for a long option known to take no value, or its ``--no-``
    form."""
    return option in family.flags or (
        option.startswith("--no-") and "--" + option[5:] in family.flags
    )


def find_script(family, args):
    """The index of the script in ``args`` (:func:`scan`), or None."""
    return scan(family, args)[0]


def _analyse(exe, argv):
    """What a process is, its script's path as given: (name, arguments,
    kind, interpreter family or None)."""
    argv0 = argv[0] if argv else ""
    rest = list(argv[1:])
    if exe and os.path.basename(exe) in _MULTICALL:
        if os.path.basename(argv0) in _MULTICALL and rest:
            argv0, rest = rest[0], rest[1:]  # "busybox APPLET ARGS"
        family = interpreter_family(None, argv0)
        if family is None:
            return argv0, tuple(rest), "program", None
    else:
        family = interpreter_family(exe, argv0)
    if family is None:
        return exe or argv0, tuple(rest), "program", None
    index, why = scan(family, rest)
    if index is not None:
        return rest[index], tuple(rest[index + 1 :]), "script", family
    if argv0 and interpreter_family(None, argv0) is None:
        # The process renamed itself (setproctitle): its name is more
        # telling than the interpreter's.
        return argv0, tuple(rest), "program", family
    kind = "program" if why == UNKNOWN_OPTION else "interpreter"
    return exe or argv0, tuple(rest), kind, family


def identify(exe, argv, cwd):
    """Work out what a process is (DESIGN §8.2).

    - An interpreter running a script is identified by the script,
      made absolute with the working directory (:func:`read_process`
      looks for the directory it was started in instead).
    - An interpreter whose ``argv[0]`` is not an interpreter name has
      renamed itself (``setproctitle``); ``argv[0]`` identifies it.
    - One with an option that is not known, which may take the next
      argument, is itself the program: the script is not guessed.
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
    name, arguments, kind, _ = _analyse(exe, argv)
    if kind == "script" and cwd and not os.path.isabs(name):
        name = os.path.normpath(os.path.join(cwd, name))
    return name, arguments, kind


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


def _read_stat(pid, proc):
    """What identifies a process and its program: (ppid, start, exe,
    argv, comm, tty_nr, arg_start), or None if it cannot be read.

    ``stat`` is parsed after the last ``)``, since the command name may
    contain spaces and parentheses. Trailing empty arguments (padding
    left by processes that rewrote their command line) are dropped.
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
        arg_start = int(fields[45]) if len(fields) > 45 else 0
    except (ValueError, IndexError):
        return None
    parts = raw_argv.split(b"\0") if raw_argv else []
    while parts and parts[-1] == b"":
        parts.pop()  # final NUL, or padding left by a renamed process
    argv = tuple(p.decode("utf-8", "surrogateescape") for p in parts)
    exe = _readlink(os.path.join(base, "exe"))
    return ppid, start, exe, argv or (comm,), comm, tty_nr, arg_start


def read_process(pid, proc="/proc"):
    """Read one process from /proc.

    Args:
        pid: Process ID.
        proc: The proc file system root (tests use a fake tree).

    Returns:
        Process or None: None if the process does not exist or its
        ``stat`` or ``cmdline`` cannot be read.
    """
    base = os.path.join(proc, str(pid))
    found = _read_stat(pid, proc)
    if found is None:
        return None
    ppid, start, exe, argv, comm, tty_nr, arg_start = found
    cwd = _readlink(os.path.join(base, "cwd"))
    foreign = _effective_uid(base)
    foreign = foreign is not None and foreign != os.geteuid()
    path, arguments, kind, family = _analyse(exe, argv)
    script_arg = placed = moved = None
    if exe is not None and (
        any(_relative(a) for a in argv[1:])
        or (kind == "script" and not os.path.isabs(path))  # "-- -x.py"
    ):
        started = _environment(base, b"PWD")
        if started is None or not os.path.isabs(started):
            started = None
        moved = (
            started is None or cwd is None or os.path.realpath(started) != cwd
        )
        if kind == "script" and not os.path.isabs(path):
            script_arg = path
            path, placed = _place(base, family, path, started, cwd)
    elif kind == "script" and cwd and not os.path.isabs(path):
        path = os.path.normpath(os.path.join(cwd, path))
    inferred = None
    if (
        not foreign
        and kind == "program"
        and renamed_interpreter(exe, argv)
        and _same_root(base)
    ):
        search = _environment(base, b"PATH")
        if search is None and _wiped(base) and ppid > 1:
            # Renaming wrote over its environment: the parent's is the
            # best guess of the PATH it was started with, unless the
            # parent only adopted it (systemd --user).
            parent = os.path.join(proc, str(ppid))
            if _effective_uid(parent) == os.geteuid() and not _reaper(parent):
                search = _environment(parent, b"PATH")
        inferred = infer_program(exe, argv, cwd, search)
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
        foreign=foreign,
        cgroup=_cgroup(base),
        inferred=inferred,
        script_arg=script_arg,
        placed=placed,
        moved=moved,
        arg_start=arg_start,
    )


def _relative(arg):
    """True if an argument may hold a path that is not a full one."""
    if arg.startswith("-"):
        return "=" in arg
    return arg != "" and not arg.startswith("/")


def _same_file(a, b):
    """True if two paths are the same file; False if either is gone."""
    try:
        return os.path.samefile(a, b)
    except (OSError, ValueError):
        return False


def _place(base, family, script, started, cwd):
    """Where a script given by a relative path is (DESIGN §8.2).

    Its interpreter may have changed directory since, so the present one
    proves nothing. A shell keeps the script open: the kernel says which
    file it is. Else the directory it was started in, by the ``PWD`` of
    its environment, counts if it holds the script and the present one
    does not hold another of that name.

    Args:
        base: Its directory in /proc.
        family: The interpreter.
        script: The script's path, relative, as given.
        started: The ``PWD`` it was started with, or None.
        cwd: Its working directory, or None.

    Returns:
        tuple: (the path, True if it is sure; else the likely one).
    """
    # The files of a container or sandbox are seen through its root.
    view = "" if _same_root(base) else os.path.join(base, "root")

    def at(directory):
        if not view:  # as /proc gives paths
            directory = os.path.realpath(directory)
        return os.path.normpath(os.path.join(directory, script))

    first = at(started) if started else None
    places = [first] if first else []
    if cwd and at(cwd) != first:
        places.append(at(cwd))
    held = [p for p in places if os.path.exists(view + p)]
    likely = (held or places or [script])[0]
    if family.name == "shell":
        opened, found = False, set()
        for fd in _SCRIPT_FDS:
            link = os.path.join(base, "fd", str(fd))
            target = _readlink(link)
            if (
                target is None
                or not target.startswith("/")
                or target.startswith(("/dev/", "/proc/"))
            ):
                continue
            opened = True
            for p in places:
                if p == target or _same_file(link, view + p):
                    found.add(p)
                    break
            else:
                if os.path.basename(target) == os.path.basename(script):
                    found.add(target)
            if fd == _SCRIPT_FDS[0]:
                break  # bash: that one, whatever else is open
        if len(found) == 1:
            return found.pop(), True
        if opened:  # another file, or two that may be it (inherited)
            return likely, False
    if first in held and all(
        p == first or _same_file(view + first, view + p) for p in held
    ):
        return first, True
    return likely, False


def unchanged(p, proc="/proc"):
    """True if a process read before is still there, running the same
    program with the same command line, under the same parent. (``exec``
    keeps the PID and the start time, but moves the arguments: another
    script of the same relative name is seen too.)"""
    now = _read_stat(p.pid, proc)
    return (
        now is not None
        and now[:4] == (p.ppid, p.start, p.exe, p.argv)
        and now[-1] == p.arg_start
    )


def _same_root(base):
    """False if a process sees another file system: another root
    directory, or another mount namespace (a container, a sandbox)."""
    root = _readlink(os.path.join(base, "root"))
    if root is not None and root != "/":
        return False
    mine = _readlink("/proc/self/ns/mnt")
    theirs = _readlink(os.path.join(base, "ns", "mnt"))
    return mine is None or theirs is None or mine == theirs


def renamed_interpreter(exe, argv):
    """True for an interpreter that shows only a name it gave itself, no
    script among its arguments: what :func:`infer_program` is for."""
    if not exe or not argv:
        return False
    family = interpreter_family(exe, None)
    name = argv[0]
    return not (
        family is None
        or interpreter_family(None, name) is not None
        or find_script(family, list(argv[1:])) is not None
        or not name
        or len(name) > 255
        or name.startswith("-")
        or any(c.isspace() or c == ":" for c in name)
    )


def _wiped(base):
    """True if a process's environment area holds nothing at all, as
    ``setproctitle`` leaves it (not one merely without ``PATH``)."""
    try:
        return not _read(os.path.join(base, "environ")).strip(b"\0")
    except OSError:
        return False


def _reaper(base):
    """True if a process is a service manager that adopts orphans."""
    exe = _readlink(os.path.join(base, "exe"))
    return os.path.basename(exe or "") == "systemd"


def _environment(base, name):
    """A variable of the environment a process was started with, or None.
    Only that one is kept: environments hold secrets."""
    try:
        raw = _read(os.path.join(base, "environ"))
    except OSError:
        return None
    for item in raw.split(b"\0"):
        if item.startswith(name + b"="):
            return item[len(name) + 1 :].decode("utf-8", "surrogateescape")
    return None


#: Most bytes of a ``#!`` line read.
SHEBANG_BYTES = 256


def _shebang(path):
    """The interpreter a ``#!`` line names (through ``env``), or None."""
    try:
        with open(path, "rb") as f:
            head = f.read(SHEBANG_BYTES)
    except OSError:
        return None
    if not head.startswith(b"#!"):
        return None
    words = head[2:].split(b"\n", 1)[0].split()
    if words and os.path.basename(words[0]) == b"env":
        words = [w for w in words[1:] if not w.startswith(b"-")]
    if not words:
        return None
    return words[0].decode("utf-8", "surrogateescape")


def infer_program(exe, argv, cwd, search_path):
    """The program an interpreter that renamed itself runs, or None.

    A program in Python that calls ``setproctitle`` shows only its name
    (``cinnamon-launcher``); its executable is the interpreter, and its
    script is not among its arguments. That name is looked for in its
    ``PATH`` (or relative to its working directory if it has a ``/``),
    as a shell would have; the first file found counts only if its
    ``#!`` line names an interpreter of the same kind as the process's
    executable. Strong evidence, not proof: the result is marked
    inferred wherever it is shown.

    Args:
        exe: The executable (``/proc/PID/exe``), or None.
        argv: The command line.
        cwd: The working directory, or None.
        search_path: The ``PATH`` it was started with (its own, or its
            parent's when renaming wrote over its environment), or None:
            then only a name with a ``/`` is looked for.

    Returns:
        str or None: The program's path.
    """
    if not renamed_interpreter(exe, argv):
        return None
    family = interpreter_family(exe, None)
    name = argv[0]
    if "/" in name:
        if not os.path.isabs(name):
            if not cwd:
                return None
            name = os.path.join(cwd, name)
        candidates = [name]
    elif search_path is None:
        return None  # not a default PATH: it may not be the one used
    else:
        candidates = [os.path.join(d, name) for d in search_path.split(":")
                      if os.path.isabs(d)]  # fmt: skip
    for path in candidates:
        if not (os.path.isfile(path) and os.access(path, os.X_OK)):
            continue
        interpreter = _shebang(path)
        if interpreter is None:
            return None
        named = interpreter_family(None, interpreter)
        if named is None or named.name != family.name:
            return None
        # As /proc gives paths: /bin is /usr/bin on most systems. The
        # script's own name is kept, as for a script run directly.
        where, name = os.path.split(os.path.normpath(path))
        return os.path.join(os.path.realpath(where), name)
    return None


def _cgroup(base):
    """The control group in ``cgroup``: the unified hierarchy's line
    (``0::PATH``), else systemd's (``N:name=systemd:PATH``); None."""
    try:
        text = _read(os.path.join(base, "cgroup")).decode(
            "utf-8", "surrogateescape"
        )
    except OSError:
        return None
    found = None
    for line in text.splitlines():
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        if parts[0] == "0" and parts[1] == "":
            return parts[2] or None
        if parts[1] == "name=systemd":
            found = parts[2] or None
    return found


def _effective_uid(base):
    """The effective user ID in ``status``, or None. Unlike the owner of
    ``/proc/PID``, which is root for a process that made itself not
    dumpable, it is the user the process runs as."""
    try:
        text = _read(os.path.join(base, "status")).decode("ascii", "replace")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("Uid:"):
            fields = line.split()
            try:
                return int(fields[2])
            except (IndexError, ValueError):
                return None
    return None


def process_chain(start_pid, proc="/proc", max_hops=MAX_HOPS):
    """Read the processes from ``start_pid`` up the tree.

    Ends where the system begins, without a list of names (DESIGN
    §8.1): the last processes read are cut after the first of a run of
    other users' processes with none of ours above it (a daemon such as
    ``lightdm``, root's ``sshd`` or ``cron``). Set-uid programs we
    started (``sudo``, ``su``, ``firejail``, even two in a row) have
    ours above them, and stay. The walk stops after our ``systemd
    --user`` and at PID 1 (not included), at a process that cannot be
    read, after ``max_hops`` processes, or on a cycle. Processes may
    exit meanwhile; the chain is a best-effort snapshot, and
    :func:`read_chain` says if it is whole.

    Args:
        start_pid: First process: the parent of the ``sesscred``
            command, or the calling process for the library.
        proc: The proc file system root.
        max_hops: Maximum number of processes.

    Returns:
        list: :class:`Process` objects, nearest first.
    """
    return read_chain(start_pid, proc, max_hops)[0]


def read_chain(start_pid, proc="/proc", max_hops=MAX_HOPS):
    """As :func:`process_chain`, saying too whether it is whole.

    Returns:
        tuple: (the chain, True if it was read up to where it ends). It
        is not whole when it is empty, a process went away before it was
        read, there are more than ``max_hops``, or on a cycle. Other
        users' processes that /proc hides (``hidepid``) end it, whole:
        nothing more can be known here.
    """
    chain = []
    seen = set()
    pid = start_pid
    whole = True
    while pid > 1:
        if pid in seen or len(chain) >= max_hops:
            whole = False
            break
        seen.add(pid)
        info = read_process(pid, proc)
        if info is None:
            whole = proc == "/proc" and _exists(pid)
            break
        chain.append(info)
        if is_user_service_manager(info):
            break
        pid = info.ppid
    for i in range(len(chain) - 2, -1, -1):
        chain[i] = _subshell(chain[i], chain[i + 1])
    return chain[: system_start(chain) + 1], whole and bool(chain)


def _exists(pid):
    """True if there is a process ``pid``, readable or not."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def _subshell(p, parent):
    """``p``, marked and named as its parent if it is a fork of it that
    started no program: shells close the script in a subshell."""
    if not p.arg_start or (p.arg_start, p.exe, p.argv) != (
        parent.arg_start,
        parent.exe,
        parent.argv,
    ):
        return p
    return replace(
        p,
        forked=True,
        path=parent.path,
        script_arg=parent.script_arg,
        placed=parent.placed,
        moved=parent.moved,
    )


def system_start(chain):
    """The index where the system begins in a chain (nearest first): the
    first of the run of other users' processes that ends it, not the
    nearest one (a set-uid tool asking); else the last index."""
    i = len(chain)
    while i > 1 and chain[i - 1].foreign:
        i -= 1
    return i if i < len(chain) else len(chain) - 1


def is_user_service_manager(p):
    """True for the user's ``systemd --user``: by its executable when it
    can be read; else by its names, unless it runs as us (a program that
    hid its executable)."""
    if "--user" not in p.argv[1:]:
        return False
    if p.exe is not None:
        return os.path.basename(p.exe) == "systemd"
    if p.foreign is False:
        return False
    first = p.argv[0] if p.argv else ""
    return "systemd" in {os.path.basename(n) for n in (first, p.comm) if n}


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
    family = interpreter_family(None, name)
    if family is None or family.name != "shell":
        return False
    for arg in proc.argv[1:]:
        if arg == "--command" or (
            arg.startswith("-") and not arg.startswith("--") and "c" in arg
        ):
            return False
    return True
