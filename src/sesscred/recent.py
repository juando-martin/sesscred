# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Recorded requests, for ``sesscred requester recent`` and rules
(DESIGN §8.7).

A record in ``requests.json`` (mode 0600) says when, what was asked, by
which processes, and the answer. sesscred's passwords are never
recorded, but command lines are, and some programs take secrets there.

Which requests are recorded is ``remember_requests``: those the user
saves (``"saved"``), also every one that showed a dialog (``"asked"``,
the default), also those decided without asking (``"all"``), or none.

Where is ``keep_requests`` (DESIGN §8.7): with ``"session"`` in the
runtime directory, only when ``$XDG_RUNTIME_DIR`` is in use and is a
tmpfs, so they end at logout; with ``"disk"`` in the state directory,
at most :data:`DISK_RECORDS` records and :data:`DISK_AGE` seconds.
"""

import json
import logging
import os
import secrets
import time
from dataclasses import dataclass, replace
from typing import Optional

from .errors import SesscredError, SessionError

log = logging.getLogger("sesscred")

#: File in the runtime directory.
FILE = "requests.json"
#: Most records kept, besides the saved ones.
MAX_RECORDS = 20
#: Seconds such a record is kept.
MAX_AGE = 24 * 3600
#: Most saved records. They are kept until logout, so when full no more
#: are saved.
MAX_SAVED = 50
#: The answer of a saved request until it is answered.
UNANSWERED = "not answered"
#: The answer of one saved without a dialog (``requester mark``).
MARKED = "marked"
#: Most processes kept per record, and characters per text.
MAX_PROCESSES, MAX_TEXT = 16, 1000
#: Most processes of a record's whole chain (as many as are read).
MAX_CHAIN = 32
#: Most records kept on disk besides the saved ones (``keep_requests =
#: "disk"``), and the seconds any of them is kept there.
DISK_RECORDS, DISK_AGE = 200, 30 * 24 * 3600
#: Values of ``keep_requests`` and of ``remember_requests``.
KEEP = ("session", "disk")
REMEMBER = ("asked", "saved", "all", "none")


def _limits(keep):
    """(most records not saved, their age, the saved ones' age or None)
    where ``keep`` keeps them."""
    if keep == "disk":
        return DISK_RECORDS, DISK_AGE, DISK_AGE
    return MAX_RECORDS, MAX_AGE, None


@dataclass(frozen=True)
class SeenProcess:
    """A process of a recorded request, as definitions match it."""

    #: As :attr:`sesscred.process.Process.path`.
    path: str
    #: As :attr:`sesscred.process.Process.args`; None if not known.
    args: Optional[str]
    #: As :attr:`sesscred.process.Process.verified`.
    verified: bool
    #: True if it ran a script.
    script: bool = False
    #: As :attr:`sesscred.process.Process.arg_list`; None in records from
    #: before it was recorded.
    arg_list: Optional[tuple] = None

    @property
    def name(self):
        """The basename of :attr:`path`."""
        return os.path.basename(self.path) or self.path


@dataclass(frozen=True)
class Seen:
    """One recorded request."""

    #: Seconds since the epoch.
    time: float
    #: The domain asked for.
    domain: str
    #: The user, or None.
    user: object
    #: The requester chain (:class:`SeenProcess`), nearest first.
    processes: tuple
    #: The requester in words (:func:`sesscred.requester.summary`).
    words: str
    #: How the dialog ended, e.g. ``"allowed"``.
    answer: str
    #: True if the user saved it.
    saved: bool = False
    #: Identifies a saved record.
    id: str = ""
    #: True if saved with ``requester mark``, whatever the answers since.
    marked: bool = False
    #: Where it came from (:data:`sesscred.recognize.ORIGINS`).
    origin: str = "unknown"
    #: The tool, if one asked (the first of :attr:`processes`), or None.
    tool: Optional[str] = None
    #: Every process read, nearest first, up to where the system begins
    #: (:class:`~sesscred.process.Process` objects, as read): what
    #: recognition starts from. Empty for a record of 0.11 or earlier,
    #: or one whose texts were too long.
    chain: tuple = ()
    #: As :attr:`sesscred.requester.Requester.changed`: an allow was only
    #: an ask, and no rule is made from it.
    changed: bool = False

    def facts(self, table=None):
        """The :class:`~sesscred.recognize.Facts` as recorded, to walk
        the rules again (a simulation: DESIGN §7b.9).

        With its :attr:`chain` the processes are recognized again, with
        ``table`` as live. Without (an older record), the programs as
        recorded are used, cut at the first verified one that an origin
        entry now matches by its executable: one recorded before that
        entry existed may go past it (``/usr/bin/cinnamon``), and its
        outermost program would be the desktop.

        Args:
            table: The :class:`~sesscred.recognize.Table` (the user's
                entries, and the shipped ones in use); default: the
                shipped ones.
        """
        from .process import Process
        from .recognize import BUILTIN, ORIGIN, RUNS, TOOL, Facts
        from .recognize import Recognized, Step

        if self.chain:
            from .recognize import facts

            return facts(self.chain, table)
        entries = BUILTIN if table is None else table.entries + table.shipped
        origins = [e for e in entries if e.role == ORIGIN]
        origin = self.origin
        steps = []
        for i, p in enumerate(self.processes):
            args = p.arg_list
            if args is None:
                args = tuple((p.args or "").split())
            if i == 0 and self.tool is not None:
                role = TOOL
            else:
                role = RUNS if p.script else "program"
            process = Process(
                pid=i + 1, ppid=0, start=0, comm=p.name[:15],
                exe=p.path if p.verified else None, argv=(p.path, *args),
                cwd=None, tty_nr=0, path=p.path, args=p.args or "",
                kind="script" if p.script else "program", arg_list=args,
            )  # fmt: skip
            if p.verified and not (i == 0 and self.tool is not None):
                entry = next(
                    (e for e in origins if e.how(process) == "exe"), None
                )
                if entry is not None:
                    if origin == "unknown":
                        origin = entry.origin
                    break
            found = Recognized(role, p.path, args, p.verified)
            steps.append(Step(process, found))
        tool_step = None
        if self.tool is not None and steps:
            tool_step, steps = steps[0], steps[1:]
        return Facts(self.tool, tool_step, tuple(steps), origin)


def _on_tmpfs(path):
    """True if ``path`` is known to be on a tmpfs."""
    try:
        dev = os.stat(path).st_dev
        with open("/proc/self/mountinfo", "rb") as f:
            lines = f.read().splitlines()
    except OSError:
        return False
    wanted = f"{os.major(dev)}:{os.minor(dev)}".encode()
    for line in lines:
        mount, _, fs = line.partition(b" - ")
        if mount.split()[2:3] == [wanted]:
            return fs.split()[:1] == [b"tmpfs"]
    return False


def _path(keep="session"):
    """The records' file: with ``keep`` ``"disk"`` in the state
    directory; else in the runtime directory, or None unless
    ``$XDG_RUNTIME_DIR`` is in use and on a tmpfs."""
    from .runtime import runtime_dir, state_dir

    if keep == "disk":
        return state_dir() / FILE
    base = os.environ.get("XDG_RUNTIME_DIR")
    if not base or not os.path.isabs(base) or not os.path.isdir(base):
        return None
    directory = runtime_dir()
    return directory / FILE if _on_tmpfs(directory) else None


def usable(keep="session"):
    """True if requests can be recorded here."""
    try:
        return _path(keep) is not None
    except SesscredError:
        return False


def _arg_list(item):
    """The argument list of a process in its JSON form; None if absent or
    not what its arguments say."""
    out = item.get("arg_list")
    if not isinstance(out, list) or not all(isinstance(a, str) for a in out):
        return None
    return tuple(out) if " ".join(out) == item["args"] else None


def _tool(item, processes):
    """The tool of a record. 0.10 did not record it (no ``tool`` key):
    its first process is taken for one as recognition would, by name
    when its file could not be read, else in a system directory."""
    from .recognize import TOOL_DIRS, TOOLS, tool_name

    if "tool" in item:
        return None if item["tool"] is None else str(item["tool"])
    if not processes:
        return None
    first = processes[0]
    name = os.path.basename(first.path)
    if name in TOOLS and (
        not first.verified or first.path.startswith(TOOL_DIRS)
    ):
        return tool_name(name)
    return None


def _decode(item):
    """A :class:`Seen` from its JSON form; None if malformed."""
    try:
        processes = tuple(
            SeenProcess(str(p["path"]), str(p["args"]), p["verified"] is True,
                        p.get("script") is True, _arg_list(p))
            for p in item["processes"]
        )  # fmt: skip
        user = item["user"]
        return Seen(
            float(item["time"]), str(item["domain"]),
            None if user is None else str(user), processes,
            str(item["words"]), str(item["answer"]),
            item.get("saved") is True, str(item.get("id", "")),
            item.get("marked") is True or item["answer"] == MARKED,
            str(item.get("origin", "unknown")),
            _tool(item, processes), _decode_chain(item.get("chain")),
            item.get("changed") is True,
        )  # fmt: skip
    except (AttributeError, KeyError, OverflowError, TypeError, ValueError):
        return None


def _read(path, now=None, unsaved=True, keep="session"):
    """Return (records still kept, True if the file has anything else).
    With ``unsaved`` False only the saved ones are."""
    from .runtime import read_private

    now = time.time() if now is None else now
    raw = read_private(path)
    try:
        items = json.loads(raw) if raw else []
    except (ValueError, RecursionError):
        items = None
    if not isinstance(items, list):
        return [], True
    seen = [_decode(i) for i in items]
    most, age, saved_age = _limits(keep)
    kept, left = [], {True: MAX_SAVED, False: most if unsaved else 0}
    for s in seen:
        if s is None or not left[s.saved]:
            continue
        # Not before the epoch, nor in the future: no such time is real,
        # and some cannot be shown. (NaN fails every comparison.)
        if s.saved:
            oldest = 0 if saved_age is None else now - saved_age
        else:
            oldest = now - age
        if oldest < s.time < now + MAX_AGE:
            left[s.saved] -= 1
            kept.append(s)
    return kept, len(kept) != len(items)


def load(now=None, keep="session"):
    """Return the recorded requests, newest first.

    Raises:
        sesscred.errors.SessionError: The file is not private.
        OSError: It cannot be read.
    """
    path = _path(keep)
    return _read(path, now, keep=keep)[0] if path else []


def _encode(s):
    """The JSON form of a :class:`Seen`."""
    return {
        "time": s.time, "domain": s.domain, "user": s.user,
        "words": s.words, "answer": s.answer, "origin": s.origin,
        "tool": s.tool,
        "processes": [
            {"path": p.path, "args": p.args, "verified": p.verified,
             "script": p.script,
             "arg_list": None if p.arg_list is None else list(p.arg_list)}
            for p in s.processes
        ],
        **({"saved": True, "id": s.id} if s.saved else {}),
        **({"marked": True} if s.marked else {}),
        **({"changed": True} if s.changed else {}),
        **({"chain": [_encode_process(p) for p in s.chain]}
           if s.chain else {}),
    }  # fmt: skip


def _encode_process(p):
    """The JSON form of a process of a record's chain."""
    return {
        "exe": p.exe, "argv": list(p.argv), "comm": p.comm, "cwd": p.cwd,
        "tty": p.tty_nr, "foreign": p.foreign, "cgroup": p.cgroup,
        **({"inferred": p.inferred} if p.inferred else {}),
        # Where its script was, which the disk may not say later.
        **({"script": p.path, "placed": p.placed}
           if p.script_arg is not None else {}),
        **({"moved": True} if p.moved else {}),
        **({"forked": True} if p.forked else {}),
    }  # fmt: skip


def _decode_chain(items):
    """A record's chain from its JSON form; empty if absent or
    malformed (the record is still used, as an older one)."""
    from .process import Process, _analyse, identify

    if not isinstance(items, list) or len(items) > MAX_CHAIN:
        return ()

    def text(v, none=True):
        if v is None and none:
            return None
        if not isinstance(v, str):
            raise TypeError(v)
        return v

    out = []
    try:
        for i, item in enumerate(items):
            argv = item["argv"]
            if not argv or not all(isinstance(a, str) for a in argv):
                return ()
            exe, cwd = text(item["exe"]), text(item["cwd"])
            tty, foreign = item["tty"], item["foreign"]
            if not isinstance(tty, int) or isinstance(tty, bool):
                return ()
            if foreign not in (True, False, None):
                return ()
            path, args, kind = identify(exe, tuple(argv), cwd)
            script_arg = placed = None
            if "script" in item and kind == "script":
                script_arg = _analyse(exe, tuple(argv))[0]
                path = text(item["script"], False)
                placed = item["placed"] is True
            out.append(Process(
                pid=i + 2, ppid=i + 3, start=0, comm=text(item["comm"], False),
                exe=exe, argv=tuple(argv), cwd=cwd, tty_nr=tty, path=path,
                args=" ".join(args), kind=kind, arg_list=args,
                foreign=foreign, cgroup=text(item.get("cgroup")),
                inferred=text(item.get("inferred")),
                script_arg=script_arg, placed=placed,
                moved=item.get("moved") is True,
                forked=item.get("forked") is True,
            ))  # fmt: skip
    except (KeyError, TypeError, AttributeError):
        return ()
    return tuple(out)


def _write(path, kept):
    """Replace the records; the caller holds the lock."""
    from .runtime import write_private

    data = json.dumps([_encode(s) for s in kept])
    write_private(path, data.encode("utf-8", "backslashreplace"))


def _locked(path):
    """The lock of the records' file."""
    from .runtime import FileLock

    return FileLock(path.with_suffix(".lock"), 2, "recent requests lock")


def _erase(path):
    """Erase a records' file; True if there was one."""
    if not os.path.lexists(path):
        return False
    with _locked(path):
        try:
            path.unlink()
        except FileNotFoundError:
            return False
    return True


def _disk_file():
    """The file of the records kept on disk, without creating the
    state directory; None if there cannot be one."""
    base = os.environ.get("XDG_STATE_HOME")
    if not base or not os.path.isabs(base):
        base = os.path.join(os.path.expanduser("~"), ".local", "state")
    path = os.path.join(base, "sesscred", FILE)
    return _path("disk") if os.path.lexists(path) else None


def clear():
    """Erase all the records, in memory and on disk.

    Returns:
        bool: True if there was a file to erase.

    Raises:
        sesscred.errors.SessionError: There is no place for records here,
            so none can be found, or they cannot be locked.
        OSError: A file cannot be erased.
    """
    erased = False
    disk = _disk_file()
    if disk is not None:
        erased = _erase(disk)
    path = _path()
    if path is None:
        if disk is not None:
            return erased
        raise SessionError(
            "cannot look for recorded requests: $XDG_RUNTIME_DIR is not "
            "set to a directory in memory (tmpfs)"
        )
    return _erase(path) or erased


def purge(now=None, mode="asked", keep="session"):
    """Erase the records that must not be kept. Failures are ignored.

    Args:
        now: The present time, by default the clock's.
        mode: The ``remember_requests`` setting: with ``"asked"`` or
            ``"all"`` the expired ones, with ``"saved"`` all but the
            saved ones, with ``"none"`` all.
        keep: The ``keep_requests`` setting: with ``"session"`` the
            records kept on disk are erased.
    """
    try:
        if mode == "none":
            clear()
            return
        if keep != "disk":
            disk = _disk_file()
            if disk is not None:
                _erase(disk)
        path = _path(keep)
        unsaved = mode != "saved"
        if path is None or not path.exists():
            return
        if not _read(path, now, unsaved, keep)[1]:
            return
        with _locked(path):
            kept, stale = _read(path, now, unsaved, keep)
            if not stale:
                return
            if kept:
                _write(path, kept)
            else:
                path.unlink(missing_ok=True)
    except (SesscredError, OSError) as e:
        log.debug("cannot erase old requests: %s", e)


def _seen(domain, user, requester, answer):
    """A new :class:`Seen`.

    Raises:
        SessionError: It cannot be recorded, and why.
    """
    from .recognize import RUNS

    f = requester.facts
    chain = ((f.tool_step,) if f.tool_step else ()) + f.steps
    chain = chain[:MAX_PROCESSES]
    if not chain:
        raise SessionError("no program to identify, only a shell")
    # A cut text would give a wrong rule: leave those out.
    if any(
        len(s.name) > MAX_TEXT or len(" ".join(s.args)) > MAX_TEXT
        for s in chain
    ):
        raise SessionError("a command line is too long")
    return Seen(
        time.time(), domain, user,
        tuple(SeenProcess(s.name, " ".join(s.args), s.recognized.verified,
                          s.recognized.role == RUNS, tuple(s.args))
              for s in chain),
        requester.words, answer, origin=requester.facts.origin,
        tool=requester.facts.tool, chain=_chain(requester.raw),
        changed=requester.changed,
    )  # fmt: skip


def _chain(raw):
    """The chain to record: as read, or nothing if a text is too long
    (cut, it would recognize something else)."""
    raw = tuple(raw)
    if len(raw) > MAX_CHAIN or any(
        len(" ".join(p.argv)) > MAX_TEXT
        or len(p.cwd or "") > MAX_TEXT
        or len(p.cgroup or "") > MAX_TEXT
        or len(p.exe or "") > MAX_TEXT
        or len(p.inferred or "") > MAX_TEXT
        or len(p.path) > MAX_TEXT
        for p in raw
    ):
        return ()
    return raw


def recordable(requester, keep="session"):
    """True if a request of ``requester`` can be recorded here."""
    try:
        _seen("", None, requester, "")
    except SessionError:
        return False
    return usable(keep)


def record(domain, user, requester, answer, keep="session"):
    """Remember a request that showed a dialog, instead of an earlier one
    by the same processes for the same credential. Failures are ignored.

    Args:
        domain: The domain.
        user: The user, or None.
        requester: The :class:`~sesscred.requester.Requester`.
        answer: How it ended.
        keep: The ``keep_requests`` setting.
    """
    try:
        path = _path(keep)
        if path is None:
            return
        seen = _seen(domain, user, requester, answer)
        with _locked(path):
            kept = []
            for s in _read(path, keep=keep)[0]:
                if not _same(s, seen):
                    kept.append(s)
                elif s.saved:  # it stays so, with the last answer
                    seen = replace(seen, saved=True, id=s.id, marked=s.marked)
            kept = [seen, *kept]
            others = [s for s in kept if not s.saved][_limits(keep)[0] :]
            _write(path, [s for s in kept if s not in others])
    except (SesscredError, OSError, ValueError) as e:
        log.debug("cannot record the request: %s", e)


def _same(a, b):
    """True for requests of the same processes for the same credential."""
    if (a.domain, a.user) != (b.domain, b.user):
        return False
    if len(a.processes) != len(b.processes):
        return False
    for p, q in zip(a.processes, b.processes):
        if p.arg_list is None or q.arg_list is None:  # from before
            p, q = replace(p, arg_list=None), replace(q, arg_list=None)
        if p != q:
            return False
    return True


def save(domain, user, requester, unsaved=True, answer=UNANSWERED,
         keep="session"):  # fmt: skip
    """Save a request until logout (the user asked for it), instead of
    earlier ones, saved or not, by the same processes for the same
    credential.

    Args:
        domain: The domain, ``""`` if none.
        user: The user, or None.
        requester: The :class:`~sesscred.requester.Requester`.
        unsaved: Keep the records that are not saved.
        answer: What to record as the answer until there is one.
        keep: The ``keep_requests`` setting.

    Returns:
        str: The record's id, for :func:`answer`.

    Raises:
        sesscred.errors.SesscredError: It cannot be saved, and why.
    """
    path = _path(keep)
    if path is None:
        raise SessionError(
            "$XDG_RUNTIME_DIR is not set to a directory in memory (tmpfs)"
        )
    seen = replace(
        _seen(domain, user, requester, answer),
        saved=True,
        id=secrets.token_hex(8),
        marked=answer == MARKED,
    )
    try:
        with _locked(path):
            kept = []
            for s in _read(path, keep=keep)[0]:
                if not _same(s, seen):
                    kept.append(s)
                elif s.marked:
                    seen = replace(seen, marked=True)
            if sum(s.saved for s in kept) >= MAX_SAVED:
                raise SessionError(
                    f"there are already {MAX_SAVED}; erase them with "
                    "'sesscred requester clear'"
                )
            if not unsaved:
                kept = [s for s in kept if s.saved]
            _write(path, [seen, *kept])
    except (OSError, ValueError) as e:
        raise SessionError(f"cannot write the file: {e}") from None
    return seen.id


def _find(record, kept):
    """The indexes in ``kept`` of a record loaded before.

    That very one, if it is there; else those it became: it may have been
    seen or saved again since, with another time, answer or id. But one
    that was not saved then, and is now, is another: the user did not see
    that it was.
    """
    if record.saved and record.id:
        found = [
            i for i, s in enumerate(kept) if s.saved and s.id == record.id
        ]
    else:
        found = [i for i, s in enumerate(kept) if s == record]
    return found or [
        i
        for i, s in enumerate(kept)
        if s.saved == record.saved and _same(record, s)
    ]


def remove(records, keep="session"):
    """Erase some records.

    Args:
        records: :class:`Seen` objects, as loaded.

    Returns:
        list: Those of ``records`` that were not found: erased, expired
        or saved meanwhile.

    Raises:
        sesscred.errors.SesscredError: They may still be there, and why.
    """
    path = _path(keep)
    if path is None or not path.exists():
        return list(records)
    try:
        with _locked(path):
            kept, stale = _read(path, keep=keep)
            found = [_find(r, kept) for r in records]
            gone = {i for indexes in found for i in indexes}
            if stale or gone:
                _write(path, [s for i, s in enumerate(kept) if i not in gone])
    except (OSError, ValueError) as e:
        raise SessionError(f"cannot erase it: {e}") from None
    return [r for r, indexes in zip(records, found) if not indexes]


def answer(record_id, text, keep="session"):
    """Record how a saved request was answered. Failures are ignored."""
    try:
        path = _path(keep)
        if path is None or not path.exists():
            return
        with _locked(path):
            kept = _read(path, keep=keep)[0]
            if any(s.saved and s.id == record_id for s in kept):
                _write(path, [
                    replace(s, answer=text)
                    if s.saved and s.id == record_id else s
                    for s in kept
                ])  # fmt: skip
    except (SesscredError, OSError, ValueError) as e:
        log.debug("cannot record the answer: %s", e)


def no_requests(cfg):
    """Return why there may be no recent requests, for display."""
    if cfg.remember_requests == "none":
        return (
            "No recorded requests: recording is off. Set remember_requests"
            ' in [prompt] to "asked" (those that showed a dialog) or'
            ' "saved" (those you save). Records include command lines,'
            " which may hold secrets."
        )
    if not usable(cfg.keep_requests):
        return (
            "No recent requests: they are only recorded when "
            "$XDG_RUNTIME_DIR is in memory (tmpfs)."
        )
    if cfg.remember_requests == "saved":
        return (
            "No saved requests: press Save request, under More…, in a "
            "confirmation, or run 'sesscred requester mark' in your script."
        )
    return "No recent requests: make one that shows a dialog first."


def lines(seen):
    """Return the recent requests as numbered display lines."""
    from .values import display

    out = []
    for n, s in enumerate(seen, 1):
        local = time.localtime(s.time)
        today = local[:3] == time.localtime()[:3]
        when = time.strftime("%H:%M" if today else "%Y-%m-%d %H:%M", local)
        who = f" ({display(s.user, 40)})" if s.user else ""
        what = f"{display(s.domain, 60) or '(any domain)'}{who}"
        words, answer = display(s.words, 120), display(s.answer, 30)
        star = "*" if s.saved else " "
        out.append(f"{n:3}.{star}{when}  {what}  {words}  {answer}")
    return out
