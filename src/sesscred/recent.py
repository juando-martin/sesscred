# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Recorded requests, for ``sesscred requester recent`` and ``define``
(DESIGN §8.7).

A record in ``requests.json`` in the runtime directory (mode 0600) says
when, what was asked, by which processes, and the answer. sesscred's
passwords are never recorded, but command lines are, and some programs
take secrets there. So by default (``remember_requests = "saved"``) only
the requests the user saves are recorded; with ``"all"``, every query
that shows a dialog, unless a requester covers its programs wholly
(:attr:`sesscred.requester.Requester.defined`); and none unless
``$XDG_RUNTIME_DIR`` is in use and is a tmpfs.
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


def _path():
    """The records' file, or None unless ``$XDG_RUNTIME_DIR`` is in use
    and on a tmpfs."""
    from .runtime import runtime_dir

    base = os.environ.get("XDG_RUNTIME_DIR")
    if not base or not os.path.isabs(base) or not os.path.isdir(base):
        return None
    directory = runtime_dir()
    return directory / FILE if _on_tmpfs(directory) else None


def usable():
    """True if requests can be recorded here."""
    try:
        return _path() is not None
    except SesscredError:
        return False


def _arg_list(item):
    """The argument list of a process in its JSON form; None if absent or
    not what its arguments say."""
    out = item.get("arg_list")
    if not isinstance(out, list) or not all(isinstance(a, str) for a in out):
        return None
    return tuple(out) if " ".join(out) == item["args"] else None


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
        )  # fmt: skip
    except (AttributeError, KeyError, OverflowError, TypeError, ValueError):
        return None


def _read(path, now=None, unsaved=True):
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
    kept, left = [], {True: MAX_SAVED, False: MAX_RECORDS if unsaved else 0}
    for s in seen:
        if s is None or not left[s.saved]:
            continue
        # Not before the epoch, nor in the future: no such time is real,
        # and some cannot be shown. (NaN fails every comparison.)
        oldest = 0 if s.saved else now - MAX_AGE
        if oldest < s.time < now + MAX_AGE:
            left[s.saved] -= 1
            kept.append(s)
    return kept, len(kept) != len(items)


def load(now=None):
    """Return the recorded requests, newest first.

    Raises:
        sesscred.errors.SessionError: The file is not private.
        OSError: It cannot be read.
    """
    path = _path()
    return _read(path, now)[0] if path else []


def _encode(s):
    """The JSON form of a :class:`Seen`."""
    return {
        "time": s.time, "domain": s.domain, "user": s.user,
        "words": s.words, "answer": s.answer,
        "processes": [
            {"path": p.path, "args": p.args, "verified": p.verified,
             "script": p.script,
             "arg_list": None if p.arg_list is None else list(p.arg_list)}
            for p in s.processes
        ],
        **({"saved": True, "id": s.id} if s.saved else {}),
        **({"marked": True} if s.marked else {}),
    }  # fmt: skip


def _write(path, kept):
    """Replace the records; the caller holds the lock."""
    from .runtime import write_private

    data = json.dumps([_encode(s) for s in kept])
    write_private(path, data.encode("utf-8", "backslashreplace"))


def _locked(path):
    """The lock of the records' file."""
    from .runtime import FileLock

    return FileLock(path.with_suffix(".lock"), 2, "recent requests lock")


def clear():
    """Erase all the records.

    Returns:
        bool: True if there was a file to erase.

    Raises:
        sesscred.errors.SessionError: There is no place for records here,
            so none can be found, or they cannot be locked.
        OSError: The file cannot be erased.
    """
    path = _path()
    if path is None:
        raise SessionError(
            "cannot look for recorded requests: $XDG_RUNTIME_DIR is not "
            "set to a directory in memory (tmpfs)"
        )
    if not os.path.lexists(path):
        return False
    with _locked(path):
        try:
            path.unlink()
        except FileNotFoundError:
            return False
    return True


def purge(now=None, mode="all"):
    """Erase the records that must not be kept. Failures are ignored.

    Args:
        now: The present time, by default the clock's.
        mode: The ``remember_requests`` setting: with ``"all"`` the
            expired ones, with ``"saved"`` all but the saved ones, with
            ``"none"`` all.
    """
    try:
        path = _path()
        if mode == "none":
            if path is not None:
                clear()
            return
        unsaved = mode == "all"
        if path is None or not path.exists():
            return
        if not _read(path, now, unsaved)[1]:
            return
        with _locked(path):
            kept, stale = _read(path, now, unsaved)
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
    chain = requester.scoped[:MAX_PROCESSES]
    if not chain:
        raise SessionError("no program to identify, only a shell")
    # A cut text would give a wrong definition: leave those out.
    if any(len(p.path) > MAX_TEXT or len(p.args) > MAX_TEXT for p in chain):
        raise SessionError("a command line is too long")
    return Seen(
        time.time(), domain, user,
        tuple(SeenProcess(p.path, p.args, p.verified, p.kind == "script",
                          p.arg_list)
              for p in chain),
        requester.words, answer,
    )  # fmt: skip


def recordable(requester):
    """True if a request of ``requester`` can be recorded here."""
    try:
        _seen("", None, requester, "")
    except SessionError:
        return False
    return usable()


def record(domain, user, requester, answer):
    """Remember a request that showed a dialog, instead of an earlier one
    by the same processes for the same credential. Failures are ignored.

    Args:
        domain: The domain.
        user: The user, or None.
        requester: The :class:`~sesscred.requester.Requester`.
        answer: How it ended.
    """
    try:
        path = _path()
        if path is None:
            return
        seen = _seen(domain, user, requester, answer)
        with _locked(path):
            kept = []
            for s in _read(path)[0]:
                if not _same(s, seen):
                    kept.append(s)
                elif s.saved:  # it stays so, with the last answer
                    seen = replace(seen, saved=True, id=s.id, marked=s.marked)
            kept = [seen, *kept]
            others = [s for s in kept if not s.saved][MAX_RECORDS:]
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


def save(domain, user, requester, unsaved=True, answer=UNANSWERED):
    """Save a request until logout (the user asked for it), instead of
    earlier ones, saved or not, by the same processes for the same
    credential.

    Args:
        domain: The domain, ``""`` if none.
        user: The user, or None.
        requester: The :class:`~sesscred.requester.Requester`.
        unsaved: Keep the records that are not saved.
        answer: What to record as the answer until there is one.

    Returns:
        str: The record's id, for :func:`answer`.

    Raises:
        sesscred.errors.SesscredError: It cannot be saved, and why.
    """
    path = _path()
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
            for s in _read(path)[0]:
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


def remove(records):
    """Erase some records.

    Args:
        records: :class:`Seen` objects, as loaded.

    Returns:
        list: Those of ``records`` that were not found: erased, expired
        or saved meanwhile.

    Raises:
        sesscred.errors.SesscredError: They may still be there, and why.
    """
    path = _path()
    if path is None or not path.exists():
        return list(records)
    try:
        with _locked(path):
            kept, stale = _read(path)
            found = [_find(r, kept) for r in records]
            gone = {i for indexes in found for i in indexes}
            if stale or gone:
                _write(path, [s for i, s in enumerate(kept) if i not in gone])
    except (OSError, ValueError) as e:
        raise SessionError(f"cannot erase it: {e}") from None
    return [r for r, indexes in zip(records, found) if not indexes]


def answer(record_id, text):
    """Record how a saved request was answered. Failures are ignored."""
    try:
        path = _path()
        if path is None or not path.exists():
            return
        with _locked(path):
            kept = _read(path)[0]
            if any(s.saved and s.id == record_id for s in kept):
                _write(path, [
                    replace(s, answer=text)
                    if s.saved and s.id == record_id else s
                    for s in kept
                ])  # fmt: skip
    except (SesscredError, OSError, ValueError) as e:
        log.debug("cannot record the answer: %s", e)
