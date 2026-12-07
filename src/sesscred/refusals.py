# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Refused passwords and retry signals, in the runtime directory
(DESIGN §9, §12.5).

``refused.json`` holds keyed digests of passwords refused until logout:
a store still returning one is skipped. Each integration with a precise
failure signal (git's ``erase``, python-keyring's ``delete_password``)
marks the next request as a retry in a file of its own. No file holds a
password.
"""

import hashlib
import hmac
import json
import time

from .runtime import FileLock, read_private, runtime_dir, write_private

#: File of the refused passwords' digests.
REFUSED = "refused.json"
#: The file of each integration's retry signals (git's ``erase``,
#: python-keyring's ``delete_password``).
SIGNALS = {"git": "git-erased.json", "keyring": "keyring-deleted.json"}
#: Most refused passwords remembered; the oldest are dropped.
MAX_REFUSED = 64
#: Seconds a retry signal marks the next request as a retry.
RETRY_FOR = 600


def digest(cache, password):
    """Return a keyed digest of ``password`` using the session cache key."""
    return hmac.new(
        cache.secret(), password.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def _path():
    return runtime_dir() / REFUSED


def _read(now):
    try:
        raw = read_private(_path())
        records = json.loads(raw) if raw else []
    except (ValueError, OSError):
        return []
    if not isinstance(records, list):
        return []
    result = []
    for record in records:
        if (
            isinstance(record, list)
            and len(record) == 4
            and isinstance(record[0], str)
            and isinstance(record[1], str)
            and isinstance(record[2], str)
            and len(record[2]) == 64
            and isinstance(record[3], (int, float))
            and now >= record[3]
        ):
            result.append(record)
    return result[-MAX_REFUSED:]


def remember(domain, user, mark, now=None):
    """Remember that ``mark`` was refused for ``domain`` and ``user``."""
    now = time.time() if now is None else now
    with FileLock(runtime_dir() / "refused.lock", 10, "refusal lock"):
        records = [r for r in _read(now) if r[:3] != [domain, user, mark]]
        records.append([domain, user, mark, now])
        write_private(_path(), json.dumps(records[-MAX_REFUSED:]).encode())


def any_for(domain, user, now=None):
    """Whether any password was refused for this credential (no key is
    needed to know)."""
    now = time.time() if now is None else now
    return any(r[0] == domain and r[1] == user for r in _read(now))


def contains(domain, user, mark, now=None):
    """Return whether ``mark`` was refused for this credential."""
    now = time.time() if now is None else now
    return any(
        r[0] == domain and r[1] == user and hmac.compare_digest(r[2], mark)
        for r in _read(now)
    )


def forget(domain, user, mark, now=None):
    """Forget that ``mark`` was refused for ``domain`` and ``user`` (the
    user typed that very password again)."""
    now = time.time() if now is None else now
    with FileLock(runtime_dir() / "refused.lock", 10, "refusal lock"):
        records = _read(now)
        keep = [
            r
            for r in records
            if not (
                r[0] == domain
                and r[1] == user
                and hmac.compare_digest(r[2], mark)
            )
        ]
        if len(keep) != len(records):
            write_private(_path(), json.dumps(keep).encode())


def _retry_path(kind):
    return runtime_dir() / SIGNALS[kind]


def _origin_ok(record):
    """A signal is ``[domain, user, time]``, or with the origin of the
    refused credential: ``[..., source, entry, ref]``."""
    if len(record) == 3:
        return True
    return (
        len(record) == 6
        and isinstance(record[3], str)
        and all(v is None or isinstance(v, str) for v in record[4:])
    )


def _read_retries(kind, now):
    try:
        raw = read_private(_retry_path(kind))
        records = json.loads(raw) if raw else []
    except (ValueError, OSError):
        return []
    if not isinstance(records, list):
        return []
    return [
        r
        for r in records
        if isinstance(r, list)
        and len(r) >= 3
        and isinstance(r[0], str)
        and isinstance(r[1], str)
        and isinstance(r[2], (int, float))
        and _origin_ok(r)
        and 0 <= now - r[2] < RETRY_FOR
    ]


def retry_records(kind, now=None):
    """Return the unexpired retry signals of ``kind``."""
    now = time.time() if now is None else now
    return _read_retries(kind, now)


def mark_retry(kind, domain, user, now=None, origin=None):
    """Mark a credential as refused so its next request is a retry.

    Args:
        kind: Who signals it, a key of :data:`SIGNALS`; each has its
            own file, so one never takes another's signal.
        origin: ``(source, entry, ref)`` of the refused credential when
            its cache entry is already gone, so the retry can still
            offer to update the store item it came from.
    """
    now = time.time() if now is None else now
    with FileLock(runtime_dir() / "retry.lock", 10, "retry lock"):
        records = [
            r for r in _read_retries(kind, now) if r[:2] != [domain, user]
        ]
        records.append([domain, user, now, *(origin or ())])
        write_private(_retry_path(kind), json.dumps(records).encode())


def take_retry(kind, domain, user, now=None):
    """Consume the matching retry signals: those for ``user`` and those
    without a user; or, when ``user`` is None or ``""`` (git's ``get``
    may not say it), those of the latest signal's user of ``domain``
    and those without a user, leaving the other users' (see
    :func:`signal_user`).

    Returns:
        The latest of them (a non-empty list; see :func:`origin`), or
        None.
    """
    now = time.time() if now is None else now
    with FileLock(runtime_dir() / "retry.lock", 10, "retry lock"):
        records = _read_retries(kind, now)
        found = [
            r
            for r in records
            if r[0] == domain and (not user or r[1] in (user, ""))
        ]
        if found and not user:
            # And those without a user, which match it too.
            found = [r for r in found if r[1] in (found[-1][1], "")]
        if found:
            records = [r for r in records if r not in found]
            write_private(_retry_path(kind), json.dumps(records).encode())
        return found[-1] if found else None


def signal_user(signal, user):
    """The user a retry is for: ``user``, or else the signal's, if it
    names one; None if neither does."""
    if user:
        return user
    return (signal[1] if signal else None) or None


def origin(signal):
    """The ``(source, entry, ref)`` a signal carries, or None."""
    return tuple(signal[3:]) if signal and len(signal) == 6 else None
