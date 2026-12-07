# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Kernel keyring backend, ``keyring`` (DESIGN §12.4).

The cache lives in the kernel session keyring: every process of the
login shares it, and the kernel discards it when the last process of
the session exits. Nothing touches the disk.

Layout (internal, may change between versions):

- one keyring per cache name, described ``sesscred:NAME``, linked
  directly into the session keyring;
- one ``user`` key per entry, described ``quote(user)@quote(domain)``
  (percent-encoded, so ``@`` in either is unambiguous), whose payload is
  JSON with the password and the entry's metadata;
- one ``user`` key described ``sesscred:NAME/key``, in the same
  keyring: the key of the refused passwords' digests (never listed as
  an entry);
- permissions possessor-all, user-view: only processes possessing the
  session keyring can read payloads.

Uses ``linux-keyctl`` 1.2 or later (``get_keyring_id``).
"""

import errno
import json
import os
import secrets
import time
from urllib.parse import quote, unquote

import linux_keyctl as K

from ..errors import BackendError, SessionError
from ..runtime import FileLock, runtime_dir
from . import MAX_ALLOWED, Cache, Entry

#: Description prefix of cache keyrings.
PREFIX = b"sesscred:"
#: Suffix of the description of the refused passwords' key.
SECRET_SUFFIX = b"/key"
#: Permissions of cache keyrings and entry keys.
PERM = K.KEY_POS_ALL | K.KEY_USR_VIEW
#: Largest payload of a ``user`` key, in bytes.
MAX_PAYLOAD = 32767
_GONE = {errno.ENOKEY, errno.EKEYEXPIRED, errno.EKEYREVOKED, errno.ENOENT}

NO_SESSION = (
    "this login has no session keyring of its own, so cached credentials "
    "would outlive the session. Run the program under "
    "'sesscred run -- COMMAND', or enable pam_keyinit for your login."
)
QUOTA = (
    "kernel key quota exceeded; forget some entries (sesscred forget), or "
    "raise /proc/sys/kernel/keys/maxkeys and maxbytes"
)


def _err(action, e):
    """Turn an OSError from the kernel into a BackendError."""
    if e.errno == errno.EDQUOT:
        return BackendError(QUOTA)
    return BackendError(f"cannot {action} the kernel keyring: {e.strerror}")


def describe(domain, user):
    """Return the key description of an entry: ``quote(user)@quote(domain)``.

    Args:
        domain: The domain.
        user: The user.

    Returns:
        bytes: ASCII description.
    """
    return (quote(user, safe="") + "@" + quote(domain, safe="")).encode(
        "ascii"
    )


def parse_description(desc):
    """Decode a key description made by :func:`describe`.

    Args:
        desc: The description, as ``bytes``.

    Returns:
        tuple or None: ``(domain, user)``, or None for a description
        not made by :func:`describe`.

    Raises:
        UnicodeDecodeError: The percent-encoding hides invalid UTF-8.
    """
    try:
        text = desc.decode("ascii")
    except UnicodeDecodeError:
        return None
    user, sep, domain = text.partition("@")
    if not sep or "@" in domain:
        return None
    return unquote(domain, errors="strict"), unquote(user, errors="strict")


def check_session():
    """Check that this process has a session keyring of its own.

    Without one, the kernel falls back to the user-session keyring,
    which all logins of the user share and which survives logout, so a
    cache there would not be session-scoped (DESIGN §4).

    Raises:
        sesscred.errors.SessionError: No session keyring of its own, or
            the kernel keyring cannot be used at all.
    """
    try:
        own = K.get_keyring_id(K.KEY_SPEC_SESSION_KEYRING)
        shared = K.get_keyring_id(K.KEY_SPEC_USER_SESSION_KEYRING)
        if own == shared:
            raise SessionError(NO_SESSION)
        # Also by name: in a user namespace, KEY_SPEC_USER_SESSION_KEYRING
        # is the namespace's own, while the inherited _uid_ses.UID keyring
        # is still the session keyring.
        info = K.key_info(K.KEY_SPEC_SESSION_KEYRING)
    except OSError as e:
        raise SessionError(
            f"the kernel keyring cannot be used here: {e.strerror}"
        ) from None
    if info.description.startswith(b"_uid_ses."):
        raise SessionError(NO_SESSION)


def cache_names():
    """Return the names of the caches in this session's keyring.

    Reads keyring descriptions only. Used by shell completion.

    Returns:
        list: Cache names, sorted.

    Raises:
        OSError: If the session keyring cannot be read.
    """
    uid = os.getuid()
    names = []
    for serial in K.list_keyring(K.KEY_SPEC_SESSION_KEYRING):
        try:
            info = K.key_info(serial)
        except OSError:
            continue
        if (
            info.key_type == K.KEY_TYPE_KEYRING
            and info.uid == uid
            and info.description.startswith(PREFIX)
        ):
            names.append(info.description[len(PREFIX) :].decode("ascii"))
    return sorted(names)


def _allowed(value):
    """The ``allowed`` list of a payload: hex digests only, at most
    :data:`~sesscred.cache.MAX_ALLOWED`."""
    if not isinstance(value, list):
        return ()
    digests = [
        v
        for v in value
        if isinstance(v, str)
        and len(v) == 64
        and all(c in "0123456789abcdef" for c in v)
    ]
    return tuple(digests[-MAX_ALLOWED:])


class KeyringCache(Cache):
    """The cache ``name`` in the kernel session keyring.

    Creating the object checks the session (:func:`check_session`) but
    creates nothing; the cache keyring is created, under a lock, on the
    first store or :meth:`lock_id`.

    Args:
        name: Cache name (already checked).

    Raises:
        sesscred.errors.SessionError: As :func:`check_session`.
    """

    def __init__(self, name):
        self.name = name
        self.description = PREFIX + name.encode("ascii")
        check_session()
        self._serial = None

    # Cache keyring -------------------------------------------------------

    def _find(self):
        """Return the serial of this cache's keyring, or None.

        Only keyrings linked directly in the session keyring are
        considered: a recursive search could find one linked under the
        user keyring, which outlives the session.
        """
        try:
            serials = list(K.list_keyring(K.KEY_SPEC_SESSION_KEYRING))
        except OSError as e:
            raise _err("read", e) from None
        uid = os.getuid()
        for serial in serials:
            try:
                info = K.key_info(serial)
            except OSError:
                continue
            if (
                info.key_type == K.KEY_TYPE_KEYRING
                and info.description == self.description
                and info.uid == uid
            ):
                return serial
        return None

    def _keyring(self, create):
        """Return the cache keyring's serial (None if absent), creating
        it under the creation lock when ``create`` is true."""
        if self._serial is not None:
            return self._serial
        serial = self._find()
        if serial is None and create:
            lock = FileLock(runtime_dir() / "create.lock", 10, "creation lock")
            with lock:
                serial = self._find()
                if serial is None:
                    try:
                        serial = K.new_keyring(
                            self.description, K.KEY_SPEC_SESSION_KEYRING
                        )
                        K.set_perm(serial, PERM)
                    except OSError as e:
                        raise _err("create a keyring in", e) from None
        self._serial = serial
        return serial

    def _members(self, keyring):
        """Yield ``(serial, domain, user)`` for each entry key, from the
        descriptions only (no payload is read)."""
        try:
            serials = list(K.list_keyring(keyring))
        except OSError as e:
            if e.errno in _GONE:
                return
            raise _err("read", e) from None
        for serial in serials:
            try:
                info = K.key_info(serial)
            except OSError:
                continue
            if info.key_type != K.KEY_TYPE_USER:
                continue
            if info.description == self.description + SECRET_SUFFIX:
                continue
            try:
                parsed = parse_description(info.description)
            except UnicodeDecodeError:
                parsed = None
            if parsed is not None:
                yield serial, parsed[0], parsed[1]

    def secret(self):
        """Return the random refusal-digest key stored in this cache."""
        keyring = self._keyring(create=True)
        description = self.description + SECRET_SUFFIX
        lock = FileLock(runtime_dir() / "create.lock", 10, "creation lock")
        with lock:
            try:
                serial = K.search(keyring, description)
                value = K.read_key(serial)
                if len(value) != 32:
                    value = None
            except OSError as e:
                if e.errno not in _GONE:
                    raise _err("read", e) from None
                value = None
            if value is None:
                value = secrets.token_bytes(32)
                serial = None
                try:
                    serial = K.add_key(description, value, keyring)
                    K.set_perm(serial, PERM)
                except OSError as e:
                    if serial is not None:
                        try:
                            K.invalidate(serial)
                        except OSError:
                            pass
                    raise _err("store in", e) from None
        return value

    def _read(self, serial):
        """Read and decode an entry key; None if it is gone or invalid."""
        try:
            data = json.loads(K.read_key(serial))
        except OSError as e:
            if e.errno in _GONE:
                return None
            raise _err("read", e) from None
        except ValueError:
            return None
        try:
            if data.get("v") != 1:
                return None
            entry = Entry(
                domain=str(data["domain"]),
                user=str(data["user"]),
                password=str(data["password"]),
                source=str(data.get("source") or "unknown"),
                entry=data.get("entry"),
                stored=float(data.get("stored") or 0),
                expires=data.get("expires"),
                ref=(
                    data.get("ref")
                    if isinstance(data.get("ref"), str)
                    else None
                ),
                pending=(
                    data.get("pending")
                    if isinstance(data.get("pending"), dict)
                    else None
                ),
                allowed=_allowed(data.get("allowed")),
            )
        except (AttributeError, KeyError, TypeError, ValueError):
            return None
        if (
            isinstance(entry.expires, (int, float))
            and entry.expires <= time.time()
        ):
            return None  # the kernel's own expiry should have removed it
        return entry

    # Cache interface ------------------------------------------------------

    def lock_id(self):
        """Return ``keyring-SESSION-NAME``; creates nothing."""
        try:
            session = K.get_keyring_id(K.KEY_SPEC_SESSION_KEYRING)
        except OSError as e:
            raise _err("read", e) from None
        return f"keyring-{session}-{self.name}"

    def get(self, domain, user=None):
        """Look up an entry: with a user, a ``search`` for its key; with
        none, the latest stored entry of the domain."""
        keyring = self._keyring(create=False)
        if keyring is None:
            return None
        if user is not None:
            try:
                serial = K.search(keyring, describe(domain, user))
            except OSError as e:
                if e.errno in _GONE:
                    return None
                raise _err("search", e) from None
            entry = self._read(serial)
            if entry and (entry.domain, entry.user) == (domain, user):
                return entry
            return None
        best = None
        for serial, d, _ in self._members(keyring):
            if d != domain:
                continue
            entry = self._read(serial)
            if entry and (best is None or entry.stored > best.stored):
                best = entry
        return best

    def put(self, entry, ttl=None):
        """Store an entry with ``add_key``, which replaces an existing key
        with the same description atomically, then set its permissions
        and timeout.

        Raises:
            sesscred.errors.BackendError: The payload is too large, the
                key quota is exceeded, or the kernel refused.
        """
        payload = json.dumps(
            {
                "v": 1,
                "domain": entry.domain,
                "user": entry.user,
                "password": entry.password,
                "source": entry.source,
                "entry": entry.entry,
                "stored": entry.stored,
                "expires": entry.expires,
                "ref": entry.ref,
                "pending": entry.pending,
                "allowed": list(entry.allowed),
            },
            separators=(",", ":"),
        ).encode("utf-8")
        if len(payload) > MAX_PAYLOAD:
            raise BackendError("credential too large for the kernel keyring")
        keyring = self._keyring(create=True)
        try:
            serial = K.add_key(describe(entry.domain, entry.user), payload,
                               keyring)  # fmt: skip
        except OSError as e:
            raise _err("store in", e) from None
        try:
            K.set_perm(serial, PERM)
            # 0 cancels an expiry left by an earlier entry.
            K.set_timeout(serial, int(ttl) if ttl else 0)
        except BaseException as e:  # also Terminated
            # Never leave the entry without its permissions or expiry.
            try:
                K.invalidate(serial)
            except OSError:
                pass
            if isinstance(e, OSError):
                raise _err("store in", e) from None
            raise

    def _invalidate(self, serial):
        """Invalidate one key (immediate, unlike revoke); 1 if done."""
        try:
            K.invalidate(serial)
            return 1
        except OSError as e:
            if e.errno in _GONE:
                return 0
            raise _err("remove from", e) from None

    def remove(self, domain, user=None):
        """Invalidate the entry of (domain, user), or every entry of the
        domain."""
        keyring = self._keyring(create=False)
        if keyring is None:
            return 0
        if user is not None:
            try:
                serial = K.search(keyring, describe(domain, user))
            except OSError as e:
                if e.errno in _GONE:
                    return 0
                raise _err("search", e) from None
            return self._invalidate(serial)
        return sum(
            self._invalidate(serial)
            for serial, d, _ in list(self._members(keyring))
            if d == domain
        )

    def clear(self):
        """Unlink every entry from the cache keyring (which is kept)."""
        keyring = self._keyring(create=False)
        if keyring is None:
            return 0
        with FileLock(runtime_dir() / "create.lock", 10, "creation lock"):
            count = sum(1 for _ in self._members(keyring))
            try:
                K.clear(keyring)
            except OSError as e:
                raise _err("clear", e) from None
        return count

    def keys(self):
        """Return (domain, user) pairs from key descriptions only."""
        keyring = self._keyring(create=False)
        if keyring is None:
            return []
        return sorted({(d, u) for _, d, u in self._members(keyring)})

    def entries(self):
        """Return every readable entry as EntryInfo, sorted."""
        keyring = self._keyring(create=False)
        if keyring is None:
            return []
        infos = []
        for serial, _, _ in self._members(keyring):
            entry = self._read(serial)
            if entry is not None:
                infos.append(entry.info())
        return sorted(infos, key=lambda i: (i.domain, i.user))
