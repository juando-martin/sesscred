# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Client for KeePassXC's browser-integration protocol (DESIGN §12.8).

References: keepassxc-browser's ``keepassxc-protocol.md`` and KeePassXC's
``src/browser/BrowserAction.cpp``.

- Transport: a Unix socket carrying JSON objects written back to back,
  with no delimiter. Replies are buffered and split with
  ``json.JSONDecoder.raw_decode``, so message boundaries never
  depend on read sizes.
- Encryption: after ``change-public-keys``, every request and reply is
  a NaCl box. Each reply's nonce must be the request's nonce
  incremented as libsodium's ``sodium_increment`` does (little-endian);
  any other reply is rejected.
- KeePassXC also sends unsolicited, unencrypted signals
  (``database-locked``, ``database-unlocked``); they are set aside.

PyNaCl is imported when a :class:`Client` is created, not with this
module.
"""

import base64
import codecs
import json
import os
import socket
import stat
import struct
import time

#: KeePassXC error code for a locked (or not open) database.
ERR_DATABASE_NOT_OPENED = 1
#: KeePassXC error code for an action the user cancelled or denied.
ERR_ACTION_CANCELLED_OR_DENIED = 6
#: KeePassXC error code for an unknown or invalid association.
ERR_ASSOCIATION_FAILED = 8
#: KeePassXC error code for a URL no entry matches.
ERR_NO_LOGINS_FOUND = 15

#: Unsolicited messages KeePassXC may send at any time.
SIGNALS = ("database-locked", "database-unlocked")
#: File name of KeePassXC's browser-integration socket.
SOCKET_NAME = "org.keepassxc.KeePassXC.BrowserServer"
#: Largest reply accepted, in characters.
MAX_MESSAGE = 4 * 1024 * 1024


class ProtocolError(Exception):
    """KeePassXC sent something unexpected, or the connection failed."""


class KpxcError(Exception):
    """KeePassXC answered with an error code.

    Args:
        code: The numeric error code (``ERR_*``), 0 if unknown.
        message: KeePassXC's error text.

    Attributes:
        code (int): The error code.
    """

    def __init__(self, code, message):
        self.code = code
        super().__init__(f"KeePassXC error {code}: {message}")


def b64(data):
    """Base64-encode ``bytes`` to ``str``."""
    return base64.b64encode(data).decode("ascii")


def unb64(text):
    """Strictly decode base64 from a reply; raise ProtocolError if bad."""
    try:
        return base64.b64decode(text, validate=True)
    except (ValueError, TypeError):
        raise ProtocolError("invalid base64 in reply") from None


def increment(nonce):
    """Increment a nonce as libsodium's ``sodium_increment`` does.

    Args:
        nonce: The nonce, as ``bytes``.

    Returns:
        bytes: The nonce plus one, little-endian, wrapping around.
    """
    n = (int.from_bytes(nonce, "little") + 1) % (1 << (8 * len(nonce)))
    return n.to_bytes(len(nonce), "little")


def socket_candidates():
    """Return the places KeePassXC's socket may be, in order.

    ``$XDG_RUNTIME_DIR/app/org.keepassxc.KeePassXC/`` (KeePassXC 2.7
    and Flatpak), ``$XDG_RUNTIME_DIR/`` (older versions, and a symlink
    in newer ones), then ``/tmp/``.
    """
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    out = []
    if runtime:
        out.append(os.path.join(runtime, "app", "org.keepassxc.KeePassXC",
                                SOCKET_NAME))  # fmt: skip
        out.append(os.path.join(runtime, SOCKET_NAME))
    out.append(os.path.join("/tmp", SOCKET_NAME))
    return out


def owned_socket(path):
    """True if ``path`` (followed through symlinks) is a socket owned by
    this user: anyone can create ``/tmp/org.keepassxc...`` while
    KeePassXC is not running."""
    try:
        st = os.stat(path)
    except OSError:
        return False
    return stat.S_ISSOCK(st.st_mode) and st.st_uid == os.getuid()


def find_socket():
    """Return the first socket of :func:`socket_candidates` that is
    owned by this user (:func:`owned_socket`), or None."""
    for path in socket_candidates():
        if owned_socket(path):
            return path
    return None


def peer_uid(sock):
    """Return the user ID of the process at the other end of a Unix
    socket (``SO_PEERCRED``)."""
    size = struct.calcsize("3i")
    creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, size)
    return struct.unpack("3i", creds)[1]


class Client:
    """One connection to KeePassXC.

    Typical use: :meth:`connect`, :meth:`database_hash`,
    :meth:`test_associate` (or :meth:`associate`), :meth:`get_logins`,
    :meth:`close`. KeePassXC answers ``get-logins`` only on a connection
    where an association was tested or made. Not thread-safe.

    Args:
        path: The socket.
        timeout: Seconds to wait for each reply. KeePassXC may be
            waiting for the user (approval, unlock, entry access).

    Raises:
        ImportError: PyNaCl is not installed.

    Attributes:
        public_key (bytes): This connection's public key.
        client_id (str): Random client identifier of this connection.
        signals (list): Signals received and not yet consumed.
        timeout (float): Seconds to wait for each reply.
    """

    def __init__(self, path, timeout):
        from nacl.public import Box, PrivateKey, PublicKey  # noqa: F401
        from nacl.utils import random

        self._nacl = (Box, PrivateKey, PublicKey, random)
        self.path = path
        self.timeout = timeout
        self.sock = None
        self.box = None
        self.signals = []
        self._buf = ""
        self._decoder = codecs.getincrementaldecoder("utf-8")()
        self._key = PrivateKey.generate()
        self.public_key = bytes(self._key.public_key)
        self.client_id = b64(random(24))

    # Transport -----------------------------------------------------------

    def connect(self):
        """Connect and exchange keys (``change-public-keys``).

        Raises:
            OSError: The socket cannot be reached.
            ProtocolError: The socket belongs to another user's
                process, or KeePassXC refused the exchange or replied
                with a wrong nonce.
            KpxcError: KeePassXC returned an error.
            TimeoutError: No reply in time.
        """
        Box, _, PublicKey, random = self._nacl
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self.path)
            uid = peer_uid(sock)
        except OSError:
            sock.close()
            raise
        if uid != os.getuid():
            sock.close()
            raise ProtocolError(f"the socket belongs to another user ({uid})")
        self.sock = sock
        nonce = random(24)
        self._send(
            {
                "action": "change-public-keys",
                "publicKey": b64(self.public_key),
                "nonce": b64(nonce),
                "clientID": self.client_id,
            }
        )
        reply = self._receive("change-public-keys", self.timeout)
        self._check_error(reply)
        if reply.get("success") != "true" or "publicKey" not in reply:
            raise ProtocolError("key exchange refused")
        if unb64(reply.get("nonce", "")) != increment(nonce):
            raise ProtocolError("wrong nonce in key exchange reply")
        self.box = Box(self._key, PublicKey(unb64(reply["publicKey"])))

    def close(self):
        """Close the socket; harmless if not connected."""
        if self.sock is not None:
            try:
                self.sock.close()
            finally:
                self.sock = None

    def _send(self, obj):
        """Write one JSON message."""
        self.sock.sendall(json.dumps(obj).encode("utf-8"))

    def _next_message(self):
        """Return the next complete message in the buffer, or None."""
        text = self._buf.lstrip()
        if not text:
            self._buf = ""
            return None
        try:
            obj, end = json.JSONDecoder().raw_decode(text)
        except json.JSONDecodeError:
            self._buf = text
            return None
        self._buf = text[end:]
        if not isinstance(obj, dict):
            raise ProtocolError("reply is not a JSON object")
        return obj

    def _read_message(self, deadline):
        """Return the next message, reading until ``deadline``
        (``time.monotonic()`` value); raise TimeoutError after it."""
        while True:
            obj = self._next_message()
            if obj is not None:
                return obj
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("KeePassXC did not answer in time")
            self.sock.settimeout(left)
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                raise TimeoutError(
                    "KeePassXC did not answer in time"
                ) from None
            if not chunk:
                raise ProtocolError("KeePassXC closed the connection")
            self._buf += self._decoder.decode(chunk)
            if len(self._buf) > MAX_MESSAGE:
                raise ProtocolError("reply too large")

    def _receive(self, action, timeout):
        """Return the next reply to ``action``; set signals aside."""
        deadline = time.monotonic() + timeout
        while True:
            obj = self._read_message(deadline)
            name = obj.get("action")
            if (
                name in SIGNALS
                and "message" not in obj
                and ("errorCode" not in obj)
            ):
                self.signals.append(name)
                continue
            if name not in (action, None, ""):
                continue  # a late reply to something else
            return obj

    @staticmethod
    def _check_error(reply):
        """Raise KpxcError if ``reply`` is an error message."""
        if "errorCode" in reply or "error" in reply:
            try:
                code = int(reply.get("errorCode", 0))
            except (TypeError, ValueError):
                code = 0
            raise KpxcError(code, str(reply.get("error", "unknown error")))

    # Requests --------------------------------------------------------------

    def request(
        self, action, payload, trigger_unlock=False, timeout=None,
        status=False,
    ):  # fmt: skip
        """Send an encrypted request and return the decrypted reply.

        Args:
            action: Protocol action, e.g. ``"get-logins"``.
            payload: Request fields (``action`` is added).
            trigger_unlock: Ask KeePassXC to show its unlock dialog if
                the database is locked.
            timeout: Seconds to wait instead of :attr:`timeout`.
            status: The decrypted reply reports its outcome in an
                ``error`` field (``"success"`` or ``"error"``), as
                ``set-login`` does; it is returned, not raised.

        Returns:
            dict: The decrypted reply.

        Raises:
            KpxcError: KeePassXC returned an error code.
            ProtocolError: Wrong nonce, undecryptable or malformed
                reply, or an unsuccessful answer.
            TimeoutError: No reply in time.
            OSError: The connection failed.
        """
        _, _, _, random = self._nacl
        nonce = random(24)
        inner = dict(payload, action=action)
        message = {
            "action": action,
            "message": b64(
                self.box.encrypt(
                    json.dumps(inner).encode("utf-8"), nonce
                ).ciphertext
            ),
            "nonce": b64(nonce),
            "clientID": self.client_id,
        }
        if trigger_unlock:
            message["triggerUnlock"] = "true"
        self._send(message)
        reply = self._receive(action, timeout or self.timeout)
        self._check_error(reply)
        reply_nonce = unb64(reply.get("nonce", ""))
        if reply_nonce != increment(nonce):
            raise ProtocolError("wrong nonce in reply")
        try:
            plain = self.box.decrypt(unb64(reply.get("message", "")),
                                     reply_nonce)  # fmt: skip
            data = json.loads(plain)
        except Exception:
            raise ProtocolError("cannot decrypt reply") from None
        if not isinstance(data, dict):
            raise ProtocolError("reply is not a JSON object")
        if not status or "errorCode" in data:
            # With status, "error" holds the outcome: the caller reads it.
            self._check_error(data)
        if data.get("success") not in ("true", True):
            raise ProtocolError("request not successful")
        return data

    def database_hash(self, trigger_unlock=False):
        """Return the open database's hash (``get-databasehash``).

        Args:
            trigger_unlock: Show KeePassXC's unlock dialog if locked.

        Raises:
            KpxcError: :data:`ERR_DATABASE_NOT_OPENED` when locked, and
                other errors as :meth:`request`.
        """
        return self.request("get-databasehash", {}, trigger_unlock)["hash"]

    def test_associate(self, ident, key):
        """Check a saved association (``test-associate``).

        Args:
            ident: Association ID given by KeePassXC.
            key: The identification key sent when associating.

        Returns:
            bool: False if KeePassXC does not know the association.

        Raises:
            KpxcError: Other errors, such as a locked database.
        """
        try:
            self.request("test-associate", {"id": ident, "key": key})
        except KpxcError as e:
            if e.code == ERR_ASSOCIATION_FAILED:
                return False
            raise
        return True

    def associate(self):
        """Ask KeePassXC for a new association (``associate``).

        KeePassXC shows a dialog where the user approves and names the
        connection; this call waits for it.

        Returns:
            tuple: ``(id, key)`` to save and present later.

        Raises:
            KpxcError: :data:`ERR_ACTION_CANCELLED_OR_DENIED` if the user
                refused, and other errors as :meth:`request`.
        """
        _, PrivateKey, _, _ = self._nacl
        id_key = b64(bytes(PrivateKey.generate().public_key))
        data = self.request(
            "associate", {"key": b64(self.public_key), "idKey": id_key}
        )
        return data["id"], id_key

    def get_logins(self, url, ident, key):
        """Return the entries KeePassXC has for a URL (``get-logins``).

        KeePassXC may ask the user to allow access to the entries.

        Args:
            url: The URL to search.
            ident: Association ID.
            key: Association key.

        Returns:
            list: Entry dictionaries (``login``, ``name``, ``password``,
            ``uuid``, ...); empty when nothing matches.

        Raises:
            KpxcError: :data:`ERR_ACTION_CANCELLED_OR_DENIED` if the user
                refused access, and other errors as :meth:`request`.
        """
        try:
            data = self.request(
                "get-logins", {"url": url, "keys": [{"id": ident, "key": key}]}
            )
        except KpxcError as e:
            if e.code == ERR_NO_LOGINS_FOUND:
                return []
            raise
        entries = data.get("entries") or []
        return [e for e in entries if isinstance(e, dict)]

    def set_login(self, url, login, password, ident, uuid=None,
                  group_uuid=None, group=None, timeout=None):  # fmt: skip
        """Add an entry, or update the entry ``uuid`` (``set-login``).

        KeePassXC adds an entry without asking, in the group
        ``group_uuid`` (else its "KeePassXC-Browser Passwords" group);
        an update shows its own confirmation unless the user allowed
        updates in its settings. It cannot update an entry with an
        empty user name, and an unknown ``uuid`` adds a new entry.

        Args:
            url: The entry's URL (KeePassXC derives the title from it).
            login: The user name.
            password: The password.
            ident: Association ID.
            uuid: The entry to update, or None to add one.
            group_uuid: The group's UUID, or None.
            group: The group's name (sent with ``group_uuid``).
            timeout: Seconds to wait (an update may wait for the user).

        Returns:
            bool: True if KeePassXC reported success. It reports
            success for every add, even one it could not make.

        Raises:
            KpxcError, ProtocolError, TimeoutError, OSError: As
                :meth:`request`.
        """
        payload = {"url": url, "submitUrl": url, "id": ident,
                   "login": login, "password": password}  # fmt: skip
        if uuid:
            payload["uuid"] = uuid
        if group_uuid:
            payload["groupUuid"] = group_uuid
            payload["group"] = group or ""
        data = self.request("set-login", payload, timeout=timeout,
                            status=True)  # fmt: skip
        return data.get("error") in (None, "", "success")

    def database_groups(self):
        """Return the database's groups (``get-database-groups``).

        Returns:
            list: ``(path, uuid)`` pairs, the root first (its own name),
            then every group below it as ``Parent/Child`` paths, the
            form ``create-new-group`` and ``findGroupByPath`` use.

        Raises:
            KpxcError, ProtocolError, TimeoutError, OSError: As
                :meth:`request`.
        """
        data = self.request("get-database-groups", {})
        groups = data.get("groups")
        if isinstance(groups, dict):  # KeePassXC 2.7 nests it once more
            groups = groups.get("groups")
        out = []

        def walk(nodes, prefix):
            for node in nodes if isinstance(nodes, list) else ():
                if not isinstance(node, dict):
                    continue
                name, uuid = node.get("name"), node.get("uuid")
                if not isinstance(name, str) or not isinstance(uuid, str):
                    continue
                path = f"{prefix}/{name}" if prefix else name
                out.append((path, uuid))
                walk(node.get("children"), path)

        for root in groups if isinstance(groups, list) else ():
            if isinstance(root, dict) and isinstance(root.get("uuid"), str):
                out.append((str(root.get("name") or "Root"), root["uuid"]))
                walk(root.get("children"), "")
        return out

    def create_group(self, path, timeout=None):
        """Create a group, or find it if it exists (``create-new-group``).

        KeePassXC asks the user before creating a new group.

        Args:
            path: ``Parent/Child`` path below the root.
            timeout: Seconds to wait for the user.

        Returns:
            tuple: ``(name, uuid)`` of the group.

        Raises:
            KpxcError: Refused or impossible, and other errors as
                :meth:`request`.
        """
        data = self.request("create-new-group", {"groupName": path},
                            timeout=timeout)  # fmt: skip
        return data.get("name"), data.get("uuid")

    def wait_signal(self, name, timeout):
        """Wait for an unsolicited signal from KeePassXC.

        Args:
            name: Signal name, e.g. ``"database-unlocked"``.
            timeout: Seconds to wait.

        Returns:
            bool: True if the signal arrived (it is consumed).
        """
        deadline = time.monotonic() + timeout
        while name not in self.signals:
            try:
                obj = self._read_message(deadline)
            except TimeoutError:
                return False
            if obj.get("action") in SIGNALS:
                self.signals.append(obj["action"])
        self.signals.remove(name)
        return True
