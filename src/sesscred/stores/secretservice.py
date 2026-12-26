# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Secret Service password store, ``secretservice`` (DESIGN §12.8a).

Reads and stores items in the desktop keyring through the
freedesktop.org Secret Service D-Bus API: gnome-keyring, KeePassXC with
*Secret Service Integration* enabled, KWallet 6, and other services that
own ``org.freedesktop.secrets`` on the session bus. Requires the
``secretservice`` extra (secretstorage, which brings jeepney and
cryptography).

Without a lookup, the conventions named in the ``search`` setting are
tried in order (:data:`CONVENTIONS`): items sesscred wrote, then
python-keyring's ``service``/``username`` items, then network passwords
(``server``/``user``, as written by git's libsecret helper, GNOME and
others). A ``[[credential]]`` block can name the item instead:
``secretservice = "SERVICE"`` or ``secretservice = { ATTR = "VALUE" }``.

Settings (``[store.secretservice]``): ``unlock``, ``timeout``,
``search``, ``collection``.

Items sesscred stores (only after the user said yes in its save form)
have the schema :data:`SCHEMA`, the attributes ``domain`` and ``user``,
and also python-keyring's ``service`` and ``username``, so other
programs find them; ``application = sesscred`` marks them. sesscred
never overwrites an item it did not create, except to update the very
item a wrong password came from, when the user asks.

The Secret Service has no access control of its own: once a collection
is unlocked, any program running as the user can read all of it over
D-Bus. sesscred's ``confirm`` protects only what goes through sesscred.
"""

import logging
import re
import time
from dataclasses import dataclass
from typing import Dict, Optional

from .. import schema as S
from ..errors import StoreLocked, StoreUnavailable
from ..schema import Setting
from ..values import display
from . import CHOICE, INFO, Conflict, Field, Found, Reader, Saved, Writer

log = logging.getLogger("sesscred")

#: The ``xdg:schema`` of items sesscred writes.
SCHEMA = "io.readthedocs.sesscred.Credential"
#: Attributes holding the login, tried in order when a lookup does not
#: name one.
USER_ATTRS = ("username", "user", "UserName", "account")
#: Key of a table lookup naming the login attribute.
USER_ATTR_KEY = "user_attr"

BUS_NAME = "org.freedesktop.secrets"
SERVICE_PATH = "/org/freedesktop/secrets"
SERVICE_IFACE = "org.freedesktop.Secret.Service"
ITEM_IFACE = "org.freedesktop.Secret.Item"
COLLECTION_IFACE = "org.freedesktop.Secret.Collection"
#: The value of ``application`` on items sesscred creates.
APPLICATION = "sesscred"
#: Content type of the secrets sesscred stores.
CONTENT_TYPE = "text/plain; charset=utf8"
#: The ``collection`` setting naming the default collection.
DEFAULT_COLLECTION = "default"
PROMPT_IFACE = "org.freedesktop.Secret.Prompt"
PROPERTIES_IFACE = "org.freedesktop.DBus.Properties"
#: The object path meaning "no prompt needed".
NO_PROMPT = "/"

#: Host names and ``host:port``, searched as network passwords.
HOSTPORT = re.compile(r"(?P<host>[A-Za-z0-9.-]+)(?::(?P<port>[0-9]{1,5}))?")
#: Host names alone (``HOST[ssh]`` domains; not key paths).
HOST = re.compile(r"[A-Za-z0-9.-]+")


@dataclass(frozen=True)
class Query:
    """One search: attributes to match and where the login is.

    Programs differ in the attribute they use, so when the convention's
    is missing the others of :data:`USER_ATTRS` are tried: an item with
    another login must not count as having none, which serves any user.
    """

    #: Convention name, for log messages.
    name: str
    #: Attributes the items must have (exact match).
    attributes: Dict[str, str]
    #: Attribute holding the login, tried first; None if not known.
    user_attr: Optional[str]
    #: The user named ``user_attr`` in a lookup: try no other.
    only: bool = False


def _sesscred(domain):
    return Query("sesscred", {"xdg:schema": SCHEMA, "domain": domain}, "user")


def _keyring(domain):
    return Query("keyring", {"service": domain}, "username")


def _network(domain):
    """``host``, ``host:port`` or ``host[ssh]``; None for other domains
    (``myhost[sudo]`` is not a network login, ``/path[ssh]`` a key)."""
    attributes = {}
    if domain.endswith("[ssh]"):
        host = domain[: -len("[ssh]")]
        if not HOST.fullmatch(host):
            return None
        attributes = {"server": host, "protocol": "ssh"}
    else:
        m = HOSTPORT.fullmatch(domain)
        if m is None:
            return None
        attributes = {"server": m["host"]}
        if m["port"]:
            attributes["port"] = m["port"]
    return Query("network", attributes, "user")


#: The search conventions by name, in the default order. Each builds
#: the :class:`Query` for a domain, or returns None when it does not
#: apply.
CONVENTIONS = {"sesscred": _sesscred, "keyring": _keyring, "network": _network}


def _timeout(value):
    """Check function for ``timeout``: None or 5..3600 seconds."""
    if value is None:
        return None
    return S.integer(5, 3600)(value)


_timeout.kind = "int"


def _search(value):
    """Check function for ``search``: a list of convention names."""
    names = S.list_of(S.choice(*CONVENTIONS))(value)
    if len(set(names)) != len(names):
        raise ValueError("a convention is listed twice")
    return names


_search.kind, _search.item = "list", S.choice(*CONVENTIONS)


@dataclass(frozen=True)
class Item:
    """What sesscred reads of an item before choosing it (no secret)."""

    path: str
    label: str
    attributes: Dict[str, str]
    modified: int = 0
    locked: bool = False


# D-Bus layer -------------------------------------------------------------


def run_prompt(conn, path, timeout):
    """Run a Secret Service prompt and wait for it, at most ``timeout``.

    On timeout sesscred stops waiting but leaves the service's dialog
    alone: calling the prompt's ``Dismiss`` while gnome-keyring (48) is
    showing an unlock dialog makes the daemon abort, taking the user's
    keyring with it. The dialog stays until the user answers it.

    Args:
        conn: A blocking jeepney connection.
        path: The prompt's object path.
        timeout: Seconds to wait for the user.

    Returns:
        tuple: (dismissed, result), result being the prompt's value
        (for an unlock, the unlocked object paths).

    Raises:
        StoreLocked: Nobody answered in time: the dialog may still be
            open, and take what is typed.
        StoreUnavailable: The service refused to show it.
    """
    from jeepney import DBusAddress, MatchRule, MessageType, new_method_call
    from jeepney.bus_messages import message_bus
    from jeepney.wrappers import DBusErrorResponse, unwrap_msg

    prompt = DBusAddress(path, BUS_NAME, PROMPT_IFACE)
    rule = MatchRule(
        type=MessageType.signal,
        interface=PROMPT_IFACE,
        member="Completed",
        path=path,
    )
    unwrap_msg(conn.send_and_get_reply(message_bus.AddMatch(rule), timeout=10))
    try:
        with conn.filter(rule) as signals:
            call = new_method_call(prompt, "Prompt", "s", ("",))
            deadline = time.monotonic() + timeout
            try:
                unwrap_msg(conn.send_and_get_reply(call, timeout=timeout))
                left = max(0, deadline - time.monotonic())
                message = conn.recv_until_filtered(signals, timeout=left)
            except TimeoutError:
                raise StoreLocked(
                    "the keyring's dialog was not answered in time"
                ) from None
            except DBusErrorResponse as e:
                raise StoreUnavailable(
                    f"the Secret Service refused: {e.name}"
                ) from None
    finally:
        try:
            conn.send(message_bus.RemoveMatch(rule))
        except Exception:
            pass
    dismissed, (_, result) = message.body
    return bool(dismissed), result


class _Refused(StoreUnavailable):
    """The service answered with a D-Bus error, :attr:`name`."""

    def __init__(self, name):
        super().__init__(f"the Secret Service refused: {name}")
        self.name = name


def _decrypt(key, iv, data):
    """Decrypt a secret of the DH session (AES-128-CBC, PKCS #7).

    Raises:
        StoreUnavailable: It is malformed.
    """
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
    from cryptography.hazmat.primitives.ciphers.modes import CBC

    try:
        decryptor = Cipher(algorithms.AES(key), CBC(iv)).decryptor()
        unpadder = padding.PKCS7(128).unpadder()
        padded = decryptor.update(data) + decryptor.finalize()
        return unpadder.update(padded) + unpadder.finalize()
    except ValueError:
        raise StoreUnavailable("the secret cannot be decrypted") from None


class Bus:
    """The Secret Service on the session bus, for one query.

    Every call to the service has a time limit; secretstorage, whose
    calls have none, only gives the connection and the encryption.

    Args:
        timeout: Seconds to wait for the service's dialogs.

    Raises:
        StoreUnavailable: secretstorage is missing, there is no
            session bus, or no Secret Service on it.
    """

    #: Seconds to wait for an answer that needs no dialog.
    CALL_TIMEOUT = 15

    def __init__(self, timeout):
        try:
            import secretstorage
        except ImportError:
            raise StoreUnavailable(
                "secretstorage is not installed; install "
                "sesscred[secretservice]"
            ) from None
        self.timeout = timeout
        self._session = None
        try:
            self.conn = secretstorage.dbus_init()
        except Exception as e:
            raise StoreUnavailable(f"no session bus: {e}") from None
        try:
            available = secretstorage.check_service_availability(self.conn)
        except Exception:
            available = False
        if not available:
            self.close()
            raise StoreUnavailable("no Secret Service on the session bus")

    def _call(
        self, path, interface, method, signature=None, *args, timeout=None,
        late=StoreUnavailable,
    ):  # fmt: skip
        from jeepney import DBusAddress, new_method_call
        from jeepney.wrappers import DBusErrorResponse, unwrap_msg

        address = DBusAddress(path, BUS_NAME, interface)
        message = new_method_call(address, method, signature, args)
        try:
            reply = self.conn.send_and_get_reply(
                message, timeout=timeout or self.CALL_TIMEOUT
            )
            return unwrap_msg(reply)
        except TimeoutError:
            raise late("the Secret Service does not answer") from None
        except DBusErrorResponse as e:
            raise _Refused(e.name) from None

    def search(self, attributes):
        """Return (unlocked paths, locked paths) of matching items."""
        unlocked, locked = self._call(
            SERVICE_PATH, SERVICE_IFACE, "SearchItems", "a{ss}", attributes
        )
        return list(unlocked), list(locked)

    def item(self, path):
        """Return the :class:`Item` at ``path``."""
        (props,) = self._call(
            path, PROPERTIES_IFACE, "GetAll", "s", ITEM_IFACE
        )
        value = {key: v for key, (_, v) in props.items()}
        return Item(
            path=path,
            label=str(value.get("Label", "")),
            attributes={
                str(k): str(v) for k, v in value.get("Attributes", {}).items()
            },
            modified=int(value.get("Modified", 0) or 0),
            locked=bool(value.get("Locked", False)),
        )

    def unlock(self, paths):
        """Unlock items, showing the service's dialog if it needs one.

        Returns:
            list: The paths unlocked (empty if the user dismissed it).

        Raises:
            StoreLocked: The dialog was not answered in time.
        """
        unlocked, prompt = self._call(
            SERVICE_PATH, SERVICE_IFACE, "Unlock", "ao", paths
        )
        unlocked = list(unlocked)
        if prompt != NO_PROMPT:
            dismissed, result = run_prompt(self.conn, prompt, self.timeout)
            if not dismissed:
                unlocked.extend(result)
        return unlocked

    def secret(self, path):
        """Return the secret of the (unlocked) item at ``path`` as text.

        The service may ask the user first: it gets the dialogs' time.

        Raises:
            StoreLocked: No answer in time: its dialog may still be open.
            StoreUnavailable: It is not UTF-8 text, or cannot be read.
        """
        session = self._open_session()
        ((_, iv, data, _),) = self._call(
            path, ITEM_IFACE, "GetSecret", "o", session.object_path,
            timeout=max(self.timeout, self.CALL_TIMEOUT), late=StoreLocked,
        )  # fmt: skip
        data = bytes(data)
        if session.encrypted:
            data = _decrypt(session.aes_key, bytes(iv), data)
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            raise StoreUnavailable(
                "the password found is not UTF-8 text"
            ) from None

    def _open_session(self):
        """The session secrets travel in: encrypted (Diffie-Hellman)
        unless the service cannot."""
        if self._session is None:
            from secretstorage.defines import (
                ALGORITHM_DH,
                ALGORITHM_PLAIN,
                DBUS_NOT_SUPPORTED,
            )
            from secretstorage.dhcrypto import Session

            session = Session()
            key = session.my_public_key.to_bytes(128, "big")
            try:
                (_, theirs), path = self._call(
                    SERVICE_PATH, SERVICE_IFACE, "OpenSession", "sv",
                    ALGORITHM_DH, ("ay", key),
                )  # fmt: skip
                session.set_server_public_key(int.from_bytes(theirs, "big"))
            except _Refused as e:
                if e.name != DBUS_NOT_SUPPORTED:
                    raise
                _, path = self._call(
                    SERVICE_PATH, SERVICE_IFACE, "OpenSession", "sv",
                    ALGORITHM_PLAIN, ("s", ""),
                )  # fmt: skip
                session.encrypted = False
            session.object_path = path
            self._session = session
        return self._session

    def _encode(self, password):
        """The secret structure for ``password`` (encrypted in the DH
        session)."""
        from secretstorage.util import format_secret

        return format_secret(
            self._open_session(), password.encode("utf-8"), CONTENT_TYPE
        )

    def _property(self, path, interface, name):
        (value,) = self._call(
            path, PROPERTIES_IFACE, "Get", "ss", interface, name
        )
        return value[1]

    def collections(self):
        """Return the collections as a list of (path, label)."""
        paths = self._property(SERVICE_PATH, SERVICE_IFACE, "Collections")
        return [
            (str(p), str(self._property(p, COLLECTION_IFACE, "Label")))
            for p in paths
        ]

    def alias(self, name):
        """Return the collection path of an alias, or None."""
        (path,) = self._call(
            SERVICE_PATH, SERVICE_IFACE, "ReadAlias", "s", name
        )
        return None if path == NO_PROMPT else str(path)

    def locked(self, path, item=False):
        """True if the collection (or, with ``item``, the item) at
        ``path`` is locked."""
        iface = ITEM_IFACE if item else COLLECTION_IFACE
        return bool(self._property(path, iface, "Locked"))

    def create(self, collection, label, attributes, password):
        """Create an item (never replacing one); return its path.

        Raises:
            StoreUnavailable: The service refused, or its dialog was
                dismissed or not answered in time.
        """
        properties = {
            ITEM_IFACE + ".Label": ("s", label),
            ITEM_IFACE + ".Attributes": ("a{ss}", attributes),
        }
        path, prompt = self._call(
            collection, COLLECTION_IFACE, "CreateItem", "a{sv}(oayays)b",
            properties, self._encode(password), False,
        )  # fmt: skip
        if prompt != NO_PROMPT:
            dismissed, path = run_prompt(self.conn, prompt, self.timeout)
            if dismissed:
                raise StoreUnavailable("the keyring's dialog was dismissed")
        return str(path)

    def set_secret(self, path, password):
        """Replace the secret of the item at ``path``."""
        self._call(
            path, ITEM_IFACE, "SetSecret", "(oayays)", self._encode(password)
        )

    def set_label(self, path, label):
        """Change the label of the item at ``path``."""
        self._call(path, PROPERTIES_IFACE, "Set", "ssv", ITEM_IFACE, "Label",
                   ("s", label))  # fmt: skip

    def close(self):
        """Close the connection."""
        conn = getattr(self, "conn", None)
        if conn is not None:
            conn.close()
            self.conn = None


# The store --------------------------------------------------------------


class SecretServiceStore(Reader, Writer):
    """Credentials from, and to, the Secret Service (the desktop keyring).

    Args:
        settings: Checked ``[store.secretservice]`` settings.
        context: A :class:`~sesscred.stores.StoreContext`.
    """

    type = "secretservice"
    name = "secretservice"
    TITLE = "Secret Service"
    LOOKUP_HINT = "The service the item is stored for."
    SETTINGS = {
        "unlock": Setting(
            S.boolean,
            True,
            "Ask the keyring to unlock a locked collection (with its own"
            " dialog).",
        ),
        "timeout": Setting(
            _timeout,
            None,
            "Seconds to wait for the keyring and its dialogs (default: the"
            " [prompt] timeout).",
        ),
        "search": Setting(
            _search,
            tuple(CONVENTIONS),
            "Conventions tried, in order, for a domain without a lookup:"
            ' "sesscred" (items sesscred wrote), "keyring" (python-keyring\'s'
            ' service/username), "network" (server/user, for host names).',
        ),
        "collection": Setting(
            S.nonempty_string,
            DEFAULT_COLLECTION,
            'Where saved credentials go by default: "default" (the'
            " keyring's default collection) or a collection's label.",
        ),
    }
    #: The D-Bus layer; replaced in tests.
    BUS = Bus

    @classmethod
    def check_lookup(cls, value):
        """``"SERVICE"``, or ``{ ATTR = "VALUE", ..., user_attr = "NAME" }``.

        Returns:
            dict: The attributes to match, and ``user_attr`` if given.
        """
        if isinstance(value, str):
            if not value:
                raise ValueError("expected a non-empty service name")
            return {"service": value}
        if not isinstance(value, dict):
            raise ValueError(
                'expected "SERVICE" or a table of attributes, such as'
                ' { server = "git.example.com" }'
            )
        out = {}
        for key, v in value.items():
            if not isinstance(v, str):
                raise ValueError(f"{key}: expected a string")
            if key == USER_ATTR_KEY and not v:
                raise ValueError(f"{key}: expected an attribute name")
            out[key] = v
        if not any(k != USER_ATTR_KEY for k in out):
            raise ValueError("needs at least one attribute to match")
        return out

    def __init__(self, settings, context):
        super().__init__(settings, context)
        self.timeout = settings.get("timeout") or context.timeout
        self._bus = None

    def _connect(self):
        if self._bus is None:
            self._bus = self.BUS(self.timeout)
        return self._bus

    def _queries(self, domain, lookup):
        if lookup:
            attributes = {
                k: v for k, v in lookup.items() if k != USER_ATTR_KEY
            }
            named = lookup.get(USER_ATTR_KEY)
            return [Query("lookup", attributes, named, named is not None)]
        queries = []
        for name in self.settings.get("search", tuple(CONVENTIONS)):
            query = CONVENTIONS[name](domain)
            if query is not None:
                queries.append(query)
        return queries

    @staticmethod
    def login(item, user_attr=None, only=False):
        """The login stored in ``item``, or None if it has none: the
        attribute ``user_attr``, else (unless ``only``) the first of
        :data:`USER_ATTRS` it has."""
        attrs = () if user_attr is None else (user_attr,)
        for attr in attrs if only else attrs + USER_ATTRS:
            if item.attributes.get(attr):
                return item.attributes[attr]
        return None

    @classmethod
    def select(cls, items, query, user):
        """Choose the item to return.

        Unlocked and recently modified items first. Without a requested
        user, the first item; with one, the first item with that login,
        else the first item with no login (a password-only secret serves
        any user), else None.
        """
        ordered = sorted(items, key=lambda i: (i.locked, -i.modified))
        if user is None:
            return ordered[0] if ordered else None
        for item in ordered:
            if cls.login(item, query.user_attr, query.only) == user:
                return item
        for item in ordered:
            if cls.login(item, query.user_attr, query.only) is None:
                return item
        return None

    def find(self, domain, user, lookup):
        """Look the credential up in the Secret Service.

        May show the keyring's unlock dialog (``unlock = true``).

        Raises:
            StoreLocked: The only matching items are locked and stay
                locked.
            StoreUnavailable: No service, or secretstorage missing.
        """
        queries = self._queries(domain, lookup)
        if not queries:
            log.debug("secretservice: no convention applies to this domain")
            return None
        bus = self._connect()
        stayed_locked = False
        for query in queries:
            unlocked, locked = bus.search(query.attributes)
            log.debug(
                "secretservice: %s: %d unlocked, %d locked item(s)",
                query.name, len(unlocked), len(locked),
            )  # fmt: skip
            item = self.select([bus.item(p) for p in unlocked], query, user)
            if item is None and locked:
                if not self.settings.get("unlock", True):
                    stayed_locked = True
                    continue
                opened = bus.unlock(locked)
                if not opened:
                    stayed_locked = True
                    continue
                item = self.select([bus.item(p) for p in opened], query, user)
            if item is None:
                continue
            login = self.login(item, query.user_attr, query.only)
            return Found(
                user=user if user is not None else (login or ""),
                password=bus.secret(item.path),
                entry=display(item.label, 80) or None,
                ref=item.path,
            )
        if stayed_locked:
            # No dialog is left open: it was dismissed, or not asked for.
            raise StoreLocked("the keyring is locked", waited=False)
        return None

    # Writing ---------------------------------------------------------------

    @staticmethod
    def attributes(domain, user):
        """The attributes of an item sesscred stores."""
        return {
            "xdg:schema": SCHEMA,
            "domain": domain,
            "user": user,
            "service": domain,
            "username": user,
            "application": APPLICATION,
        }

    def _collections(self, bus):
        """(labels, default label) for the save form."""
        found = bus.collections()
        labels = [label for _, label in found if label]
        wanted = self.settings.get("collection", DEFAULT_COLLECTION)
        default = wanted
        if wanted == DEFAULT_COLLECTION:
            path = bus.alias(DEFAULT_COLLECTION)
            default = next((lbl for p, lbl in found if p == path), "")
        return labels, default

    def _collection_path(self, bus, label):
        """The path of the collection ``label`` (or the alias
        ``default``)."""
        if label == DEFAULT_COLLECTION:
            path = bus.alias(DEFAULT_COLLECTION)
            if path:
                return path
        for path, name in bus.collections():
            if name == label:
                return path
        raise StoreUnavailable(f'the keyring has no collection "{label}"')

    def _unlocked(self, bus, path, item=False):
        """Make sure the collection (or item) at ``path`` is unlocked."""
        if not bus.locked(path, item):
            return
        if not self.settings.get("unlock", True):
            raise StoreUnavailable("the keyring is locked")
        if path not in bus.unlock([path]):
            raise StoreUnavailable("the keyring stayed locked")

    def save_fields(self, domain, user, lookup):
        """Label, user (shown) and collection."""
        labels, default = self._collections(self._connect())
        who = f"{user}@{domain}" if user else domain
        return [
            Field("label", "Label", f"sesscred: {who}", required=True),
            Field("user", "User name", user, kind=INFO),
            Field("collection", "Collection", default, kind=CHOICE,
                  choices=tuple(labels), required=True),
        ]  # fmt: skip

    def save(self, domain, user, password, lookup, values):
        """Store the credential (DESIGN §12.8a).

        Replaces the secret of the item sesscred stored before for
        (``domain``, ``user``) in that collection; refuses (Conflict)
        when an item of another program has a different password for
        python-keyring's ``service``/``username``; else creates one.
        """
        bus = self._connect()
        label = values.get("label") or f"sesscred: {domain}"
        collection = self._collection_path(
            bus, values.get("collection") or DEFAULT_COLLECTION
        )
        self._unlocked(bus, collection)
        prefix = collection.rstrip("/") + "/"
        attributes = self.attributes(domain, user)
        mine = {k: attributes[k] for k in ("xdg:schema", "domain", "user")}
        unlocked, locked = bus.search(mine)
        ours = [p for p in unlocked + locked if p.startswith(prefix)]
        if ours:
            path = ours[0]
            bus.set_secret(path, password)
            bus.set_label(path, label)
            return Saved(path, display(label, 80))
        foreign = {"service": domain}
        if user:
            foreign["username"] = user
        unlocked, locked = bus.search(foreign)
        for path in unlocked:
            item = bus.item(path)
            if item.attributes.get("xdg:schema") == SCHEMA:
                continue  # ours, in another collection
            if (self.login(item, "username") or "") != user:
                continue
            if bus.secret(path) == password:
                return Saved(path, display(item.label, 80) or None)
            raise Conflict(
                "a different password is stored in "
                f"{display(item.label, 80)!r}; not saved"
            )
        if locked:
            raise Conflict("a locked item may already hold it; not saved")
        path = bus.create(collection, label, attributes, password)
        return Saved(path, display(label, 80))

    def update(self, ref, domain, user, password, lookup):
        """Replace the secret of the item a wrong password came from,
        after checking it still describes (``domain``, ``user``)."""
        bus = self._connect()
        try:
            item = bus.item(ref)
        except StoreUnavailable:
            raise Conflict("the item no longer exists") from None
        for query in self._queries(domain, lookup):
            matches = all(
                item.attributes.get(k) == v
                for k, v in query.attributes.items()
            )
            if matches and self.login(item, query.user_attr, query.only) in (
                user,
                None,
            ):
                break
        else:
            raise Conflict("the item no longer matches the credential")
        self._unlocked(bus, ref, item=True)
        bus.set_secret(ref, password)
        return Saved(ref, display(item.label, 80) or None)

    def close(self):
        if self._bus is not None:
            self._bus.close()
            self._bus = None
