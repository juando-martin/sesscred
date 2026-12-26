# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""KeePassXC password store, ``keepassxc`` (DESIGN §12.8).

Talks to a running KeePassXC through its browser-integration socket
(*Settings → Browser Integration* must be enabled), with sesscred's own
protocol client (:mod:`sesscred.stores.kpxc`). Requires the
``keepassxc`` extra (PyNaCl).

On first use KeePassXC asks the user to approve the connection; the
association key is kept in ``$XDG_STATE_HOME/sesscred/keepassxc.json``
(mode 0600), one per database. Another instance of this type
(``[store.NAME]`` with ``type = "keepassxc"``) keeps its own file in
``$XDG_STATE_HOME/sesscred/store/NAME/``. That file lets any process
running as the user query KeePassXC, like a browser extension's key
would.

Saving (after the user said yes in sesscred's save form) uses the same
connection's ``set-login``: a new entry with the form's URL, the user and
the password, in the chosen group; KeePassXC names it after the URL's
host. After a wrong password, the entry it came from can be updated
(KeePassXC asks to confirm, unless its settings allow updates).

Settings (``[store.keepassxc]``): ``socket``, ``unlock``,
``unlock_wait``, ``timeout``, ``group``.
Lookup (``keepassxc = ...`` in a ``[[credential]]`` block): ``"URL"``
or ``{ url, title, login }``.
"""

import json
import os
import logging
import re

from .. import schema as S
from ..errors import (
    SessionError,
    StoreLocked,
    StoreNotRunning,
    StoreUnavailable,
)
from ..runtime import FileLock, read_private, write_private
from ..schema import Setting, suggestion
from ..values import display
from . import (
    CHOICE,
    INFO,
    Conflict,
    Field,
    Found,
    Match,
    Reader,
    Saved,
    Writer,
)

log = logging.getLogger("sesscred")

#: Pattern of domains searched without a lookup (host names, optional port).
HOSTLIKE = re.compile(r"[A-Za-z0-9.-]+(:[0-9]{1,5})?")
#: Keys of a table lookup.
LOOKUP_KEYS = ("url", "title", "login")
#: Association file, in the state directory.
STATE_FILE = "keepassxc.json"
#: The group KeePassXC puts browser entries in when none is given.
DEFAULT_GROUP = "KeePassXC-Browser Passwords"

#: The default seconds to wait for an unlock, shorter than the dialog
#: timeout, since nothing tells sesscred that the unlock dialog closed.
UNLOCK_WAIT = 30


def _timeout(value):
    """Check function for ``timeout``: None or 5..3600 seconds."""
    if value is None:
        return None
    return S.integer(5, 3600)(value)


_timeout.kind = "int"


#: The socket's name in KeePassXC before 2.6.
OLD_SOCKET_NAME = "kpxc_server"


def _socket_like(path):
    """True if ``path`` has KeePassXC's socket name (today's or an older
    one), in a directory that exists."""
    from .kpxc import SOCKET_NAME

    name = os.path.basename(path)
    return name in (SOCKET_NAME, OLD_SOCKET_NAME) and os.path.isdir(
        os.path.dirname(path)
    )


class KeePassXCStore(Reader, Writer):
    """Credentials from KeePassXC.

    One object makes one connection, reused for every URL tried in a
    query, and associates (or checks the association) once.

    Args:
        settings: Checked ``[store.keepassxc]`` settings.
        context: A :class:`~sesscred.stores.StoreContext`.

    Attributes:
        timeout (int): Seconds to wait for KeePassXC: an answer, or the
            user's approval; an unlock waits ``unlock_wait``, at most
            this.
    """

    type = "keepassxc"
    name = "keepassxc"
    TITLE = "KeePassXC"
    LOOKUP_HINT = (
        "A URL the entry has, as KeePassXC shows it (https:// may be left "
        "out)."
    )
    LOOKUP_MISSING = (
        "KeePassXC has no entry with the URL {text}. Type a URL the entry "
        "has, or add this one to it in KeePassXC and try again."
    )
    LOOKUP_KEYS = LOOKUP_KEYS
    SETTINGS = {
        "socket": Setting(
            S.nonempty_string,
            None,
            "Browser-integration socket path (default: the first one"
            " owned by you in the usual places).",
            dangerous=True,
        ),
        "unlock": Setting(
            S.boolean, True, "Show KeePassXC's unlock dialog when locked."
        ),
        "unlock_wait": Setting(
            _timeout,
            None,
            "Seconds to wait for the database to be unlocked, at most"
            f" the timeout (default: {UNLOCK_WAIT}, or the timeout set"
            " here); then the next store is asked, or the password"
            " typed.",
        ),
        "timeout": Setting(
            _timeout,
            None,
            "Seconds to wait for KeePassXC (default: the dialog timeout);"
            " the unlock waits unlock_wait.",
        ),
        "group": Setting(
            S.nonempty_string,
            None,
            "Group offered for saved entries, as a path below the root"
            f' ("Parent/Child"; default: "{DEFAULT_GROUP}").',
        ),
    }

    @classmethod
    def check_lookup(cls, value):
        """Check ``keepassxc = "URL"`` or ``{ url, title, login }``.

        - ``url`` (required): what KeePassXC searches for. Without a
          scheme, ``https://`` then ``http://`` are tried.
        - ``title``: keep only entries with exactly this title.
        - ``login``: the user name as stored in KeePassXC, when it
          differs from the one callers ask for.

        Returns:
            dict: The lookup with only the keys given.

        Raises:
            ValueError: Wrong type, unknown key, or no ``url``.
        """
        if isinstance(value, str):
            value = {"url": value}
        if not isinstance(value, dict):
            raise ValueError(
                'expected "URL" or { url = "...", title = "...", '
                'login = "..." }'
            )
        out = {}
        for key, item in value.items():
            if key not in LOOKUP_KEYS:
                raise ValueError(
                    f'unknown key "{key}"' + suggestion(key, LOOKUP_KEYS)
                )
            if not isinstance(item, str) or not item:
                raise ValueError(f"{key}: expected a non-empty string")
            out[key] = item
        if "url" not in out:
            raise ValueError('missing "url": what KeePassXC searches for')
        return out

    def __init__(self, settings, context):
        super().__init__(settings, context)
        self.timeout = settings.get("timeout") or context.timeout
        self._client = None
        self._assoc = None

    # Connection and association -------------------------------------------

    def _connect(self):
        """Return the connected client, connecting on first use.

        Raises:
            sesscred.errors.StoreUnavailable: PyNaCl missing, no
                socket, or the connection or key exchange failed.
        """
        if self._client is not None:
            return self._client
        try:
            from .kpxc import Client, find_socket
        except ImportError:
            raise StoreUnavailable(
                "PyNaCl is not installed; install sesscred[keepassxc]"
            ) from None
        configured = self.settings.get("socket")
        path = configured or find_socket()
        if not path:
            raise StoreNotRunning(
                "KeePassXC is not running, or its browser integration is "
                "off (no socket found)"
            )
        try:
            client = Client(path, self.timeout)
        except ImportError:
            raise StoreUnavailable(
                "PyNaCl is not installed; install sesscred[keepassxc]"
            ) from None
        try:
            client.connect()
        except OSError as e:
            client.close()
            # A socket path set by hand that is missing is KeePassXC
            # closed if it has KeePassXC's name in a directory that is
            # there (it removes the socket when it quits), else more
            # likely a wrong setting.
            gone = isinstance(e, ConnectionRefusedError) or (
                isinstance(e, FileNotFoundError)
                and (not configured or _socket_like(path))
            )
            if gone:  # said plainly, not "Connection refused"
                raise StoreNotRunning("KeePassXC is not running") from None
            raise StoreUnavailable(
                f"cannot connect to KeePassXC: {e.strerror or e}"
            ) from None
        except Exception as e:
            client.close()
            raise StoreUnavailable(
                f"KeePassXC handshake failed: {e}"
            ) from None
        self._client = client
        return client

    def _database_hash(self, client):
        """Return the open database's hash, waiting for an unlock when
        the database is locked and ``unlock`` is set.

        Raises:
            sesscred.errors.StoreUnavailable: Locked and not unlocked.
        """
        from .kpxc import ERR_DATABASE_NOT_OPENED, KpxcError

        unlock = self.settings.get("unlock", True)
        try:
            return client.database_hash(trigger_unlock=unlock)
        except KpxcError as e:
            if e.code != ERR_DATABASE_NOT_OPENED:
                raise
        if not unlock:
            # No unlock dialog was asked for: nothing to wait for. (One
            # just started shows its own: the query asks again then.)
            raise StoreLocked("the KeePassXC database is locked",
                              waited=False)  # fmt: skip
        wait = self.settings.get("unlock_wait")
        if wait is None:  # a timeout set here was the unlock wait too
            wait = self.settings.get("timeout") or UNLOCK_WAIT
        wait = min(wait, self.timeout)
        log.debug("keepassxc: waiting %ss for the database to be unlocked",
                  wait)  # fmt: skip
        if not client.wait_signal("database-unlocked", wait):
            unit = "second" if wait == 1 else "seconds"
            raise StoreLocked(
                f"the KeePassXC database stayed locked for {wait} {unit}"
            )
        return client.database_hash()

    def _state_path(self):
        """The association file (creates the state directory)."""
        return self.context.state_dir() / STATE_FILE

    def _load_state(self):
        """Read the association file; an empty state if absent or bad.

        Raises:
            sesscred.errors.StoreUnavailable: The file or the state
                directory is not private.
        """
        try:
            raw = read_private(self._state_path())
            data = json.loads(raw) if raw else {}
        except SessionError as e:
            raise StoreUnavailable(str(e)) from None
        except (ValueError, OSError):
            data = {}
        if not isinstance(data, dict) or not isinstance(
            data.get("databases"), dict
        ):
            data = {"version": 1, "databases": {}}
        return data

    def _associate(self, client, db_hash):
        """Return a working association for the database.

        A known association is tested first. Otherwise, under a lock so
        that concurrent processes cause one approval dialog, KeePassXC
        is asked to associate and the result is saved. A locked
        database never causes re-association.

        Raises:
            sesscred.errors.StoreUnavailable: The user did not approve.
        """
        from .kpxc import ERR_ACTION_CANCELLED_OR_DENIED, KpxcError

        known = self._load_state()["databases"].get(db_hash)
        if self._valid(known) and client.test_associate(
            known["id"], known["key"]
        ):
            return known
        lock = FileLock(
            self.context.runtime_dir() / "keepassxc-associate.lock",
            self.timeout + 30,
            "KeePassXC association lock",
        )
        with lock:
            state = self._load_state()
            known = state["databases"].get(db_hash)
            if self._valid(known) and client.test_associate(
                known["id"], known["key"]
            ):
                return known  # another process associated meanwhile
            log.debug("keepassxc: asking KeePassXC to approve sesscred")
            try:
                ident, key = client.associate()
            except KpxcError as e:
                if e.code == ERR_ACTION_CANCELLED_OR_DENIED:
                    raise StoreUnavailable(
                        "connection to KeePassXC was not approved"
                    ) from None
                raise
            state["databases"][db_hash] = {"id": ident, "key": key}
            write_private(
                self._state_path(), json.dumps(state, indent=1).encode()
            )
            return state["databases"][db_hash]

    @staticmethod
    def _valid(assoc):
        """True if ``assoc`` is a well-formed ``{id, key}`` record."""
        return (
            isinstance(assoc, dict)
            and isinstance(assoc.get("id"), str)
            and isinstance(assoc.get("key"), str)
        )

    def _ready(self):
        """Connect and associate once; return ``(client, association)``.

        Raises:
            sesscred.errors.StoreUnavailable: On any failure.
        """
        from .kpxc import KpxcError, ProtocolError

        client = self._connect()
        if self._assoc is None:
            try:
                db_hash = self._database_hash(client)
                self._assoc = self._associate(client, db_hash)
            except (KpxcError, ProtocolError, TimeoutError, OSError) as e:
                self._forget_client()
                raise StoreUnavailable(f"KeePassXC: {e}") from None
            except StoreUnavailable:
                # Tried again later, KeePassXC may have been restarted:
                # connect anew.
                self._forget_client()
                raise
        return client, self._assoc

    def _forget_client(self):
        """Drop the connection, and the association tested on it: the
        next call connects anew."""
        self._assoc = None
        if self._client is not None:
            self._client.close()
            self._client = None

    def _call(self, action, *args, again=True, **kw):
        """Run a client request.

        A connection that failed is dropped: a late reply would be taken
        for the next request's, and KeePassXC may have been restarted.
        One used before may have gone bad, or the database been locked,
        while the user was typing: the request is then made once more, on
        a new connection (which asks to unlock); not after a timeout.

        Args:
            action: Method of :class:`~sesscred.stores.kpxc.Client`.
            again: False for a request that must not be made twice.

        Raises:
            sesscred.stores.kpxc.KpxcError: KeePassXC's own answer.
            sesscred.errors.StoreUnavailable: Any other failure.
        """
        from .kpxc import (
            ERR_ASSOCIATION_FAILED,
            ERR_DATABASE_NOT_OPENED,
            KpxcError,
            ProtocolError,
        )

        used = self._client is not None and self._assoc is not None
        client, assoc = self._ready()
        keys = ()
        if action == "get_logins":
            keys = (assoc["id"], assoc["key"])
        try:
            return getattr(client, action)(*args, *keys, **kw)
        except KpxcError as e:
            if e.code not in (ERR_DATABASE_NOT_OPENED, ERR_ASSOCIATION_FAILED):
                raise
            error, again = e, again and used
        except TimeoutError as e:
            error, again = e, False
        except (ProtocolError, OSError) as e:
            error, again = e, again and used
        self._forget_client()
        if not again:
            raise StoreUnavailable(f"KeePassXC: {error}") from None
        log.debug("keepassxc: %s; connecting again", error)
        return self._call(action, *args, **kw)

    # Lookup -----------------------------------------------------------------

    @staticmethod
    def urls(domain, lookup):
        """Return the URLs to search, in order.

        Args:
            domain: The requested domain.
            lookup: The block's lookup, or None.

        Returns:
            list: The lookup's ``url`` (with ``https://`` and
            ``http://`` variants when it has no scheme); without a
            lookup, the same for a host-like domain; else nothing.
        """
        url = (lookup or {}).get("url")
        if url is None:
            if not HOSTLIKE.fullmatch(domain):
                return []
            url = domain
        if "://" in url:
            return [url]
        return [f"https://{url}", f"http://{url}"]

    @staticmethod
    def select(entries, lookup, user):
        """Choose the entry to return among KeePassXC's answers.

        Entries are filtered by ``title`` and by login: the lookup's
        ``login`` if set, else the requested user. The first entry with
        that login is chosen; failing one, and unless ``login`` is set,
        the first entry with an empty login (a password-only secret,
        which serves any requested user).

        Args:
            entries: Entry dictionaries from ``get-logins``.
            lookup: The block's lookup, or None.
            user: The requested user, or None.

        Returns:
            dict or None: The chosen entry.
        """
        lookup = lookup or {}
        title = lookup.get("title")
        mapped = "login" in lookup
        wanted = lookup.get("login", user)
        fallback = None
        for e in entries:
            if title is not None and e.get("name") != title:
                continue
            if not isinstance(e.get("password"), str):
                continue
            login = e.get("login") or ""
            if wanted is None or login == wanted:
                return e
            # An entry without a login is a password-only secret (a key
            # passphrase, say): it serves whatever user is asked for,
            # unless an entry has the wanted login.
            if not login and not mapped and fallback is None:
                fallback = e
        return fallback

    def matches(self, domain, user, lookup):
        """The entries KeePassXC has for the lookup's URL, each with the
        lookup that finds just it for this request (``title`` and
        ``login`` added when needed). Entries no lookup can tell apart
        are shown once.

        Raises:
            sesscred.errors.StoreUnavailable: KeePassXC cannot be used.
        """
        from .kpxc import ERR_ACTION_CANCELLED_OR_DENIED, KpxcError

        entries = []
        for url in self.urls(domain, lookup):
            try:
                entries = self._call("get_logins", url)
            except KpxcError as e:
                if e.code == ERR_ACTION_CANCELLED_OR_DENIED:
                    return []
                raise StoreUnavailable(f"KeePassXC: {e}") from None
            entries = [e for e in entries
                       if isinstance(e.get("password"), str)]  # fmt: skip
            if entries:
                break
        out, seen = [], set()
        for e in entries:
            title = e.get("name") or ""
            login = e.get("login") or ""
            if (title, login) in seen:
                continue
            seen.add((title, login))
            found = self._finding(entries, e, lookup, user)
            if found is not None:
                out.append(Match(title or None, login, found))
        return out

    def _finding(self, entries, entry, lookup, user):
        """The simplest lookup (as written in the file) that makes
        :meth:`select` choose ``entry`` among ``entries``, or None."""
        base = {"url": lookup["url"]}
        title = entry.get("name") or ""
        login = entry.get("login") or ""
        tries = [base]
        if title:
            tries.append({**base, "title": title})
        if login:
            tries.append({**base, "login": login})
            if title:
                tries.append({**base, "title": title, "login": login})
        for t in tries:
            chosen = self.select(entries, t, user)
            if chosen is not None and (
                (chosen.get("name") or "", chosen.get("login") or "")
                == (title, login)
            ):
                return t["url"] if len(t) == 1 else t
        return None

    def find(self, domain, user, lookup):
        """Look the credential up in KeePassXC.

        May show KeePassXC's own dialogs: connection approval on first
        use, the unlock dialog, and per-entry access confirmation.

        Args:
            domain: The requested domain.
            user: The requested user, or None.
            lookup: The block's lookup, or None.

        Returns:
            Found or None: The credential (the requested user, else the
            entry's login), or None when nothing matches or the user
            refused access in KeePassXC.

        Raises:
            sesscred.errors.StoreUnavailable: KeePassXC cannot be used.
        """
        from .kpxc import ERR_ACTION_CANCELLED_OR_DENIED, KpxcError

        urls = self.urls(domain, lookup)
        if not urls:
            log.debug("keepassxc: %r is not a host name; no lookup", domain)
            return None
        for url in urls:
            log.debug("keepassxc: searching %s", url)
            try:
                entries = self._call("get_logins", url)
            except KpxcError as e:
                if e.code == ERR_ACTION_CANCELLED_OR_DENIED:
                    log.debug("keepassxc: access refused in KeePassXC")
                    return None
                raise StoreUnavailable(f"KeePassXC: {e}") from None
            entry = self.select(entries, lookup, user)
            if entry is not None:
                login = entry.get("login") or ""
                uuid = entry.get("uuid")
                return Found(
                    user=user if user is not None else login,
                    password=entry["password"],
                    entry=entry.get("name") or None,
                    ref=uuid if isinstance(uuid, str) and uuid else None,
                )
        return None

    # Writing --------------------------------------------------------------

    @staticmethod
    def suggested_url(domain, lookup):
        """The URL offered in the save form: the lookup's, else
        ``https://DOMAIN`` for a host-like domain, else empty."""
        urls = KeePassXCStore.urls(domain, lookup)
        return urls[0] if urls else ""

    @staticmethod
    def title_of(url):
        """The title KeePassXC gives an entry: the URL's host and port."""
        from urllib.parse import urlsplit

        try:
            parts = urlsplit(url)
            host = parts.hostname or ""
            port = parts.port
        except ValueError:
            return ""
        return f"{host}:{port}" if host and port else host

    def _do(self, action, *args, **kw):
        """:meth:`_call`, with KeePassXC's errors as
        :class:`~sesscred.errors.StoreUnavailable` too."""
        from .kpxc import KpxcError

        try:
            return self._call(action, *args, **kw)
        except KpxcError as e:
            raise StoreUnavailable(f"KeePassXC: {e}") from None

    def _set_login(self, url, user, password, **kw):
        """``set-login``, sent only once: a second could add the entry
        twice. The reads before it have renewed a bad connection."""
        _, assoc = self._ready()
        return self._do("set_login", url, user, password, assoc["id"],
                        again=False, **kw)  # fmt: skip

    @staticmethod
    def _login_of(user, lookup):
        """The user name in KeePassXC: the lookup's ``login``, else the
        user's."""
        return (lookup or {}).get("login", user)

    def save_fields(self, domain, user, lookup):
        """URL (required), user (shown), group, and the title KeePassXC
        will give the entry (shown)."""
        groups = [path for path, _ in self._do("database_groups")]
        default = self.settings.get("group") or DEFAULT_GROUP
        if default not in groups:
            groups.append(default)
        url = self.suggested_url(domain, lookup)
        title = self.title_of(url) or "(from the URL)"
        return [
            Field("url", "URL", url, required=True),
            Field("user", "User name", self._login_of(user, lookup),
                  kind=INFO),
            Field("group", "Group", default, kind=CHOICE,
                  choices=tuple(groups), required=True),
            Field("title", "Title (set by KeePassXC)", title, kind=INFO),
        ]  # fmt: skip

    def _group(self, path):
        """``(uuid, name)`` of the group ``path``, created if needed
        (KeePassXC asks); ``(None, None)`` for KeePassXC's default."""
        for known, uuid in self._do("database_groups"):
            if known == path:
                return uuid, path.rsplit("/", 1)[-1]
        if path == DEFAULT_GROUP:
            return None, None  # KeePassXC creates it on its own
        name, uuid = self._do("create_group", path, again=False,
                              timeout=self.timeout)  # fmt: skip
        if not uuid:
            raise StoreUnavailable(f'KeePassXC did not create "{path}"')
        return uuid, name

    def save(self, domain, user, password, lookup, values):
        """Add an entry with ``set-login``.

        Refuses (Conflict) when KeePassXC already has an entry with the
        same URL and login but another password; succeeds without a
        change when it has the same password. KeePassXC reports success
        for every add, so the entry is looked up afterwards. With a
        ``login`` in the lookup, that is the entry's user name: with
        another, the lookup would not find it.
        """
        user = self._login_of(user, lookup)
        url = values.get("url") or self.suggested_url(domain, lookup)
        if url and "://" not in url:
            url = f"https://{url}"
        if not self.title_of(url):
            raise StoreUnavailable(f"not a URL with a host: {url!r}")
        for entry in self._do("get_logins", url):
            if (entry.get("login") or "") == user:
                if entry.get("password") == password:
                    return Saved(entry.get("uuid"), entry.get("name"))
                raise Conflict(
                    f"KeePassXC has another password for {user or '(no user)'}"
                    f" in {display(entry.get('name') or url, 80)!r}; not saved"
                )
        group_uuid, group = self._group(values.get("group") or DEFAULT_GROUP)
        self._set_login(url, user, password, group_uuid=group_uuid,
                        group=group)  # fmt: skip
        for entry in self._do("get_logins", url):
            if (entry.get("login") or "") == user and (
                entry.get("password") == password
            ):
                return Saved(entry.get("uuid"), entry.get("name"))
        raise StoreUnavailable(
            "KeePassXC did not store the entry (is a database open?)"
        )

    def update(self, ref, domain, user, password, lookup):
        """Replace the password of the entry ``ref`` with ``set-login``
        (KeePassXC asks to confirm, unless its settings allow it). It is
        looked for at the URLs :meth:`find` tries."""
        urls = self.urls(domain, lookup)
        if not urls:
            raise Conflict("no URL to find the entry with")
        entry = None
        for url in urls:
            entry = next((e for e in self._do("get_logins", url)
                          if e.get("uuid") == ref), None)  # fmt: skip
            if entry is not None:
                break
        if entry is None:
            raise Conflict("the entry no longer matches the credential")
        if not entry.get("login"):
            raise Conflict("KeePassXC cannot update an entry without a user")
        login = self._login_of(user, lookup)
        if entry["login"] != login:
            raise Conflict("the entry no longer matches the credential")
        if not self._set_login(url, login, password, uuid=ref,
                               timeout=self.timeout):  # fmt: skip
            raise StoreUnavailable("the update was refused in KeePassXC")
        return Saved(ref, entry.get("name"))

    def close(self):
        """Close the connection."""
        self._forget_client()
