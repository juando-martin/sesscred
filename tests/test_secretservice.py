# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The Secret Service store: unit tests with a fake bus, integration
tests with a real gnome-keyring on a private session bus."""

import dataclasses
import os
import shutil
import subprocess
import time

import pytest
from helpers import allowing, requester

from sesscred.cache.memory import MemoryCache
from sesscred.config import parse
from sesscred.engine import Engine
from sesscred.errors import ConfigError, StoreLocked, StoreUnavailable
from sesscred.stores import Conflict
from sesscred.stores import StoreContext, registry
from sesscred.stores.secretservice import (
    CONVENTIONS,
    SCHEMA,
    Item,
    SecretServiceStore,
)

# Fake bus ----------------------------------------------------------------


class FakeBus:
    """Items by path, as (Item, secret); records what it was asked."""

    items = {}
    #: What unlock() does: "ok", "dismiss" or "timeout".
    on_unlock = "ok"
    made = []

    def __init__(self, timeout):
        self.timeout = timeout
        self.searches = []
        self.unlocks = []
        self.closed = False
        FakeBus.made.append(self)

    def search(self, attributes):
        self.searches.append(dict(attributes))
        unlocked, locked = [], []
        for path, (item, _) in sorted(self.items.items()):
            if all(item.attributes.get(k) == v for k, v in attributes.items()):
                (locked if item.locked else unlocked).append(path)
        return unlocked, locked

    def item(self, path):
        return self.items[path][0]

    def unlock(self, paths):
        self.unlocks.append(list(paths))
        if FakeBus.on_unlock == "timeout":
            raise StoreUnavailable("not answered in time")
        if FakeBus.on_unlock == "dismiss":
            return []
        for path in paths:
            item, secret = self.items[path]
            self.items[path] = (
                dataclasses.replace(item, locked=False),
                secret,
            )
        return list(paths)

    def secret(self, path):
        item, secret = self.items[path]
        assert not item.locked, "secret of a locked item"
        return secret

    def close(self):
        self.closed = True


def add(path, label, secret, modified=0, locked=False, **attributes):
    path = f"/org/freedesktop/secrets/collection/login/{path}"
    FakeBus.items[path] = (
        Item(path, label, attributes, modified, locked),
        secret,
    )
    return path


@pytest.fixture(autouse=True)
def fake_bus(monkeypatch):
    FakeBus.items = {}
    FakeBus.on_unlock = "ok"
    FakeBus.made = []
    monkeypatch.setattr(SecretServiceStore, "BUS", FakeBus)


def store(**settings):
    base = {"unlock": True, "timeout": None, "search": tuple(CONVENTIONS)}
    base.update(settings)
    ctx = StoreContext(timeout=7, state_dir=None, runtime_dir=None)
    return SecretServiceStore(base, ctx)


def find(domain, user=None, lookup=None, **settings):
    src = store(**settings)
    try:
        return src.find(domain, user, lookup)
    finally:
        src.close()


# Lookups -----------------------------------------------------------------


@pytest.mark.parametrize(
    "value, expected",
    [
        ("nas", {"service": "nas"}),
        ({"server": "git.example.com"}, {"server": "git.example.com"}),
        ({"Title": "NAS", "user_attr": "UserName"},
         {"Title": "NAS", "user_attr": "UserName"}),
        ({"xdg:schema": "git"}, {"xdg:schema": "git"}),
    ],
)  # fmt: skip
def test_lookup_is_checked(value, expected):
    assert SecretServiceStore.check_lookup(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        3,
        {},
        {"user_attr": "x"},
        {"server": 1},
        {"a": "b", "user_attr": ""},
    ],
)
def test_bad_lookups(value):
    with pytest.raises(ValueError):
        SecretServiceStore.check_lookup(value)


def test_settings_are_checked():
    text = "[store.secretservice]\n"
    cfg = parse(text + 'search = ["network"]\nunlock = false\n')
    assert cfg.store_settings("secretservice") == {
        "unlock": False,
        "timeout": None,
        "search": ("network",),
        "collection": "default",
    }
    with pytest.raises(ConfigError, match='expected one of "sesscred"'):
        parse(text + 'search = ["kwallet"]\n')
    with pytest.raises(ConfigError, match="listed twice"):
        parse(text + 'search = ["keyring", "keyring"]\n')


def test_is_registered():
    reg = registry()["secretservice"]
    assert reg.cls is SecretServiceStore and reg.error is None


# Conventions -------------------------------------------------------------


@pytest.mark.parametrize(
    "domain, network",
    [
        ("example.com", {"server": "example.com"}),
        (
            "nas.example.com:8443",
            {"server": "nas.example.com", "port": "8443"},
        ),
        ("myhost[ssh]", {"server": "myhost", "protocol": "ssh"}),
        ("myhost[sudo]", None),
        ("/home/alice/.ssh/id_ed25519[ssh]", None),
        ("https://example.com/x", None),
    ],
)
def test_default_queries(domain, network):
    src = store()
    queries = {q.name: q.attributes for q in src._queries(domain, None)}
    assert queries["sesscred"] == {"xdg:schema": SCHEMA, "domain": domain}
    assert queries["keyring"] == {"service": domain}
    assert queries.get("network") == network


def test_search_setting_orders_and_limits_conventions():
    find("example.com", search=("network", "keyring"))
    (bus,) = FakeBus.made
    assert bus.searches == [
        {"server": "example.com"},
        {"service": "example.com"},
    ]
    assert bus.closed


def test_no_applicable_convention_does_not_connect():
    assert find("myhost[sudo]", search=("network",)) is None
    assert FakeBus.made == []


# Finding -----------------------------------------------------------------


def test_python_keyring_item():
    path = add(1, "Password for alice on nas", "kr-pw",
               service="nas.example.com", username="alice")  # fmt: skip
    found = find("nas.example.com")
    assert (found.user, found.password, found.entry, found.ref) == (
        "alice", "kr-pw", "Password for alice on nas", path,
    )  # fmt: skip
    assert "kr-pw" not in repr(found)


def test_sesscred_items_come_first():
    add(1, "keyring", "kr-pw", service="example.com", username="alice")
    mine = {"xdg:schema": SCHEMA, "domain": "example.com", "user": "alice"}
    add(2, "sesscred", "ss-pw", **mine)
    assert find("example.com", "alice").password == "ss-pw"


def test_git_item_by_network_convention():
    add(1, "Git: https://git.example.com/", "git-pw", server="git.example.com",
        user="bob", protocol="https")  # fmt: skip
    assert find("git.example.com", "bob").password == "git-pw"
    assert find("git.example.com", "carol") is None
    assert find("git.example.com").user == "bob"


def test_user_choice():
    add(1, "old", "a-old", 10, service="d", username="alice")
    add(2, "new", "a-new", 20, service="d", username="alice")
    add(3, "bob", "b", 30, service="d", username="bob")
    add(4, "any", "x", 5, service="d")
    assert find("d", "alice").password == "a-new"
    assert find("d", "bob").password == "b"
    # No item for carol: the item without a login serves her.
    found = find("d", "carol")
    assert (found.user, found.password) == ("carol", "x")
    # No user asked: the most recently modified.
    assert find("d").password == "b"


@pytest.mark.parametrize(
    "attributes",
    [
        {"server": "nas", "username": "bob"},
        {"service": "nas", "account": "bob"},
        {"server": "nas", "UserName": "bob"},
    ],
)
def test_a_login_in_another_attribute_is_seen(attributes):
    # Not an item without a login, which would serve any user.
    add(1, "bob's", "bob-pw", **attributes)
    assert find("nas", "alice") is None
    assert find("nas", "bob").password == "bob-pw"
    assert find("nas").user == "bob"


def test_the_conventions_own_attribute_comes_first():
    add(1, "NAS", "pw", server="nas", user="alice", account="bob")
    assert find("nas", "bob") is None
    assert find("nas").user == "alice"


def test_lookup_with_user_attr():
    add(1, "NAS", "kp-pw", Title="NAS", UserName="admin")
    add(2, "Other", "other", Title="Other", UserName="admin")
    lookup = {"Title": "NAS", "user_attr": "UserName"}
    found = find("anything", None, lookup)
    assert (found.user, found.password) == ("admin", "kp-pw")
    (bus,) = FakeBus.made
    assert bus.searches == [{"Title": "NAS"}]  # only the lookup
    assert find("anything", "root", lookup) is None
    # Without user_attr the usual names are tried (UserName among them).
    assert find("anything", "admin", {"Title": "NAS"}).password == "kp-pw"


def test_label_is_sanitised():
    add(1, "evil\x1b[31m‮label", "pw", service="d")
    assert find("d").entry == "evil?[31m?label"


# Locked items ------------------------------------------------------------


def test_locked_item_is_unlocked_when_needed():
    path = add(1, "k", "pw", locked=True, service="d", username="alice")
    assert find("d").password == "pw"
    assert FakeBus.made[0].unlocks == [[path]]


def test_unlocked_match_avoids_the_unlock_dialog():
    add(1, "open", "open-pw", service="d", username="alice")
    add(2, "shut", "shut-pw", locked=True, service="d", username="alice")
    assert find("d", "alice").password == "open-pw"
    assert FakeBus.made[0].unlocks == []


def test_locked_and_unlock_false():
    add(1, "k", "pw", locked=True, service="d")
    with pytest.raises(StoreUnavailable, match="locked"):
        find("d", unlock=False)
    assert FakeBus.made[0].unlocks == []


def test_dismissed_unlock_tries_the_next_convention_then_gives_up():
    add(1, "k", "pw", locked=True, service="example.com")
    add(2, "n", "net-pw", server="example.com")
    FakeBus.on_unlock = "dismiss"
    assert find("example.com").password == "net-pw"
    with pytest.raises(StoreUnavailable, match="locked"):
        find("example.com", search=("keyring",))


def test_unlock_timeout_is_unavailability():
    add(1, "k", "pw", locked=True, service="d")
    FakeBus.on_unlock = "timeout"
    with pytest.raises(StoreUnavailable, match="in time"):
        find("d")


def test_timeout_setting_defaults_to_the_prompt_timeout():
    add(1, "k", "pw", service="d")
    find("d")
    find("d", timeout=30)
    assert [b.timeout for b in FakeBus.made] == [7, 30]


# Integration: a real gnome-keyring on a private bus -------------------------

BUS_CONFIG = """\
<!DOCTYPE busconfig PUBLIC
 "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:dir={dir}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
"""


@pytest.fixture
def private_bus(tmp_path, monkeypatch):
    """A private session bus with no service activation (so no prompter
    or other desktop service can start), made the session bus of the
    test. Refuses to run if it would be the outer bus."""
    pytest.importorskip("secretstorage")
    if shutil.which("dbus-daemon") is None:
        pytest.skip("dbus-daemon is not installed")
    outer = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
    busdir = tmp_path / "bus"
    busdir.mkdir()
    conf = tmp_path / "bus.conf"
    conf.write_text(BUS_CONFIG.format(dir=busdir))
    bus = subprocess.Popen(
        ["dbus-daemon", f"--config-file={conf}", "--nofork",
         "--print-address=1"],
        stdout=subprocess.PIPE, text=True,
    )  # fmt: skip
    try:
        address = bus.stdout.readline().strip()
        if not address or address == outer or str(busdir) not in address:
            pytest.fail("refusing to run without a private session bus")
        monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", address)
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
        yield address
    finally:
        bus.terminate()
        bus.wait(10)


@pytest.fixture
def keyring(private_bus):
    """A gnome-keyring with an unlocked "login" collection on the
    private bus. Yields the default collection."""
    import secretstorage

    if shutil.which("gnome-keyring-daemon") is None:
        pytest.skip("gnome-keyring-daemon is not installed")
    daemon = subprocess.Popen(
        ["gnome-keyring-daemon", "--foreground", "--unlock",
         "--components=secrets"],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, text=True,
    )  # fmt: skip
    try:
        daemon.stdin.write("test-password\n")
        daemon.stdin.close()
        conn = secretstorage.dbus_init()
        collection = None
        for _ in range(100):
            try:
                if secretstorage.check_service_availability(conn):
                    collection = secretstorage.get_default_collection(conn)
                    break
            except Exception:
                pass
            time.sleep(0.05)
        if collection is None:
            pytest.skip("gnome-keyring did not start")
        yield collection
        conn.close()
        assert daemon.poll() is None, "gnome-keyring died"
    finally:
        daemon.terminate()
        daemon.wait(10)


@pytest.fixture
def real_bus(monkeypatch):
    from sesscred.stores.secretservice import Bus

    monkeypatch.setattr(SecretServiceStore, "BUS", Bus)


def engine(text):
    return Engine(
        allowing(text),
        cache=MemoryCache(),
        prompter=None,
        requester=requester(),
    )


def test_real_keyring_layouts(keyring, real_bus):
    keyring.create_item(
        "Password for 'alice' on 'nas.example.com'",
        {"service": "nas.example.com", "username": "alice",
         "application": "Python keyring library"},
        b"kr-pw",
    )  # fmt: skip
    keyring.create_item(
        "Git: https://git.example.com/",
        {"xdg:schema": "org.git.Password", "server": "git.example.com",
         "user": "bob", "protocol": "https"},
        "gît-pw".encode(),
    )  # fmt: skip
    found = find("nas.example.com")
    assert (found.user, found.password) == ("alice", "kr-pw")
    assert found.ref.startswith("/org/freedesktop/secrets/collection/")
    assert find("git.example.com", "bob").password == "gît-pw"
    assert find("git.example.com", "carol") is None
    lookup = SecretServiceStore.check_lookup(
        {"xdg:schema": "org.git.Password"}
    )
    assert find("other", None, lookup).user == "bob"
    # Through the engine, by the instance name.
    r = engine('[defaults]\nstores = ["secretservice"]\n').get(
        "nas.example.com"
    )
    assert r.ok and r.source == "secretservice"
    assert r.credential == ("alice", "kr-pw")


def test_real_keyring_locked(keyring, real_bus):
    keyring.create_item("k", {"service": "d"}, b"pw")
    keyring.lock()
    with pytest.raises(StoreUnavailable, match="locked"):
        find("d", unlock=False)
    # The unlock dialog cannot be shown here (no prompter can start):
    # gnome-keyring dismisses it, and the store reports the lock.
    with pytest.raises(StoreUnavailable, match="locked"):
        find("d")


def test_no_service_on_the_bus(private_bus, real_bus):
    with pytest.raises(StoreUnavailable, match="no Secret Service"):
        find("d")


def test_no_session_bus(real_bus, tmp_path, monkeypatch):
    pytest.importorskip("secretstorage")
    # An address where nothing listens.
    monkeypatch.setenv(
        "DBUS_SESSION_BUS_ADDRESS", f"unix:path={tmp_path}/none"
    )
    with pytest.raises(StoreUnavailable, match="no session bus"):
        find("d")


def test_missing_secretstorage(real_bus, monkeypatch):
    import builtins

    real_import = builtins.__import__

    def no_secretstorage(name, *args, **kw):
        if name == "secretstorage" or name.startswith("secretstorage."):
            raise ImportError(name)
        return real_import(name, *args, **kw)

    monkeypatch.setattr(builtins, "__import__", no_secretstorage)
    with pytest.raises(StoreUnavailable, match=r"sesscred\[secretservice\]"):
        find("d")


# Writing, against the real gnome-keyring ------------------------------------


def writer():
    return store(collection="default")


def items(collection):
    return {i.get_label(): i for i in collection.get_all_items()}


def test_real_save_fields(keyring, real_bus):
    src = writer()
    try:
        fields = {
            f.key: f for f in src.save_fields("nas.example.com", "alice", None)
        }
    finally:
        src.close()
    assert fields["label"].default == "sesscred: alice@nas.example.com"
    assert fields["user"].kind == "info" and fields["user"].default == "alice"
    collection = fields["collection"]
    assert collection.default == keyring.get_label()
    assert collection.default in collection.choices


def test_real_save_find_and_replace(keyring, real_bus):
    values = {"label": "sesscred: alice@nas", "collection": "default"}
    src = writer()
    try:
        saved = src.save("nas.example.com", "alice", "pw-1", None, values)
        found = src.find("nas.example.com", "alice", None)
        assert (found.password, found.ref) == ("pw-1", saved.ref)
        # Saving again replaces sesscred's own item.
        again = src.save("nas.example.com", "alice", "pw-2", None,
                         dict(values, label="renamed"))  # fmt: skip
        assert again.ref == saved.ref
    finally:
        src.close()
    (item,) = keyring.get_all_items()
    assert item.get_label() == "renamed" and item.get_secret() == b"pw-2"
    attributes = item.get_attributes()
    assert attributes["xdg:schema"] == SCHEMA
    assert attributes["service"] == "nas.example.com"
    assert attributes["username"] == "alice"
    assert attributes["application"] == "sesscred"


def test_real_save_never_overwrites_a_foreign_item(keyring, real_bus):
    keyring.create_item("python-keyring", {"service": "d", "username": "bob"},
                        b"theirs")  # fmt: skip
    values = {"label": "x", "collection": "default"}
    src = writer()
    try:
        with pytest.raises(Conflict, match="python-keyring"):
            src.save("d", "bob", "mine", None, values)
        same = src.save("d", "bob", "theirs", None, values)
        assert same.entry == "python-keyring"
        # Another user's item is no conflict.
        src.save("d", "carol", "hers", None, values)
    finally:
        src.close()
    assert sorted(items(keyring)) == ["python-keyring", "x"]
    assert items(keyring)["python-keyring"].get_secret() == b"theirs"


def test_real_save_unknown_collection(keyring, real_bus):
    src = writer()
    try:
        with pytest.raises(StoreUnavailable, match='no collection "Nope"'):
            src.save("d", "u", "p", None, {"label": "x", "collection": "Nope"})
    finally:
        src.close()


def test_real_update_checks_the_item(keyring, real_bus):
    item = keyring.create_item(
        "git", {"server": "git.example.com", "user": "bob"}, b"old"
    )
    src = writer()
    try:
        saved = src.update(item.item_path, "git.example.com", "bob", "new",
                           None)  # fmt: skip
        assert saved.ref == item.item_path
        with pytest.raises(Conflict, match="no longer matches"):
            src.update(item.item_path, "other.example.com", "bob", "x", None)
        with pytest.raises(Conflict, match="no longer matches"):
            src.update(item.item_path, "git.example.com", "carol", "x", None)
        with pytest.raises(Conflict, match="no longer exists"):
            src.update(item.item_path + "9", "git.example.com", "bob", "x",
                       None)  # fmt: skip
    finally:
        src.close()
    assert item.get_secret() == b"new"


def test_real_locked_collection_is_not_written(keyring, real_bus):
    keyring.lock()
    src = writer()
    try:
        with pytest.raises(StoreUnavailable, match="locked"):
            src.save(
                "d", "u", "p", None, {"label": "x", "collection": "default"}
            )
    finally:
        src.close()


def test_real_engine_saves_what_was_typed(keyring, real_bus):
    from sesscred.prompt import Answer, Prompter

    class Typist(Prompter):
        name = "typist"

        @classmethod
        def usable(cls):
            return True

        def ask_credentials(self, req):
            return Answer("alice", "typed-pw")

        def confirm(self, req):
            return False

        def ask_text(self, req, secret=True):
            return None

        def show_form(self, req, fields):
            return ["" if f.key != "when" else "now" for f in fields]

    text = '[defaults]\nstores = ["secretservice"]\nsave = ["secretservice"]\n'
    e = Engine(allowing(text), cache=MemoryCache(), prompter=Typist(),
               requester=requester())  # fmt: skip
    assert e.get("nas.example.com").credential == ("alice", "typed-pw")
    (item,) = keyring.get_all_items()
    assert item.get_secret() == b"typed-pw"
    assert item.get_label() == "sesscred: alice@nas.example.com"
    assert e.cache.get("nas.example.com").source == "secretservice"


# Review of 0.12.2 ----------------------------------------------------------


@pytest.mark.parametrize("settings, answer", [
    ({"unlock": False}, "ok"), ({}, "dismiss"),
])  # fmt: skip
def test_a_locked_keyring_is_said_to_be_locked(settings, answer):
    """So what is typed is not offered to be saved in it; no dialog of
    its own is open."""
    add("1", "NAS", "pw", locked=True, service="nas", username="bob")
    FakeBus.on_unlock = answer
    with pytest.raises(StoreLocked) as caught:
        find("nas", "bob", **settings)
    assert caught.value.waited is False


class Service:
    """A Secret Service on the private bus that answers what it is told
    to, and nothing else: ``answers`` is member to a function of the
    message giving (signature, body), or an error name."""

    def __init__(self, answers):
        import threading

        from jeepney import DBus
        from jeepney.io.blocking import open_dbus_connection

        self.answers = answers
        self.asked = []
        self.conn = open_dbus_connection()
        self.conn.send_and_get_reply(
            DBus().RequestName("org.freedesktop.secrets")
        )
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        from jeepney import HeaderFields, new_error, new_method_return

        while True:
            try:
                msg = self.conn.receive()
            except Exception:  # closed
                return
            member = msg.header.fields.get(HeaderFields.member)
            self.asked.append(member)
            answer = self.answers.get(member)
            if answer is None:
                continue
            if isinstance(answer, str):
                self.conn.send(new_error(msg, answer))
            else:
                self.conn.send(new_method_return(msg, *answer(msg)))


@pytest.fixture
def bus(private_bus, monkeypatch):
    """Makes a :class:`Bus` talking to a :class:`Service`."""
    from sesscred.stores import secretservice

    made = []

    def make(timeout=1, **answers):
        service = Service(answers)
        monkeypatch.setattr(secretservice.Bus, "CALL_TIMEOUT", 1)
        made.append(secretservice.Bus(timeout))
        return made[-1], service

    yield make
    for b in made:
        b.close()


PLAIN = "org.freedesktop.DBus.Error.NotSupported"


def plain_session(msg):
    return "vo", (("s", ""), "/session")


def quick(call):
    start = time.monotonic()
    try:
        return call()
    finally:
        assert time.monotonic() - start < 8


def test_a_keyring_that_does_not_open_a_session(bus):
    b, service = bus()
    with pytest.raises(StoreUnavailable, match="does not answer"):
        quick(lambda: b.secret("/item"))
    assert "OpenSession" in service.asked


def test_a_keyring_that_does_not_give_the_secret(bus):
    b, service = bus(OpenSession=plain_session)
    b._session = plain()
    # It may be asking the user, in a dialog that stays open.
    with pytest.raises(StoreLocked, match="does not answer") as caught:
        quick(lambda: b.secret("/item"))
    assert caught.value.waited is True
    assert service.asked[-1] == "GetSecret"


def plain():
    """A session without encryption."""
    from types import SimpleNamespace

    return SimpleNamespace(object_path="/session", encrypted=False)


def test_a_password_that_is_not_utf8_is_refused(bus):
    b, _ = bus(GetSecret=lambda msg: (
        "(oayays)", (("/session", b"", b"contrase\xf1a", "text/plain"),)
    ))  # fmt: skip
    b._session = plain()
    with pytest.raises(StoreUnavailable, match="not UTF-8"):
        b.secret("/item")


def test_a_service_without_encryption(bus):
    """It refuses the encrypted session, then opens a plain one."""
    b, service = bus()

    class Answers(dict):
        def get(self, member):
            if member == "GetSecret":
                return lambda msg: (
                    "(oayays)", (("/session", b"", b"pw", "text/plain"),)
                )  # fmt: skip
            if service.asked.count("OpenSession") == 1:
                return PLAIN
            return plain_session

    service.answers = Answers()
    assert b.secret("/item") == "pw"
    assert service.asked.count("OpenSession") == 2


def test_an_unlock_dialog_not_answered_may_still_be_open(bus):
    """Then sesscred asks before it opens a dialog of its own, which
    would take the keyring's password."""
    b, _ = bus(
        Unlock=lambda msg: ("aoo", ([], "/prompt")),
        Prompt=lambda msg: ("", ()),
    )
    with pytest.raises(StoreLocked, match="not answered") as caught:
        quick(lambda: b.unlock(["/item"]))
    assert caught.value.waited is True


def test_real_secrets_of_any_length(keyring, real_bus):
    """Read with sesscred's own decryption, of what others stored."""
    for n in (0, 1, 15, 16, 17, 200):
        secret = "ñ" * n
        keyring.create_item(f"i{n}", {"service": f"s{n}"}, secret.encode())
        assert find(f"s{n}").password == secret
