# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
import json
import os

import pytest

from fakekpxc import FakeKeePassXC
from helpers import allowing

from sesscred.errors import StoreUnavailable
from sesscred.runtime import runtime_dir, state_dir
from sesscred.stores import StoreContext
from sesscred.stores.keepassxc import KeePassXCStore
from sesscred.stores.kpxc import increment

NAS = {"login": "admin", "name": "NAS", "password": "nas-pw", "uuid": "1"}
OTHER = {"login": "guest", "name": "Guest", "password": "g", "uuid": "2"}


@pytest.fixture
def server(tmp_path):
    s = FakeKeePassXC(tmp_path / "kpxc.sock")
    yield s
    s.close()


def store(server, **settings):
    base = {"socket": server.path, "unlock": True, "timeout": 5}
    base.update(settings)
    ctx = StoreContext(timeout=5, state_dir=state_dir, runtime_dir=runtime_dir)
    return KeePassXCStore(base, ctx)


def find(server, domain, user=None, lookup=None, **settings):
    src = store(server, **settings)
    try:
        return src.find(domain, user, lookup)
    finally:
        src.close()


def test_increment_is_little_endian():
    assert increment(b"\xff\x00") == b"\x00\x01"
    assert increment(b"\xff\xff") == b"\x00\x00"


def test_first_use_associates_and_saves(server):
    server.entries["https://nas.home"] = [NAS]
    found = find(server, "nas.home")
    assert (found.user, found.password, found.entry) == (
        "admin",
        "nas-pw",
        "NAS",
    )
    path = state_dir() / "keepassxc.json"
    assert os.stat(path).st_mode & 0o777 == 0o600
    saved = json.loads(path.read_text())["databases"]["dbhash"]
    assert server.assoc[saved["id"]] == saved["key"]
    # A second process reuses the association.
    server.log.clear()
    assert find(server, "nas.home").password == "nas-pw"
    assert "associate" not in server.log and "test-associate" in server.log


def test_forgotten_association_is_renewed(server):
    server.entries["https://nas.home"] = [NAS]
    find(server, "nas.home")
    server.assoc.clear()
    assert find(server, "nas.home").password == "nas-pw"
    assert len(server.assoc) == 1


def test_refused_association(server):
    server.approve = False
    with pytest.raises(StoreUnavailable, match="not approved"):
        find(server, "nas.home")


def test_locked_database_is_unlocked(server):
    server.entries["https://nas.home"] = [NAS]
    server.locked = True
    assert find(server, "nas.home").password == "nas-pw"


def test_a_socket_set_by_hand_that_is_missing(tmp_path):
    from sesscred.errors import StoreNotRunning

    def error(path):
        ctx = StoreContext(timeout=5, state_dir=state_dir,
                           runtime_dir=runtime_dir)  # fmt: skip
        src = KeePassXCStore({"socket": str(path), "unlock": True,
                              "timeout": 5}, ctx)  # fmt: skip
        with pytest.raises(StoreUnavailable) as caught:
            src.find("nas.home", None, None)
        return caught.value

    from sesscred.stores.kpxc import SOCKET_NAME

    # KeePassXC's name, its directory there: removed when it quit.
    closed = error(tmp_path / SOCKET_NAME)
    assert isinstance(closed, StoreNotRunning)
    assert str(closed) == "KeePassXC is not running"
    assert isinstance(error(tmp_path / "kpxc_server"), StoreNotRunning)
    # No such directory, or another name: more likely a wrong setting.
    wrong = (tmp_path / "typo" / SOCKET_NAME, tmp_path / "BrowserSevrer")
    assert not any(isinstance(error(p), StoreNotRunning) for p in wrong)


def test_a_socket_nobody_listens_on_is_not_running(tmp_path):
    import socket

    from sesscred.errors import StoreNotRunning

    path = tmp_path / "kpxc_server"
    left = socket.socket(socket.AF_UNIX)
    left.bind(str(path))  # bound, never listening: connect is refused
    try:
        ctx = StoreContext(timeout=5, state_dir=state_dir,
                           runtime_dir=runtime_dir)  # fmt: skip
        src = KeePassXCStore({"socket": str(path)}, ctx)
        with pytest.raises(StoreNotRunning) as caught:
            src.find("nas.home", None, None)
    finally:
        left.close()
    assert str(caught.value) == "KeePassXC is not running"


def test_locked_without_unlock(server):
    server.locked = True
    from sesscred.errors import StoreLocked

    with pytest.raises(StoreLocked, match="locked") as caught:
        find(server, "nas.home", unlock=False)
    assert caught.value.waited is False  # no unlock dialog asked for


def test_stays_locked(server):
    server.locked = True
    server.unlock_delay = 30
    with pytest.raises(StoreUnavailable, match="stayed locked"):
        find(server, "nas.home", timeout=1)


def test_unlock_wait_is_shorter_than_the_timeout(server):
    import time

    server.locked = True
    server.unlock_delay = 30
    start = time.monotonic()
    with pytest.raises(StoreUnavailable, match="locked for 1 second$"):
        find(server, "nas.home", unlock_wait=1)
    assert time.monotonic() - start < 4  # not the 5-second timeout


def test_a_timeout_set_is_the_unlock_wait_without_one(server):
    # As before unlock_wait: a timeout set for the store bounded it.
    server.locked = True
    server.unlock_delay = 30
    with pytest.raises(StoreUnavailable, match="locked for 2 seconds$"):
        find(server, "nas.home", timeout=2, unlock_wait=None)


def test_fragmented_replies_and_signals(server):
    server.entries["https://nas.home"] = [NAS]
    server.chunk = 7
    server.signal_first = True
    assert find(server, "nas.home").password == "nas-pw"


def test_wrong_reply_nonce_is_rejected(server):
    server.bad_nonce = True
    with pytest.raises(StoreUnavailable, match="nonce"):
        find(server, "nas.home")


def test_https_then_http(server):
    server.entries["http://old.box"] = [NAS]
    assert find(server, "old.box").password == "nas-pw"


def test_lookup_url_title_login(server):
    server.entries["https://intranet"] = [OTHER, NAS]
    lookup = {"url": "intranet", "title": "NAS"}
    assert find(server, "x[sudo]", None, lookup).user == "admin"
    # The caller's user selects the entry...
    assert find(server, "x", "guest", {"url": "intranet"}).password == "g"
    # ...unless "login" maps it to another KeePassXC login.
    found = find(server, "x", "root", {"url": "intranet", "login": "admin"})
    assert (found.user, found.password) == ("root", "nas-pw")
    assert find(server, "x", "nobody", {"url": "intranet"}) is None


def test_entry_without_login_serves_any_user(server):
    key = {"login": "", "name": "SSH key", "password": "phrase", "uuid": "3"}
    server.entries["https://keys"] = [key]
    found = find(server, "/k[ssh]", "me", {"url": "keys", "title": "SSH key"})
    assert (found.user, found.password) == ("me", "phrase")
    assert find(server, "/k", "me", {"url": "keys", "login": "x"}) is None


def test_non_host_domain_without_lookup_is_not_searched(server):
    assert find(server, "myhost[sudo]") is None
    assert server.log == []


def test_no_socket(tmp_path):
    ctx = StoreContext(timeout=5, state_dir=state_dir, runtime_dir=runtime_dir)
    src = KeePassXCStore({"socket": str(tmp_path / "none")}, ctx)
    with pytest.raises(StoreUnavailable, match="cannot connect"):
        src.find("nas.home", None, None)


@pytest.mark.parametrize(
    "value,ok",
    [
        ("https://x", True),
        ({"url": "x", "title": "t", "login": "l"}, True),
        ({"title": "t"}, False),
        ({"url": "x", "titel": "t"}, False),
        ({"url": ""}, False),
        (3, False),
    ],
)
def test_check_lookup(value, ok):
    if ok:
        KeePassXCStore.check_lookup(value)
    else:
        with pytest.raises(ValueError):
            KeePassXCStore.check_lookup(value)


def test_exact_login_wins_over_a_login_less_entry():
    token = {"login": "", "name": "API token", "password": "tok"}
    alice = {"login": "alice", "name": "Alice", "password": "pw"}
    assert KeePassXCStore.select([token, alice], None, "alice") is alice
    assert KeePassXCStore.select([token, alice], None, "bob") is token
    assert KeePassXCStore.select([token], {"login": "bob"}, None) is None


def test_only_own_sockets_are_used(server, tmp_path, monkeypatch):
    from sesscred.stores import kpxc

    planted = tmp_path / "planted"
    planted.write_text("")
    monkeypatch.setattr(
        kpxc, "socket_candidates", lambda: [str(planted), server.path]
    )
    assert kpxc.find_socket() == server.path
    monkeypatch.setattr(kpxc, "peer_uid", lambda sock: os.getuid() + 1)
    with pytest.raises(StoreUnavailable, match="another user"):
        find(server, "nas.home")


def test_state_file_not_private_is_reported(server):
    find(server, "nas.home")  # associates and saves the state
    path = state_dir() / "keepassxc.json"
    path.chmod(0o644)
    with pytest.raises(StoreUnavailable, match="keepassxc.json"):
        find(server, "nas.home")


# Writing (set-login) --------------------------------------------------------

from sesscred.stores import Conflict  # noqa: E402
from sesscred.stores.keepassxc import DEFAULT_GROUP  # noqa: E402


def with_store(server, call, **settings):
    src = store(server, **settings)
    try:
        return call(src)
    finally:
        src.close()


def test_found_entries_carry_their_uuid(server):
    server.entries["https://nas.home"] = [NAS]
    assert find(server, "nas.home").ref == "1"


def test_save_fields(server):
    fields = with_store(
        server, lambda s: s.save_fields("nas.example.com", "alice", None)
    )
    by_key = {f.key: f for f in fields}
    assert by_key["url"].default == "https://nas.example.com"
    assert by_key["url"].required
    assert by_key["user"].kind == "info" and by_key["user"].default == "alice"
    group = by_key["group"]
    assert group.default == DEFAULT_GROUP
    assert group.choices == ("Root", "Internet", "Internet/Shops",
                             DEFAULT_GROUP)  # fmt: skip
    assert by_key["title"].default == "nas.example.com"
    fields = with_store(server, lambda s: s.save_fields("myhost[sudo]", "a",
                                                        None),
                        group="Internet")  # fmt: skip
    by_key = {f.key: f for f in fields}
    assert (
        by_key["url"].default == "" and by_key["group"].default == "Internet"
    )
    lookup = {"url": "https://intranet.example.com:8443/login"}
    fields = with_store(server, lambda s: s.save_fields("x", "a", lookup))
    assert {f.key: f for f in fields}["title"].default == (
        "intranet.example.com:8443"
    )


def save(server, values, domain="nas.example.com", user="alice", pw="pw"):
    return with_store(server, lambda s: s.save(domain, user, pw, None, values))


def test_save_adds_an_entry_in_the_chosen_group(server):
    saved = save(server, {"url": "nas.example.com", "group": "Internet"})
    (entry,) = server.entries["https://nas.example.com"]
    assert (entry["login"], entry["password"], entry["group"]) == (
        "alice", "pw", "g1",
    )  # fmt: skip
    assert saved.ref == entry["uuid"] and saved.entry == "nas.example.com"
    (request,) = server.set_logins
    assert request["groupUuid"] == "g1" and request["group"] == "Internet"
    assert "uuid" not in request


def test_save_in_the_default_group_sends_no_group(server):
    save(server, {"url": "https://nas.example.com", "group": DEFAULT_GROUP})
    assert "groupUuid" not in server.set_logins[0]


def test_save_creates_a_new_group_when_allowed(server):
    save(server, {"url": "https://a.example.com", "group": "Work/VPN"})
    assert server.set_logins[0]["groupUuid"].startswith("g")
    assert "create-new-group" in server.log
    server.allow_group = False
    with pytest.raises(StoreUnavailable, match="KeePassXC"):
        save(server, {"url": "https://b.example.com", "group": "Other"})


def test_save_never_overwrites_and_checks_the_result(server):
    server.entries["https://nas.example.com"] = [
        {"login": "alice", "password": "old", "name": "NAS", "uuid": "7"}
    ]
    with pytest.raises(Conflict, match="another password for alice"):
        save(server, {"url": "https://nas.example.com"})
    same = save(server, {"url": "https://nas.example.com"}, pw="old")
    assert same.ref == "7" and server.set_logins == []
    server.store = False
    with pytest.raises(StoreUnavailable, match="did not store"):
        save(server, {"url": "https://other.example.com"})
    with pytest.raises(StoreUnavailable, match="not a URL"):
        save(server, {"url": "https://"})


def test_update(server):
    server.entries["https://nas.example.com"] = [
        {"login": "alice", "password": "old", "name": "NAS", "uuid": "7"},
        {"login": "", "password": "pass", "name": "Key", "uuid": "8"},
    ]

    def update(ref, user="alice", domain="nas.example.com"):
        return with_store(
            server, lambda s: s.update(ref, domain, user, "new", None)
        )

    saved = update("7")
    assert (saved.ref, saved.entry) == ("7", "NAS")
    assert server.entries["https://nas.example.com"][0]["password"] == "new"
    assert server.set_logins[-1]["uuid"] == "7"
    with pytest.raises(Conflict, match="no longer matches"):
        update("7", user="bob")
    with pytest.raises(Conflict, match="no longer matches"):
        update("99")
    with pytest.raises(Conflict, match="without a user"):
        update("8", user="")
    with pytest.raises(Conflict, match="no URL"):
        update("7", domain="myhost[sudo]")
    server.allow_update = False
    with pytest.raises(StoreUnavailable, match="refused in KeePassXC"):
        update("7")


def test_engine_saves_then_updates_in_keepassxc(server):
    from sesscred.cache.memory import MemoryCache
    from sesscred.config import parse
    from sesscred.engine import Engine
    from sesscred.prompt import Answer, Prompter
    from helpers import requester

    class User(Prompter):
        name = "user"
        typed = ["first", "second"]

        @classmethod
        def usable(cls):
            return True

        def ask_credentials(self, req):
            return Answer("alice", User.typed.pop(0))

        def confirm(self, req):
            return req.accept == "Update"

        def ask_text(self, req, secret=True):
            return None

        def show_form(self, req, fields):
            return ["now" if f.key == "when" else "" for f in fields]

    text = (f'[defaults]\nstores = ["keepassxc"]\nsave = ["keepassxc"]\n'
            f'[store.keepassxc]\nsocket = "{server.path}"\n')  # fmt: skip
    cache = MemoryCache()

    def engine():
        return Engine(allowing(text), cache=cache, prompter=User(),
                      requester=requester())  # fmt: skip

    assert engine().get("nas.example.com").credential == ("alice", "first")
    (entry,) = server.entries["https://nas.example.com"]
    assert entry["password"] == "first"
    hit = cache.get("nas.example.com")
    assert (hit.source, hit.ref) == ("keepassxc", entry["uuid"])
    r = engine().get("nas.example.com", retry=True)
    assert r.credential == ("alice", "second")
    assert entry["password"] == "second"
    assert server.set_logins[-1]["uuid"] == entry["uuid"]


# Review of 0.12.2 ----------------------------------------------------------

CORP = {"login": "alice@corp", "name": "NAS", "password": "old", "uuid": "1"}
MAPPED = {"url": "nas", "login": "alice@corp"}


def test_update_uses_the_login_of_the_lookup(server):
    server.entries["https://nas"] = [dict(CORP)]

    def update(s):
        found = s.find("nas", "alice", MAPPED)
        s.update(found.ref, "nas", "alice", "new", MAPPED)
        return s.find("nas", "alice", MAPPED)

    found = with_store(server, update)
    assert (found.user, found.password) == ("alice", "new")
    assert server.entries["https://nas"][0]["login"] == "alice@corp"


def test_save_uses_the_login_of_the_lookup(server):
    def save(s):
        fields = {f.key: f.default for f in s.save_fields(
            "nas", "alice", MAPPED)}  # fmt: skip
        assert fields["user"] == "alice@corp"  # as the form shows it
        s.save("nas", "alice", "pw", MAPPED, fields)
        return s.find("nas", "alice", MAPPED)

    assert with_store(server, save).password == "pw"


def test_update_an_entry_found_at_http(server):
    server.entries["http://nas"] = [{**CORP, "login": "alice"}]

    def update(s):
        found = s.find("nas", "alice", None)
        s.update(found.ref, "nas", "alice", "new", None)

    with_store(server, update)
    assert server.entries == {
        "http://nas": [{**CORP, "login": "alice", "password": "new"}]
    }


def test_an_entry_of_another_user_is_still_not_updated(server):
    from sesscred.stores import Conflict

    server.entries["https://nas"] = [dict(CORP)]
    with pytest.raises(Conflict, match="no longer matches"):
        with_store(
            server, lambda s: s.update("1", "nas", "alice", "new", None)
        )
    assert server.set_logins == []


def slow_once(server, action, seconds):
    """Answer the next ``action`` only after ``seconds``."""
    import time

    process, slow = server._process, [True]

    def late(conn, state, msg):
        if msg.get("action") == action and slow and slow.pop():
            time.sleep(seconds)
        try:
            process(conn, state, msg)
        except OSError:
            pass  # it did not wait

    server._process = late


def test_a_late_answer_does_not_spoil_the_next_request(server):
    import time

    server.entries["https://nas"] = [{**CORP, "login": "alice"}]

    def twice(s):
        s._ready()
        s._client.timeout = 0.3
        slow_once(server, "get-logins", 0.6)
        with pytest.raises(StoreUnavailable, match="in time"):
            s.find("nas", "alice", None)
        time.sleep(0.5)  # the late answer is there
        return s.find("nas", "alice", None).password

    assert with_store(server, twice) == "old"


@pytest.mark.parametrize("trouble", ["restarted", "locked"])
def test_what_changed_while_the_user_typed(server, trouble):
    """KeePassXC restarted, or its database locked: connect again (it
    asks to unlock), and save once."""
    server.entries["https://nas"] = [{**CORP, "login": "alice"}]

    def spoil(s):
        if trouble == "locked":
            server.locked = True
        else:
            s._client.sock.shutdown(2)

    def run(s):
        found = s.find("nas", "alice", None)
        spoil(s)
        assert s.save_fields("nas", "bob", None)
        spoil(s)
        s.save("nas", "bob", "pw", None, {})
        spoil(s)
        s.update(found.ref, "nas", "alice", "new", None)

    with_store(server, run)
    logins = [(e["login"], e["password"])
              for e in server.entries["https://nas"]]  # fmt: skip
    assert logins == [("alice", "new"), ("bob", "pw")]
    assert len(server.set_logins) == 2


def test_an_entry_is_never_sent_twice(server):
    """The connection fails as the entry is sent: it may be there."""
    process = server._process

    def cut(conn, state, msg):
        if msg.get("action") == "set-login":
            server.set_logins.append(msg)
            conn.shutdown(2)
        else:
            process(conn, state, msg)

    server._process = cut
    with pytest.raises(StoreUnavailable):
        with_store(server, lambda s: s.save("nas", "bob", "pw", None, {}))
    assert len(server.set_logins) == 1
