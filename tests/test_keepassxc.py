# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
import json
import os

import pytest

from fakekpxc import FakeKeePassXC
from sesscred.errors import SourceUnavailable
from sesscred.runtime import runtime_dir, state_dir
from sesscred.sources import SourceContext
from sesscred.sources.keepassxc import KeePassXCSource
from sesscred.sources.kpxc import increment

NAS = {"login": "admin", "name": "NAS", "password": "nas-pw", "uuid": "1"}
OTHER = {"login": "guest", "name": "Guest", "password": "g", "uuid": "2"}


@pytest.fixture
def server(tmp_path):
    s = FakeKeePassXC(tmp_path / "kpxc.sock")
    yield s
    s.close()


def source(server, **settings):
    base = {"socket": server.path, "unlock": True, "timeout": 5}
    base.update(settings)
    ctx = SourceContext(
        timeout=5, state_dir=state_dir, runtime_dir=runtime_dir
    )
    return KeePassXCSource(base, ctx)


def find(server, domain, user=None, lookup=None, **settings):
    src = source(server, **settings)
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
    with pytest.raises(SourceUnavailable, match="not approved"):
        find(server, "nas.home")


def test_locked_database_is_unlocked(server):
    server.entries["https://nas.home"] = [NAS]
    server.locked = True
    assert find(server, "nas.home").password == "nas-pw"


def test_locked_without_unlock(server):
    server.locked = True
    with pytest.raises(SourceUnavailable, match="locked"):
        find(server, "nas.home", unlock=False)


def test_stays_locked(server):
    server.locked = True
    server.unlock_delay = 30
    with pytest.raises(SourceUnavailable, match="stayed locked"):
        find(server, "nas.home", timeout=1)


def test_fragmented_replies_and_signals(server):
    server.entries["https://nas.home"] = [NAS]
    server.chunk = 7
    server.signal_first = True
    assert find(server, "nas.home").password == "nas-pw"


def test_wrong_reply_nonce_is_rejected(server):
    server.bad_nonce = True
    with pytest.raises(SourceUnavailable, match="nonce"):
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
    ctx = SourceContext(
        timeout=5, state_dir=state_dir, runtime_dir=runtime_dir
    )
    src = KeePassXCSource({"socket": str(tmp_path / "none")}, ctx)
    with pytest.raises(SourceUnavailable, match="cannot connect"):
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
        KeePassXCSource.check_lookup(value)
    else:
        with pytest.raises(ValueError):
            KeePassXCSource.check_lookup(value)


def test_exact_login_wins_over_a_login_less_entry():
    token = {"login": "", "name": "API token", "password": "tok"}
    alice = {"login": "alice", "name": "Alice", "password": "pw"}
    assert KeePassXCSource.select([token, alice], None, "alice") is alice
    assert KeePassXCSource.select([token, alice], None, "bob") is token
    assert KeePassXCSource.select([token], {"login": "bob"}, None) is None


def test_only_own_sockets_are_used(server, tmp_path, monkeypatch):
    from sesscred.sources import kpxc

    planted = tmp_path / "planted"
    planted.write_text("")
    monkeypatch.setattr(
        kpxc, "socket_candidates", lambda: [str(planted), server.path]
    )
    assert kpxc.find_socket() == server.path
    monkeypatch.setattr(kpxc, "peer_uid", lambda sock: os.getuid() + 1)
    with pytest.raises(SourceUnavailable, match="another user"):
        find(server, "nas.home")


def test_state_file_not_private_is_reported(server):
    find(server, "nas.home")  # associates and saves the state
    path = state_dir() / "keepassxc.json"
    path.chmod(0o644)
    with pytest.raises(SourceUnavailable, match="keepassxc.json"):
        find(server, "nas.home")
