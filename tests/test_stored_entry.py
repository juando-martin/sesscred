# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
""" "Use a stored entry": point the password dialog to an entry already
in a store (DESIGN §7.1b)."""

import tomllib

import pytest

from fakekpxc import FakeKeePassXC
from helpers import requester, with_rules

from sesscred.cache.memory import MemoryCache
from sesscred.config import parse
from sesscred.engine import Engine
from sesscred.prompt import Answer, Prompter
from sesscred.runtime import runtime_dir, state_dir
from sesscred.stores import StoreContext
from sesscred.stores.keepassxc import KeePassXCStore

NAS = {"login": "admin", "name": "NAS", "password": "nas-pw", "uuid": "1"}
GUEST = {"login": "guest", "name": "Guest", "password": "g", "uuid": "2"}
OLD = {"login": "admin", "name": "NAS old", "password": "old", "uuid": "3"}


@pytest.fixture
def server(tmp_path):
    s = FakeKeePassXC(tmp_path / "kpxc.sock")
    yield s
    s.close()


def store(server):
    ctx = StoreContext(timeout=5, state_dir=state_dir, runtime_dir=runtime_dir)
    return KeePassXCStore({"socket": server.path, "unlock": True,
                           "timeout": 5}, ctx)  # fmt: skip


def matches(server, url, user=None):
    src = store(server)
    try:
        return src.matches("nas.example.com", user,
                           KeePassXCStore.check_lookup(url))  # fmt: skip
    finally:
        src.close()


def test_keepassxc_lists_the_entries_with_the_lookup_that_finds_each(
    server,
):
    server.entries["https://box.example.com"] = [NAS, GUEST, OLD]
    got = matches(server, "box.example.com", user="admin")
    assert [(m.entry, m.user) for m in got] == [
        ("NAS", "admin"), ("Guest", "guest"), ("NAS old", "admin"),
    ]  # fmt: skip
    # Each lookup finds just that entry for this request.
    assert [m.lookup for m in got] == [
        "box.example.com",
        {"url": "box.example.com", "login": "guest"},
        {"url": "box.example.com", "title": "NAS old"},
    ]
    src = store(server)
    try:
        for m in got:
            lookup = KeePassXCStore.check_lookup(m.lookup)
            found = src.find("nas.example.com", "admin", lookup)
            assert found.entry == m.entry
    finally:
        src.close()
    assert matches(server, "https://nothing.example.com") == []


def _config(tmp_path, text):
    path = tmp_path / "config.toml"
    path.write_text(text)
    return path, with_rules(parse(text, path), "")


KPXC = '[store.keepassxc]\nsocket = "{socket}"\n'


def test_the_block_keeps_the_settings_of_the_one_it_comes_before(tmp_path):
    from sesscred import pointing

    text = ('[store.pass]\ntype = "command"\n'
            'get = ["pass", "show", "{lookup}"]\n'
            '[defaults]\nstores = ["pass"]\n\n'
            '[[credential]]\ndomain = "*.example.com"\ncache = "1h"\n'
            'pass = "web/all"\n')  # fmt: skip
    path, cfg = _config(tmp_path, text)
    res = cfg.resolve("nas.example.com", "alice")
    plan = pointing.plan(cfg, res, "alice", "keepassxc", "box.example.com")
    assert plan.block.startswith("[[credential]]\n")
    plan.save()
    data = tomllib.loads(path.read_text())
    first, second = data["credential"]
    assert first == {
        "domain": "nas.example.com", "user": "alice", "cache": "1h",
        "pass": "web/all", "keepassxc": "box.example.com",
        "stores": ["pass", "keepassxc"],
    }  # fmt: skip
    assert second["domain"] == "*.example.com"
    again = parse(path.read_text(), path).resolve("nas.example.com", "alice")
    assert again.lookups["keepassxc"] == {"url": "box.example.com"}


def test_an_exact_block_gets_the_lookup(tmp_path):
    from sesscred import pointing

    text = (
        '[defaults]\nstores = ["keepassxc"]\n\n'
        '[[credential]]\ndomain = "nas.example.com"\nuser = "alice"\n'
    )
    path, cfg = _config(tmp_path, text)
    res = cfg.resolve("nas.example.com", "alice")
    pointing.plan(cfg, res, "alice", "keepassxc", "box.example.com").save()
    (only,) = tomllib.loads(path.read_text())["credential"]
    assert only == {"domain": "nas.example.com", "user": "alice",
                    "keepassxc": "box.example.com"}  # fmt: skip


def test_no_file_no_remembering():
    from sesscred import pointing

    cfg = with_rules(parse("[defaults]\n"), "")
    res = cfg.resolve("nas.example.com", None)
    assert pointing.plan(cfg, res, None, "keepassxc", "x") is None


class Pointing(Prompter):
    """Clicks "Use a stored entry…", types the lookups given, picks the
    first entry, Remember as given."""

    name = "pointing"
    has_stored = True

    def __init__(self, typed, remember=True):
        self.typed = list(typed)
        self.remember = remember
        self.problems = []
        self.blocks = []
        self.credentials = 0

    @classmethod
    def usable(cls):
        return True

    def ask_credentials(self, req):
        self.credentials += 1
        if not req.offer_stored or not self.typed:
            return None
        return Answer(req.user or "", "", stored=True)

    def ask_lookup(self, req, stores, store, text, problem=None):
        self.problems.append(problem)
        if not self.typed:
            return None
        return stores[0][0], self.typed.pop(0)

    def ask_pick(self, req, entries, blocks, affects=None):
        self.blocks.append(blocks)
        self.affects = affects
        return 0, self.remember and blocks is not None

    def confirm(self, req):
        return False

    def ask_text(self, req, secret=True):
        return None


def _engine(cfg, prompter, cache):
    return Engine(cfg, cache=cache, prompter=prompter,
                  requester=requester())  # fmt: skip


def test_pointed_to_remembered_and_found_next_time(server, tmp_path):
    server.entries["https://box.example.com"] = [NAS]
    path, cfg = _config(tmp_path, KPXC.format(socket=server.path))
    ui = Pointing(["nothing.example.com", "box.example.com"])
    got = _engine(cfg, ui, MemoryCache()).get("nas.example.com", "admin")
    assert got.credential == ("admin", "nas-pw")
    assert got.source == "keepassxc"
    # The first URL found nothing: said, with the hint.
    assert ui.problems[0] is None
    assert "add this one to it in KeePassXC" in ui.problems[1]
    (block,) = tomllib.loads(path.read_text())["credential"]
    assert block["keepassxc"] == "box.example.com"
    assert ui.blocks[0][0] in path.read_text()
    # Next time, from the file: no dialog.
    cfg = with_rules(parse(path.read_text(), path), "")
    quiet = Pointing([])
    got = _engine(cfg, quiet, MemoryCache()).get("nas.example.com", "admin")
    assert got.credential == ("admin", "nas-pw")
    assert quiet.credentials == 0


def test_not_remembered_when_unticked(server, tmp_path):
    server.entries["https://box.example.com"] = [NAS]
    path, cfg = _config(tmp_path, KPXC.format(socket=server.path))
    ui = Pointing(["box.example.com"], remember=False)
    got = _engine(cfg, ui, MemoryCache()).get("nas.example.com", "admin")
    assert got.credential == ("admin", "nas-pw")
    assert "credential" not in tomllib.loads(path.read_text())


def test_back_returns_to_the_password_dialog(server, tmp_path):
    _, cfg = _config(tmp_path, KPXC.format(socket=server.path))
    ui = Pointing(["nothing.example.com"])
    got = _engine(cfg, ui, MemoryCache()).get("nas.example.com", "admin")
    assert got.status.value == "cancelled"
    assert ui.credentials == 2  # shown again after Back


def test_a_deny_rule_still_refuses(server, tmp_path):
    server.entries["https://box.example.com"] = [NAS]
    path = tmp_path / "config.toml"
    text = KPXC.format(socket=server.path)
    path.write_text(text)
    cfg = with_rules(parse(text, path), """
[[rule]]
action = "deny"
domain = "nas.example.com"
user = "admin"
""")  # fmt: skip
    ui = Pointing(["box.example.com"])
    got = _engine(cfg, ui, MemoryCache()).get("nas.example.com", "admin")
    assert got.status.value == "denied"


def test_a_pointing_answer_not_offered_is_refused():
    from sesscred.ui import Subject, Type, ask
    from sesscred.ui.base import UI

    class Says(UI):
        name = "says"

        def ask(self, question):
            return Answer("alice", "", stored=True)

    q = Type(title="t", timeout=5,
             subject=Subject("x", "alice", "nas.example.com", ()),
             user="alice")  # fmt: skip
    assert ask(Says(), q) is None


def test_stores_are_taken_from_the_file_as_it_is_now(tmp_path):
    """An edit of stores while the dialog was open is kept."""
    from sesscred import pointing

    text = KPXC.format(socket="/nonexistent") + (
        '[store.pass]\ntype = "command"\nget = ["pass", "{lookup}"]\n'
        '[store.vault]\ntype = "command"\nget = ["vault", "{lookup}"]\n'
        '\n[[credential]]\ndomain = "nas.example.com"\nstores = ["pass"]\n'
    )  # fmt: skip
    path, cfg = _config(tmp_path, text)
    res = cfg.resolve("nas.example.com", "alice")
    path.write_text(text.replace('["pass"]', '["pass", "vault"]'))
    plan = pointing.plan(cfg, res, "alice", "keepassxc", "box.example.com")
    plan.save()
    first = tomllib.loads(path.read_text())["credential"][0]
    assert first["stores"] == ["pass", "vault", "keepassxc"]


def test_no_remembering_a_domain_with_a_star(tmp_path):
    """It would be a pattern, the lookup given to every domain."""
    from sesscred import pointing

    path, cfg = _config(tmp_path, "[defaults]\n")
    res = cfg.resolve("*", None)
    assert pointing.plan(cfg, res, None, "keepassxc", "x") is None


def test_what_else_a_block_changes_is_said(tmp_path):
    """A block for alice also applies to requests that name no user:
    said, so Remember is not ticked at first."""
    from sesscred import pointing

    text = KPXC.format(socket="/nonexistent") + (
        '\n[[credential]]\ndomain = "nas.example.com"\n'
        'keepassxc = "generic.example.com"\n'
    )  # fmt: skip
    path, cfg = _config(tmp_path, text)
    res = cfg.resolve("nas.example.com", "alice")
    plan = pointing.plan(cfg, res, "alice", "keepassxc", "box.example.com")
    assert plan.affects == (
        "requests for nas.example.com that name no user",
    )  # fmt: skip
    # For a domain no block has, a request naming no user would take
    # alice's block, and her password: said too.
    path, cfg = _config(tmp_path, "[defaults]\n")
    res = cfg.resolve("other.example.com", "alice")
    plan = pointing.plan(cfg, res, "alice", "keepassxc", "box.example.com")
    assert plan.affects == (
        "requests for other.example.com that name no user",
    )  # fmt: skip
    # Asked with no user, for an entry of admin: that is the request
    # remembered, not another.
    res = cfg.resolve("other.example.com", None)
    plan = pointing.plan(cfg, res, "admin", "keepassxc", "box.example.com")
    assert plan.affects == ()
    # No user asked, an entry without one: every user's requests.
    res = cfg.resolve("other.example.com", None)
    plan = pointing.plan(cfg, res, None, "keepassxc", "box.example.com")
    assert "requests for other.example.com as other users" in plan.affects


def test_a_file_changed_meanwhile_is_not_remembered(tmp_path):
    from sesscred import pointing

    text = ('[defaults]\n\n[[credential]]\ndomain = "a.example.com"\n\n'
            '[[credential]]\ndomain = "nas.example.com"\n')  # fmt: skip
    path, cfg = _config(tmp_path, text)
    res = cfg.resolve("nas.example.com", "alice")
    path.write_text('[defaults]\n\n[[credential]]\n'
                    'domain = "nas.example.com"\n')  # fmt: skip
    assert pointing.plan(cfg, res, "alice", "keepassxc", "x") is None


class Broken:
    """A plug-in store that fails, or answers nonsense."""

    def __init__(self, error=None, found=None):
        self.error, self.found = error, found

    @staticmethod
    def check_lookup(value):
        return value

    def find(self, domain, user, lookup):  # no matches(): an old plug-in
        if self.error:
            raise self.error
        return self.found


def _point_at(src, prompter, user="admin"):
    from sesscred.cache.memory import MemoryCache

    cfg = with_rules(parse("[defaults]\n"), "")
    engine = _engine(cfg, prompter, MemoryCache())
    engine._open_store = lambda name: src
    engine._pointable = lambda res: (("vault", "A name"),)
    return engine.get("nas.example.com", user)


def test_a_store_that_fails_goes_back_to_the_dialog():
    ui = Pointing(["web/nas", "web/nas"])
    got = _point_at(Broken(error=KeyError("secret!")), ui)
    assert got.status.value == "cancelled"
    assert "it failed (KeyError)" in ui.problems[1]
    assert "secret" not in ui.problems[1]


def test_an_old_plug_in_is_found_and_its_answer_checked():
    from sesscred.stores import Found

    ui = Pointing(["web/nas"], remember=False)
    got = _point_at(Broken(found=Found("admin", "pw", "nas", "r1")), ui)
    assert got.credential == ("admin", "pw") and got.source == "vault"
    # An entry whose user cannot be one, for a request naming none.
    ui = Pointing(["web/nas", "web/nas"], remember=False)
    got = _point_at(Broken(found=Found("ad\nmin", "pw")), ui, user=None)
    assert got.status.value == "cancelled"
    ui = Pointing(["web/nas", "web/nas"], remember=False)
    got = _point_at(Broken(found=Found("admin", None)), ui)
    assert got.status.value == "cancelled"
