# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
import pytest
from helpers import no_confirm

from sesscred.cache.memory import MemoryCache
from sesscred.config import parse
from sesscred.engine import Engine, Status
from sesscred.errors import StoreUnavailable
from sesscred.prompt import Answer, Prompter
from sesscred.requester import Requester
from sesscred.stores import Found, Store


class FakePrompter(Prompter):
    name = "fake"

    def __init__(self, answers=(), confirms=()):
        self.answers = list(answers)
        self.confirms = list(confirms)
        self.asked = []

    @classmethod
    def usable(cls):
        return True

    def ask_credentials(self, req):
        self.asked.append(("credentials", req))
        return self.answers.pop(0) if self.answers else None

    def confirm(self, req):
        self.asked.append(("confirm", req))
        return self.confirms.pop(0) if self.confirms else False

    def ask_text(self, req, secret=True):
        return None


class Table(Store):
    data = {}
    calls = []
    fail = None

    def find(self, domain, user, lookup):
        Table.calls.append((domain, user, lookup))
        if Table.fail:
            raise Table.fail
        key = (domain, user)
        if key in Table.data:
            return Table.data[key]
        if user is None:
            for (d, u), found in Table.data.items():
                if d == domain:
                    return found
        return None


@pytest.fixture(autouse=True)
def reset_table():
    from sesscred.stores import register, unregister

    register("table", Table)
    Table.data = {}
    Table.calls = []
    Table.fail = None
    yield
    unregister("table")


def make(text="", answers=(), confirms=(), names=(), cache=None, **kw):
    cfg = parse(no_confirm(text))
    prompter = FakePrompter(answers, confirms)
    defs = tuple(d for d in cfg.definitions if d.name in names)
    engine = Engine(
        cfg,
        cache=cache or MemoryCache(),
        prompter=prompter,
        requester=Requester((), defs),
        stores={"table": Table},
        **kw,
    )
    return engine, prompter


TABLE = '[defaults]\nstores = ["table"]\n'
REQS = '\n[requester.a]\nchain = ["a"]\n[requester.b]\nchain = ["b"]\n'


def test_typed_credential_is_cached():
    e, p = make(answers=[Answer("alice", "pw")])
    r = e.get("host")
    assert r.ok and r.credential == ("alice", "pw") and r.source == "prompt"
    assert "a user and password for host" in p.asked[0][1].message
    r = e.get("host")
    assert r.source == "cache" and len(p.asked) == 1
    assert e.get("host", "alice").credential.password == "pw"


def test_password_only_when_user_known():
    e, p = make(answers=[Answer("root", "pw")])
    assert e.get("host", "root").credential == ("root", "pw")
    assert p.asked[0][1].user == "root"


def test_cancel():
    e, p = make()
    r = e.get("host")
    assert r.status is Status.CANCELLED and r.credential is None


def test_store_wins_and_is_cached():
    Table.data[("host", None)] = Found("alice", "s3", "Entry")
    e, p = make(TABLE)
    r = e.get("host")
    assert r.credential == ("alice", "s3") and r.source == "table"
    assert not p.asked
    entry = e.cache.get("host", "alice")
    assert entry.source == "table" and entry.entry == "Entry"


def test_cache_false_and_ttl():
    Table.data[("host", None)] = Found("alice", "s3")
    e, _ = make(TABLE + "cache = false\n")
    assert e.get("host").ok and e.cache.entries() == []
    e, _ = make(TABLE + 'cache = "1h"\n')
    e.get("host")
    entry, ttl = e.cache.puts[0]
    assert ttl == 3600 and entry.expires - entry.stored == 3600


def test_block_user_and_lookup_passed_to_store():
    text = TABLE + '[[credential]]\ndomain = "h"\nuser = "u"\n'
    Table.data[("h", "u")] = Found("u", "p")
    e, _ = make(text)
    assert e.get("h").credential == ("u", "p")
    assert Table.calls == [("h", "u", None)]


def test_confirm_from_store_and_cache():
    Table.data[("host", None)] = Found("alice", "s3")
    e, p = make(TABLE + "confirm = true\n", confirms=[True, False])
    assert e.get("host").ok
    assert p.asked[0][0] == "confirm"
    # Cached credentials still need confirmation; "no" denies.
    r = e.get("host")
    assert r.status is Status.DENIED and r.credential is None
    assert [k for k, _ in p.asked] == ["confirm", "confirm"]


def test_refusal_ends_the_query():
    Table.data[("host", None)] = Found("alice", "s3")
    e, p = make(TABLE + "confirm = true\n", answers=[Answer("alice", "x")])
    r = e.get("host")
    assert r.status is Status.DENIED
    assert [k for k, _ in p.asked] == ["confirm"]  # no password dialog
    assert e.cache.entries() == []


def test_trusted_and_blocked():
    Table.data[("host", None)] = Found("alice", "s3")
    text = TABLE + 'confirm = true\ntrusted = ["a"]\nblocked = ["b"]\n' + REQS
    e, p = make(text, names=("a",))
    assert e.get("host").ok and not p.asked
    Table.calls = []
    e, p = make(text, names=("b",), answers=[Answer("alice", "x")])
    r = e.get("host")
    assert r.status is Status.DENIED and not p.asked and not Table.calls


def test_typed_credential_needs_no_confirmation():
    e, p = make("[defaults]\nconfirm = true\n", answers=[Answer("u", "p")])
    assert e.get("host").ok
    assert [k for k, _ in p.asked] == ["credentials"]


def test_no_input():
    e, p = make(answers=[Answer("u", "p")])
    r = e.get("host", interactive=False)
    assert r.status is Status.NOT_FOUND and not p.asked
    e, p = make("[defaults]\ninput = false\n", answers=[Answer("u", "p")])
    assert e.get("host").status is Status.NOT_FOUND and not p.asked


def test_no_dialog_fails_closed():
    Table.data[("host", None)] = Found("alice", "s3")
    cfg = parse(TABLE + "confirm = true\n")
    e = Engine(
        cfg,
        cache=MemoryCache(),
        prompter=None,
        requester=Requester((), ()),
        stores={"table": Table},
    )
    assert e.get("host").status is Status.DENIED


def test_retry_skips_stores_and_reuses_user():
    Table.data[("host", None)] = Found("alice", "old")
    e, p = make(TABLE, answers=[Answer("alice", "new")])
    assert e.get("host").credential.password == "old"
    r = e.get("host", retry=True)
    assert r.credential == ("alice", "new") and r.source == "prompt"
    assert p.asked[0][1].user == "alice"
    assert len(Table.calls) == 1
    assert e.cache.get("host").password == "new"


def test_unavailable_store_falls_through(caplog):
    Table.fail = StoreUnavailable("locked")
    e, p = make(TABLE, answers=[Answer("u", "p")])
    assert e.get("host").source == "prompt"
    assert "table: locked" in caplog.text


def test_broken_store_does_not_leak_message(caplog):
    Table.fail = RuntimeError("secret-ish detail")
    e, _ = make(TABLE, answers=[Answer("u", "p")])
    caplog.set_level("WARNING")
    assert e.get("host").ok
    assert "RuntimeError" in caplog.text
    assert "secret-ish" not in caplog.text


def test_forget_and_entries():
    e, _ = make(answers=[Answer("a", "1"), Answer("b", "2")])
    e.get("d", "a")
    e.get("d", "b")
    assert [(i.domain, i.user) for i in e.entries()] == [
        ("d", "a"),
        ("d", "b"),
    ]
    assert e.forget("d", "a") == 1
    assert e.forget(everything=True) == 1


def test_credential_repr_hides_password():
    e, _ = make(answers=[Answer("u", "hunter2")])
    assert "hunter2" not in repr(e.get("h").credential)


def test_store_without_a_user_string_is_skipped():
    Table.data = {("h", None): Found(None, "pw")}
    e, p = make(TABLE, answers=[Answer("alice", "typed")])
    r = e.get("h")
    assert r.ok and r.source == "prompt"  # not a TypeError from _put_entry


def test_lock_works_when_cache_storage_cannot_be_created():
    from sesscred.errors import BackendError

    class NoStorage(MemoryCache):
        def lock_id(self):
            raise BackendError("kernel key quota exceeded")

    e, p = make("[defaults]\ncache = false\n", answers=[Answer("a", "pw")],
                cache=NoStorage())  # fmt: skip
    assert e.get("h").ok


def test_lock_wait_covers_stores_and_two_dialogs():
    e, _ = make('[prompt]\ntimeout = 60\n[defaults]\nstores = ["table"]\n'
                '[[credential]]\ndomain = "x"\nstores = ["keepassxc"]\n'
                "[store.keepassxc]\ntimeout = 600\n")  # fmt: skip
    assert e.lock_wait() == 3 * 600 + 3 * 60 + 2 * 60 + 15 + 30


def test_injected_store_gets_its_defaults_and_name():
    from sesscred.schema import Setting, nonempty_string

    class Defaults(Store):
        SETTINGS = {"where": Setting(nonempty_string, "here", "Where.")}
        seen = None

        def find(self, domain, user, lookup):
            Defaults.seen = (self.settings, type(self).name)
            return None

    class Installed(Store):
        def find(self, domain, user, lookup):
            return None

    from sesscred.stores import register, unregister

    register("d", Installed)  # the configuration needs it installed
    try:
        cfg = parse('[defaults]\nstores = ["d"]\ninput = false\n')
        e = Engine(
            cfg,
            cache=MemoryCache(),
            prompter=None,
            requester=Requester((), ()),
            stores={"d": Defaults},
        )
        e.get("h")
    finally:
        unregister("d")
    assert Defaults.seen == ({"where": "here"}, "d")


def test_dialogs_show_the_terminal_of_the_whole_chain(tmp_path):
    from fakeproc import add
    from sesscred.process import process_chain
    from sesscred.requester import Requester as R

    add(tmp_path, 10, 1, ["xterm"], exe="/usr/bin/xterm")
    add(tmp_path, 20, 10, ["/s/job.sh"], exe="/s/job.sh",
        tty_nr=(136 << 8) | 0)  # fmt: skip
    add(tmp_path, 30, 20, ["bash", "-c", "x"], exe="/usr/bin/bash",
        tty_nr=(136 << 8) | 8)  # fmt: skip
    raw = tuple(process_chain(30, proc=str(tmp_path)))
    kept = tuple(p for p in raw if p.kind != "interpreter")
    req = R(kept, (), raw)
    assert req.tty == "/dev/pts/8"
    assert "Terminal: /dev/pts/8" in req.describe()
    assert not any(line.startswith("Terminal") for line in
                   R(kept[:0], (), raw[:0]).describe())  # fmt: skip
