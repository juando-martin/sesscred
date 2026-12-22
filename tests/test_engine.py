# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
import os

import pytest
from helpers import allowing, requester

from sesscred.cache import make_entry
from sesscred.cache.memory import MemoryCache
from sesscred.config import parse
from sesscred.engine import Asker, Engine, Status
from sesscred.errors import StoreUnavailable
from sesscred.prompt import Answer, Prompter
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

    def choose(self, req, extra=None, more=None):
        # "Cancel" (the store question's third button): "extra"
        # answers it. Other questions as before, yes or no.
        from sesscred.prompt import ABORT, EXTRA, NO, YES

        if extra != "Cancel":
            return super().choose(req, extra, more)
        self.asked.append(("choose", req))
        answer = self.confirms.pop(0) if self.confirms else False
        if answer in ("extra", "abort"):
            return {"extra": EXTRA, "abort": ABORT}[answer]
        return YES if answer else NO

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


#: The rules of tests that need a confirmation.
ASK = 'otherwise = "ask"\n'


def make(text="", answers=(), confirms=(), rules="", cache=None,
         who=None, **kw):  # fmt: skip
    cfg = allowing(text, rules)
    prompter = FakePrompter(answers, confirms)
    engine = Engine(
        cfg,
        cache=cache or MemoryCache(),
        prompter=prompter,
        requester=who or requester(),
        stores={"table": Table},
        **kw,
    )
    return engine, prompter


TABLE = '[defaults]\nstores = ["table"]\n'
#: Programs a and b.
PROGRAMS = '[program.a]\npath = "/bin/a"\n[program.b]\npath = "/bin/b"\n'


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
    e, p = make(TABLE, rules=ASK, confirms=[True, False])
    assert e.get("host").ok
    assert p.asked[0][0] == "confirm"
    # Cached credentials still need confirmation; "no" denies.
    r = e.get("host")
    assert r.status is Status.DENIED and r.credential is None
    assert [k for k, _ in p.asked] == ["confirm", "confirm"]


def test_refusal_ends_the_query():
    Table.data[("host", None)] = Found("alice", "s3")
    e, p = make(TABLE, rules=ASK, answers=[Answer("alice", "x")])
    r = e.get("host")
    assert r.status is Status.DENIED
    assert [k for k, _ in p.asked] == ["confirm"]  # no password dialog
    assert e.cache.entries() == []


def test_allow_and_deny_rules():
    Table.data[("host", None)] = Found("alice", "s3")
    rules = (ASK + PROGRAMS + '[[rule]]\nprogram = "b"\naction = "deny"\n'
             '[[rule]]\nprogram = "a"\naction = "allow"\n')  # fmt: skip
    e, p = make(TABLE, rules=rules, who=requester("/bin/a"))
    assert e.get("host").ok and not p.asked
    Table.calls = []
    e, p = make(TABLE, rules=rules, who=requester("/bin/b"),
                answers=[Answer("alice", "x")])  # fmt: skip
    r = e.get("host")
    assert r.status is Status.DENIED and not p.asked and not Table.calls


def test_typed_credential_needs_no_confirmation():
    e, p = make(rules=ASK, answers=[Answer("u", "p")])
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
    cfg = allowing(TABLE, ASK)
    e = Engine(
        cfg,
        cache=MemoryCache(),
        prompter=None,
        requester=requester(),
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


def test_retry_marks_store_password_and_skips_it_later(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    Table.data[("host", None)] = Found("alice", "old", "Entry", ref="ref")
    e, p = make(TABLE, answers=[Answer("alice", "new")])
    assert e.get("host").credential.password == "old"
    assert e.get("host", retry=True).credential.password == "new"
    e.cache.remove("host", "alice")
    p.answers.append(Answer("alice", "newer"))
    result = e.get("host")
    assert result.credential.password == "newer"
    assert Table.calls == [("host", None, None), ("host", None, None)]
    assert any("refused earlier" in line for line in p.asked[-1][1].details)
    Table.data[("host", None)] = Found("alice", "changed")
    e.cache.remove("host", "alice")
    assert e.get("host").credential.password == "changed"


def test_guess_retry_wrong_answer_retries_and_writes_no_password(
    tmp_path, monkeypatch
):
    import sesscred.engine as engine_module

    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(engine_module, "is_alive", lambda pid, start: True)
    Table.data[("host", None)] = Found("alice", "old", "Entry")
    e, p = make(
        TABLE,
        answers=[Answer("alice", "new")],
        confirms=[True],
        asker=Asker(123, 456),
        guess_retries=True,
    )
    assert e.get("host").credential.password == "old"
    result = e.get("host")
    assert result.credential.password == "new"
    assert [kind for kind, _ in p.asked] == ["confirm", "credentials"]
    assert p.asked[0][1].accept == "It was wrong"
    assert "less than a minute after getting it" in p.asked[0][1].message
    data = (tmp_path / "sesscred" / "handed.json").read_text()
    assert "old" not in data and "new" not in data
    assert '"right": false' in data


def test_guess_retry_right_is_not_asked_again(tmp_path, monkeypatch):
    import sesscred.engine as engine_module

    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(engine_module, "is_alive", lambda pid, start: True)
    Table.data[("host", None)] = Found("alice", "old")
    e, p = make(
        TABLE, confirms=[False], asker=Asker(123, 456), guess_retries=True
    )
    assert e.get("host").ok
    assert e.get("host").ok
    assert e.get("host").ok
    assert [kind for kind, _ in p.asked] == ["confirm"]
    assert (
        '"right": true' in (tmp_path / "sesscred" / "handed.json").read_text()
    )


def test_guess_retry_after_typed_password(tmp_path, monkeypatch):
    import sesscred.engine as engine_module

    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(engine_module, "is_alive", lambda pid, start: True)
    e, p = make(
        answers=[Answer("alice", "first"), Answer("alice", "second")],
        confirms=[True],
        asker=Asker(123, 456),
        guess_retries=True,
    )
    assert e.get("host").credential.password == "first"
    assert e.get("host").credential.password == "second"
    assert [kind for kind, _ in p.asked] == [
        "credentials",
        "confirm",
        "credentials",
    ]
    assert (
        '"origin": "prompt"'
        in (tmp_path / "sesscred" / "handed.json").read_text()
    )


def test_guess_retry_window_and_asker_identity(tmp_path, monkeypatch):
    import sesscred.engine as engine_module

    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(engine_module, "is_alive", lambda pid, start: True)
    now = [1000]
    monkeypatch.setattr(engine_module.time, "time", lambda: now[0])
    Table.data[("host", None)] = Found("alice", "old")
    cache = MemoryCache()
    first, _ = make(
        TABLE, cache=cache, asker=Asker(123, 456), guess_retries=True
    )
    assert first.get("host").ok
    other_pid, other_process = make(
        TABLE, cache=cache, asker=Asker(124, 456), guess_retries=True
    )
    assert other_pid.get("host").ok and not other_process.asked
    different, other = make(
        TABLE, cache=cache, asker=Asker(123, 457), guess_retries=True
    )
    assert different.get("host").ok and not other.asked
    same, delayed = make(
        TABLE, cache=cache, asker=Asker(123, 456), guess_retries=True
    )
    now[0] += 61
    assert same.get("host").ok and not delayed.asked


def test_guess_retry_purges_dead_process_records(tmp_path, monkeypatch):
    import json
    import sesscred.engine as engine_module

    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(engine_module, "is_alive", lambda pid, start: True)
    Table.data[("host", None)] = Found("alice", "old")
    e, _ = make(TABLE, asker=Asker(123, 456), guess_retries=True)
    assert e.get("host").ok
    monkeypatch.setattr(engine_module, "is_alive", lambda pid, start: False)
    assert e._guess_retry("host", "alice") is None
    assert (
        json.loads((tmp_path / "sesscred" / "handed.json").read_text()) == []
    )


def test_guess_retry_without_dialog_warns_and_malformed_state_is_ignored(
    tmp_path, monkeypatch, caplog
):
    import sesscred.engine as engine_module

    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(engine_module, "is_alive", lambda pid, start: True)
    Table.data[("host", None)] = Found("alice", "old")
    cache = MemoryCache()
    e, _ = make(TABLE, cache=cache, asker=Asker(123, 456), guess_retries=True)
    assert e.get("host").ok
    no_ui = Engine(
        allowing(TABLE),
        cache=cache,
        ui=None,
        requester=requester(),
        asker=Asker(123, 456),
        guess_retries=True,
    )
    caplog.set_level("WARNING")
    assert no_ui.get("host").ok
    assert "password may be wrong" in caplog.text
    state = tmp_path / "sesscred" / "handed.json"
    state.write_text("{")
    state.chmod(0o600)
    caplog.clear()
    assert no_ui.get("host").ok
    assert "password may be wrong" not in caplog.text


@pytest.fixture
def handouts(tmp_path, monkeypatch):
    """Hand-out records in a runtime directory of the test's own, for
    processes that live."""
    import sesscred.engine as engine_module

    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(engine_module, "is_alive", lambda pid, start: True)
    return tmp_path / "sesscred" / "handed.json"


def test_store_is_read_when_refusals_cannot_be_checked(handouts, caplog):
    from sesscred.errors import BackendError

    class NoKey(MemoryCache):
        def secret(self):
            raise BackendError("kernel key quota exceeded")

    Table.data[("host", None)] = Found("alice", "pw")
    e, _ = make(TABLE, cache=NoKey(), asker=Asker(123, 456),
                guess_retries=True)  # fmt: skip
    assert e.get("host").credential.password == "pw"
    assert "BackendError" in caplog.text


def test_cache_hit_does_not_wait_for_the_session_lock(handouts, monkeypatch):
    Table.data[("host", None)] = Found("alice", "pw")
    cache = MemoryCache()
    first, _ = make(TABLE, cache=cache, asker=Asker(123, 456),
                    guess_retries=True)  # fmt: skip
    assert first.get("host").ok

    def busy(self):
        raise AssertionError("waited behind another dialog")

    monkeypatch.setattr(Engine, "lock", busy)
    other, p = make(TABLE, cache=cache, asker=Asker(124, 456),
                    guess_retries=True)  # fmt: skip
    assert other.get("host").source == "cache" and not p.asked


def test_hand_out_bookkeeping_never_fails_the_query(handouts, monkeypatch):
    from sesscred.runtime import LockTimeout

    def stuck():
        raise LockTimeout("hand-out lock")

    monkeypatch.setattr(Engine, "_handed_lock", staticmethod(stuck))
    Table.data[("host", None)] = Found("alice", "pw")
    e, p = make(TABLE, asker=Asker(123, 456), guess_retries=True)
    assert e.get("host").ok
    assert e.get("host").ok and not p.asked


def test_guess_dialog_holds_the_session_lock(handouts, monkeypatch):
    import contextlib

    held = []

    @contextlib.contextmanager
    def lock(self):
        held.append(True)
        try:
            yield
        finally:
            held.pop()

    monkeypatch.setattr(Engine, "lock", lock)
    Table.data[("host", None)] = Found("alice", "pw")
    e, p = make(TABLE, asker=Asker(123, 456), guess_retries=True)
    seen = []
    original = e.ask
    e.ask = lambda q: (seen.append(bool(held)), original(q))[1]
    assert e.get("host").ok
    assert e.get("host").ok
    assert seen == [True] and p.asked[0][1].accept == "It was wrong"


def test_late_it_was_right_is_kept(handouts, monkeypatch):
    import sesscred.engine as engine_module

    now = [1000]
    monkeypatch.setattr(engine_module.time, "time", lambda: now[0])
    Table.data[("host", None)] = Found("alice", "pw")
    e, p = make(TABLE, asker=Asker(123, 456), guess_retries=True)
    assert e.get("host").ok
    original = e.ask

    def slow(question):
        now[0] += 120  # the record is purged meanwhile
        return original(question)

    e.ask = slow
    assert e.get("host").ok
    now[0] += 1
    assert e.get("host").ok
    assert [kind for kind, _ in p.asked] == ["confirm"]


def test_typing_the_refused_password_again_clears_it(handouts):
    Table.data[("host", None)] = Found("alice", "old")
    e, p = make(TABLE, answers=[Answer("alice", "new")])
    assert e.get("host").credential.password == "old"
    assert e.get("host", retry=True).credential.password == "new"
    # "new" did not work either: the user types "old" again.
    p.answers.append(Answer("alice", "old"))
    assert e.get("host", retry=True).credential.password == "old"
    e.cache.remove("host", "alice")
    result = e.get("host")
    assert result.credential.password == "old" and result.source == "table"


def test_guess_without_typing_fails_instead(handouts):
    Table.data[("host", None)] = Found("alice", "pw")
    cache = MemoryCache()
    e, _ = make(TABLE, cache=cache, asker=Asker(123, 456),
                guess_retries=True)  # fmt: skip
    assert e.get("host").ok
    unattended, p = make(TABLE, cache=cache, confirms=[True],
                         asker=Asker(123, 456),
                         guess_retries=True)  # fmt: skip
    result = unattended.get("host", interactive=False)
    assert p.asked[0][1].accept == "It was wrong"
    assert result.status is Status.NOT_FOUND
    assert "marked wrong" in result.message
    # The store's password is not handed out again either.
    result = unattended.get("host", interactive=False)
    assert result.status is Status.NOT_FOUND


def test_guess_without_typing_right_hands_it_out(handouts):
    Table.data[("host", None)] = Found("alice", "pw")
    cache = MemoryCache()
    e, _ = make(TABLE, cache=cache, asker=Asker(123, 456),
                guess_retries=True)  # fmt: skip
    assert e.get("host").ok
    no_input, p = make(TABLE + "input = false\n", cache=cache,
                       confirms=[False], asker=Asker(123, 456),
                       guess_retries=True)  # fmt: skip
    assert no_input.get("host").credential.password == "pw"
    assert p.asked[0][1].reject == "It was right"


def test_every_store_with_a_refused_password_is_named(handouts, monkeypatch):
    class Vault(Store):
        def find(self, domain, user, lookup):
            return Found("alice", "old", "Item")

    from sesscred.stores import register, unregister

    register("vault", Vault)
    Table.data[("host", None)] = Found("alice", "old", "NAS")
    try:
        cfg = allowing('[defaults]\nstores = ["table", "vault"]\n')
    finally:
        unregister("vault")
    prompter = FakePrompter([Answer("alice", "new")], ())
    e = Engine(cfg, cache=MemoryCache(), prompter=prompter,
               requester=requester(),
               stores={"table": Table, "vault": Vault})  # fmt: skip
    assert e.get("host").source == "table"
    assert e.get("host", retry=True).credential.password == "new"
    e.cache.remove("host", "alice")
    previous = []
    original = Engine._ask_user

    def ask_user(self, res, user, interactive, **kw):
        previous.append(kw.get("previous"))
        return original(self, res, user, interactive, **kw)

    monkeypatch.setattr(Engine, "_ask_user", ask_user)
    result = e.get("host", interactive=False)
    assert result.status is Status.NOT_FOUND
    assert "table (NAS) and vault (Item) were refused" in result.message
    assert previous[-1].source == "table"  # the first is offered


def test_refused_store_password_says_why_when_it_cannot_ask(handouts):
    Table.data[("host", None)] = Found("alice", "old", "NAS")
    e, _ = make(TABLE, answers=[Answer("alice", "new")])
    assert e.get("host").ok
    assert e.get("host", retry=True).credential.password == "new"
    e.cache.remove("host", "alice")
    result = e.get("host", interactive=False)
    assert result.status is Status.NOT_FOUND
    assert "table (NAS) was refused earlier" in result.message


def test_it_was_wrong_counts_when_it_cannot_be_recorded(handouts, monkeypatch):
    Table.data[("host", None)] = Found("alice", "old")
    e, p = make(TABLE, answers=[Answer("alice", "new")], confirms=[True],
                asker=Asker(123, 456), guess_retries=True)  # fmt: skip
    assert e.get("host").ok

    def broken(self, candidate, wrong):
        raise OSError("disk full")

    monkeypatch.setattr(Engine, "_answered", broken)
    assert e.get("host").credential.password == "new"


def test_guess_keeps_a_password_cached_meanwhile(handouts):
    Table.data[("host", None)] = Found("alice", "old")
    cache = MemoryCache()
    e, p = make(TABLE, cache=cache, confirms=[True], asker=Asker(123, 456),
                guess_retries=True)  # fmt: skip
    assert e.get("host").credential.password == "old"
    # Another program retried and cached the right one.
    other, _ = make(TABLE, cache=cache, answers=[Answer("alice", "new")])
    assert other.get("host", retry=True).credential.password == "new"
    result = e.get("host")
    assert result.credential.password == "new" and result.source == "cache"
    assert cache.get("host").password == "new"


def test_guess_looks_at_the_user_it_was_given_to(handouts):
    Table.data[("host", None)] = Found("alice", "old")
    cache = MemoryCache()
    e, p = make(TABLE, cache=cache, confirms=[True], asker=Asker(123, 456),
                answers=[Answer("alice", "new")],
                guess_retries=True)  # fmt: skip
    assert e.get("host").credential.password == "old"
    original = e.ask

    def slow(question):
        # While the guess is shown, git's "store" caches bob's.
        cache.put(make_entry("host", "bob", "b", "git"))
        return original(question)

    e.ask = slow
    result = e.get("host")  # "It was wrong": alice's
    assert result.credential == ("alice", "new")
    assert cache.get("host", "bob").password == "b"


def test_refuse_keeps_a_password_cached_meanwhile(monkeypatch):
    e, _ = make(answers=[Answer("alice", "pw")])
    assert e.get("host").ok
    original = e.cache.get
    calls = []

    def get(domain, user=None):
        calls.append(True)
        if len(calls) == 2:  # another query caches a new one now
            e.cache.put(make_entry(domain, "alice", "new", "prompt"))
        return original(domain, user)

    monkeypatch.setattr(e.cache, "get", get)
    assert e.refuse("host", "alice").password == "pw"
    assert original("host", "alice").password == "new"


def test_a_signalled_retry_keeps_a_password_cached_since(handouts):
    e, p = make(answers=[Answer("alice", "pw")])
    assert e.get("host").ok
    assert e.refuse("host", "alice", "other") is None  # not that one
    assert e.refuse("host", "alice", "pw").password == "pw"
    e.cache.put(make_entry("host", "alice", "new", "git"))
    result = e.get("host", "alice", retry=True,
                   refused_from=("prompt", None, None))  # fmt: skip
    assert result.credential.password == "new" and len(p.asked) == 1
    # The refused one cached again: the retry goes on.
    e.cache.put(make_entry("host", "alice", "pw", "git"))
    p.answers.append(Answer("alice", "newer"))
    result = e.get("host", "alice", retry=True,
                   refused_from=("prompt", None, None))  # fmt: skip
    assert result.credential.password == "newer" and len(p.asked) == 2


def test_refuse_given_leaves_another_password(handouts):
    e, _ = make(answers=[Answer("alice", "pw")])
    assert e.refuse_given("host", None, "pw") == (None, True)  # not ours
    assert e.get("host").ok
    assert e.refuse_given("host", None, "old") == (None, True)
    assert e.cache.get("host", "alice").password == "pw"
    removed, kept = e.refuse_given("host", None, "pw")
    assert removed.user == "alice" and not kept
    assert e.cache.get("host", "alice") is None


def test_a_store_not_asked_is_named_in_the_dialog(monkeypatch):
    def down(self, domain, user, lookup):
        raise StoreUnavailable("PyNaCl is not installed")

    monkeypatch.setattr(Table, "find", down)
    e, p = make(TABLE, answers=[Answer("alice", "pw")])
    assert e.get("host").credential.password == "pw"
    kinds = [kind for kind, _ in p.asked]
    assert len(kinds) == 1  # no "try again" for what cannot change
    notes = p.asked[-1][1].details
    assert any("Not asked: table: PyNaCl is not installed." in line
               for line in notes), notes  # fmt: skip
    result = e.get("other", interactive=False)
    assert result.status is Status.NOT_FOUND
    assert "Not asked: table: PyNaCl is not installed." in result.message


def test_a_store_not_running_asks_first(monkeypatch):
    from sesscred.errors import StoreNotRunning

    failing_table(monkeypatch, StoreNotRunning("KeePassXC is not running"))
    e, p = make(TABLE, confirms=[True], answers=[Answer("alice", "pw")])
    assert e.get("host").credential.password == "pw"
    question = p.asked[0][1]
    assert question.accept == "Type it" and question.reject == "Try again"
    assert "Not asked: table: KeePassXC is not running." in question.message
    assert "finish there first" not in question.message
    assert any("KeePassXC is not running" in line
               for line in p.asked[-1][1].details)  # fmt: skip


def failing_table(monkeypatch, error, works_after=None):
    calls = []

    def find(self, domain, user, lookup):
        calls.append(domain)
        if works_after is not None and len(calls) > works_after:
            return Found("alice", "stored")
        raise error

    monkeypatch.setattr(Table, "find", find)
    return calls


def test_try_again_finds_it_once_unlocked(monkeypatch):
    from sesscred.errors import StoreLocked

    calls = failing_table(monkeypatch, StoreLocked("stayed locked"), 1)
    e, p = make(TABLE, confirms=[False])
    result = e.get("host")
    assert result.credential.password == "stored" and len(calls) == 2
    assert "finish there first" in p.asked[0][1].message


def test_never_choosing_to_type_types_nothing(monkeypatch):
    from sesscred.engine import STORE_ROUNDS
    from sesscred.errors import StoreLocked

    calls = failing_table(monkeypatch, StoreLocked("stayed locked"))
    e, p = make(TABLE, confirms=[False] * STORE_ROUNDS)
    result = e.get("host")
    assert result.status is Status.NOT_FOUND
    assert "Not typed: you did not choose to" in result.message
    assert "table: stayed locked" in result.message
    assert len(calls) == STORE_ROUNDS + 1
    assert all(q.reject == "Try again" for _, q in p.asked)


def test_no_answer_cancels_the_query(monkeypatch):
    from sesscred.errors import StoreLocked

    calls = failing_table(monkeypatch, StoreLocked("stayed locked"))
    # Timed out, a broken dialog or Ctrl-C: not "Try again" for nobody.
    e, p = make(TABLE, confirms=["abort"])
    assert e.get("host").status is Status.CANCELLED and len(calls) == 1


def test_cancel_cancels_the_query(monkeypatch):
    from sesscred.errors import StoreLocked

    calls = failing_table(monkeypatch, StoreLocked("stayed locked"))
    e, p = make(TABLE, confirms=["extra"])  # a click on Cancel
    result = e.get("host")
    assert result.status is Status.CANCELLED and len(calls) == 1
    assert p.asked[0][1].reject == "Try again"  # the default


def test_a_store_without_typing_asks_nothing(monkeypatch):
    from sesscred.errors import StoreLocked

    failing_table(monkeypatch, StoreLocked("stayed locked"))
    e, p = make(TABLE)
    result = e.get("host", interactive=False)
    assert result.status is Status.NOT_FOUND and not p.asked
    assert "stayed locked" in result.message


def test_a_store_not_running_is_started(monkeypatch):
    import sesscred.engine as engine_module
    from sesscred.errors import StoreNotRunning

    calls = failing_table(monkeypatch, StoreNotRunning("not running"), 2)
    run = []

    class Shell:
        def __init__(self, command, **kw):
            run.append(command[6:])  # after sh -c SCRIPT sh UMASK CORE

        def wait(self, timeout=None):
            return 0

        def poll(self):
            return 0

    monkeypatch.setattr(engine_module, "_STARTED", [])
    monkeypatch.setattr(engine_module.subprocess, "Popen", Shell)
    monkeypatch.setattr(engine_module.shutil, "which", lambda name: name)
    monkeypatch.setattr(engine_module.time, "sleep", lambda s: None)
    e, p = make(TABLE + '[store.table]\nstart = ["open-it", "--now"]\n',
                confirms=[True])  # fmt: skip
    result = e.get("host")
    assert result.credential.password == "stored"
    assert run == [["open-it", "--now"]]
    question = p.asked[0][1]
    assert question.accept == "Open table" and question.reject == "Not now"
    assert len(calls) == 3  # once, then until it runs


def test_a_start_that_cannot_run_is_said(monkeypatch):
    from sesscred.errors import StoreNotRunning

    calls = failing_table(monkeypatch, StoreNotRunning("not running"))
    e, p = make(TABLE + '[store.table]\nstart = ["no-such-program-x"]\n',
                confirms=[True, False, True],
                answers=[Answer("alice", "pw")])  # fmt: skip
    assert e.get("host").credential.password == "pw"
    first, second, third = (q for _, q in p.asked[:3])
    assert first.accept == "Open table"
    # At once, in the same round, saying why.
    assert second.reject == "Try again"
    assert "Could not start table: no program no-such-program-x" in (
        second.message
    )
    assert third.accept == "Type it"  # Open not offered again
    assert "Could not start table" in third.message
    assert len(calls) == 2  # no 30 s of polling a program never run


def test_a_start_that_ended_with_an_error_is_said_if_the_store_did_not_come(
    monkeypatch,
):
    import sesscred.engine as engine_module
    from sesscred.errors import StoreNotRunning

    failing_table(monkeypatch, StoreNotRunning("not running"))
    monkeypatch.setattr(engine_module, "_STARTED", [])
    monkeypatch.setattr(engine_module, "START_SPAWN", 30)
    monkeypatch.setattr(engine_module, "START_WAIT", 0.2)
    e, p = make(TABLE + '[store.table]\nstart = ["/bin/false"]\n',
                confirms=[True, True],
                answers=[Answer("alice", "pw")])  # fmt: skip
    assert e.get("host").credential.password == "pw"
    first, second = (q for _, q in p.asked[:2])
    assert first.accept == "Open table"
    # Waited for (a launcher may hand over), then said, not offered again.
    assert second.accept == "Type it"
    assert "Could not start table: /bin/false failed (exit status 1)" in (
        second.message
    )
    assert "finish there first" not in second.message  # not started
    # The typing dialog says it too.
    assert "Could not start table: /bin/false failed" in str(p.asked[2])


def test_a_start_that_failed_in_the_last_round_is_said(monkeypatch):
    import time

    import sesscred.engine as engine_module
    from sesscred.engine import STORE_ROUNDS
    from sesscred.errors import StoreNotRunning

    failing_table(monkeypatch, StoreNotRunning("not running"))
    monkeypatch.setattr(engine_module, "_STARTED", [])
    monkeypatch.setattr(engine_module, "START_SPAWN", 30)
    monkeypatch.setattr(engine_module, "START_WAIT", 1)
    # Not now, Try again..., then Open in the last round that asks.
    e, p = make(
        TABLE + '[store.table]\nstart = ["/bin/false"]\n',
        confirms=[False] * (2 * STORE_ROUNDS - 2) + [True],
    )
    began = time.monotonic()
    result = e.get("host")
    assert p.asked[-1][1].accept == "Open table"
    assert "Could not start table: /bin/false failed (exit status 1)" in (
        result.message
    )
    assert time.monotonic() - began < 3  # one wait for it, then no more


def test_a_store_started_is_asked_again_whatever_fails(monkeypatch):
    import sesscred.engine as engine_module
    from sesscred.errors import StoreNotRunning

    errors = [StoreNotRunning("not running"),
              StoreUnavailable("handshake failed")]  # fmt: skip

    def find(self, domain, user, lookup):
        if errors:
            raise errors.pop(0)
        return Found("alice", "stored")

    monkeypatch.setattr(Table, "find", find)
    monkeypatch.setattr(engine_module.Engine, "_start_store",
                        lambda self, name: None)  # fmt: skip
    e, p = make(TABLE + '[store.table]\nstart = ["open-it"]\n',
                confirms=[True, False])  # fmt: skip
    assert e.get("host").credential.password == "stored"
    assert [q.reject for _, q in p.asked] == ["Not now", "Try again"]
    # Its unlock dialog may be open, whatever the error.
    assert "finish there first" in p.asked[1][1].message


def test_a_store_is_opened_only_on_a_click(monkeypatch):
    import sesscred.engine as engine_module
    from sesscred.errors import StoreNotRunning

    failing_table(monkeypatch, StoreNotRunning("not running"))
    started = []
    monkeypatch.setattr(
        engine_module.Engine,
        "_start_store",
        lambda self, name: started.append(name),
    )
    # "Not now" (the default, or a timeout), then "Type it".
    e, p = make(
        TABLE + '[store.table]\nstart = ["open-it"]\n',
        confirms=[False, True],
        answers=[Answer("alice", "pw")],
    )
    assert e.get("host").credential.password == "pw"
    assert started == []
    assert [q.reject for _, q in p.asked[:2]] == ["Not now", "Try again"]


def test_the_last_round_still_says_a_refused_password(handouts, monkeypatch):
    from sesscred.engine import STORE_ROUNDS
    from sesscred.errors import StoreLocked

    class Vault(Store):
        def find(self, domain, user, lookup):
            raise StoreLocked("stayed locked")

    from sesscred.stores import register, unregister

    register("vault", Vault)
    try:
        cfg = allowing('[defaults]\nstores = ["table", "vault"]\n')
    finally:
        unregister("vault")
    Table.data[("host", None)] = Found("alice", "old", "NAS")
    prompter = FakePrompter([Answer("alice", "new")],
                            [False] * STORE_ROUNDS)  # fmt: skip
    e = Engine(cfg, cache=MemoryCache(), prompter=prompter,
               requester=requester(),
               stores={"table": Table, "vault": Vault})  # fmt: skip
    from sesscred import refusals

    refusals.remember("host", "alice", refusals.digest(e.cache, "old"))
    result = e.get("host")
    assert result.status is Status.NOT_FOUND
    assert "table (NAS) was refused earlier" in result.message


def test_lock_wait_counts_the_rounds():
    from sesscred.engine import START_SPAWN, START_WAIT, STORE_ROUNDS

    plain, _ = make(TABLE)
    started, _ = make(TABLE + '[store.table]\nstart = ["open-it"]\n')
    assert started.lock_wait() - plain.lock_wait() == (
        (START_SPAWN + START_WAIT) * STORE_ROUNDS
    )


def test_a_start_command_runs_on_its_own(tmp_path, monkeypatch):
    import time

    import sesscred.engine as engine_module

    monkeypatch.setattr(engine_module, "_STARTED", [])

    out = tmp_path / "started"
    script = (
        f"{{ echo $$; cat /proc/$$/stat; grep SigIgn /proc/$$/status; }}"
        f" > {out}.x; mv {out}.x {out}"
    )
    text = (TABLE + "[store.table]\nstart = "
            f'["/bin/sh", "-c", "{script}"]\n')  # fmt: skip
    e, _ = make(text)
    assert e._start_store("table") is None
    for _ in range(50):
        if out.exists():
            break
        time.sleep(0.1)
    pid, stat, ignored = out.read_text().splitlines()
    sid = stat.rsplit(")", 1)[1].split()[3]  # after pid (comm) state
    assert sid == pid  # its own session: not stopped with the caller
    # Not started with "&": SIGINT and SIGQUIT are ignored only if they
    # already are here.
    with open("/proc/self/status") as f:
        own = next(line for line in f if line.startswith("SigIgn"))
    mask = 0b110
    assert int(ignored.split()[1], 16) & mask == int(own.split()[1], 16) & mask


def test_started_stores_that_ended_are_reaped(tmp_path, monkeypatch):
    import sesscred.engine as engine_module

    monkeypatch.setattr(engine_module, "_STARTED", [])
    e, _ = make(TABLE + '[store.table]\nstart = ["/bin/true"]\n')
    assert e._start_store("table") is None
    first = engine_module._STARTED[0]
    first.wait()
    assert e._start_store("table") is None
    assert first not in engine_module._STARTED
    assert first.returncode == 0  # waited for: no zombie left


def test_a_start_command_that_ends_is_waited_for_unless_killed(monkeypatch):
    import sesscred.engine as engine_module

    monkeypatch.setattr(engine_module, "_STARTED", [])
    monkeypatch.setattr(engine_module, "START_SPAWN", 30)  # a slow runner
    # A launcher may hand over to a running store and exit non-zero.
    for command in ("/bin/false", "/bin/true"):
        e, _ = make(TABLE + f'[store.table]\nstart = ["{command}"]\n')
        assert e._start_store("table") is None
    e, _ = make(TABLE + '[store.table]\nstart = ["/bin/sh", "-c", '
                '"kill -9 $$"]\n')  # fmt: skip
    assert e._start_store("table") == "/bin/sh was killed (signal 9)"


def test_not_asked_names_stores_as_the_open_question_does():
    from sesscred.errors import StoreNotRunning

    e, _ = make(TABLE + '[store.KeePass]\ntype = "keepassxc"\n')
    # Its name is a prefix of the reason's first word: still said.
    assert e._not_asked({"KeePass": StoreNotRunning(
        "KeePassXC is not running")}) == (
        "Not asked: KeePass: KeePassXC is not running.")  # fmt: skip
    # A name the user gave is said even if the reason starts with it.
    e, _ = make(TABLE + '[store.cannot]\ntype = "keepassxc"\n')
    assert e._not_asked({"cannot": StoreUnavailable(
        "cannot connect to KeePassXC")}) == (
        "Not asked: cannot: cannot connect to KeePassXC.")  # fmt: skip
    # A plug-in type without a title, under its own name.
    e, _ = make(TABLE)
    assert e._not_asked({"table": StoreNotRunning("table is locked")}) == (
        "Not asked: table is locked."
    )
    # The type's title followed by a colon names it too.
    e, _ = make(TABLE)
    assert e._not_asked({"keepassxc": StoreUnavailable(
        "KeePassXC: timed out")}) == (
        "Not asked: KeePassXC: timed out.")  # fmt: skip
    note = e._not_asked({
        "keepassxc": StoreNotRunning("KeePassXC is not running"),
        "secretservice": StoreUnavailable("locked"),
        "table": StoreNotRunning("not running"),
    })  # fmt: skip
    assert note == ("Not asked: KeePassXC is not running; "
                    "Secret Service: locked; table: not running.")  # fmt: skip


def test_a_start_command_that_cannot_run_is_said(tmp_path, monkeypatch):
    import sesscred.engine as engine_module

    monkeypatch.setattr(engine_module, "_STARTED", [])
    monkeypatch.setattr(engine_module, "START_SPAWN", 30)
    broken = tmp_path / "broken"
    broken.write_text("#!/no/such/interpreter\n")
    broken.chmod(0o755)
    e, _ = make(TABLE + f'[store.table]\nstart = ["{broken}"]\n')
    assert e._start_store("table") == f"{broken} could not run"


def test_a_started_store_gets_the_settings_sesscred_found(
    tmp_path, monkeypatch
):
    import time

    from sesscred import hardening
    import sesscred.engine as engine_module

    monkeypatch.setattr(engine_module, "_STARTED", [])

    out = tmp_path / "settings"
    text = (TABLE + "[store.table]\nstart = "
            f'["/bin/sh", "-c", "{{ umask; ulimit -c; echo $LC_CTYPE; }} '
            f'> {out}.x; mv {out}.x {out}"]\n')  # fmt: skip
    # As if sesscred had found umask 022, no core limit, no LC_CTYPE.
    inf = hardening.resource.RLIM_INFINITY
    monkeypatch.setattr(hardening, "_saved", (0o022, (inf, inf), {}, None))
    monkeypatch.setenv("LC_CTYPE", "C.UTF-8")  # Python's coercion
    e, _ = make(text)
    assert e._start_store("table") is None
    for _ in range(50):
        if out.exists():
            break
        time.sleep(0.1)
    umask, core = out.read_text().split()  # and no LC_CTYPE
    assert umask == "0022"
    hard = hardening.resource.getrlimit(hardening.resource.RLIMIT_CORE)[1]
    assert core == "unlimited" or hard != inf  # a lower hard limit stays


def test_start_is_a_command():
    from sesscred.errors import ConfigError

    cfg = parse(TABLE + '[store.table]\nstart = "open-it"\n')
    assert cfg.store_start("table") == ("open-it",)
    assert parse(TABLE).store_start("table") is None
    with pytest.raises(ConfigError):
        parse(TABLE + "[store.table]\nstart = []\n")
    with pytest.raises(ConfigError, match="list of words"):
        parse(TABLE + '[store.table]\nstart = "open-it --now"\n')


def test_a_broken_store_is_named_without_its_message(monkeypatch):
    def broken(self, domain, user, lookup):
        raise ValueError("secret-ish detail")

    monkeypatch.setattr(Table, "find", broken)
    e, _ = make(TABLE)
    result = e.get("host", interactive=False)
    assert "table: failed (ValueError)" in result.message
    assert "secret-ish" not in result.message


def test_refuse_does_not_wait_for_dialogs(monkeypatch):
    e, _ = make(answers=[Answer("alice", "pw")])
    assert e.get("host").ok

    def busy(self):
        raise AssertionError("waited behind another dialog")

    monkeypatch.setattr(Engine, "lock", busy)
    assert e.refuse("host", "alice").password == "pw"


def test_denied_user_is_denied_before_a_refused_password(handouts):
    from sesscred import refusals

    # Without a user it is denied only provisionally: bob may have it.
    rules = ('otherwise = "deny"\n[program.a]\npath = "/bin/a"\n'
             '[[rule]]\nprogram = "a"\ndomain = "host"\nuser = "bob"\n'
             'action = "allow"\n')  # fmt: skip
    Table.data[("host", None)] = Found("alice", "old")
    e, p = make(TABLE, rules=rules, who=requester("/bin/a"),
                answers=[Answer("alice", "x")])  # fmt: skip
    refusals.remember("host", "alice", refusals.digest(e.cache, "old"))
    assert e.get("host").status is Status.DENIED
    assert not p.asked


def test_no_cache_key_is_made_when_nothing_was_refused(handouts):
    made = []

    class Counting(MemoryCache):
        def secret(self):
            made.append(True)
            return super().secret()

    Table.data[("host", None)] = Found("alice", "pw")
    e, _ = make(TABLE, cache=Counting())
    assert e.get("host").ok and not made


def test_refused_store_item_with_a_bad_ref_is_not_updated(
    handouts, monkeypatch
):
    Table.data[("host", None)] = Found("alice", "old", "NAS", ref={"x": 1})
    e, p = make(TABLE, answers=[Answer("alice", "new")])
    assert e.get("host").ok
    assert e.get("host", retry=True).ok
    e.cache.remove("host", "alice")
    previous = []
    original = Engine._ask_user

    def ask_user(self, res, user, interactive, **kw):
        previous.append(kw.get("previous"))
        return original(self, res, user, interactive, **kw)

    monkeypatch.setattr(Engine, "_ask_user", ask_user)
    p.answers.append(Answer("alice", "newer"))
    assert e.get("host").ok
    assert previous[-1].source == "table" and previous[-1].ref is None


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
    # Each store's waits, again after each of 3 rounds; two dialogs,
    # and two questions a round (open it?, try again?).
    rounds = 1 + 3
    assert e.lock_wait() == (
        3 * 600 * rounds + 3 * 60 * rounds + (2 + 2 * 3) * 60 + 15 + 30
    )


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
            requester=requester(),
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
    from sesscred.recognize import Facts, facts

    req = R(facts(raw), raw)
    assert req.tty == "/dev/pts/8"
    assert "Terminal: /dev/pts/8" in req.describe()
    empty = R(Facts(None, None, (), "unknown"))
    assert not any(line.startswith("Terminal") for line in
                   empty.describe())  # fmt: skip


# Two queries at once --------------------------------------------------------


def before_lock(engine, action):
    """Run ``action`` once, when ``engine`` is about to take the session
    lock: what another process does while this one waits for it."""
    real, todo = engine.lock, [action]

    def lock():
        if todo:
            todo.pop()()
        return real()

    engine.lock = lock


def cached(password="old", user="alice"):
    cache = MemoryCache()
    cache.put(make_entry("host", user, password, "prompt"))
    return cache


def test_two_retries_at_once_ask_once(handouts):
    cache = cached()
    a, _ = make(cache=cache, answers=[Answer("alice", "new")])
    b, p = make(cache=cache, answers=[Answer("alice", "again")])
    before_lock(b, lambda: a.get("host", "alice", retry=True))
    result = b.get("host", "alice", retry=True)
    assert result.credential.password == "new" and p.asked == []
    assert not b._was_refused("host", "alice", "new")
    assert b._was_refused("host", "alice", "old")


@pytest.mark.parametrize("user", ["alice", None])
def test_a_retry_just_after_another_keeps_the_new_password(handouts, user):
    cache = cached()
    a, _ = make(cache=cache, answers=[Answer("alice", "new")],
                asker=Asker(1, 1), guess_retries=True)  # fmt: skip
    b, p = make(cache=cache, answers=[Answer("alice", "newer")],
                asker=Asker(2, 2), guess_retries=True)  # fmt: skip
    assert a.get("host", user).ok and b.get("host", user).ok
    assert a.get("host", user, retry=True).credential.password == "new"
    # Another user's, cached last, is not the one b had.
    cache.put(make_entry("host", "bob", "b", "git"))
    result = b.get("host", user, retry=True)
    assert result.credential.password == "new" and p.asked == []
    assert cache.get("host", "bob").password == "b"
    # That one was wrong too: now it asks.
    result = b.get("host", user, retry=True)
    assert result.credential.password == "newer" and len(p.asked) == 1


def test_a_hand_out_not_recorded_leaves_no_older_record(handouts, monkeypatch):
    # Else each retry would hand out the same password again.
    cache = cached()
    e, p = make(cache=cache, answers=[Answer("alice", "newer")],
                asker=Asker(1, 1), guess_retries=True)  # fmt: skip
    assert e.get("host").ok
    cache.put(make_entry("host", "alice", "new", "git"))

    def full(self, records):
        raise OSError("disk full")

    monkeypatch.setattr(Engine, "_write_handed", full)
    assert e.get("host", retry=True).credential.password == "new"
    assert e.get("host", retry=True).credential.password == "newer"


def test_a_retry_whose_entry_went_away_still_knows_it(handouts):
    cache = cached()
    e, p = make(cache=cache, answers=[Answer("alice", "new")])
    before_lock(e, lambda: cache.remove("host", "alice"))
    assert e.get("host", retry=True).credential.password == "new"
    assert e._was_refused("host", "alice", "old")


def test_a_password_cached_since_is_still_confirmed(handouts):
    cache = cached()
    e, p = make(cache=cache, rules=ASK, confirms=[False])
    before_lock(
        e, lambda: cache.put(make_entry("host", "alice", "new", "git"))
    )
    result = e.get("host", "alice", retry=True)
    assert result.status is Status.DENIED
    assert [kind for kind, _ in p.asked] == ["confirm"]
    assert cache.get("host", "alice").password == "new"


def test_only_the_password_judged_is_dropped(handouts):
    cache = cached("new")
    e, _ = make(cache=cache)
    e._drop(make_entry("host", "alice", "old", "prompt"))
    assert cache.get("host", "alice").password == "new"
    e._drop(make_entry("host", "alice", "new", "prompt"))
    assert cache.get("host", "alice") is None


def test_the_cache_changes_without_its_lock(handouts, monkeypatch):
    # Held by a stopped process, say: forgetting must still work.
    import sesscred.engine as engine_module
    from sesscred.runtime import FileLock, runtime_dir

    monkeypatch.setattr(engine_module, "CHANGE_WAIT", 0)
    e, _ = make(cache=cached())
    with FileLock(runtime_dir() / "change.lock", 1):
        assert e.forget("host") == 1
