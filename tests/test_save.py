# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Writing to stores: save forms, pending saves, updates after a retry
and ``Engine.save`` (DESIGN §7a)."""

import os

import pytest
from helpers import allowing, requester

from sesscred import engine as engine_module
from sesscred.cache.memory import MemoryCache
from sesscred.config import parse
from sesscred.engine import Asker, Engine, Status
from sesscred.errors import ConfigError
from sesscred.process import read_process
from sesscred.prompt import Answer, Field, Prompter
from sesscred.stores import (
    Conflict,
    Found,
    Reader,
    Saved,
    StoreUnavailable,
    Writer,
    register,
    unregister,
)


class Vault(Reader, Writer):
    """A writable store keeping items in a class dictionary."""

    items = {}  # ref -> (domain, user, password, values)
    saves = []
    updates = []
    fail = None

    def save_fields(self, domain, user, lookup):
        return [Field("label", "Label", f"vault: {domain}", required=True)]

    def find(self, domain, user, lookup):
        for ref, (d, u, p, values) in Vault.items.items():
            if d == domain and (user is None or u == user):
                return Found(u, p, values.get("label"), ref)
        return None

    def save(self, domain, user, password, lookup, values):
        Vault.saves.append((domain, user, password, dict(values), lookup))
        if Vault.fail:
            raise Vault.fail
        ref = f"ref-{len(Vault.items) + 1}"
        Vault.items[ref] = (domain, user, password, dict(values))
        return Saved(ref, values.get("label"))

    def update(self, ref, domain, user, password, lookup):
        Vault.updates.append((ref, domain, user, password))
        if Vault.fail:
            raise Vault.fail
        d, u, _, values = Vault.items[ref]
        Vault.items[ref] = (d, u, password, values)
        return Saved(ref, values.get("label"))


class ReadOnly(Reader):
    def find(self, domain, user, lookup):
        return None


class FakePrompter(Prompter):
    name = "fake"

    def __init__(self, answers=(), forms=(), confirms=()):
        self.answers = list(answers)
        self.forms = list(forms)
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

    def ask_form(self, req, fields):
        self.asked.append(("form", req, fields))
        answer = self.forms.pop(0) if self.forms else None
        if answer is None:
            return None
        values = {f.key: f.default for f in fields}
        values.update(answer)
        return values

    def ask_text(self, req, secret=True):
        return None


@pytest.fixture(autouse=True)
def vault():
    Vault.items, Vault.saves, Vault.updates, Vault.fail = {}, [], [], None
    register("vault", Vault)
    register("readonly", ReadOnly)
    yield
    unregister("vault")
    unregister("readonly")


SAVE = '[defaults]\nstores = ["vault"]\nsave = ["vault"]\n'
ME = read_process(os.getpid())
OTHER = Asker(ME.pid + 1, 1)


def make(text=SAVE, cache=None, asker=None, guess_retries=False, **prompts):
    prompter = FakePrompter(**prompts)
    e = Engine(
        allowing(text),
        cache=cache if cache is not None else MemoryCache(),
        prompter=prompter,
        requester=requester(),
        asker=asker or Asker(ME.pid, ME.start),
        guess_retries=guess_retries,
    )
    return e, prompter


def forms(prompter):
    return [a for a in prompter.asked if a[0] == "form"]


# Configuration ------------------------------------------------------------


def test_save_needs_a_writer():
    parse(SAVE)
    parse('[defaults]\nsave = ["*"]\n')
    with pytest.raises(ConfigError, match='"readonly" cannot save'):
        parse('[defaults]\nsave = ["readonly"]\n')
    with pytest.raises(ConfigError, match='no store named "nope"'):
        parse('[[credential]]\ndomain = "d"\nsave = ["nope"]\n')


def test_lock_wait_counts_the_save_dialogs():
    plain = make("[prompt]\ntimeout = 60\n")[0].lock_wait()
    saving = make('[prompt]\ntimeout = 60\n[defaults]\nsave = ["vault"]\n')[0]
    # The store's waits, again after each of 3 rounds; 4 save dialogs.
    assert saving.lock_wait() == plain + 3 * 60 * 4 + 4 * 60


# Offering to save (F2) ------------------------------------------------------


def test_nothing_offered_without_save():
    e, p = make("", answers=[Answer("alice", "pw")])
    r = e.get("host")
    assert r.ok and forms(p) == [] and Vault.saves == []
    assert e.cache.get("host").source == "prompt"


def test_save_now():
    cache = MemoryCache()
    e, p = make(cache=cache, answers=[Answer("alice", "pw")],
                forms=[{"label": "mine", "when": "now"}])  # fmt: skip
    r = e.get("host")
    assert r.ok and r.source == "prompt"
    _, req, fields = forms(p)[0]
    assert [f.key for f in fields] == ["label", "when"]
    assert fields[1].default == "when it works"
    assert "Save the password you just typed for alice on host in vault?" in (
        req.message
    )
    assert (req.accept, req.reject) == ("Save", "Don't save")
    assert Vault.saves == [("host", "alice", "pw", {"label": "mine"}, None)]
    hit = cache.get("host")
    assert (hit.source, hit.entry, hit.ref, hit.pending) == (
        "vault", "mine", "ref-1", None,
    )  # fmt: skip


def test_declined_and_failed_saves_still_return_the_credential(caplog):
    e, p = make(answers=[Answer("alice", "pw")], forms=[None])
    assert e.get("host").ok and Vault.saves == []
    assert e.cache.get("host").source == "prompt"
    Vault.fail = Conflict("a different password is stored")
    e, p = make(answers=[Answer("alice", "pw")], forms=[{"when": "now"}])
    assert e.get("host").credential == ("alice", "pw")
    assert "not saved: a different password is stored" in caplog.text
    assert e.cache.get("host").source == "prompt"


def test_broken_plugin_error_text_is_not_logged(caplog):
    Vault.fail = RuntimeError("secret-pw")
    e, _ = make(
        answers=[Answer("alice", "secret-pw")], forms=[{"when": "now"}]
    )
    assert e.get("host").ok
    assert "RuntimeError" in caplog.text and "secret-pw" not in caplog.text


@pytest.fixture
def down():
    class Down(Vault):
        def save_fields(self, domain, user, lookup):
            raise StoreUnavailable("not running")

    register("down", Down)
    yield
    unregister("down")


def test_several_save_stores_are_offered_in_a_picker(down):
    text = '[defaults]\nsave = ["vault", "down"]\n'
    e, p = make(text, answers=[Answer("a", "pw")],
                forms=[{"to": "vault"}, {"when": "now"}])  # fmt: skip
    assert e.get("host").ok
    (_, req, (field,)), (_, form, _) = forms(p)
    assert (field.key, field.default, field.choices) == (
        "to", "vault", ("vault", "down"),
    )  # fmt: skip
    assert field.strict and (req.accept, req.reject) == ("Next", "Don't save")
    assert "Choose where." in req.message and "in vault?" in form.message
    assert len(Vault.saves) == 1


def test_picking_an_unusable_store_saves_nothing(down, caplog):
    text = '[defaults]\nsave = ["vault", "down"]\n'
    e, p = make(text, answers=[Answer("a", "pw")], forms=[{"to": "down"}])
    assert e.get("host").ok and Vault.saves == []
    assert "down: not running" in caplog.text
    e, p = make(text, answers=[Answer("a", "pw")], forms=[None])
    assert e.get("host").ok and len(forms(p)) == 1 and Vault.saves == []


def test_star_means_every_writer(down):
    e, p = make('[defaults]\nsave = ["*"]\n', answers=[Answer("a", "pw")],
                forms=[None])  # fmt: skip
    e.get("host")
    (field,) = forms(p)[0][2]
    assert "vault" in field.choices and "down" in field.choices
    assert "readonly" not in field.choices
    assert e._targets(["vault", "*"])[0] == "vault"
    assert e._targets(["vault", "*"]).count("vault") == 1


def test_without_cache_the_save_is_immediate():
    text = SAVE + "cache = false\n"
    e, p = make(text, answers=[Answer("a", "pw")], forms=[{}])
    assert e.get("host").ok
    assert [f.key for f in forms(p)[0][2]] == ["label"]
    assert len(Vault.saves) == 1


def test_no_offer_for_a_credential_from_a_store():
    Vault.items["r"] = ("host", "alice", "pw", {})
    e, p = make()
    assert e.get("host").source == "vault" and forms(p) == []
    assert e.cache.get("host").ref == "r"


# Pending saves ------------------------------------------------------------


def pending_engine(asker, cache=None):
    cache = cache if cache is not None else MemoryCache()
    e, p = make(cache=cache, asker=asker, answers=[Answer("alice", "pw")],
                forms=[{"label": "mine"}])  # fmt: skip
    assert e.get("host").ok
    return cache


def test_when_it_works_only_records_a_pending_save():
    cache = pending_engine(Asker(ME.pid, ME.start))
    hit = cache.get("host")
    assert Vault.saves == [] and hit.source == "prompt"
    assert hit.pending["to"] == "vault" and hit.pending["kind"] == "reuse"
    assert hit.pending["values"] == {"label": "mine"}
    assert cache.entries()[0].pending == "vault"


def test_script_save_waits_for_reuse_by_another_process():
    cache = pending_engine(Asker(ME.pid, ME.start))
    make(cache=cache)[0].get("host")  # the same process again
    assert Vault.saves == []
    r = make(cache=cache, asker=OTHER)[0].get("host")
    assert r.ok and r.source == "cache"
    assert [s[:3] for s in Vault.saves] == [("host", "alice", "pw")]
    hit = cache.get("host")
    assert (hit.source, hit.ref, hit.pending) == ("vault", "ref-1", None)


def test_retry_discards_a_pending_save():
    cache = pending_engine(Asker(ME.pid, ME.start))
    e, p = make(cache=cache, answers=[Answer("alice", "pw2")], forms=[None])
    assert e.get("host", retry=True).credential == ("alice", "pw2")
    assert Vault.saves == [] and cache.get("host").pending is None


def test_askpass_save_waits_while_the_asker_runs(monkeypatch):
    sudo = Asker(ME.pid, ME.start, retries=True)  # alive: this process
    cache = pending_engine(sudo)
    assert cache.get("host").pending["kind"] == "exit"
    make(cache=cache, asker=OTHER)[0].get("other")
    assert Vault.saves == []  # alive for less than SETTLE seconds
    monkeypatch.setattr(engine_module, "SETTLE", 0)
    make(cache=cache, asker=OTHER)[0].get("other")
    assert len(Vault.saves) == 1 and cache.get("host").source == "vault"


def test_askpass_save_is_not_settled_by_the_asker_itself(monkeypatch):
    monkeypatch.setattr(engine_module, "SETTLE", 0)
    sudo = Asker(ME.pid, ME.start, retries=True)
    cache = pending_engine(sudo)
    e, _ = make(cache=cache, asker=sudo, answers=[Answer("alice", "pw2")],
                forms=[None])  # fmt: skip
    e.get("host", retry=True)  # sudo asking again: the password was wrong
    assert Vault.saves == []


@pytest.mark.parametrize("attempt, saved", [(1, True), (2, True), (3, False)])
def test_askpass_save_after_the_asker_ended(attempt, saved):
    gone = Asker(ME.pid, ME.start + 12345, retries=True, attempt=attempt)
    cache = pending_engine(gone)
    make(cache=cache, asker=OTHER)[0].get("other")
    assert bool(Vault.saves) is saved
    assert cache.get("host").pending is None
    assert cache.get("host").source == ("vault" if saved else "prompt")


def test_no_settling_without_save_configured():
    cache = pending_engine(Asker(ME.pid, ME.start + 1, retries=True))
    make("", cache=cache, asker=OTHER)[0].get("other")
    assert Vault.saves == [] and cache.get("host").pending


# Updating after a retry (F3) ------------------------------------------------


def stored_engine(**prompts):
    Vault.items["r"] = ("host", "alice", "old", {"label": "NAS"})
    cache = MemoryCache()
    make(cache=cache)[0].get("host")  # found in the vault, cached with ref
    return make(cache=cache, answers=[Answer("alice", "new")], **prompts)


def test_retry_offers_to_update_the_same_item():
    e, p = stored_engine(confirms=[True])
    assert e.get("host", retry=True).credential == ("alice", "new")
    _, req = [a for a in p.asked if a[0] == "confirm"][0]
    assert "Update the password of alice for host in vault (NAS)?" in (
        req.message
    )
    assert (req.accept, req.reject) == ("Update", "Keep")
    assert Vault.updates == [("r", "host", "alice", "new")]
    assert Vault.items["r"][2] == "new" and forms(p) == []
    hit = e.cache.get("host")
    assert (hit.source, hit.ref) == ("vault", "r")


def test_guessed_retry_updates_store_item_without_cache():
    Vault.items["r"] = ("host", "alice", "old", {"label": "NAS"})
    no_cache = SAVE + "cache = false\n"
    asker = Asker(ME.pid, ME.start)
    first, _ = make(no_cache, asker=asker, guess_retries=True)
    assert first.get("host").credential.password == "old"
    e, p = make(
        no_cache,
        asker=asker,
        guess_retries=True,
        answers=[Answer("alice", "new")],
        confirms=[True, True],
    )
    assert e.get("host").credential.password == "new"
    assert Vault.updates == [("r", "host", "alice", "new")]
    questions = [req for kind, req in p.asked if kind == "confirm"]
    assert questions[0].accept == "It was wrong"
    assert questions[1].accept == "Update"


def test_a_retry_without_cache_still_knows_what_was_wrong():
    # The entry expired, or cache = false: the hand-out record says it.
    Vault.items["r"] = ("host", "alice", "old", {"label": "NAS"})
    text = SAVE + "cache = false\n"
    e, p = make(text, guess_retries=True, answers=[Answer("alice", "new")],
                confirms=[False])  # fmt: skip
    assert e.get("host").credential.password == "old"
    assert e.get("host", retry=True).credential.password == "new"
    question = [req for kind, req in p.asked if kind == "confirm"][0]
    assert question.accept == "Update" and "NAS" in question.message
    assert e._was_refused("host", "alice", "old")


def test_refused_then_retried_still_offers_the_update():
    # python-keyring: delete_password forgets the entry before the retry.
    e, p = stored_engine(confirms=[True])
    hit = e.refuse("host", "alice")
    assert e.cache.get("host") is None
    where = (hit.source, hit.entry, hit.ref)
    result = e.get("host", "alice", retry=True, refused_from=where)
    assert result.credential == ("alice", "new")
    assert Vault.updates == [("r", "host", "alice", "new")]
    assert forms(p) == []


def test_update_declined_offers_nothing_else():
    e, p = stored_engine(confirms=[False])
    assert e.get("host", retry=True).ok
    assert Vault.updates == [] and forms(p) == []
    assert Vault.items["r"][2] == "old"


def test_failed_update_keeps_the_credential(caplog):
    e, _ = stored_engine(confirms=[True])
    Vault.fail = Conflict("the item no longer matches")
    assert e.get("host", retry=True).credential == ("alice", "new")
    assert "not updated: the item no longer matches" in caplog.text


def test_no_update_offer_when_the_store_is_not_in_save():
    Vault.items["r"] = ("host", "alice", "old", {})
    cache = MemoryCache()
    text = '[defaults]\nstores = ["vault"]\n'
    make(text, cache=cache)[0].get("host")
    e, p = make(text, cache=cache, answers=[Answer("alice", "new")])
    assert e.get("host", retry=True).ok and p.asked[1:] == []


# sesscred save (F4) -------------------------------------------------------


def test_engine_save():
    cache = MemoryCache()
    e, _ = make(cache=cache)
    assert e.save("host").status is Status.NOT_FOUND
    make("", cache=cache, answers=[Answer("alice", "pw")])[0].get("host")
    e, p = make(cache=cache, forms=[{"label": "kept"}])
    r = e.save("host", to="vault")
    assert r.ok and r.source == "vault"
    assert [f.key for f in forms(p)[0][2]] == ["label"]  # no "when"
    assert "Save the password cached for alice" in forms(p)[0][1].message
    assert Vault.saves[0][:4] == ("host", "alice", "pw", {"label": "kept"})
    assert cache.get("host").source == "vault"


def test_engine_save_outcomes():
    cache = MemoryCache()
    make("", cache=cache, answers=[Answer("alice", "pw")])[0].get("host")
    assert make(cache=cache, forms=[None])[0].save("host").status is (
        Status.CANCELLED
    )
    Vault.fail = StoreUnavailable("locked")
    assert make(cache=cache, forms=[{}])[0].save("host").status is (
        Status.FAILED
    )
    # Nothing configured: every store that can write is offered.
    Vault.fail = None
    e, p = make("", cache=cache, forms=[{"to": "vault"}, {"label": "x"}])
    assert e.save("host").source == "vault"
    choices = forms(p)[0][2][0].choices
    assert {"vault", "keepassxc", "secretservice"} <= set(choices)


def test_engine_save_commits_a_pending_save_without_a_form():
    cache = pending_engine(Asker(ME.pid, ME.start))
    e, p = make(cache=cache)
    r = e.save("host")
    assert r.ok and r.source == "vault" and forms(p) == []
    assert Vault.saves[0][3] == {"label": "mine"}
    assert cache.get("host").pending is None


def test_typed_at_a_shell_prompt_suggests_saving_now():
    shell = Asker(ME.pid, ME.start, interactive=True)
    e, p = make(asker=shell, answers=[Answer("a", "pw")], forms=[{}])
    assert e.get("host").ok
    when = forms(p)[0][2][-1]
    assert (when.key, when.default) == ("when", "now")
    assert len(Vault.saves) == 1  # the default was taken


def test_waiting_pending_saves_are_logged(caplog, monkeypatch):
    import logging

    caplog.set_level(logging.DEBUG, logger="sesscred")
    cache = pending_engine(Asker(ME.pid, ME.start))
    make(cache=cache)[0].get("host")
    assert "pending save to vault: waiting (asked by the same process" in (
        caplog.text
    )
    assert "sesscred save host" in caplog.text
    cache = pending_engine(Asker(ME.pid, ME.start, retries=True))
    make(cache=cache, asker=OTHER)[0].get("other")
    assert "waiting (it is still running, less than 10s)" in caplog.text


# Credentials given by programs (Engine.put) ---------------------------------


def test_put_caches_and_offers_a_save():
    cache = MemoryCache()
    e, p = make(cache=cache, forms=[None])
    assert e.put("index.example.com", "alice", "tok").ok
    assert cache.get("index.example.com").password == "tok"
    _, req, fields = forms(p)[0]
    assert "password just given to sesscred for alice" in req.message
    assert fields[-1].key == "when"


def test_put_of_a_working_credential_saves_at_once():
    e, p = make(forms=[{}])
    assert e.put("git.example.com", "alice", "pw", works=True).source == (
        "vault"
    )
    assert "when" not in [f.key for f in forms(p)[0][2]]
    assert len(Vault.saves) == 1


def test_put_confirms_a_pending_save_of_the_same_password():
    cache = pending_engine(Asker(ME.pid, ME.start))
    e, p = make(cache=cache)
    assert e.put("host", "alice", "pw", works=True).source == "vault"
    assert forms(p) == [] and len(Vault.saves) == 1
    assert cache.get("host").pending is None
    # Unknown to work (python-keyring): nothing written, nothing asked.
    Vault.items, Vault.saves = {}, []
    cache = pending_engine(Asker(ME.pid, ME.start))
    e, p = make(cache=cache)
    e.put("host", "alice", "pw")
    assert forms(p) == [] and cache.get("host").pending


def test_put_of_a_new_password_offers_to_update_the_item():
    Vault.items["r"] = ("host", "alice", "old", {"label": "NAS"})
    cache = MemoryCache()
    make(cache=cache)[0].get("host")
    e, p = make(cache=cache, confirms=[True])
    e.put("host", "alice", "new", works=True)
    assert Vault.updates == [("r", "host", "alice", "new")]
    assert cache.get("host").password == "new"


def test_put_known_only_ignores_unknown_credentials():
    cache = MemoryCache()
    e, p = make(cache=cache, forms=[{}])
    r = e.put("github.com", "alice", "token", works=True, known=True)
    assert r.status is Status.NOT_FOUND and cache.get("github.com") is None
    assert forms(p) == [] and Vault.saves == []
    # A different password than the cached one: also not sesscred's.
    make("", cache=cache, answers=[Answer("alice", "mine")])[0].get("gh")
    e, p = make(cache=cache)
    e.put("gh", "alice", "theirs", works=True, known=True)
    assert cache.get("gh").password == "mine" and forms(p) == []


def test_put_is_refused_for_a_blocked_requester():
    rules = '[program.evil]\npath = "/bin/x"\n[[rule]]\nprogram = "evil"\n'
    cfg = allowing(SAVE, rules + 'action = "deny"\n')
    e = Engine(cfg, cache=MemoryCache(), prompter=FakePrompter(),
               requester=requester("/bin/x"),
               asker=Asker(ME.pid, ME.start))  # fmt: skip
    assert e.put("host", "alice", "pw").status is Status.DENIED


def test_a_store_not_asked_is_not_offered_to_save_in(monkeypatch, caplog):
    from sesscred.errors import StoreNotRunning

    def down(self, domain, user, lookup):
        raise StoreNotRunning("not running")

    monkeypatch.setattr(Vault, "find", down)
    # "Type it" to the store question, then the password.
    e, p = make(answers=[Answer("alice", "pw")], confirms=[True],
                forms=[{"label": "mine", "when": "now"}])  # fmt: skip
    caplog.set_level("DEBUG", logger="sesscred")
    r = e.get("host")
    assert r.ok and r.credential.password == "pw"
    # It may hold the password already, and saving there fails anyway.
    assert forms(p) == [] and Vault.saves == []
    assert "not offered to save in (not running or locked): vault" in (
        caplog.text
    )


def test_a_locked_store_not_waited_for_is_not_offered(monkeypatch):
    from sesscred.errors import StoreLocked

    def locked(self, domain, user, lookup):
        raise StoreLocked("locked", waited=False)  # unlock = false

    monkeypatch.setattr(Vault, "find", locked)
    # No question: no unlock dialog to wait for; typed at once.
    e, p = make(answers=[Answer("alice", "pw")],
                forms=[{"label": "mine", "when": "now"}])  # fmt: skip
    assert e.get("host").ok
    assert [a[0] for a in p.asked] == ["credentials"]
    assert Vault.saves == []


def test_a_store_failing_otherwise_is_still_offered(monkeypatch):
    def refused(self, domain, user, lookup):
        raise StoreUnavailable("the connection was not approved")

    monkeypatch.setattr(Vault, "find", refused)
    # Saving may ask for the approval again: offered.
    e, p = make(answers=[Answer("alice", "pw")],
                forms=[{"label": "mine", "when": "now"}])  # fmt: skip
    assert e.get("host").ok
    assert [s[:3] for s in Vault.saves] == [("host", "alice", "pw")]


def test_a_store_that_recovers_is_offered(monkeypatch):
    from sesscred.errors import StoreLocked

    errors = [StoreLocked("stayed locked")]

    def find(self, domain, user, lookup):
        if errors:
            raise errors.pop(0)
        return None  # unlocked now: not there

    def broken(self, domain, user, lookup):
        raise StoreUnavailable("broken")  # keeps the typing dialog's note

    monkeypatch.setattr(Vault, "find", find)
    monkeypatch.setattr(ReadOnly, "find", broken)
    text = '[defaults]\nstores = ["vault", "readonly"]\nsave = ["vault"]\n'
    # "Try again" (the default), then the password.
    e, p = make(text, answers=[Answer("alice", "pw")], confirms=[False],
                forms=[{"label": "mine", "when": "now"}])  # fmt: skip
    assert e.get("host").ok
    assert [s[:3] for s in Vault.saves] == [("host", "alice", "pw")]


# Another query meanwhile ----------------------------------------------------


def before_lock(engine, action):
    """Run ``action`` once, when ``engine`` is about to take the session
    lock: what another process does while this one waits for it."""
    real, todo = engine.lock, [action]

    def lock():
        if todo:
            todo.pop()()
        return real()

    engine.lock = lock


def cache_new(cache, password="new", **pending):
    from dataclasses import replace

    from sesscred.cache import make_entry

    entry = make_entry("host", "alice", password, "prompt")
    cache.put(replace(entry, pending=pending or None))


def test_two_reuses_at_once_save_once():
    cache = pending_engine(Asker(ME.pid, ME.start))
    a, _ = make(cache=cache, asker=OTHER)
    b, _ = make(cache=cache, asker=Asker(ME.pid + 2, 1))
    before_lock(a, lambda: b.get("host"))
    assert a.get("host").credential.password == "pw"
    assert len(Vault.saves) == 1 and cache.get("host").source == "vault"


def test_a_password_replaced_meanwhile_is_not_saved_nor_put_back():
    cache = pending_engine(Asker(ME.pid, ME.start))
    e, _ = make(cache=cache, asker=OTHER)
    before_lock(e, lambda: cache_new(cache))
    e.get("host")
    assert Vault.saves == [] and cache.get("host").password == "new"


def test_forgotten_while_its_save_form_is_open_stays_forgotten():
    cache = MemoryCache()
    cache_new(cache, "pw")
    e, p = make(cache=cache)

    def ask_form(req, fields):
        e.forget("host")
        return {f.key: f.default for f in fields}

    p.ask_form = ask_form
    assert e.save("host").ok
    assert len(Vault.saves) == 1 and cache.get("host") is None


def test_the_verdict_is_on_the_pending_save_written():
    # sudo ended: its password was accepted. While this query waits for
    # the lock, a new one is typed for another sudo, still running.
    cache = pending_engine(Asker(ME.pid, ME.start + 1, retries=True))
    e, _ = make(cache=cache, asker=OTHER)
    pending = dict(cache.get("host").pending, start=ME.start)
    before_lock(e, lambda: cache_new(cache, "unproven", **pending))
    e.get("other")
    assert Vault.saves == []
    hit = cache.get("host")
    assert hit.password == "unproven" and hit.pending == pending
