# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Permissions of requester definitions (DESIGN §7)."""

import itertools
import os
import subprocess
import sys
from pathlib import Path

import pytest

from sesscred.cache.memory import MemoryCache
from sesscred.cache import make_entry
from sesscred.config import EXAMPLE, describe_catch_all, explain, parse
from sesscred.engine import Engine, Status
from sesscred.errors import ConfigError
from sesscred.policy import Decision, decide
from sesscred.process import requester_chain
from sesscred.prompt import EXTRA, NO, YES, Answer, Prompter, Request
from sesscred.requester import Requester
from sesscred.stores import Found, Reader, register, unregister
from test_session_allow import fp, terminal_chain

SESSCRED = str(Path(sys.executable).parent / "sesscred")
ALLOW, ASK, DENY = Decision.ALLOW, Decision.ASK, Decision.DENY


def rule(text, matched=None, domain="nas", user="alice"):
    cfg = parse(text)
    defs = [d for d in cfg.definitions if matched is None or d.name in matched]
    results = {
        decide(cfg.resolve(domain, user).policy, p, domain, user)
        for p in itertools.permutations(defs)
    }
    assert len(results) == 1  # no order matters
    return results.pop()


def req(name, *lines):
    return f'[requester.{name}]\nchain = ["sudo"]\n' + "".join(
        line + "\n" for line in lines
    )


# Decision --------------------------------------------------------------------


def test_catch_all():
    assert rule("").decision is ASK
    for word in ("ask", "allow", "deny"):
        r = rule(f'[defaults]\notherwise = "{word}"\n')
        assert r.decision is Decision(word) and r.rule == "otherwise"


def test_label_only_changes_nothing():
    assert rule(req("a", 'label = "A"', "priority = 100")).rule == "otherwise"


@pytest.mark.parametrize("word", ["deny", "ask", "allow"])
def test_one_verdict(word):
    r = rule(req("a", f'{word} = ["n*"]'))
    assert (r.decision, r.rule) == (Decision(word), "priority")
    assert r.requester.name == "a"
    assert rule(req("a", f'{word} = ["x"]')).rule == "otherwise"


def test_strictest_list_of_one_requester():
    both = req("a", 'allow = ["*"]', 'ask = ["nas"]')
    assert rule(both).decision is ASK
    assert rule(both + 'deny = ["n?s", "nas"]\n').decision is DENY
    assert rule(both, domain="other").decision is ALLOW


def test_priority_and_ties():
    low = req("a", 'deny = ["*"]')
    r = rule(low + req("b", 'allow = ["nas"]', "priority = 60"))
    assert r.decision is ALLOW and [d.name for d in r.overridden] == ["a"]
    assert rule(low + req("b", 'allow = ["nas"]')).decision is DENY
    tie = req("a", 'allow = ["*"]') + req("b", 'ask = ["*"]')
    assert rule(tie).decision is ASK


def test_final():
    text = req("a", 'deny = ["nas"]', "final = true", "priority = 0") + req(
        "b", 'allow = ["*"]', "priority = 100"
    )
    r = rule(text)
    assert (r.decision, r.rule) == (DENY, "final")
    # Only where it denies.
    assert rule(text, domain="x").decision is ALLOW
    trusted = '[defaults]\ntrusted = ["b"]\n' + text
    assert rule(trusted).decision is DENY


def test_trusted_and_blocked():
    text = req("a", 'deny = ["*"]', "priority = 100")
    r = rule('[defaults]\ntrusted = ["a"]\n' + text)
    assert (r.decision, r.rule) == (ALLOW, "trusted")
    text = req("a", 'allow = ["*"]')
    r = rule('[defaults]\ntrusted = ["a"]\nblocked = ["a"]\n' + text)
    assert (r.decision, r.rule) == (DENY, "blocked")


def test_user():
    text = req("a", 'deny = [{ domain = "nas", user = "alice" }]')
    assert rule(text).decision is DENY
    assert rule(text, user="bob").decision is ASK
    assert rule(text, user=None).decision is ASK


def test_provisional_deny():
    text = '[defaults]\notherwise = "deny"\n'
    assert not rule(text, user=None).provisional
    text += req("a", 'allow = [{ domain = "nas", user = "alice" }]')
    r = rule(text, user=None)
    assert r.decision is DENY and r.provisional
    assert not rule(text, user="bob").provisional
    assert rule(text, user="alice").decision is ALLOW
    blocked = text.replace("deny", 'deny"\nblocked = ["a"]#', 1)
    r = rule(blocked, user=None)
    assert r.rule == "blocked" and not r.provisional


def test_provisional_only_if_a_user_could_lift_it():
    bob = 'allow = [{ domain = "nas", user = "bob" }]'
    assert not rule(req("a", 'deny = ["*"]', bob), user=None).provisional
    low = req("a", 'deny = ["*"]', "priority = 100") + req("b", bob)
    assert not rule(low, user=None).provisional
    high = req("a", 'deny = ["*"]') + req("b", bob, "priority = 60")
    r = rule(high, user=None)
    assert r.provisional and r.possible == {DENY, ALLOW}
    final = high.replace('deny = ["*"]', 'deny = ["*"]\nfinal = true')
    assert not rule(final, user=None).provisional


# Configuration ---------------------------------------------------------------


@pytest.mark.parametrize(
    "lines,fragment",
    [
        ("priority = 101", "between 0 and 100"),
        ("priority = true", "expected an integer"),
        ('deny = "nas"', "expected a list"),
        ("ask = [3]", "item 1: expected a domain pattern"),
        ('allow = [{ domain = "nas" }]', 'missing "user"'),
        ('allow = [{ domain = "nas", usr = "a" }]', 'did you mean "user"'),
        ('allow = [{ domain = 3, user = "a" }]', "expected a pattern"),
        ('allow = [{ domain = "nas", user = 3 }]', "expected a string"),
        ("final = true", "final needs a deny"),
        ("final = true\ndeny = []", "final needs a deny"),
        ("final = 1", "expected true or false"),
    ],
)
def test_problems(lines, fragment):
    with pytest.raises(ConfigError, match=fragment):
        parse(req("a", lines))


def test_confirm_is_the_old_name():
    def get(text, domain="nas"):
        return parse(text).resolve(domain).policy.otherwise

    assert get("[defaults]\nconfirm = true\n") == "ask"
    assert get("[defaults]\nconfirm = false\n") == "allow"
    block = '[[credential]]\ndomain = "nas"\n'
    old, new = "[defaults]\nconfirm = {}\n", '[defaults]\notherwise = "{}"\n'
    # The block wins, whichever name each uses.
    assert get(new.format("deny") + block + "confirm = false\n") == "allow"
    assert get(old.format("false") + block + 'otherwise = "deny"\n') == "deny"
    assert get(old.format("false") + block) == "allow"
    with pytest.raises(ConfigError, match="otherwise replaces confirm"):
        parse('[defaults]\nconfirm = true\notherwise = "ask"\n')
    with pytest.raises(ConfigError, match="confirm: expected true or false"):
        parse(block + 'confirm = "yes"\n')
    with pytest.raises(ConfigError, match='expected one of "ask"'):
        parse('[defaults]\notherwise = "maybe"\n')


def test_explain_and_note():
    text = req("low", 'ask = ["*"]', "priority = 10") + req(
        "high",
        'deny = [{ domain = "nas", user = "bob" }]',
        "final = true",
    )
    lines = explain(parse(text), "nas")
    assert lines[-2:] == ["   50 high: deny bob@nas  final",
                          "   10 low: ask *"]  # fmt: skip
    assert "high" not in "".join(explain(parse(text), "nas", "alice"))
    assert describe_catch_all(parse(""))
    assert not describe_catch_all(parse("[defaults]\nconfirm = true\n"))
    assert not describe_catch_all(parse(EXAMPLE))


def test_requester_command(write_config):
    cfg = write_config(
        '[requester.any]\nchain = ["..."  , "*"]\nallow = ["nas"]\n'
        "priority = 60\n"
        '[requester.db]\nchain = ["...", "*"]\ndeny = ["db"]\npriority = 10\n'
        '[requester.bob]\nchain = ["*"]\n'
        'allow = [{ domain = "db", user = "bob" }]\n'
        '[requester.no]\nchain = ["*"]\ndeny = ["nas"]\n'
    )

    def run(*args):
        return subprocess.run(
            [SESSCRED, "requester", "-c", str(cfg),
             *args],
            capture_output=True, text=True, env=dict(os.environ),
        )  # fmt: skip

    out = run("show", "nas", "alice").stdout
    assert 'Permission: allow (allow of requester "any" (priority 60))' in out
    assert "it overrides: no" in out
    assert "Permission: ask" in run("show", "other").stdout
    assert "unknown user" not in run("show", "other").stdout
    out = run("show", "db").stdout
    assert "Permission: deny" in out and "possibly: allow, deny" in out
    assert "Permission" not in run().stdout
    assert run("clear", "nas").returncode == 2
    assert "Permission: allow" in run("show", "-v", "nas").stdout
    assert "Permission: allow" in run("show", "-c", str(cfg), "nas").stdout
    assert run("recent").returncode == 0


# Engine ----------------------------------------------------------------------


class User(Prompter):
    name = "user"

    def __init__(self, answer=None, *choices):
        self.answer, self.choices = answer, list(choices)
        self.typing, self.questions = [], []

    @classmethod
    def usable(cls):
        return True

    def ask_credentials(self, req):
        self.typing.append(req)
        return self.answer

    def confirm(self, req):
        return False

    def choose(self, req, extra=None, more=None):
        self.questions.append(req)
        return self.choices.pop(0) if self.choices else NO

    def ask_text(self, req, secret=True):
        return None


class Vault(Reader):
    def find(self, domain, user, lookup):
        return Found("alice", "from-vault", "NAS")


@pytest.fixture(autouse=True)
def vault():
    register("vault", Vault)
    yield
    unregister("vault")


DENY_ALICE = req("a", 'deny = [{ domain = "nas", user = "alice" }]')
VAULT = '[defaults]\nstores = ["vault"]\notherwise = "allow"\n'


def engine(text="", answer=None, *choices, cache=None):
    cfg = parse(text)
    raw = tuple(terminal_chain())
    user = User(answer, *choices)
    cache = MemoryCache() if cache is None else cache
    e = Engine(
        cfg, cache=cache, prompter=user,
        requester=Requester(tuple(requester_chain(raw)), cfg.definitions, raw),
    )  # fmt: skip
    return e, user, cache


def cached():
    cache = MemoryCache()
    cache.put(make_entry("nas", "alice", "pw", "prompt"))
    return cache


TYPED = Answer("alice", "typed")
TYPED_SESSION = Answer("alice", "typed", True)


def test_late_deny_from_the_cache():
    for user in (None, "alice"):
        e, u, _ = engine(DENY_ALICE, cache=cached())
        assert e.get("nas", user).status is Status.DENIED
        assert not u.questions and not u.typing


def test_late_deny_on_retry_keeps_the_entry():
    e, u, cache = engine(DENY_ALICE, TYPED, cache=cached())
    assert e.get("nas", retry=True).status is Status.DENIED
    assert cache.get("nas") is not None and not u.typing


def test_late_deny_from_a_store():
    e, u, cache = engine(VAULT + DENY_ALICE)
    assert e.get("nas").status is Status.DENIED
    assert cache.get("nas") is None and not u.questions and not u.typing


def test_late_deny_after_typing():
    e, u, cache = engine(DENY_ALICE, TYPED_SESSION)
    r = e.get("nas")
    assert r.status is Status.DENIED and r.credential is None
    assert cache.get("nas") is None and len(u.typing) == 1


def test_denied_put_and_save():
    e, _, cache = engine(DENY_ALICE)
    assert e.put("nas", "alice", "pw").status is Status.DENIED
    assert cache.get("nas") is None
    e, _, _ = engine(DENY_ALICE, cache=cached())
    assert e.save("nas").status is Status.DENIED


def test_provisional_deny_waits_for_the_user():
    text = '[defaults]\notherwise = "deny"\nstores = ["vault"]\n' + req(
        "a", 'allow = [{ domain = "nas", user = "alice" }]'
    )
    e, u, _ = engine(text)
    assert e.get("nas").ok and not u.questions
    assert engine(text)[0].get("nas", "bob").status is Status.DENIED
    other = text.replace("alice", "bob")
    assert engine(other)[0].get("nas").status is Status.DENIED
    assert engine(text)[0].get("x").status is Status.DENIED
    typed = text.replace('stores = ["vault"]\n', "")
    e, u, cache = engine(typed, Answer("eve", "x"))
    assert e.get("nas").status is Status.DENIED and cache.get("nas") is None


def test_typing_under_deny_is_not_shown():
    e, u, _ = engine(req("a", 'deny = ["nas"]'), TYPED)
    assert e.get("nas").status is Status.DENIED and not u.typing


def test_typing_under_allow_offers_nothing():
    e, u, cache = engine(req("a", 'allow = ["nas"]'), TYPED_SESSION)
    assert e.get("nas").ok and not u.typing[0].offer_session
    assert cache.get("nas").allowed == ()


def test_typing_under_ask_once():
    e, u, cache = engine("", TYPED)
    assert e.get("nas").ok and u.typing[0].offer_session
    assert not u.questions  # the typing dialog was the confirmation
    assert cache.get("nas").allowed == ()
    e, u, _ = engine("", None, NO, cache=cache)
    assert e.get("nas").status is Status.DENIED and len(u.questions) == 1


def test_typing_under_ask_this_session():
    e, u, cache = engine("", TYPED_SESSION)
    assert e.get("nas").ok
    assert cache.get("nas").allowed == (fp(terminal_chain()),)
    e, u, _ = engine("", None, cache=cache)
    assert e.get("nas").ok and not u.questions
    # A session allow lifts an ask, never a deny.
    e, u, _ = engine(DENY_ALICE, None, cache=cache)
    assert e.get("nas").status is Status.DENIED


@pytest.mark.parametrize("line", ["allow_session = false", "cache = false"])
def test_session_not_offered_is_not_granted(line):
    e, u, cache = engine(f"[defaults]\n{line}\n", TYPED_SESSION)
    assert e.get("nas").ok and not u.typing[0].offer_session
    hit = cache.get("nas")
    assert hit is None or hit.allowed == ()


def test_ask_without_a_dialog_refuses():
    cfg = parse("[prompt]\nui = []\n")
    e = Engine(cfg, cache=cached(), prompter=None, requester=Requester((), ()))
    assert e.get("nas").status is Status.DENIED


def test_store_under_ask():
    for choice, ok in ((YES, True), (EXTRA, True), (NO, False)):
        e, u, _ = engine('[defaults]\nstores = ["vault"]\n', None, choice)
        assert e.get("nas").ok is ok and len(u.questions) == 1


def test_ask_for_the_typed_user_offers_the_session():
    text = req(
        "a", 'allow = ["nas"]', 'ask = [{ domain = "nas", user = "alice" }]'
    )
    e, u, cache = engine(text, TYPED_SESSION)
    assert e.get("nas").ok and u.typing[0].offer_session
    assert cache.get("nas").allowed == (fp(terminal_chain()),)
    e, u, cache = engine(text, Answer("bob", "x", True))
    assert e.get("nas").ok and cache.get("nas").allowed == ()


def test_typed_and_denied_is_recorded_as_denied(monkeypatch):
    for answer, text, how in (
        (TYPED, DENY_ALICE, "denied"),
        (TYPED, "", "typed"),
        (None, "", "cancelled"),
    ):
        e, _, _ = engine("[prompt]\nremember_requests = true\n" + text, answer)
        seen = []
        monkeypatch.setattr(e, "_remember", lambda d, u, h: seen.append(h))
        e.get("nas")
        assert seen == [how]


def test_cached_confirmation_holds_the_lock_and_looks_again(monkeypatch):
    """Parallel requests show one dialog at a time, and a session allow
    given to the first one counts for the others."""
    cache = cached()
    e, u, _ = engine("", None, EXTRA, cache=cache)
    held = []

    class Lock:
        def __enter__(self):
            held.append(True)

        def __exit__(self, *exc):
            held.pop()

    choose = u.choose
    monkeypatch.setattr(e, "lock", Lock)
    monkeypatch.setattr(
        u, "choose", lambda *a: (held == [True] or 1 / 0) and choose(*a)
    )
    assert e.get("nas").ok and len(u.questions) == 1

    # While the second one waits for the lock, the first is allowed.
    cache = cached()
    e, u, _ = engine("", None, cache=cache)
    allowed = engine("", None, EXTRA, cache=cache)[0]

    class Waiting(Lock):
        def __enter__(self):
            assert allowed.get("nas").ok

    monkeypatch.setattr(e, "lock", Waiting)
    Waiting.__exit__ = lambda self, *exc: None
    assert e.get("nas").ok and not u.questions


def test_allowed_cache_hits_need_no_lock(monkeypatch):
    e, _, _ = engine('[defaults]\notherwise = "allow"\n', cache=cached())
    monkeypatch.setattr(e, "lock", lambda: 1 / 0)
    assert e.get("nas").ok


# Dialogs ---------------------------------------------------------------------


def dialog(cls, monkeypatch, out, offer, user="alice"):
    calls = []

    def run(self, args, req):
        calls.append(args)
        return 0, out

    monkeypatch.setattr(cls, "run", run)
    return (
        cls().ask_credentials(
            Request("t", "m", user=user, timeout=5, offer_session=offer)
        ),
        calls[0],
    )


@pytest.mark.parametrize("tool", ["ZenityPrompter", "YadPrompter"])
@pytest.mark.parametrize(
    "value,session",
    [("This session", True), ("Once", False), ("", False), ("other", False)],
)
def test_forms_offer_the_session(tool, value, session, monkeypatch):
    from sesscred.prompt import gui

    cls = getattr(gui, tool)
    tail = "\x1f\n" if tool == "YadPrompter" else "\n"
    answer, args = dialog(cls, monkeypatch, f"pw\x1f{value}{tail}", True)
    assert answer == Answer("alice", "pw", session)
    assert any("Allow" in a for a in args)
    answer, _ = dialog(
        cls, monkeypatch, f"bob\x1fpw\x1f{value}{tail}", True, None
    )
    assert answer == Answer("bob", "pw", session)
    # Not offered: a third value is malformed, not a choice.
    answer, args = dialog(cls, monkeypatch, f"pw\x1fThis session{tail}", False)
    assert answer is None and not any("Allow" in a for a in args)


def test_kdialog_means_once(monkeypatch):
    from sesscred.prompt import gui

    answer, _ = dialog(gui.KdialogPrompter, monkeypatch, "pw\n", True)
    assert answer == Answer("alice", "pw", False)


@pytest.mark.parametrize("reply,session", [("y", True), ("", False)])
def test_terminal_asks_for_the_session(reply, session, monkeypatch):
    from sesscred.prompt import tty

    master, slave = os.openpty()
    monkeypatch.setattr(tty, "TTY", os.ttyname(slave))
    lines, flushed = ["pw", reply], []
    monkeypatch.setattr(
        tty._Terminal, "readline", lambda self, echo: lines.pop(0)
    )
    monkeypatch.setattr(
        tty._Terminal, "flush_input", lambda self: flushed.append(len(lines))
    )
    req = Request("t", "m", user="alice", timeout=5, offer_session=True)
    try:
        answer = tty.TtyPrompter().ask_credentials(req)
    finally:
        os.close(master)
        os.close(slave)
    assert flushed == [1]  # between the password and the question
    assert answer == Answer("alice", "pw", session)


@pytest.mark.parametrize("error", ["cancelled", "interrupt"])
def test_terminal_session_question_unanswered(error, monkeypatch):
    from sesscred.prompt import tty

    master, slave = os.openpty()
    monkeypatch.setattr(tty, "TTY", os.ttyname(slave))
    lines = ["pw"]

    def readline(self, echo):
        if lines:
            return lines.pop()
        raise tty.Cancelled if error == "cancelled" else KeyboardInterrupt

    monkeypatch.setattr(tty._Terminal, "readline", readline)
    req = Request("t", "m", user="alice", timeout=5, offer_session=True)
    try:
        answer = tty.TtyPrompter().ask_credentials(req)
    finally:
        os.close(master)
        os.close(slave)
    once = Answer("alice", "pw", False)
    assert answer == (once if error == "cancelled" else None)
