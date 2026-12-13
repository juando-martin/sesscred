# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Rules deciding in the engine, and the commands that show them
(DESIGN §7b.5)."""

import os
import subprocess
import sys
from pathlib import Path

import pytest
from helpers import allowing

from sesscred.cache import make_entry
from sesscred.cache.memory import MemoryCache
from sesscred.engine import Engine, Status
from sesscred.prompt import EXTRA, NO, YES, Answer, Prompter, Request
from sesscred.recognize import facts
from sesscred.requester import Requester
from sesscred.stores import Found, Reader, register, unregister
from test_session_allow import fp, terminal_chain

SESSCRED = str(Path(sys.executable).parent / "sesscred")


def rule(*lines):
    """A [[rule]] table."""
    return "[[rule]]\n" + "".join(line + "\n" for line in lines)


def test_requester_command(write_config):
    rules = (
        rule('domain = "nas"', 'action = "allow"')
        + rule('domain = "db"', 'user = "bob"', 'action = "allow"')
        + rule('domain = "db"', 'action = "deny"')
    )
    cfg = write_config("", rules='otherwise = "ask"\n' + rules)

    def run(*args):
        return subprocess.run(
            [SESSCRED, "requester", "-c", str(cfg), *args],
            capture_output=True, text=True, env=dict(os.environ),
        )  # fmt: skip

    out = run("show", "nas", "alice").stdout
    assert "Permission: allow (rule 1 says allow)" in out
    out = run("show", "other").stdout
    assert 'Permission: ask (no rule covers it; otherwise = "ask")' in out
    assert "unknown user" not in out
    out = run("show", "db").stdout
    assert "Permission: deny" in out and "possibly: allow, deny" in out
    assert "? rule 2" in out and "the user is not known yet" in out
    assert "Permission" not in run().stdout and "Started from:" in run().stdout
    assert run("clear", "nas").returncode == 2
    assert "Permission: allow" in run("show", "-v", "nas").stdout
    assert run("recent").returncode == 0
    r = subprocess.run([SESSCRED, "rule", "-c", str(cfg), "explain", "db",
                        "bob"], capture_output=True, text=True)  # fmt: skip
    assert "Permission: allow (rule 2 says allow)" in r.stdout, r.stderr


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


ASK = 'otherwise = "ask"\n'
DENY_ALICE = ASK + rule(
    'tool = "sudo"', 'domain = "nas"', 'user = "alice"', 'action = "deny"'
)
VAULT = '[defaults]\nstores = ["vault"]\n'


def engine(rules=ASK, answer=None, *choices, cache=None, text=""):
    cfg = allowing(text, rules)
    raw = tuple(terminal_chain())
    user = User(answer, *choices)
    cache = MemoryCache() if cache is None else cache
    e = Engine(cfg, cache=cache, prompter=user,
               requester=Requester(facts(raw), raw))  # fmt: skip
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
    e, u, cache = engine(DENY_ALICE.replace(ASK, ""), text=VAULT)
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
    rules = 'otherwise = "deny"\n' + rule(
        'domain = "nas"', 'user = "alice"', 'action = "allow"'
    )
    e, u, _ = engine(rules, text=VAULT)
    assert e.get("nas").ok and not u.questions
    assert engine(rules, text=VAULT)[0].get("nas", "bob").status is (
        Status.DENIED
    )
    other = rules.replace("alice", "bob")
    assert engine(other, text=VAULT)[0].get("nas").status is Status.DENIED
    assert engine(rules, text=VAULT)[0].get("x").status is Status.DENIED
    e, u, cache = engine(rules, Answer("eve", "x"))
    assert e.get("nas").status is Status.DENIED and cache.get("nas") is None


def test_typing_under_deny_is_not_shown():
    e, u, _ = engine(rule('domain = "nas"', 'action = "deny"'), TYPED)
    assert e.get("nas").status is Status.DENIED and not u.typing


def test_typing_under_allow_offers_nothing():
    e, u, cache = engine(rule('domain = "nas"', 'action = "allow"'),
                         TYPED_SESSION)  # fmt: skip
    assert e.get("nas").ok and not u.typing[0].offer_session
    assert cache.get("nas").allowed == ()


def test_typing_under_ask_once():
    e, u, cache = engine(ASK, TYPED)
    assert e.get("nas").ok and u.typing[0].offer_session
    assert not u.questions  # the typing dialog was the confirmation
    assert cache.get("nas").allowed == ()
    e, u, _ = engine(ASK, None, NO, cache=cache)
    assert e.get("nas").status is Status.DENIED and len(u.questions) == 1


def test_typing_under_ask_this_session():
    e, u, cache = engine(ASK, TYPED_SESSION)
    assert e.get("nas").ok
    assert cache.get("nas").allowed == (fp(terminal_chain()),)
    e, u, _ = engine(ASK, None, cache=cache)
    assert e.get("nas").ok and not u.questions
    # A session allow lifts an ask, never a deny.
    e, u, _ = engine(DENY_ALICE, None, cache=cache)
    assert e.get("nas").status is Status.DENIED


@pytest.mark.parametrize("line", ["allow_session = false", "cache = false"])
def test_session_not_offered_is_not_granted(line):
    e, u, cache = engine(ASK, TYPED_SESSION, text=f"[defaults]\n{line}\n")
    assert e.get("nas").ok and not u.typing[0].offer_session
    hit = cache.get("nas")
    assert hit is None or hit.allowed == ()


def test_ask_without_a_dialog_refuses():
    from helpers import requester

    cfg = allowing("[prompt]\nui = []\n", ASK)
    e = Engine(cfg, cache=cached(), prompter=None, requester=requester())
    assert e.get("nas").status is Status.DENIED


def test_store_under_ask():
    for choice, ok in ((YES, True), (EXTRA, True), (NO, False)):
        e, u, _ = engine(ASK, None, choice, text=VAULT)
        assert e.get("nas").ok is ok and len(u.questions) == 1


def test_ask_for_the_typed_user_offers_the_session():
    text = rule('domain = "nas"', 'user = "alice"', 'action = "ask"') + rule(
        'domain = "nas"', 'action = "allow"'
    )
    e, u, cache = engine(text, TYPED_SESSION)
    assert e.get("nas").ok and u.typing[0].offer_session
    assert cache.get("nas").allowed == (fp(terminal_chain()),)
    e, u, cache = engine(text, Answer("bob", "x", True))
    assert e.get("nas").ok and cache.get("nas").allowed == ()


def test_typed_and_denied_is_recorded_as_denied(monkeypatch):
    for answer, text, how in (
        (TYPED, DENY_ALICE, "denied"),
        (TYPED, ASK, "typed"),
        (None, ASK, "cancelled"),
    ):
        remember = "[prompt]\nremember_requests = true\n"
        e, _, _ = engine(text, answer, text=remember)
        seen = []
        monkeypatch.setattr(e, "_remember", lambda d, u, h: seen.append(h))
        e.get("nas")
        assert seen == [how]


def test_cached_confirmation_holds_the_lock_and_looks_again(monkeypatch):
    """Parallel requests show one dialog at a time, and a session allow
    given to the first one counts for the others."""
    cache = cached()
    e, u, _ = engine(ASK, None, EXTRA, cache=cache)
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
    e, u, _ = engine(ASK, None, cache=cache)
    allowed = engine(ASK, None, EXTRA, cache=cache)[0]

    class Waiting(Lock):
        def __enter__(self):
            assert allowed.get("nas").ok

    monkeypatch.setattr(e, "lock", Waiting)
    Waiting.__exit__ = lambda self, *exc: None
    assert e.get("nas").ok and not u.questions


def test_allowed_cache_hits_need_no_lock(monkeypatch):
    e, _, _ = engine('otherwise = "allow"\n', cache=cached())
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


def test_recorded_requests_say_what_the_rules_decide_now():
    from sesscred.cli import _with_rulings
    from sesscred.recent import Seen, SeenProcess

    sudo = SeenProcess("sudo", "mount /nas", False, False, ("mount", "/nas"))
    script = SeenProcess("/home/alice/bin/nas.sh", "", True, True, ())
    seen = [
        Seen(0, "nas", "alice", (sudo, script), "w", "allowed",
             origin="terminal", tool="sudo"),
        Seen(0, "other", None, (script,), "w", "denied"),
    ]  # fmt: skip
    rules = ASK + '[program.nas]\npath = "/home/alice/bin/nas.sh"\n' + rule(
        'program = "nas"', 'tool = "sudo"', 'command = "mount *"',
        'from = "terminal"', 'action = "allow"',
    )  # fmt: skip
    out = _with_rulings(allowing("", rules), seen, ["a", "b"])
    assert out == ["a\n      now: allow (rule 1)",
                   "b\n      now: ask (otherwise)"]  # fmt: skip


def test_a_record_of_0_10_finds_its_tool():
    """0.10 recorded no tool: a sudo it could not read is taken for the
    tool, as recognition would; a program of the same name elsewhere is
    not."""
    from sesscred.recent import _decode
    from sesscred.rules import Request as Asked
    from sesscred.rules import decide

    def item(path, verified, **kw):
        return {
            "time": 0, "domain": "nas", "user": "alice", "words": "w",
            "answer": "allowed", **kw,
            "processes": [{"path": path, "args": "-A ls",
                           "verified": verified}],
        }  # fmt: skip

    assert _decode(item("sudo", False)).tool == "sudo"
    assert _decode(item("/usr/bin/sudo", True)).tool == "sudo"
    assert _decode(item("/home/alice/bin/sudo", True)).tool is None
    assert _decode(item("sudo", False, tool=None)).tool is None  # 0.11
    s = _decode(item("sudo", False))
    rules = ASK + rule('tool = "sudo"', 'action = "allow"')
    cfg = allowing("", rules)
    r = decide(cfg.rules.rules, cfg.rules.programs,
               Asked(s.facts(), "nas", "alice"), "ask")  # fmt: skip
    assert r.decision.value == "allow"
