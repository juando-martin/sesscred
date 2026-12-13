"""sesscred's own GTK3 dialogs: the prompter's answers, and the dialog
program under Xvfb."""

import os
import shutil
import subprocess
import sys
import time

import pytest

from sesscred.prompt import (
    ABORT,
    ALWAYS,
    EXTRA,
    MORE,
    NO,
    YES,
    Field,
    Request,
)
from sesscred.prompt import gtk as G

REQ = Request(
    title="sesscred",
    message="Password of alice\nfor nas",
    details=("Permission: ask (rule 2)",),
    timeout=30,
)


def answering(monkeypatch, answer):
    sent = []

    def run(self, request, timeout):
        sent.append(request)
        return answer

    monkeypatch.setattr(G.GtkPrompter, "run", run)
    return sent


@pytest.mark.parametrize("answer,expected,action", [
    ("yes", YES, None), ("no", NO, None), ("extra", EXTRA, None),
    ("more", MORE, None), ("always-allow", ALWAYS, "allow"),
    ("always-deny", ALWAYS, "deny"), ("abort", ABORT, None),
    ("maybe", ABORT, None), (None, ABORT, None), ({"x": 1}, ABORT, None),
])  # fmt: skip
def test_choose_maps_answers(monkeypatch, answer, expected, action):
    sent = answering(monkeypatch, answer)
    p = G.GtkPrompter()
    got = p.choose(REQ, "Allow for this session", "Save request", "Always…",
                   remember=True)  # fmt: skip
    assert got == expected and p.always_action == action
    request = sent[0]
    assert request["remember"] is True
    assert request["req"]["message"] == ["Password of alice", "for nas"]


@pytest.mark.parametrize("answer", ["extra", "more", "always-allow"])
def test_an_answer_not_offered_is_none(monkeypatch, answer):
    answering(monkeypatch, answer)
    assert G.GtkPrompter().choose(REQ) == ABORT


def test_text_is_sanitised(monkeypatch):
    sent = answering(monkeypatch, "no")
    req = Request(title="t\x1b[31m", message="a\x07b", details=("c\0d",))
    G.GtkPrompter().choose(req)
    shown = sent[0]["req"]
    assert "\x1b" not in shown["title"] and "\x07" not in shown["message"][0]
    assert "\0" not in shown["details"][0]


def test_credentials(monkeypatch):
    answering(monkeypatch, {"user": " bob ", "password": " pw ",
                            "session": True})  # fmt: skip
    a = G.GtkPrompter().ask_credentials(REQ)
    assert (a.user, a.password, a.session) == ("bob", " pw ", True)
    fixed = Request(title="t", message="m", user="alice")
    a = G.GtkPrompter().ask_credentials(fixed)
    assert a.user == "alice"  # what was typed is not taken
    for bad in (None, "pw", {"user": 1, "password": "x"}, []):
        answering(monkeypatch, bad)
        assert G.GtkPrompter().ask_credentials(REQ) is None
    answering(monkeypatch, {"user": "u", "password": "p", "session": "yes"})
    assert G.GtkPrompter().ask_credentials(REQ).session is False


def test_text_and_form(monkeypatch):
    answering(monkeypatch, "typed")
    assert G.GtkPrompter().ask_text(REQ) == "typed"
    answering(monkeypatch, 3)
    assert G.GtkPrompter().ask_text(REQ) is None
    answering(monkeypatch, ["a", "b"])
    fields = [Field("x", "X"), Field("y", "Y")]
    assert G.GtkPrompter().show_form(REQ, fields) == ["a", "b"]
    answering(monkeypatch, ["a", 2])
    assert G.GtkPrompter().show_form(REQ, fields) is None


def test_usable_needs_a_display(monkeypatch):
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    assert not G.GtkPrompter.usable()


def test_a_dialog_that_fails_is_no_answer(monkeypatch):
    monkeypatch.setattr(G, "BOOT", "import sys; sys.exit(1)")
    assert G.GtkPrompter().run({"kind": "choose"}, 5) == ABORT
    monkeypatch.setattr(G, "BOOT", "print('not json')")
    assert G.GtkPrompter().run({"kind": "choose"}, 5) == ABORT


def test_a_dialog_that_hangs_is_killed(monkeypatch):
    monkeypatch.setattr(G, "BOOT", "import time; time.sleep(60)")
    monkeypatch.setattr(G, "GRACE", 0)
    start = time.monotonic()
    assert G.GtkPrompter().run({"kind": "choose"}, 1) == ABORT
    assert time.monotonic() - start < 10


# The dialog program, under Xvfb -------------------------------------------

#: Presses a button of each dialog, after setting what ``SET`` says.
DRIVE = r"""
import json, sys
import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk
from sesscred.prompt import gtkdialog as D

script = json.loads(sys.argv[1])
def run(self):
    step = script.pop(0)
    def walk(w):
        yield w
        if isinstance(w, Gtk.Container):
            for c in w.get_children():
                yield from walk(c)
    for w in walk(self):
        radio = isinstance(w, Gtk.RadioButton)
        if radio and w.get_label() == step.get("radio"):
            w.set_active(True)
        check = isinstance(w, Gtk.CheckButton) and not radio
        if check and step.get("check"):
            w.set_active(True)
    def row(w):
        while w.get_parent() is not None and not isinstance(
                w.get_parent(), Gtk.Grid):
            w = w.get_parent()
        if w.get_parent() is None:
            return 0
        return w.get_parent().child_get_property(w, "top-attach")
    entries = [w for w in walk(self) if isinstance(w, Gtk.Entry)]
    for w, text in zip(sorted(entries, key=row), step.get("type", [])):
        w.set_text(text)
    return step["response"]
Gtk.Dialog.run = run
requests = json.loads(sys.stdin.read())
out = []
for r in requests:
    out.append({"choose": D.choose, "credentials": D.credentials,
                "text": D.text, "form": D.form}[r["kind"]](Gtk, r))
print(json.dumps(out))
"""

REQUEST = {"title": "sesscred", "message": ["Password of alice", "for nas"],
           "details": ["Permission: ask"], "timeout": 30, "accept": "Allow",
           "reject": "Deny", "user": None, "secret": "Password",
           "offer_session": True}  # fmt: skip


@pytest.mark.skipif(not shutil.which("Xvfb"), reason="Xvfb is missing")
def test_the_dialogs_under_xvfb():
    pytest.importorskip("gi")
    import json

    confirm = {"kind": "choose", "req": REQUEST, "remember": True,
               "extra": "Allow for this session", "more": "Save request",
               "always": "always…"}  # fmt: skip
    requests = [
        confirm, confirm, confirm, confirm, confirm,
        {**confirm, "remember": False},
        {"kind": "credentials", "req": REQUEST},
        {"kind": "credentials", "req": {**REQUEST, "user": "alice",
                                        "offer_session": False}},
        {"kind": "text", "req": REQUEST, "secret": True},
        {"kind": "form", "req": REQUEST, "fields": [
            {"label": "Name", "kind": "text", "default": "x"},
            {"label": "Type", "kind": "choice", "default": "a",
             "choices": ["a", "b"]}]},
    ]  # fmt: skip
    script = [
        {"response": 1},  # Allow
        {"response": 1, "radio": "Allow for this session"},
        {"response": 1, "radio": "always…"},
        {"response": 2, "radio": "always…"},  # Deny
        {"response": -4},  # closed
        {"response": 4},  # the extra as a button
        {"response": -5, "type": ["bob", "secret"], "check": True},
        {"response": -5, "type": ["pw"]},
        {"response": -5, "type": ["free"]},
        {"response": -5, "type": ["", "b"]},
    ]
    display = f":{120 + os.getpid() % 100}"
    server = subprocess.Popen(["Xvfb", display, "-nolisten", "tcp"],
                              stderr=subprocess.DEVNULL)  # fmt: skip
    try:
        time.sleep(2)
        env = dict(os.environ, DISPLAY=display)
        out = subprocess.run(
            [sys.executable, "-c", DRIVE, json.dumps(script)],
            input=json.dumps(requests), env=env, capture_output=True,
            text=True, timeout=120,
        )  # fmt: skip
        assert out.returncode == 0, out.stderr[-3000:]
        answers = json.loads(out.stdout)
    finally:
        server.terminate()
        server.wait()
    assert answers == [
        "yes",
        "extra",
        "always-allow",
        "always-deny",
        "abort",
        "extra",
        {"user": "bob", "password": "secret", "session": True},
        {"user": "alice", "password": "pw", "session": False},
        "free",
        ["", "b"],
    ]


@pytest.mark.skipif(not shutil.which("Xvfb"), reason="Xvfb is missing")
def test_the_dialog_closes_at_its_timeout():
    pytest.importorskip("gi")
    display = f":{220 + os.getpid() % 30}"
    server = subprocess.Popen(["Xvfb", display, "-nolisten", "tcp"],
                              stderr=subprocess.DEVNULL)  # fmt: skip
    try:
        time.sleep(2)
        os.environ["DISPLAY"] = display
        req = Request(title="t", message="m", timeout=2)
        start = time.monotonic()
        assert G.GtkPrompter().choose(req) == ABORT
        assert time.monotonic() - start < 15
    finally:
        os.environ.pop("DISPLAY", None)
        server.terminate()
        server.wait()


def test_not_usable_inside_a_program_that_is_not_python(monkeypatch):
    monkeypatch.setattr(G.sys, "executable", "/usr/bin/some-app")
    assert not G.have_gtk()
    monkeypatch.setattr(G.sys, "executable", "")
    assert not G.have_gtk()


def test_the_dialog_keeps_the_packages_but_not_the_directory(monkeypatch):
    seen = {}

    class Proc:
        pid, returncode = 0, 0

        def __init__(self, args, **kw):
            seen["args"] = args

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def communicate(self, *a, **kw):
            return '{"answer": "no"}', ""

    monkeypatch.setattr(G.subprocess, "Popen", Proc)
    monkeypatch.setattr(
        G, "Focus", lambda pid: type("F", (), {"stop": lambda s: None})()
    )
    assert G.GtkPrompter().run({"kind": "choose"}, 5) == "no"
    assert seen["args"][1] == "-P" and "-I" not in seen["args"]
