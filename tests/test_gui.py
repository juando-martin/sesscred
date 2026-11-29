# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
import pytest

from sesscred.prompt import Request, gui


class Recorder:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    def __call__(self, tool, args, req):
        self.calls.append(args)
        return self.replies.pop(0)


@pytest.fixture
def fake(monkeypatch):
    def install(*replies):
        rec = Recorder(replies)
        monkeypatch.setattr(
            gui._Tool, "run", lambda self, a, r: rec(self, a, r)
        )
        return rec

    return install


REQ = Request(
    title="sesscred",
    message="Password for <b>x</b> & \\n",
    details=("Requested by:", "  evil\x1b[2J  (pid 1)"),
    timeout=30,
)


def text_arg(args):
    return next(a for a in args if a.startswith("--text="))


def test_zenity_credentials_and_escaping(fake):
    rec = fake((0, "alice\x1fs3\x1fcret\n"), (0, "pw\n"), (1, ""))
    z = gui.ZenityPrompter()
    assert z.ask_credentials(REQ) is None  # 3 fields: malformed, refused
    rec.replies = [(0, "alice\x1fpw\n")]
    answer = z.ask_credentials(REQ)
    assert (answer.user, answer.password) == ("alice", "pw")
    text = text_arg(rec.calls[-1])
    assert "&lt;b&gt;x&lt;/b&gt; &amp; \\\\n" in text
    assert "\x1b" not in text and "evil?[2J" in text
    assert "--add-entry=User" in rec.calls[-1]
    assert not any("pw" in a for a in rec.calls[-1])


def test_zenity_known_user_and_cancel(fake):
    fake((0, "pw\n"), (1, ""))
    z = gui.ZenityPrompter()
    req = Request("t", "m", user="root", timeout=5)
    assert z.ask_credentials(req).password == "pw"
    assert z.ask_credentials(req) is None


@pytest.mark.parametrize(
    "status,expected", [(0, True), (1, False), (5, False), (None, False)]
)
def test_confirm_fails_closed(fake, status, expected):  # fmt: skip
    rec = fake((status, ""))
    assert gui.ZenityPrompter().confirm(REQ) is expected
    assert "--default-cancel" in rec.calls[0]


def test_yad_form_trailing_separator(fake):
    fake((0, "alice\x1fpw\x1f\n"), (0, "secret\x1f\n"))
    y = gui.YadPrompter()
    answer = y.ask_credentials(REQ)
    assert (answer.user, answer.password) == ("alice", "pw")
    assert y.ask_text(REQ) == "secret"


def test_kdialog_html(fake):
    rec = fake((0, "alice\n"), (0, "pw\n"))
    answer = gui.KdialogPrompter().ask_credentials(REQ)
    assert (answer.user, answer.password) == ("alice", "pw")
    text = rec.calls[0][-1]
    assert text.startswith("<qt>") and "&lt;b&gt;" in text and "<br>" in text


def test_zenity_empty_password_kept(fake):
    fake((0, "alice\x1f\n"))
    answer = gui.ZenityPrompter().ask_credentials(REQ)
    assert (answer.user, answer.password) == ("alice", "")


def test_tools_run_without_answer_changing_variables(monkeypatch):
    seen = {}

    def run(args, **kw):
        seen.update(kw["env"])
        raise OSError("not started")

    monkeypatch.setenv("DIALOG_TIMEOUT", "0")
    monkeypatch.setenv("ZENITY_CANCEL", "0")
    monkeypatch.setenv("YAD_OPTIONS", "--escape-ok")
    monkeypatch.setenv("DISPLAY", ":7")
    monkeypatch.setattr(gui.subprocess, "run", run)
    assert gui.ZenityPrompter().confirm(REQ) is False
    assert seen["DISPLAY"] == ":7"
    assert not {"DIALOG_TIMEOUT", "ZENITY_CANCEL", "YAD_OPTIONS"} & set(seen)


def test_tty_hangup_keeps_the_original_exception(monkeypatch):
    import os
    import termios

    from sesscred.prompt import tty

    master, slave = os.openpty()
    monkeypatch.setattr(tty, "TTY", os.ttyname(slave))

    class Hangup(Exception):
        pass

    calls = []
    real = termios.tcsetattr

    def tcsetattr(fd, when, attrs):
        calls.append(attrs)
        if len(calls) > 1:  # restoring after the hang-up
            raise termios.error(5, "Input/output error")
        real(fd, when, attrs)

    def select(*a):
        raise Hangup  # e.g. Terminated raised by the SIGHUP handler

    monkeypatch.setattr(tty.termios, "tcsetattr", tcsetattr)
    monkeypatch.setattr(tty.select, "select", select)
    term = tty._Terminal(5)
    try:
        with pytest.raises(Hangup):
            term.readline(echo=False)
    finally:
        term.close()
        os.close(master)
        os.close(slave)
