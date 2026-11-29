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


# Save forms ----------------------------------------------------------------

from sesscred.prompt import CHOICE, INFO, Field, Prompter  # noqa: E402

FIELDS = [
    Field("label", "Label", "sesscred: alice@example.com", required=True),
    Field("user", "User name", "alice", kind=INFO),
    Field("collection", "Collection", "Login", kind=CHOICE,
          choices=("Login", "Work", "-evil", "a|b")),
]  # fmt: skip
FORM = Request("sesscred", "Save it?", timeout=30, accept="Save",
               reject="Don't save")  # fmt: skip


class Scripted(Prompter):
    name = "scripted"

    def __init__(self, *answers):
        self.answers = list(answers)
        self.shown = []

    @classmethod
    def usable(cls):
        return True

    def ask_credentials(self, req):
        return None

    def confirm(self, req):
        return False

    def ask_text(self, req, secret=True):
        return None

    def show_form(self, req, fields):
        self.shown.append((req, [f.key for f in fields]))
        return self.answers.pop(0)


def test_ask_form_defaults_required_and_info():
    p = Scripted(["  ", "Work"])
    values = p.ask_form(FORM, FIELDS)
    assert values == {"label": "sesscred: alice@example.com",
                      "collection": "Work", "user": "alice"}  # fmt: skip
    req, keys = p.shown[0]
    assert keys == ["label", "collection"]  # info is not a field
    assert "User name: alice" in req.lines()


def test_ask_form_asks_again_then_gives_up():
    required = [Field("url", "URL", required=True)]
    p = Scripted([""], ["https://x.example.com"])
    assert Scripted.ask_form(p, FORM, required) == {
        "url": "https://x.example.com"
    }
    assert "URL is required" in p.shown[1][0].message
    p = Scripted([""], [""], [""], ["never shown"])
    assert p.ask_form(FORM, required) is None and len(p.shown) == 3
    p = Scripted(["bad\x1bvalue"], None)
    assert p.ask_form(FORM, [Field("x", "X")]) is None
    assert "X: not a valid value" in p.shown[1][0].message


def test_zenity_form(fake):
    rec = fake((0, "\x1fWork\n"))
    values = gui.ZenityPrompter().ask_form(FORM, FIELDS)
    assert values["label"] == "sesscred: alice@example.com"
    assert values["collection"] == "Work"
    args = rec.calls[0]
    assert "--add-entry=Label (empty keeps sesscred: alice@example.com)" in (
        args
    )
    assert "--add-combo=Collection" in args
    assert "--combo-values=Login|Work" in args  # "-evil" and "a|b" dropped
    assert "--ok-label=Save" in args and "--cancel-label=Don't save" in args
    assert "User name: alice" in text_arg(args)


def test_yad_form_prefills(fake):
    rec = fake((0, "my label\x1fWork\x1f\n"))
    values = gui.YadPrompter().ask_form(FORM, FIELDS)
    assert values == {"label": "my label", "collection": "Work",
                      "user": "alice"}  # fmt: skip
    args = rec.calls[0]
    assert "--field=Label" in args and "--field=Collection:CBE" in args
    assert args[-2:] == ["sesscred: alice@example.com",
                         "^Login\x1eWork\x1ea|b"]  # fmt: skip
    assert "--button=Don't save:1" in args and "--button=Save:0" in args


def test_yad_form_never_passes_an_option_like_default(fake):
    rec = fake((0, "\x1f\n"))
    gui.YadPrompter().ask_form(FORM, [Field("u", "User", "--escape-ok")])
    assert rec.calls[0][-1] == ""


def test_kdialog_form_is_a_sequence(fake):
    rec = fake((0, "\n"), (0, "Work\n"))
    values = gui.KdialogPrompter().ask_form(FORM, FIELDS)
    assert values["label"] == "sesscred: alice@example.com"
    assert values["collection"] == "Work"
    first, second = rec.calls
    assert "--inputbox" in first and first[-1] == "sesscred: alice@example.com"
    assert "--combobox" in second and second[-2:] == ["--default", "Login"]
    rec = fake((1, ""))
    assert gui.KdialogPrompter().ask_form(FORM, FIELDS) is None


def test_tty_form(monkeypatch):
    import os
    import select

    from sesscred.prompt import tty

    master, slave = os.openpty()
    monkeypatch.setattr(tty, "TTY", os.ttyname(slave))
    try:
        os.write(master, b"\nWork\n")
        values = tty.TtyPrompter().ask_form(FORM, FIELDS)
        shown = b""
        while select.select([master], [], [], 0.2)[0]:
            shown += os.read(master, 4096)
        shown = shown.decode()
    finally:
        os.close(master)
        os.close(slave)
    assert values["label"] == "sesscred: alice@example.com"
    assert values["collection"] == "Work"
    assert "Label [sesscred: alice@example.com]: " in shown
    assert "Collection choices: Login, Work" in shown
    assert "User name: alice" in shown
