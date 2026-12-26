# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
import dataclasses
import os
import subprocess
import sys

import pytest

from sesscred import prompt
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


def test_an_ssh_key_asks_for_a_passphrase(fake):
    rec = fake(*[(0, "pw\n")] * 6)
    key = Request("t", "m", domain="/home/alice/.ssh/id_ed25519[ssh]",
                  user="alice", timeout=5)  # fmt: skip
    host = dataclasses.replace(key, domain="nas")
    for req, word in ((key, "Passphrase"), (host, "Password")):
        gui.ZenityPrompter().ask_credentials(req)
        assert f"--add-password={word}" in rec.calls[-1]
        gui.YadPrompter().ask_credentials(req)
        assert f"--field={word}:H" in rec.calls[-1]
        gui.KdialogPrompter().ask_credentials(req)
        label = rec.calls[-1][-1]
        assert ("Passphrase:" in label) == (word == "Passphrase")
        assert ("Password for alice:" in label) == (word == "Password")


@pytest.mark.parametrize(
    "status,expected", [(0, True), (1, False), (5, False), (None, False)]
)
def test_confirm_fails_closed(fake, status, expected):  # fmt: skip
    rec = fake((status, ""))
    assert gui.ZenityPrompter().confirm(REQ) is expected
    assert "--default-cancel" in rec.calls[0]
    assert "--width=720" in rec.calls[0]  # else a few words per line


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

    def popen(args, **kw):
        seen.update(kw["env"])
        raise OSError("not started")

    monkeypatch.setenv("DIALOG_TIMEOUT", "0")
    monkeypatch.setenv("ZENITY_CANCEL", "0")
    monkeypatch.setenv("YAD_OPTIONS", "--escape-ok")
    monkeypatch.setenv("DISPLAY", ":7")
    monkeypatch.setattr(gui.subprocess, "Popen", popen)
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


# Focus ---------------------------------------------------------------------


@pytest.fixture
def fake_tools(tmp_path, monkeypatch):
    """A fake zenity (prints its answer) and xdotool (records calls)
    first on PATH, on an X11 display."""
    import stat
    import sys

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "xdotool.log"
    scripts = {
        "zenity": "import time; time.sleep(0.3); print('answer')",
        "xdotool": (
            "import sys, time\n"
            f"open({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
            "if sys.argv[1] == 'search':\n"
            "    if '--pid' in sys.argv and HANG: time.sleep(60)\n"
            "    print(4242, flush=True)\n"
        ),
    }
    for name, body in scripts.items():
        path = bin_dir / name
        path.write_text(f"#!{sys.executable}\nHANG = False\n{body}\n")
        path.chmod(stat.S_IRWXU)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    monkeypatch.setenv("DISPLAY", ":7")
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    return bin_dir, log


def test_dialog_window_is_activated(fake_tools):
    bin_dir, log = fake_tools
    # The dialog stays open until its window is activated, as a real one
    # does: once it ends, the search for its window is stopped.
    zenity = bin_dir / "zenity"
    zenity.write_text(
        zenity.read_text()
        .replace(
            "time.sleep(0.3)",
            "end = time.monotonic() + 20\n"
            "def activated():\n"
            "    try:\n"
            f"        return 'windowactivate' in open({str(log)!r}).read()\n"
            "    except OSError:\n"
            "        return False\n"
            "while not activated() and time.monotonic() < end:\n"
            "    time.sleep(0.02)\n",
        )
        .replace("\n; print", "\nprint")
    )
    status, out = gui.ZenityPrompter().run(["--info"], REQ)
    assert (status, out) == (0, "answer\n")
    calls = log.read_text().splitlines()
    assert calls[0].startswith("search --sync --onlyvisible --pid ")
    assert calls[1] == "windowactivate 4242"


def test_a_window_search_does_not_outlive_the_dialog(fake_tools):
    import time

    bin_dir, log = fake_tools
    xdotool = bin_dir / "xdotool"
    xdotool.write_text(
        xdotool.read_text().replace("HANG = False", "HANG = True")
    )
    start = time.monotonic()
    assert gui.ZenityPrompter().run(["--info"], REQ)[0] == 0
    assert time.monotonic() - start < 10
    assert "windowactivate" not in log.read_text()


def test_no_focus_on_wayland_or_without_xdotool(fake_tools, monkeypatch):
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    assert not gui.can_focus()
    monkeypatch.delenv("WAYLAND_DISPLAY")
    assert gui.can_focus()
    monkeypatch.setenv("PATH", "/nonexistent")
    assert not gui.can_focus()


@pytest.mark.parametrize(
    "env,name,value",
    [
        ({"LC_ALL": "C"}, "LC_ALL", "C.UTF-8"),
        ({"LC_ALL": "C", "LANG": "en_GB.UTF-8"}, "LC_ALL", "C.UTF-8"),
        ({}, "LC_CTYPE", "C.UTF-8"),
        ({"LANG": "C"}, "LC_CTYPE", "C.UTF-8"),
        ({"LANG": "en_GB.ISO-8859-1"}, "LC_CTYPE", "C.UTF-8"),
        ({"LC_CTYPE": "POSIX", "LANG": "en_GB.utf8"}, "LC_CTYPE", "C.UTF-8"),
        ({"LANG": "en_GB.utf8"}, "LC_CTYPE", None),
        ({"LANG": "ca_ES.UTF-8@valencia"}, "LC_CTYPE", None),
        ({"LC_ALL": "C.UTF-8", "LANG": "C"}, "LC_CTYPE", None),
    ],
)
def test_tools_get_a_utf8_locale(env, name, value):
    assert gui.tool_environment(env).get(name) == value


def test_tool_text_is_utf8_whatever_the_locale(tmp_path):
    """Arguments and answers, also when Python's locale is not UTF-8."""
    tool = tmp_path / "zenity"
    tool.write_text('#!/bin/sh\nprintf "%s" "$1"\n')
    tool.chmod(0o755)
    code = (
        "import sys; from sesscred.prompt import gui, Request\n"
        f"gui.ZenityPrompter.program = {str(tool)!r}\n"
        "out = gui.ZenityPrompter().run(['More\\u2026'], Request('t', 'm'))\n"
        "assert out == (0, 'More\\u2026'), out\n"
    )
    env = dict(os.environ, LC_ALL="C", PYTHONUTF8="0", PYTHONCOERCECLOCALE="0")
    subprocess.run([sys.executable, "-c", code], env=env, check=True)


def test_yad_text_is_larger_and_has_a_margin(fake):
    rec = fake(*[(1, "")] * 5)
    y = gui.YadPrompter()
    y.ask_credentials(REQ)
    y.choose(REQ, "S", "M")
    y.ask_text(REQ)
    y.show_form(REQ, [])
    for args in rec.calls:
        assert "--borders=16" in args
        text = text_arg(args)
        assert text.startswith('--text=<span size="large">')
        assert text.endswith("</span>\n") and text.count("<") == 2
        # Otherwise long text makes the window too tall for the screen.
        assert "--fixed" in args and "--width=400" in args
    long = Request("t", "m", details=tuple("x" * 200 for _ in range(12)))
    y.choose(long)
    assert "--width=840" in rec.calls[-1]
    assert "<span" not in text_arg(rec.calls[-1])


# Displays --------------------------------------------------------------------


@pytest.fixture
def listening():
    """Listens on a Unix socket, or on a TCP port of this host."""
    import socket

    made = []

    def listen(address):
        family = socket.AF_INET if isinstance(address, tuple) else (
            socket.AF_UNIX)  # fmt: skip
        s = socket.socket(family)
        made.append(s)
        s.bind(address)
        s.listen(16)
        return s.getsockname()

    yield listen
    for s in made:
        s.close()


def test_a_display_must_answer(monkeypatch, listening):
    """The variable outlives its server: an old tmux, a cut ssh -X."""
    n = 5000 + os.getpid() % 4000
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setenv("DISPLAY", f":{n}")
    assert not prompt.has_display()
    listening(f"\0/tmp/.X11-unix/X{n}")
    for name in (f":{n}", f":{n}.0", f"unix:{n}", f"unix/:{n}"):
        monkeypatch.setenv("DISPLAY", name)
        assert prompt.has_display(), name


def test_a_display_over_ssh_must_answer(monkeypatch, listening):
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    for n in range(4000, 4100):  # a port that is free
        try:
            listening(("127.0.0.1", 6000 + n))
            break
        except OSError:
            continue
    monkeypatch.setenv("DISPLAY", f"localhost:{n}.0")
    assert prompt.has_display()
    monkeypatch.setenv("DISPLAY", "localhost:9999.0")
    assert not prompt.has_display()


def test_a_wayland_display_must_answer(monkeypatch, listening, tmp_path):
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    monkeypatch.setenv("WAYLAND_DISPLAY", "wl-0")
    assert not prompt.has_display()
    listening(str(tmp_path / "wl-0"))
    assert prompt.has_display()
    monkeypatch.setenv("WAYLAND_DISPLAY", str(tmp_path / "wl-0"))
    assert prompt.has_display()
    # Either is enough.
    monkeypatch.setenv("WAYLAND_DISPLAY", "gone")
    monkeypatch.setenv("DISPLAY", "a form not known")
    assert prompt.has_display()
