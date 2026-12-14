# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
""" "Allow for this session": requester fingerprints, the three-way
question and the engine (DESIGN §7.1, §8.5)."""

import os

import pytest

from helpers import allowing

from sesscred.cache import make_entry
from sesscred.cache.memory import MemoryCache
from sesscred.engine import Engine, Status
from sesscred.process import Process
from sesscred.prompt import ABORT, EXTRA, NO, YES, Answer, Prompter, Request
from sesscred.recognize import Facts, Table, check_entry, facts
from sesscred.requester import Requester, fingerprint
from sesscred.stores import Found, Reader, register, unregister

TTY = 34816  # /dev/pts/0


def proc(pid, path, args="", tty=TTY, kind="program", exe="", argv=None):
    exe = path if exe == "" else exe
    argv = tuple(argv or (os.path.basename(path), *args.split()))
    return Process(pid=pid, ppid=pid - 1, start=pid * 10, comm=argv[0][:15],
                   exe=exe, argv=argv, cwd="/", tty_nr=tty, path=path,
                   args=args, kind=kind)  # fmt: skip


def terminal_chain(base=100, script_args="--all", term="xterm", tty=TTY):
    """sudo <- mount-nas.sh <- bash (interactive) <- terminal <- session."""
    return [
        proc(base + 5, "sudo", exe=None, argv=("sudo", "mount"), tty=tty),
        proc(base + 4, "/home/alice/bin/mount-nas.sh", script_args,
             kind="script", exe="/usr/bin/bash", tty=tty,
             argv=("bash", "/home/alice/bin/mount-nas.sh",
                   *script_args.split())),
        proc(base + 3, "/usr/bin/bash", kind="interpreter", tty=tty,
             argv=("bash",)),
        proc(base + 2, f"/usr/bin/{term}", tty=0),
        proc(base + 1, "/usr/bin/xfce4-session", tty=0),
    ]  # fmt: skip


def fp(raw):
    return fingerprint(facts(tuple(raw)))


def inside(raw, table=None):
    """The paths of the processes in the request's scope."""
    f = facts(tuple(raw), table)
    return [p.path for p, _, kept in f.annotated if kept]


# Fingerprints ------------------------------------------------------------


def test_scope_with_a_terminal_stops_at_the_terminal_emulator():
    raw = terminal_chain()
    assert inside(raw) == [
        "sudo", "/home/alice/bin/mount-nas.sh", "/usr/bin/bash",
    ]  # fmt: skip
    assert facts(tuple(raw)).origin == "terminal"


def test_scope_without_a_terminal_stops_at_the_session_manager():
    raw = [
        proc(50, "/usr/bin/backup-tool", tty=0),
        proc(49, "/usr/bin/xfce4-panel", tty=0),
        proc(48, "/usr/bin/xfce4-session", tty=0),
        proc(47, "/usr/lib/systemd/systemd", tty=0,
             argv=("systemd", "--user")),
    ]  # fmt: skip
    # The panel is the desktop too: what it starts is not its program.
    assert inside(raw) == ["/usr/bin/backup-tool"]
    assert facts(tuple(raw)).origin == "desktop"
    service = [proc(60, "/usr/bin/sync-job", tty=0),
               proc(59, "/usr/lib/systemd/systemd", tty=0,
                    argv=("systemd", "--user"))]  # fmt: skip
    assert len(inside(service)) == 1
    assert facts(tuple(service)).origin == "service"
    assert len(inside(service[:1])) == 1  # neither: whole chain
    assert facts(tuple(service[:1])).origin == "unknown"


def test_origins_of_your_own():
    raw = [proc(50, "/usr/bin/tool", tty=0),
           proc(49, "/usr/bin/gnome-session-binary", tty=0),
           proc(48, "/usr/bin/other", tty=0)]  # fmt: skip
    assert len(inside(raw)) == 1  # *-session-binary
    raw[1] = proc(49, "/usr/bin/my-desktop-session", tty=0)
    assert len(inside(raw)) == 1  # *-session
    raw[1] = proc(49, "/usr/bin/openbox", tty=0)
    assert len(inside(raw)) == 1
    raw[1] = proc(49, "/opt/wm/mywm", tty=0)
    assert len(inside(raw)) == 3
    for text in ("mywm", "/opt/wm/mywm", "/opt/*wm"):
        entry = check_entry("wm", {"path": text, "role": "origin",
                                   "origin": "desktop"})  # fmt: skip
        assert len(inside(raw, Table([entry]))) == 1
    entry = check_entry("wm", {"path": "mywm", "role": "origin",
                               "origin": "desktop"})  # fmt: skip
    raw[1] = proc(49, "/usr/bin/xfce4-session", tty=0)
    assert len(inside(raw, Table([entry]))) == 1  # built-in ones still


def test_origins_are_not_taken_from_user_scripts_or_claims():
    # sudo <- a script of the user's named like a session manager
    raw = terminal_chain()
    raw[1] = proc(104, "/home/alice/bin/backup-session", kind="script",
                  exe="/usr/bin/bash",
                  argv=("bash", "/home/alice/bin/backup-session"))  # fmt: skip
    assert len(inside(raw)) == 3
    # a path that could not be verified
    raw[1] = proc(104, "/usr/bin/x-session", exe=None)
    assert len(inside(raw)) == 3


def test_origins_apply_with_a_terminal():
    # startx: the window manager has the same terminal
    raw = [proc(9, "/usr/bin/tool"), proc(8, "/usr/bin/openbox"),
           proc(7, "/usr/bin/bash", kind="interpreter")]  # fmt: skip
    assert len(inside(raw)) == 1
    # asked by the window manager itself: nobody to identify
    assert inside(raw[1:]) == [] and fp(raw[1:]) is None
    r = Requester(facts(tuple(raw)), tuple(raw))
    assert [p.path for p in r.scoped] == ["/usr/bin/tool"]


def test_fingerprint_is_stable_and_specific():
    same = fp(terminal_chain())
    assert same == fp(terminal_chain(base=900))  # other PIDs
    assert same == fp(terminal_chain(term="gnome-terminal"))  # outside
    assert same == fp(terminal_chain(tty=34817))  # another terminal
    assert same != fp(terminal_chain(script_args="--one"))
    verified = terminal_chain()
    verified[0] = proc(105, "/usr/bin/sudo", argv=("sudo", "mount"))
    assert same != fp(verified)
    # The same script started without a terminal is another requester.
    launched = [proc(200, "/home/alice/bin/mount-nas.sh", "--all", tty=0,
                     kind="script", exe="/usr/bin/bash",
                     argv=("bash", "/home/alice/bin/mount-nas.sh", "--all")),
                proc(199, "/usr/bin/xfce4-session", tty=0)]  # fmt: skip
    assert fp(launched) != fp(terminal_chain()[1:])
    assert fingerprint(Facts(None, None, (), "unknown")) is None
    assert len(same) == 64


# The three-way question -----------------------------------------------------

REQ = Request("sesscred", "Allow it?", timeout=30)


@pytest.fixture
def fake_run(monkeypatch):
    from sesscred.prompt import gui

    calls = []

    def install(*replies):
        replies = list(replies)
        calls.clear()

        def run(self, args, req):
            calls.append(args)
            return replies.pop(0)

        monkeypatch.setattr(gui._Tool, "run", run)
        return calls

    return install


def test_zenity_extra_button(fake_run):
    from sesscred.prompt import gui

    z = gui.ZenityPrompter()
    calls = fake_run((0, ""), (1, "Allow for this session\n"), (1, ""),
                     (5, ""), (1, "something else\n"))  # fmt: skip
    answers = [z.choose(REQ, "Allow for this session") for _ in range(5)]
    assert answers == [YES, EXTRA, NO, ABORT, NO]  # 5: its timeout
    assert "--extra-button=Allow for this session" in calls[0]
    assert "--default-cancel" in calls[0]


def test_yad_and_kdialog_codes(fake_run):
    from sesscred.prompt import gui

    calls = fake_run((0, ""), (2, ""), (1, ""), (252, ""), (70, ""))
    y = gui.YadPrompter()
    # 252: Escape or closed; 70: its timeout.
    assert [y.choose(REQ, "Session") for _ in range(5)] == [
        YES, EXTRA, NO, NO, ABORT,
    ]  # fmt: skip
    assert "--button=Session:2" in calls[0]
    # kdialog sets no default: Qt's is "yes", so "yes" is Deny; Escape
    # gives 2, a Cancel button that says no, always there so that Escape
    # cannot reach Allow. "Allow for this session" does not fit: once.
    shown = "winId: 41943047\n"  # --print-winid: the dialog appeared
    calls = fake_run((1, shown), (0, shown), (2, shown), (None, ""))
    k = gui.KdialogPrompter()
    assert [k.choose(REQ, "Session") for _ in range(4)] == [
        YES, NO, NO, ABORT,
    ]  # fmt: skip
    assert "--print-winid" in calls[0]
    assert "--warningyesnocancel" in calls[0]
    assert "--warningyesno" not in calls[0]
    assert calls[0][calls[0].index("--yes-label") + 1] == "Deny"
    assert calls[0][calls[0].index("--no-label") + 1] == "Allow"
    assert calls[0][calls[0].index("--cancel-label") + 1] == "Cancel"
    calls = fake_run((2, shown))
    assert k.confirm(REQ) is False  # Escape, closing or Cancel
    assert "--warningyesnocancel" in calls[0]
    # A third button that grants nothing goes where Escape lands.
    import dataclasses

    safe = dataclasses.replace(REQ, extra_safe=True)
    calls = fake_run((2, ""), (0, ""))
    assert [k.choose(safe, "Cancel") for _ in range(2)] == [EXTRA, NO]
    assert "--warningyesnocancel" in calls[0]
    assert calls[0][calls[0].index("--cancel-label") + 1] == "Cancel"
    # Without an extra button: the plain question, as before.
    fake_run((1, ""))
    assert gui.ZenityPrompter().choose(REQ) == NO


def test_failed_dialogs_are_no_answer(fake_run):
    from sesscred.prompt import gui

    fake_run((255, ""), (-11, ""))
    assert [gui.ZenityPrompter().choose(REQ, "S") for _ in range(2)] == [
        ABORT, ABORT,
    ]  # fmt: skip
    fake_run((255, ""), (-11, ""))
    assert [gui.YadPrompter().choose(REQ, "S") for _ in range(2)] == [
        ABORT, ABORT,
    ]  # fmt: skip
    fake_run((255, ""), (-11, ""))
    assert [gui.KdialogPrompter().choose(REQ) for _ in range(2)] == [
        ABORT, ABORT,
    ]  # fmt: skip


def test_kdialog_exit_1_without_a_dialog_is_not_allow(fake_run):
    from sesscred.prompt import gui

    # Qt exits 1 for an option it does not know, before any dialog.
    fake_run((1, ""), (1, "Unknown option 'print-winid'.\n"))
    k = gui.KdialogPrompter()
    assert [k.choose(REQ) for _ in range(2)] == [ABORT, ABORT]
    fake_run((1, ""))
    assert k.confirm(REQ) is False


def test_tty_s_means_session(monkeypatch):
    import select

    from sesscred.prompt import tty

    master, slave = os.openpty()
    monkeypatch.setattr(tty, "TTY", os.ttyname(slave))
    try:
        answers = []
        for typed in (b"s\n", b"y\n", b"\n", b"s\n"):
            os.write(master, typed)
            extra = None if len(answers) == 3 else "Allow for this session"
            # flush_input() would drop what was typed before the prompt;
            # skip it so the scripted answer is read.
            monkeypatch.setattr(
                tty._Terminal, "flush_input", lambda self: None
            )
            answers.append(tty.TtyPrompter().choose(REQ, extra))
            while select.select([master], [], [], 0.05)[0]:
                os.read(master, 4096)
    finally:
        os.close(master)
        os.close(slave)
    assert answers == [EXTRA, YES, NO, NO]  # "s" without the choice: no


def test_tty_ctrl_c_is_no_answer(monkeypatch):
    from sesscred.prompt import tty

    master, slave = os.openpty()
    monkeypatch.setattr(tty, "TTY", os.ttyname(slave))
    monkeypatch.setattr(tty._Terminal, "flush_input", lambda self: None)

    def interrupted(self, echo):
        raise KeyboardInterrupt

    monkeypatch.setattr(tty._Terminal, "readline", interrupted)
    try:
        answer = tty.TtyPrompter().choose(REQ, "Cancel")
    finally:
        os.close(master)
        os.close(slave)
    assert answer == ABORT


def test_tty_without_a_terminal_is_no_answer(monkeypatch, tmp_path):
    from sesscred.prompt import tty

    monkeypatch.setattr(tty, "TTY", str(tmp_path / "gone"))
    assert tty.TtyPrompter().choose(REQ, "Cancel") == ABORT
    assert tty.TtyPrompter().confirm(REQ) is False


def test_tty_names_a_default_other_than_deny(monkeypatch):
    import dataclasses
    import select

    from sesscred.prompt import tty

    master, slave = os.openpty()
    monkeypatch.setattr(tty, "TTY", os.ttyname(slave))
    monkeypatch.setattr(tty._Terminal, "flush_input", lambda self: None)
    shown = b""
    try:
        for req in (
            REQ,
            dataclasses.replace(REQ, accept="Type it", reject="Try again"),
        ):
            os.write(master, b"\n")
            tty.TtyPrompter().choose(req, "Cancel")
            while select.select([master], [], [], 0.05)[0]:
                shown += os.read(master, 4096)
    finally:
        os.close(master)
        os.close(slave)
    assert b"[y/c/N] " in shown
    assert b"Type it? [y/c/N=Try again] " in shown


def test_tty_extra_key_follows_the_label():
    from sesscred.prompt.tty import extra_key

    assert extra_key("Allow for this session") == "s"
    assert extra_key("Try again") == "t"
    assert extra_key("Yes, but") == "s"  # y, n and m are taken


# Engine ----------------------------------------------------------------------


class Asker(Prompter):
    """Answers confirmations from a list; records the extra labels."""

    name = "asker"

    def __init__(self, *answers):
        self.answers = list(answers)
        self.extras = []

    @classmethod
    def usable(cls):
        return True

    def ask_credentials(self, req):
        return Answer("alice", "typed")

    def confirm(self, req):
        return False

    def choose(self, req, extra=None, more=None):
        self.extras.append(extra)
        self.more = more
        return self.answers.pop(0) if self.answers else NO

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


CONFIRM = '[defaults]\nstores = ["vault"]\n'
ASK = 'otherwise = "ask"\n'


def engine(cache, answers=(), text=CONFIRM, raw=None, rules=ASK):
    raw = tuple(raw or terminal_chain())
    cfg = allowing(text, rules)
    prompter = Asker(*answers)
    requester = Requester(facts(raw), raw)
    e = Engine(cfg, cache=cache, prompter=prompter, requester=requester)
    return e, prompter


def test_session_allow_from_a_store_then_no_question():
    cache = MemoryCache()
    e, p = engine(cache, [EXTRA])
    r = e.get("nas")
    assert r.ok and r.source == "vault"
    assert p.extras == ["Allow for this session"]
    assert cache.get("nas").allowed == (fp(terminal_chain()),)
    # The same requester again (another run: other PIDs): no question.
    e, p = engine(cache, [], raw=terminal_chain(base=500))
    assert e.get("nas").credential == ("alice", "from-vault")
    assert p.extras == []
    # Another requester (other arguments) is asked.
    e, p = engine(cache, [NO], raw=terminal_chain(script_args="--one"))
    assert e.get("nas").status is Status.DENIED and p.extras


def test_session_allow_on_a_cache_hit():
    cache = MemoryCache()
    cache.put(make_entry("nas", "alice", "pw", "prompt"))
    e, p = engine(cache, [EXTRA])
    assert e.get("nas").ok
    assert cache.get("nas").allowed == (fp(terminal_chain()),)
    assert cache.entries()[0].allowed == 1
    e, p = engine(cache, [])
    assert e.get("nas").ok and p.extras == []


def test_a_chain_that_changed_gets_no_session_allow():
    """Read while a process went away, the chain may not be what asked:
    an earlier session allow does not count, and none is offered."""
    cache = MemoryCache()
    cache.put(make_entry("nas", "alice", "pw", "prompt"))
    e, p = engine(cache, [EXTRA])
    assert e.get("nas").ok and cache.get("nas").allowed
    raw = tuple(terminal_chain())
    e, p = engine(cache, [NO])
    e._requester = Requester(facts(raw), raw, changed=True)
    assert e.requester.fingerprint is None
    assert e.get("nas").status is Status.DENIED  # asked, not allowed
    assert p.extras == [None]  # and no "for this session"


def test_plain_allow_is_not_remembered():
    cache = MemoryCache()
    e, _ = engine(cache, [YES])
    assert e.get("nas").ok and cache.get("nas").allowed == ()
    e, p = engine(cache, [NO])
    assert e.get("nas").status is Status.DENIED


def test_no_session_choice_when_disabled_or_not_cached():
    for extra in ("allow_session = false\n", "cache = false\n"):
        e, p = engine(MemoryCache(), [EXTRA], text=CONFIRM + extra)
        r = e.get("nas")
        assert p.extras == [None]
        assert r.status is Status.DENIED  # EXTRA without the choice: no


def test_blocked_and_retry_still_win():
    rules = ASK + '[[rule]]\ntool = "sudo"\naction = "deny"\n'
    cache = MemoryCache()
    e, _ = engine(cache, [EXTRA], text=CONFIRM)
    e.get("nas")
    e, p = engine(cache, [], text=CONFIRM, rules=rules)
    assert e.get("nas").status is Status.DENIED and p.extras == []
    e, _ = engine(cache, [], text=CONFIRM)
    e.get("nas", retry=True)  # forgets the entry, and its allows
    assert cache.get("nas").allowed == ()


def test_keyring_payload_keeps_allowed():
    import dataclasses
    import uuid

    import linux_keyctl as K

    from sesscred.cache.keyring import KeyringCache, _allowed

    c = KeyringCache("allow-" + uuid.uuid4().hex[:8])
    try:
        digest = "ab" * 32
        c.put(dataclasses.replace(make_entry("d", "u", "p", "prompt"),
                                  allowed=(digest,)))  # fmt: skip
        assert c.get("d", "u").allowed == (digest,)
    finally:
        K.invalidate(c._keyring(create=False))
    # Only digests survive reading a payload, at most 16 of them.
    assert _allowed(["not-hex", 3, digest, "AB" * 32]) == (digest,)
    assert len(_allowed([f"{i:064x}" for i in range(40)])) == 16
    assert _allowed("x") == ()


# Readable descriptions -------------------------------------------------------


def words(raw):
    from sesscred.requester import summary

    return summary(facts(tuple(raw)))


def test_summary(monkeypatch):
    monkeypatch.setenv("HOME", "/home/alice")
    script = "the script ~/bin/mount-nas.sh"
    raw = terminal_chain()
    assert words(raw) == f"{script}, through sudo (run from a terminal)"
    assert words(raw[1:]) == f"{script} (run from a terminal)"
    assert words(raw[2:]) == "a command typed in a terminal"
    term = proc(1, "/usr/bin/xterm", tty=0)
    git = proc(9, "/usr/bin/git")
    assert words([git, term]) == "git typed in a terminal"
    sudo = proc(8, "sudo", exe=None)
    assert words([sudo, term]) == "sudo typed in a terminal"
    fake = proc(7, "tool", exe=None)
    assert words([fake, term]) == "tool (unverified) (run from a terminal)"
    assert words([]) == ""


def test_summary_without_a_terminal():
    tool = proc(50, "/usr/bin/tool", tty=0)
    desktop = proc(49, "/usr/bin/xfce4-session", tty=0)
    service = proc(48, "/usr/lib/systemd/systemd", tty=0,
                   argv=("systemd", "--user"))  # fmt: skip
    assert words([tool, desktop]) == "tool (run from the desktop)"
    assert words([tool, service]) == "tool (run from a service)"
    assert words([tool]) == "tool"


def test_summary_in_dialogs_unless_a_program_is_named():
    raw = tuple(terminal_chain())
    first = Requester(facts(raw), raw).describe()[0]
    assert first.startswith("Requested by: the script ")
    lines = Requester(facts(raw), raw).describe(title="NAS mount")
    assert lines[0] == "Requested by: NAS mount"
    assert "Started from: terminal" in lines
    evil = proc(5, "/tmp/e\x1b[2J‮", kind="script")
    assert "\x1b" not in words([evil]) and "‮" not in words([evil])
