# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Who asks, when it is not plain: scripts named by a relative path, two
of the same name, chains not read whole, options not known (DESIGN
§7b.9, §8.2, §8.3)."""

import json
import os
import subprocess
import sys
import time

import pytest
from fakeproc import add
from helpers import allowing

from sesscred import engine, recent
from sesscred.process import (
    MAX_HOPS,
    describe_command,
    process_chain,
    read_chain,
    read_process,
    unchanged,
)
from sesscred.recognize import Table, check_entry, facts
from sesscred.rulefiles import from_text
from sesscred.rules import Decision, Request, decide

TTY = (136 << 8) | 3
ALLOW, ASK, DENY = Decision.ALLOW, Decision.ASK, Decision.DENY


def names(f):
    return [(s.name, s.recognized.verified) for s in f.steps]


# Where a script is ----------------------------------------------------------

PROBE = """\
import json, os
from sesscred.process import process_chain
from sesscred.recognize import facts
f = facts(process_chain(os.getppid()))
s = f.steps[0]
print(json.dumps([s.name, s.recognized.verified]))
"""


@pytest.fixture
def folders(tmp_path):
    """Folders a and b, each with a run.sh that goes to b and asks."""
    (tmp_path / "probe.py").write_text(PROBE)
    for name in "ab":
        folder = tmp_path / name
        folder.mkdir()
        script = folder / "run.sh"
        script.write_text(
            f"cd {tmp_path}/b\n{sys.executable} {tmp_path}/probe.py\n:\n"
        )
    return tmp_path


def asked_by(argv, cwd, **env):
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path), **env}
    out = subprocess.run(argv, cwd=cwd, env=env, capture_output=True,
                         text=True, timeout=30, check=True)  # fmt: skip
    return json.loads(out.stdout)


@pytest.mark.parametrize("shell", ["bash", "dash"])
@pytest.mark.parametrize("gone", [False, True])
def test_a_shell_script_that_changes_directory(folders, shell, gone):
    """The kernel says which file the shell reads, whatever PWD says."""
    if not os.path.exists(f"/usr/bin/{shell}"):
        pytest.skip(f"no {shell}")
    if gone:
        (folders / "b" / "run.sh").unlink()
    a = str(folders / "a" / "run.sh")
    for pwd in (folders / "a", folders / "b", "/nowhere"):
        assert asked_by([shell, "./run.sh"], folders / "a",
                        PWD=str(pwd)) == [a, True]  # fmt: skip


def test_a_subshell_has_the_name_of_its_script(folders):
    """A subshell closes the script; it is still its parent's fork."""
    script = folders / "a" / "run.sh"
    script.write_text(f"(cd ../b; {sys.executable} ../probe.py; :)\n:\n")
    assert asked_by(["bash", "./run.sh"], folders / "a",
                    PWD="/nowhere") == [str(script), True]  # fmt: skip


def test_a_python_script_that_changes_directory(folders):
    """No open file tells: the PWD it was started with, if it holds the
    script and nothing else may be meant; else the name is not sure."""
    a, b = folders / "a", folders / "b"
    text = (
        "import os, subprocess, sys\n"
        f"os.chdir({str(b)!r})\n"
        f"subprocess.run([sys.executable, {str(folders / 'probe.py')!r}])\n"
    )
    (a / "job.py").write_text(text)
    run = [sys.executable, "job.py"]
    assert asked_by(run, a, PWD=str(a)) == [str(a / "job.py"), True]
    assert asked_by(run, a, PWD="/nowhere")[1] is False
    (b / "job.py").write_text(text)  # which of the two?
    assert asked_by(run, a, PWD=str(a)) == [str(a / "job.py"), False]


def test_a_rule_for_another_script_does_not_apply(tmp_path):
    """Shown as likely, but no rule with its full path fits."""
    b = tmp_path / "b"
    b.mkdir()
    (b / "job.py").write_text("")
    proc = tmp_path / "proc"
    add(proc, 10, 1, ["python3", "./job.py"], exe="/usr/bin/python3.13",
        cwd=str(b), environ={"HOME": "/home/u"})  # fmt: skip
    f = facts(process_chain(10, proc=str(proc)))
    assert names(f) == [(str(b / "job.py"), False)]
    assert not f.steps[0].process.name_verified
    rs = from_text(f'[program.j]\npath = "{b}/job.py"\n'
                   '[[rule]]\nprogram = "j"\naction = "allow"\n')  # fmt: skip
    r = decide(rs.rules, rs.programs, Request(f, "h", "u"), rs.otherwise)
    assert r.decision is ASK


def test_a_link_to_a_script_keeps_its_name(tmp_path):
    real = tmp_path / "nas-v2.sh"
    real.write_text("")
    (tmp_path / "nas.sh").symlink_to(real)
    proc = tmp_path / "proc"
    add(proc, 10, 1, ["bash", "nas.sh"], exe="/usr/bin/bash",
        cwd=str(tmp_path), fds={255: str(real)})  # fmt: skip
    assert read_process(10, str(proc)).path == str(tmp_path / "nas.sh")


def test_an_open_file_that_is_not_the_script(tmp_path):
    proc = tmp_path / "proc"
    add(proc, 10, 1, ["dash", "x.sh"], exe="/usr/bin/dash",
        fds={10: "/var/log/x.log", 11: "/s/x.sh"})  # fmt: skip
    p = read_process(10, str(proc))
    assert (p.path, p.placed) == ("/s/x.sh", True)
    add(proc, 11, 1, ["bash", "x.sh"], exe="/usr/bin/bash",
        fds={255: "/s/other.sh"})  # fmt: skip
    assert read_process(11, str(proc)).placed is False


def test_two_open_files_of_that_name(tmp_path):
    """One may be inherited: which is the script is not known."""
    add(tmp_path, 10, 1, ["dash", "x.sh"], exe="/usr/bin/dash",
        fds={10: "/a/x.sh", 11: "/b/x.sh"})  # fmt: skip
    assert read_process(10, str(tmp_path)).placed is False


def test_a_script_whose_name_starts_with_a_dash(tmp_path):
    add(tmp_path, 10, 1, ["python3", "--", "-job.py"],
        exe="/usr/bin/python3.13")  # fmt: skip
    p = read_process(10, str(tmp_path))
    assert (p.path, p.placed) == ("/home/u/-job.py", False)


def test_a_program_of_the_user_s_entry(tmp_path):
    """A jar given by a relative path: sure only if java is still where
    it was started."""
    t = Table([check_entry("java", {
        "path": "java", "role": "runs", "program": {"option": "-jar"}
    })])  # fmt: skip
    here = str(tmp_path)
    for pid, pwd, sure in ((10, here, True), (11, "/elsewhere", False)):
        add(tmp_path / "proc", pid, 1, ["java", "-jar", "app.jar"],
            exe="/opt/bin/java", cwd=here, environ={"PWD": pwd})  # fmt: skip
        f = facts(process_chain(pid, str(tmp_path / "proc")), t)
        assert names(f) == [(f"{here}/app.jar", sure)]


def test_two_scripts_with_one_command_line(tmp_path):
    for pid, up, where in ((20, 1, "outer"), (21, 20, "inner")):
        add(tmp_path, pid, up, ["/bin/sh", "./build.sh"], exe="/usr/bin/dash",
            cwd=f"/u/{where}",
            fds={10: f"/u/{where}/build.sh"})  # fmt: skip
    f = facts(process_chain(21, str(tmp_path)))
    assert names(f) == [("/u/inner/build.sh", True),
                        ("/u/outer/build.sh", True)]  # fmt: skip
    # Not known where either is: they may be two.
    for pid, up in ((30, 1), (31, 30)):
        add(tmp_path, pid, up, ["/bin/sh", "./b.sh"], exe="/usr/bin/dash")
    assert len(facts(process_chain(31, str(tmp_path))).steps) == 2


def test_a_record_keeps_where_the_script_was(tmp_path):
    add(tmp_path, 10, 1, ["dash", "./x.sh"], exe="/usr/bin/dash",
        cwd="/now", fds={10: "/then/x.sh"})  # fmt: skip
    add(tmp_path, 11, 1, ["dash", "./x.sh"], exe="/usr/bin/dash", cwd="/now")
    for pid, wanted in (
        (10, ("/then/x.sh", True)),
        (11, ("/now/x.sh", False)),
    ):
        raw = tuple(process_chain(pid, str(tmp_path)))
        s = recent.Seen(time.time(), "h", None, (), "x", "allowed", chain=raw)
        item = json.loads(json.dumps(recent._encode(s)))
        assert names(recent._decode(item).facts()) == [tuple(wanted)]
        # One from before: as it was read then.
        for key in ("script", "placed", "moved"):
            item["chain"][0].pop(key, None)
        old = recent._decode(item).facts()
        assert names(old) == [("/now/x.sh", True)]


# A chain not read whole ------------------------------------------------------

RULES = """\
otherwise = "ask"
[program.deploy]
path = "/home/u/bin/deploy.sh"
[[rule]]
program = "deploy"
action = "deny"
[[rule]]
action = "allow"
"""


@pytest.fixture
def ruling(tmp_path, monkeypatch):
    """The requester and the ruling for the process ``pid`` of a fake
    tree, read as the engine does; ``between`` runs between the two
    readings."""

    def of(pid, between=lambda: None):
        root = str(tmp_path)

        def read(start):
            out = read_chain(start, root)
            between()
            return out

        monkeypatch.setattr(engine, "read_chain", read)
        monkeypatch.setattr(engine, "unchanged", lambda p: unchanged(p, root))
        r = engine.current_requester(allowing(""), pid)
        e = engine.Engine(allowing("", RULES), requester=r)
        return r, e._decide(None, "h[sudo]", "u")

    return of


def deploy(root):
    add(root, 10, 1, ["xterm"], exe="/usr/bin/xterm")
    add(root, 30, 10, ["/bin/sh", "/home/u/bin/deploy.sh"],
        exe="/usr/bin/dash", tty_nr=TTY)  # fmt: skip


def test_a_whole_chain_is_not_lowered(tmp_path, ruling):
    deploy(tmp_path)
    add(tmp_path, 40, 30, ["sudo", "ls"], tty_nr=TTY)
    r, got = ruling(40)
    assert not r.changed and got.decision is DENY
    add(tmp_path, 41, 10, ["sudo", "ls"], tty_nr=TTY)
    r, got = ruling(41)
    assert not r.changed and got.decision is ALLOW and r.fingerprint


def test_a_parent_that_ended_before_it_was_read(tmp_path, ruling):
    add(tmp_path, 40, 30, ["sudo", "ls"], tty_nr=TTY)
    r, got = ruling(40)
    assert r.changed and got.decision is ASK
    assert r.fingerprint is None
    assert "could not all be read" in got.explain()


def test_nothing_read(tmp_path, ruling):
    tmp_path.joinpath("x").mkdir()
    for pid in (40, 1):
        r, got = ruling(pid)
        assert r.changed and got.decision is ASK


def test_more_processes_than_are_read(tmp_path, ruling):
    deploy(tmp_path)
    last = 30
    for last in range(100, 100 + MAX_HOPS):
        up = last - 1 if last > 100 else 30
        add(tmp_path, last, up, ["bash", "-c", f"x{last}"],
            exe="/usr/bin/bash", tty_nr=TTY)  # fmt: skip
    r, got = ruling(last)
    assert r.changed and got.decision is ASK


def test_what_is_outside_the_request_may_be_missing(tmp_path, ruling):
    """The terminal emulator was read: what started it changes nothing."""
    add(tmp_path, 10, 9, ["xterm"], exe="/usr/bin/xterm")
    add(tmp_path, 40, 10, ["sudo", "ls"], tty_nr=TTY)
    r, got = ruling(40)
    assert not r.changed and got.decision is ALLOW


@pytest.mark.parametrize("what", ["exec", "argv", "parent", "gone"])
def test_a_process_that_changed_between_the_readings(tmp_path, ruling, what):
    root = tmp_path
    add(root, 30, 1, ["x"], exe="/usr/bin/x")
    add(root, 40, 30, ["y", "a"], exe="/usr/bin/y")

    def between():
        d = root / "40"
        if what == "exec":
            (d / "exe").unlink()
            (d / "exe").symlink_to("/usr/bin/z")
        elif what == "argv":
            (d / "cmdline").write_bytes(b"y\0b\0")
        elif what == "parent":
            stat = (d / "stat").read_text()
            (d / "stat").write_text(stat.replace(" S 30 ", " S 1 "))
        else:
            (d / "stat").unlink()

    assert ruling(40)[1].decision is ALLOW
    r, got = ruling(40, between)
    assert r.changed and got.decision is ASK


def test_the_same_command_line_run_again_is_seen(tmp_path):
    """exec ./job.sh from ./job.sh, in another directory."""
    script = tmp_path / "job.sh"
    script.write_text("read x\nexec sh ./job.sh\n")
    p = subprocess.Popen(["sh", "./job.sh"], cwd=tmp_path,
                         stdin=subprocess.PIPE)  # fmt: skip
    try:
        deadline = time.monotonic() + 10
        before = read_process(p.pid)
        while "./job.sh" not in before.argv or not before.arg_start:
            assert time.monotonic() < deadline
            before = read_process(p.pid)
        assert unchanged(before)
        p.stdin.write(b"\n")
        p.stdin.flush()
        while unchanged(before):
            assert time.monotonic() < deadline
            time.sleep(0.01)
        now = read_process(p.pid)
        assert (now.start, now.argv) == (before.start, before.argv)
    finally:
        p.kill()
        p.wait()
        p.stdin.close()


def test_a_record_of_a_chain_not_whole(tmp_path, ruling):
    """Replayed, it asks as it did; and no rule is made from it."""
    from types import SimpleNamespace

    from sesscred.editor.files import Refused
    from sesscred.editor.rules_edit import RulesEditor

    add(tmp_path, 40, 30, ["/bin/sh", "/s/x"], exe="/usr/bin/dash")
    r, got = ruling(40)
    assert got.decision is ASK
    seen = recent._seen("h[sudo]", "u", r, "allowed")
    seen = recent._decode(json.loads(json.dumps(recent._encode(seen))))
    assert seen.changed
    e = RulesEditor.__new__(RulesEditor)
    e.model = SimpleNamespace(cfg=None)
    assert e.ruling(seen, from_text(RULES)).decision is ASK
    with pytest.raises(Refused):
        e.rule_for(seen)


def test_a_real_exec_is_seen():
    p = subprocess.Popen(["sh", "-c", "read x; exec sleep 30"],
                         stdin=subprocess.PIPE)  # fmt: skip
    try:
        deadline = time.monotonic() + 10
        before = read_process(p.pid)
        # Settled: a reading in the middle of its first exec mixes both.
        while "read" not in str(before.argv) or not unchanged(before):
            assert time.monotonic() < deadline
            before = read_process(p.pid)
        p.stdin.write(b"\n")
        p.stdin.flush()
        while unchanged(before):
            assert time.monotonic() < deadline
            time.sleep(0.01)
        assert read_process(p.pid).start == before.start
    finally:
        p.kill()
        p.wait()
        p.stdin.close()


# Options ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "exe,argv,script",
    [
        ("node", ["--env-file", ".env", "app.js"], "/w/app.js"),
        ("node", ["--conditions", "production", "app.js"], "/w/app.js"),
        ("node", ["--no-warnings", "app.js"], "/w/app.js"),
        ("node", ["--max-old-space-size=99", "app.js"], "/w/app.js"),
        ("bash", ["--norc", "x.sh"], "/w/x.sh"),
        ("bash", ["--new-one", "-e", "x.sh"], "/w/x.sh"),
        ("php", ["-S", "localhost:8000", "x.php"], "/w/x.php"),
        ("fish", ["--command", "sudo ls"], None),
        ("fish", ["--command=sudo ls", "x"], None),
        ("node", ["--eval=code", "x"], None),
        ("bash", ["--new-one"], None),
    ],
)
def test_options_and_scripts(tmp_path, exe, argv, script):
    path, _, kind = describe_command(f"/usr/bin/{exe}", (exe, *argv), "/w")
    assert (path, kind) == (
        (script, "script") if script else (f"/usr/bin/{exe}", "interpreter")
    )
    add(tmp_path, 10, 1, [exe, *argv], exe=f"/usr/bin/{exe}", cwd="/w")
    got = names(facts(process_chain(10, str(tmp_path))))
    assert [n for n, _ in got] == ([script] if script else [])


@pytest.mark.parametrize(
    "argv", [["--new-one", "x", "app.js"], ["--new-one", "x", "app.js", "-p"]]
)
def test_an_option_not_known_leaves_the_interpreter(tmp_path, argv):
    """Never a guess, nor looked through as if it ran nothing."""
    add(tmp_path, 10, 1, ["node", *argv], exe="/usr/bin/node", tty_nr=TTY)
    p = read_process(10, str(tmp_path))
    assert (p.path, p.kind) == ("/usr/bin/node", "program")
    (step,) = facts((p,)).steps
    assert (step.name, step.args) == ("/usr/bin/node", tuple(argv))
    mine = check_entry("node", {"path": "node", "role": "runs",
                                "flags": ["--new-one"]})  # fmt: skip
    (step,) = facts((p,), Table([mine])).steps
    assert step.name.endswith("/x")


def test_a_rule_s_args_are_tried_with_both_names(tmp_path):
    add(tmp_path, 12, 1, ["java", "-jar", "/opt/app/app.jar", "x"],
        exe="/opt/jdk/bin/java")  # fmt: skip
    t = Table([check_entry("java", {
        "path": "java", "role": "runs", "program": {"option": "-jar"}
    })])  # fmt: skip
    f = facts(process_chain(12, str(tmp_path)), t)
    for args in ("-jar *", "x"):
        rs = from_text(
            'otherwise = "allow"\n[program.o]\npath = "/opt/*"\n[[rule]]\n'
            f'program = "o"\nargs = "{args}"\naction = "deny"\n'
        )
        r = decide(rs.rules, rs.programs, Request(f, "h", "u"), rs.otherwise)
        assert r.decision is DENY, args
