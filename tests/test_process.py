# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
import pytest

from fakeproc import add, sudo_mount_tree
from sesscred.process import (
    annotate,
    describe_command,
    process_chain,
    requester_chain,
    tty_name,
)
from sesscred.values import Pattern


@pytest.mark.parametrize(
    "exe,argv,expected",
    [
        ("/usr/bin/bash", ["bash", "x.sh", "a"], ("/w/x.sh", "a", "script")),
        ("/usr/bin/bash", ["bash", "-e", "-o", "pipefail", "/s.sh"],
         ("/s.sh", "", "script")),
        ("/usr/bin/bash", ["bash", "-eo", "pipefail", "/s.sh", "x"],
         ("/s.sh", "x", "script")),
        ("/usr/bin/bash", ["bash", "-c", "echo hi"],
         ("/usr/bin/bash", "-c echo hi", "interpreter")),
        ("/usr/bin/bash", ["bash", "-ec", "x"],
         ("/usr/bin/bash", "-ec x", "interpreter")),
        ("/usr/bin/bash", ["-bash"], ("/usr/bin/bash", "", "interpreter")),
        ("/usr/bin/dash", ["/bin/sh", "--", "/a b.sh"],
         ("/a b.sh", "", "script")),
        ("/usr/bin/python3.13", ["python3", "-u", "/t.py", "-v"],
         ("/t.py", "-v", "script")),
        ("/usr/bin/python3.13", ["python3", "-m", "http.server"],
         ("/usr/bin/python3.13", "-m http.server", "interpreter")),
        ("/usr/bin/python3.13", ["python3", "-W", "ignore", "t.py"],
         ("/w/t.py", "", "script")),
        ("/usr/bin/perl", ["perl", "-e", "print 1"],
         ("/usr/bin/perl", "-e print 1", "interpreter")),
        ("/usr/bin/python3.13", ["example-launcher"],
         ("example-launcher", "", "program")),
        ("/usr/bin/curl", ["curl", "-s", "https://x"],
         ("/usr/bin/curl", "-s https://x", "program")),
        (None, ["sudo", "-A", "ls"], ("sudo", "-A ls", "program")),
        # Clustered options with inline code: no script.
        ("/usr/bin/perl", ["perl", "-ne", "print if /x/", "f.txt"],
         ("/usr/bin/perl", "-ne print if /x/ f.txt", "interpreter")),
        ("/usr/bin/perl", ["perl", "-wle", "print 1"],
         ("/usr/bin/perl", "-wle print 1", "interpreter")),
        ("/usr/bin/ruby", ["ruby", "-ne", "puts 1"],
         ("/usr/bin/ruby", "-ne puts 1", "interpreter")),
        ("/usr/bin/php", ["php", "-nr", "echo 1;"],
         ("/usr/bin/php", "-nr echo 1;", "interpreter")),
        # Attached values end a cluster; perl -x takes no next argument.
        ("/usr/bin/perl", ["perl", "-i.bake", "s.pl", "f"],
         ("/w/s.pl", "f", "script")),
        ("/usr/bin/perl", ["perl", "-x", "s.pl"], ("/w/s.pl", "", "script")),
        ("/usr/bin/perl", ["perl", "-Mstrict", "s.pl"],
         ("/w/s.pl", "", "script")),
        ("/usr/bin/python3.13", ["python3", "-Wignore", "t.py"],
         ("/w/t.py", "", "script")),
        # BusyBox applets are judged by the name they run as.
        ("/bin/busybox", ["flock", "/run/lock/x", "sesscred", "get", "nas"],
         ("flock", "/run/lock/x sesscred get nas", "program")),
        ("/bin/busybox", ["env", "sesscred"], ("env", "sesscred", "program")),
        ("/bin/busybox", ["busybox", "timeout", "10", "x"],
         ("timeout", "10 x", "program")),
        ("/bin/busybox", ["sh", "x.sh"], ("/w/x.sh", "", "script")),
        ("/bin/busybox", ["-sh"], ("/bin/busybox", "", "interpreter")),
    ],
)  # fmt: skip
def test_describe_command(exe, argv, expected):
    assert describe_command(exe, tuple(argv), "/w") == expected


def test_chain_from_fake_proc(tmp_path):
    start = sudo_mount_tree(tmp_path)
    chain = process_chain(start, proc=str(tmp_path))
    assert [p.pid for p in chain] == [40, 30, 20, 10]
    sudo, script = chain[0], chain[1]
    assert sudo.path == "sudo" and not sudo.verified
    assert script.path == "/home/u/bin/mount-nas.sh"
    assert script.args == "--all" and script.kind == "script"
    meaningful = requester_chain(chain)
    assert [p.pid for p in meaningful] == [40, 30, 10]


def test_cycle_and_missing_parent(tmp_path):
    add(tmp_path, 5, 6, ["a"], exe="/a")
    add(tmp_path, 6, 5, ["b"], exe="/b")
    assert [p.pid for p in process_chain(5, proc=str(tmp_path))] == [5, 6]
    add(tmp_path, 7, 99, ["c"], exe="/c")
    assert [p.pid for p in process_chain(7, proc=str(tmp_path))] == [7]


def test_wrappers_and_subshells(tmp_path):
    add(tmp_path, 10, 1, ["/bin/bash", "/s/typer"], exe="/usr/bin/bash")
    add(tmp_path, 11, 10, ["/bin/bash", "/s/typer"], exe="/usr/bin/bash")
    add(tmp_path, 12, 11, ["timeout", "5", "x"], exe="/usr/bin/timeout")
    add(tmp_path, 13, 12, ["chronic", "x"], exe="/usr/bin/chronic")
    chain = process_chain(13, proc=str(tmp_path))
    notes = dict((p.pid, r) for p, r in annotate(chain, [Pattern("chronic")]))
    assert notes[13] == "wrapper" and notes[12] == "wrapper"
    assert notes[11] == "subshell of the next process" and notes[10] is None
    assert [p.pid for p in requester_chain(chain, [Pattern("chronic")])] == [
        10
    ]


def test_tty_name():
    assert tty_name((136 << 8) | 3) == "/dev/pts/3"
    assert tty_name((4 << 8) | 2) == "/dev/tty2"
    assert tty_name(0) is None


def test_command_name_not_utf8(tmp_path):
    # The kernel cuts comm at 15 bytes, here inside "ß" (b"\xc3\x9f").
    argv = ["/bin/bash", "./sicherung-größe.sh"]
    add(tmp_path, 8, 1, argv, exe="/bin/bash", comm="COMM")
    stat = (tmp_path / "8" / "stat").read_bytes()
    (tmp_path / "8" / "stat").write_bytes(
        stat.replace(b"COMM", "sicherung-größe.sh".encode()[:15])
    )
    p = process_chain(8, proc=str(tmp_path))[0]
    assert p.comm == "sicherung-grö\udcc3"
    assert p.path == "/home/u/sicherung-größe.sh"


@pytest.mark.parametrize(
    "exe, argv, kind, tty, expected",
    [
        ("/usr/bin/bash", ("bash",), "interpreter", 34816, True),
        ("/usr/bin/bash", ("-bash",), "interpreter", 34816, True),
        ("/usr/bin/zsh", ("zsh", "-i"), "interpreter", 34816, True),
        ("/usr/bin/bash", ("bash", "-c", "x"), "interpreter", 34816, False),
        ("/usr/bin/bash", ("bash", "-lc", "x"), "interpreter", 34816, False),
        ("/usr/bin/fish", ("fish", "--command", "x"), "interpreter", 1, False),
        ("/usr/bin/bash", ("bash",), "interpreter", 0, False),  # no tty
        ("/usr/bin/bash", ("bash", "s.sh"), "script", 34816, False),
        ("/usr/bin/python3", ("python3",), "interpreter", 34816, False),
    ],
)
def test_is_interactive_shell(exe, argv, kind, tty, expected):
    from sesscred.process import Process, is_interactive_shell

    proc = Process(pid=10, ppid=1, start=5, comm="x", exe=exe,
                   argv=argv, cwd="/", tty_nr=tty, path=exe, args="",
                   kind=kind)  # fmt: skip
    assert is_interactive_shell(proc) is expected
