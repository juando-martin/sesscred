# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""What a process is, and the facts of a request (DESIGN §8.3)."""

import pytest
from fakeproc import add, sudo_mount_tree

from sesscred.process import process_chain
from sesscred.recognize import (
    RUNS,
    Recognized,
    Recognizer,
    RecognizerError,
    Table,
    check_entry,
    facts,
)

TTY = (136 << 8) | 3


def chain(root, start):
    return tuple(process_chain(start, proc=str(root)))


def test_sudo_from_a_script_in_a_terminal(tmp_path):
    f = facts(chain(tmp_path, sudo_mount_tree(tmp_path)))
    assert f.tool == "sudo" and f.command == ("-A", "mount", "/nas")
    assert [s.name for s in f.steps] == ["/home/u/bin/mount-nas.sh"]
    assert f.steps[0].args == ("--all",)
    assert f.steps[0].recognized.role == RUNS
    assert f.steps[0].recognized.verified
    assert f.origin == "terminal"  # xterm has no terminal: outside
    inside = [p.pid for p, _, i in f.annotated if i]
    assert inside == [40, 30, 20]


def test_wrappers_and_subshells_are_looked_through(tmp_path):
    add(tmp_path, 10, 1, ["/bin/bash", "/s/typer"], exe="/usr/bin/bash")
    add(tmp_path, 11, 10, ["/bin/bash", "/s/typer"], exe="/usr/bin/bash")
    add(tmp_path, 12, 11, ["timeout", "5", "x"], exe="/usr/bin/timeout")
    add(tmp_path, 13, 12, ["chronic", "x"], exe="/usr/bin/chronic")
    raw = chain(tmp_path, 13)
    plain = facts(raw)
    assert [s.name for s in plain.steps] == ["/usr/bin/chronic", "/s/typer"]
    entry = check_entry("chronic", {"path": "chronic", "role": "wrapper"})
    f = facts(raw, Table([entry]))
    assert [s.name for s in f.steps] == ["/s/typer"]  # one subshell kept
    assert f.steps[0].process.pid == 10 and f.origin == "unknown"


def test_an_interpreter_running_a_jar(tmp_path):
    add(tmp_path, 10, 1, ["/usr/sbin/cron"], exe="/usr/sbin/cron")
    add(tmp_path, 11, 10, ["java", "-cp", "lib", "-jar", "app.jar", "go"],
        exe="/usr/lib/jvm/bin/java", cwd="/opt/app")  # fmt: skip
    raw = chain(tmp_path, 11)
    assert facts(raw).steps[0].name == "/usr/lib/jvm/bin/java"
    entry = check_entry("java", {
        "path": "java", "role": "runs", "program": {"option": "-jar"},
        "value_options": ["-cp"],
    })  # fmt: skip
    f = facts(raw, Table([entry]))
    assert f.steps[0].name == "/opt/app/app.jar"
    assert f.steps[0].args == ("go",) and f.origin == "cron"
    assert f.steps[0].raw_args == ("-cp", "lib", "-jar", "app.jar", "go")


def test_without_the_option_the_interpreter_is_the_program(tmp_path):
    add(tmp_path, 11, 1, ["java", "-cp", "lib", "Main"],
        exe="/usr/bin/java")  # fmt: skip
    entry = check_entry("java", {
        "path": "java", "role": "runs", "program": {"option": "-jar"},
    })  # fmt: skip
    f = facts(chain(tmp_path, 11), Table([entry]))
    assert f.steps[0].name == "/usr/bin/java"  # never a guess


def test_a_user_service(tmp_path):
    add(tmp_path, 5, 1, ["/usr/lib/systemd/systemd", "--user"],
        exe="/usr/lib/systemd/systemd")  # fmt: skip
    add(tmp_path, 6, 5, ["/home/u/bin/backup"], exe="/home/u/bin/backup")
    f = facts(chain(tmp_path, 6))
    assert f.origin == "service" and f.tool is None
    assert [s.name for s in f.steps] == ["/home/u/bin/backup"]


def test_a_tool_must_be_a_program_of_the_system(tmp_path):
    add(tmp_path, 6, 1, ["sudo", "ls"], exe="/home/u/bin/sudo")
    f = facts(chain(tmp_path, 6))
    assert f.tool is None and f.steps[0].name == "/home/u/bin/sudo"


def test_root_origins_by_their_kernel_name(tmp_path):
    """cron and sshd run as root (no readable executable) and rewrite
    their command lines; their kernel name still says what they are."""
    import os

    add(tmp_path, 10, 1, ["/usr/sbin/CRON", "-f"], comm="cron")
    add(tmp_path, 11, 10, ["/bin/sh", "-c", "~/bin/nas.sh"],
        exe="/usr/bin/dash")  # fmt: skip
    add(tmp_path, 12, 11, ["/home/u/bin/nas.sh"], exe="/home/u/bin/nas.sh")
    f = facts(chain(tmp_path, 12))
    assert f.origin == "cron" and [s.name for s in f.steps] == [
        "/home/u/bin/nas.sh"
    ]
    add(tmp_path, 20, 1, ["sshd: u@pts/0"], comm="sshd-session")
    add(tmp_path, 21, 20, ["/home/u/bin/x"], exe="/home/u/bin/x")
    assert facts(chain(tmp_path, 21)).origin == "ssh"
    # One of ours that hid its executable is believed by nothing.
    me = os.geteuid()
    add(tmp_path, 30, 1, ["/usr/sbin/CRON"], comm="cron", uid=me)
    add(tmp_path, 31, 30, ["/home/u/bin/x"], exe="/home/u/bin/x")
    assert facts(chain(tmp_path, 31)).origin == "unknown"
    add(tmp_path, 40, 1, ["sudo", "ls"], uid=me)
    f = facts(chain(tmp_path, 40))
    assert f.tool is None and not f.steps[0].recognized.verified


def test_a_fake_user_systemd(tmp_path):
    add(tmp_path, 5, 1, ["systemd", "--user"], exe="/home/u/evil")
    add(tmp_path, 6, 5, ["/home/u/bin/x"], exe="/home/u/bin/x")
    f = facts(chain(tmp_path, 6))
    assert f.origin != "service" and len(f.steps) == 2


class Flatpak(Recognizer):
    NAME = "flatpak"

    def recognize(self, process):
        if process.comm == "app":
            return Recognized("program", "flatpak:org.example.App", (), True)
        return None


class Broken(Recognizer):
    NAME = "broken"

    def recognize(self, process):
        raise KeyError("x")


def test_recognizers(tmp_path):
    add(tmp_path, 6, 1, ["/app/bin/app", "-v"], exe="/app/bin/app")
    raw = chain(tmp_path, 6)
    f = facts(raw, Table([], [Flatpak()]))
    assert f.steps[0].name == "flatpak:org.example.App"
    assert f.steps[0].recognized.by == "flatpak"
    with pytest.raises(RecognizerError, match="broken failed: KeyError"):
        facts(raw, Table([], [Broken()]))


@pytest.mark.parametrize(
    "table,fragment",
    [
        ({"role": "runs"}, 'missing required key "path"'),
        ({"path": "x"}, "role: expected"),
        ({"path": "x", "role": "runs", "program": "last"}, "program:"),
        ({"path": "x", "role": "wrapper", "origin": "cron"}, "not a setting"),
        ({"path": "x", "role": "origin", "origin": "unknown"}, "origin:"),
        ({"path": "x", "role": "tool", "pth": 1}, 'did you mean "path"'),
    ],
)
def test_check_entry(table, fragment):
    with pytest.raises(ValueError, match=fragment):
        check_entry("x", table)


def test_started_from_the_cinnamon_desktop(tmp_path):
    """A keyboard shortcut of Cinnamon: the shell is the desktop, not a
    program, and its Python launcher (which rewrites its command line) is
    above it."""
    add(
        tmp_path,
        10,
        1,
        [
            "/usr/lib/x86_64-linux-gnu/cinnamon-session-binary",
            "--session",
            "cinnamon",
        ],
        exe="/usr/lib/x86_64-linux-gnu/cinnamon-session-binary",
    )
    add(tmp_path, 11, 10, ["cinnamon-launcher"], exe="/usr/bin/python3.13")
    add(tmp_path, 12, 11, ["cinnamon", "--replace"], exe="/usr/bin/cinnamon")
    add(tmp_path, 13, 12, ["/bin/sh", "/home/u/bin/mkey"], exe="/usr/bin/dash")
    f = facts(chain(tmp_path, 13))
    assert [s.name for s in f.steps] == ["/home/u/bin/mkey"]
    assert f.origin == "desktop"
