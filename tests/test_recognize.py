# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""What a process is, and the facts of a request (DESIGN §8.3)."""

import dataclasses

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


def ssh_login(tmp_path, tty=0):
    """What OpenSSH 10 runs for ``ssh host /home/u/bin/x`` (as seen on a
    real one): root's processes, then the login's own, which is ours."""
    import os

    add(tmp_path, 10, 1, ["sshd: /usr/sbin/sshd [listener]"], comm="sshd")
    add(tmp_path, 11, 10, ["sshd-session: u [priv]"], comm="sshd-session")
    add(tmp_path, 12, 11, ["sshd-session: u@notty"], comm="sshd-session",
        uid=os.geteuid())  # fmt: skip
    add(tmp_path, 13, 12, ["/home/u/bin/x"], exe="/home/u/bin/x", tty_nr=tty)
    return chain(tmp_path, 13)


def test_a_command_run_over_ssh_has_no_step_for_sshd(tmp_path):
    f = facts(ssh_login(tmp_path))
    assert f.origin == "ssh"
    assert [s.name for s in f.steps] == ["/home/u/bin/x"]


def test_an_ssh_login_with_a_terminal_starts_from_the_terminal(tmp_path):
    f = facts(ssh_login(tmp_path, tty=34816))
    assert f.origin == "terminal"
    assert [s.name for s in f.steps] == ["/home/u/bin/x"]


def test_only_what_root_sshd_started_is_part_of_the_login(tmp_path):
    """A program of ours that hides its executable is still a step."""
    import os

    me = os.geteuid()
    add(tmp_path, 9, 1, ["/usr/sbin/CRON", "-f"], comm="cron")
    add(tmp_path, 12, 9, ["sshd-session: u@notty"], uid=me)
    add(tmp_path, 13, 12, ["/home/u/bin/x"], exe="/home/u/bin/x")
    f = facts(chain(tmp_path, 13))
    assert f.origin == "cron" and len(f.steps) == 2


def test_sudoedit_is_sudo_with_e(tmp_path):
    from sesscred import wording

    add(tmp_path, 6, 1, ["sudoedit", "-u", "bob", "/etc/fstab"])
    add(tmp_path, 7, 1, ["sudo", "-e", "-u", "bob", "/etc/fstab"])
    edit, sudo = (facts(chain(tmp_path, n)) for n in (6, 7))
    assert edit.tool == sudo.tool == "sudo"
    # A rule for a command to run must not fit editing that file.
    assert edit.command == sudo.command == ("-e", "-u", "bob", "/etc/fstab")
    assert (
        wording.agent_command(edit.tool_step.process)
        == wording.agent_command(sudo.tool_step.process)
        == "to run: edit /etc/fstab, as bob"
    )
    # Read by root, its executable is sudo's.
    add(tmp_path, 9, 1, ["sudoedit", "/etc/fstab"], exe="/usr/bin/sudo")
    root = facts(chain(tmp_path, 9))
    assert root.tool == "sudo" and root.command == ("-e", "/etc/fstab")
    assert (
        wording.agent_command(root.tool_step.process)
        == "to run: edit /etc/fstab"
    )
    add(tmp_path, 8, 1, ["sudoedit", "x"], exe="/home/u/bin/sudoedit")
    assert facts(chain(tmp_path, 8)).tool is None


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
        ({"role": "runs"}, 'expected "path" or "regex"'),
        ({"path": "x", "regex": "x", "role": "runs"}, "one of them"),
        ({"path": [], "role": "runs"}, "path: expected"),
        ({"path": ["x", 1], "role": "runs"}, "path: expected"),
        ({"regex": "(x", "role": "runs"}, "regex: "),
        ({"regex": "/usr/x", "role": "runs"}, "without a directory"),
        ({"regex": "x", "versions": True, "role": "runs"}, "only with"),
        ({"path": "x", "versions": 1, "role": "runs"}, "true or false"),
        ({"path": "x", "role": "tool", "shell": True}, "not a setting"),
        ({"path": "x", "role": "runs", "attached": "-i"}, "attached:"),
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


def test_the_shipped_entries():
    """recognize.toml is in the format of [recognize.NAME]: each entry
    checks, and versions and regexes match as they say."""
    import tomllib
    from importlib.resources import files

    from sesscred.recognize import BUILTIN, SHIPPED, TOOLS

    tables = tomllib.loads(
        files("sesscred").joinpath(SHIPPED).read_text("utf-8")
    )["recognize"]
    assert [e.name for e in BUILTIN] == [f"builtin:{n}" for n in tables]
    assert TOOLS == (
        "sudo", "sudoedit", "su", "doas", "pkexec", "ssh", "git",
    )  # fmt: skip
    python = next(e for e in BUILTIN if e.name == "builtin:python")
    for name in ("python", "python3", "python3.13", "pypy3"):
        assert python.matches_name(name), name
    for name in ("python3-config", "pythonw", "ipython"):
        assert not python.matches_name(name), name
    node = next(e for e in BUILTIN if e.name == "builtin:node")
    assert node.matches_name("nodejs") and not node.matches_name("node18")
    entry = check_entry("x", {"regex": "(foo|bar)-[0-9]+", "role": "runs"})
    assert entry.matches_name("bar-12") and not entry.matches_name("bar-")


def test_an_entry_with_several_paths_and_versions(tmp_path):
    """A user's entry in the shipped entries' format."""
    entry = check_entry("mine", {
        "path": ["/opt/x/bin/tool", "mytool"], "versions": True,
        "role": "wrapper",
    })  # fmt: skip
    add(tmp_path, 10, 1, ["/bin/sh", "/s/typer"], exe="/usr/bin/dash")
    add(tmp_path, 11, 10, ["tool2.1", "run"], exe="/opt/x/bin/tool2.1")
    add(tmp_path, 12, 11, ["mytool", "go"], exe="/home/u/mytool")
    f = facts(chain(tmp_path, 12), Table([entry]))
    assert [s.name for s in f.steps] == ["/s/typer"]


def test_replacing_and_turning_off_shipped_entries(tmp_path):
    """An entry with a shipped NAME replaces it; ``off = true`` takes it
    away. The other shipped entries stay."""
    add(tmp_path, 10, 1, ["/usr/bin/xfce4-session"],
        exe="/usr/bin/xfce4-session")  # fmt: skip
    add(tmp_path, 11, 10, ["/usr/bin/xfce4-panel"],
        exe="/usr/bin/xfce4-panel")  # fmt: skip
    add(tmp_path, 12, 11, ["nice", "/home/u/bin/job"], exe="/usr/bin/nice")
    add(tmp_path, 13, 12, ["/home/u/bin/job"], exe="/home/u/bin/job")
    raw = chain(tmp_path, 13)
    assert [s.name for s in facts(raw).steps] == ["/home/u/bin/job"]
    off = check_entry("xfce4-panel", {"off": True})
    f = facts(raw, Table([off]))
    assert [s.name for s in f.steps] == [
        "/home/u/bin/job", "/usr/bin/xfce4-panel",
    ]  # fmt: skip
    assert f.origin == "desktop"  # the session manager still is
    # Replaced: nice is no longer looked through, only "renice" is.
    mine = check_entry("nice", {"path": "renice", "role": "wrapper"})
    table = Table([mine])
    assert mine in table.entries
    assert "builtin:nice" not in [e.name for e in table.shipped]
    assert [s.name for s in facts(raw, table).steps] == [
        "/home/u/bin/job", "/usr/bin/nice",
    ]  # fmt: skip


@pytest.mark.parametrize(
    "name,table,fragment",
    [
        ("mywm", {"off": True}, 'no entry "mywm" to turn off'),
        ("nice", {"off": False}, "off: expected true"),
        ("nice", {"off": True, "path": "nice"}, "takes nothing else"),
    ],
)
def test_turning_off_what_is_not_there(name, table, fragment):
    with pytest.raises(ValueError, match=fragment):
        check_entry(name, table)


def _desktop(root, wm_exe="/usr/bin/mywm"):
    """job <- wm <- session manager <- display manager (root) x2."""
    add(root, 5, 1, ["/usr/sbin/lightdm"], uid=0)
    add(root, 6, 5, ["lightdm", "--session-child", "13"], uid=0)
    add(
        root,
        7,
        6,
        ["/usr/bin/mywm-session"],
        exe="/usr/bin/mywm-session",
        cgroup="0::/user.slice/user-1000.slice/session-2.scope\n",
    )
    add(root, 8, 7, ["mywm"], exe=wm_exe)
    add(root, 9, 8, ["/home/u/bin/job"], exe="/home/u/bin/job")
    return 9


def test_the_chain_stops_where_the_system_begins(tmp_path):
    """Read up to the first process of another user whose parent is not
    ours: the display manager's session child, not what is above."""
    raw = chain(tmp_path, _desktop(tmp_path))
    assert [p.pid for p in raw] == [9, 8, 7, 6]
    assert raw[2].cgroup == "/user.slice/user-1000.slice/session-2.scope"
    assert raw[0].cgroup is None


def test_a_set_uid_program_we_started_is_walked_past(tmp_path):
    """su (root) under our shell: the terminal above it is still read,
    up to our systemd --user."""
    add(tmp_path, 4, 1, ["/usr/lib/systemd/systemd", "--user"],
        exe="/usr/lib/systemd/systemd")  # fmt: skip
    add(tmp_path, 5, 4, ["kitty"], exe="/usr/bin/kitty")
    add(tmp_path, 6, 5, ["-bash"], exe="/usr/bin/bash", tty_nr=TTY)
    add(tmp_path, 7, 6, ["su", "-", "u"], tty_nr=TTY)  # root, set-uid
    add(tmp_path, 8, 7, ["-bash"], exe="/usr/bin/bash", tty_nr=TTY)
    add(tmp_path, 9, 8, ["git", "push"], exe="/usr/bin/git", tty_nr=TTY)
    raw = chain(tmp_path, 9)
    assert [p.pid for p in raw] == [9, 8, 7, 6, 5, 4]
    f = facts(raw)
    assert f.origin == "terminal" and f.tool == "git"
    # su is a program of the request, by a name it gave itself (the
    # interactive shells are looked through).
    assert [(s.name, s.recognized.verified) for s in f.steps] == [
        ("su", False),
    ]


def test_a_request_is_cut_where_the_system_begins(tmp_path):
    """No entry knows this desktop: its window manager is a program of
    the request, but the display manager is not (it was a step with a
    name it gave itself)."""
    from sesscred.recognize import Table, check_entry

    off = check_entry("session", {"off": True})
    raw = chain(tmp_path, _desktop(tmp_path))
    f = facts(raw, Table([off]))
    assert [s.name for s in f.steps] == [
        "/home/u/bin/job", "/usr/bin/mywm", "/usr/bin/mywm-session",
    ]  # fmt: skip
    assert f.origin == "unknown"
    assert [i for _, _, i in f.annotated] == [True, True, True, False]
    # The session manager is known: cut there, from the desktop.
    f = facts(raw)
    assert [s.name for s in f.steps] == ["/home/u/bin/job", "/usr/bin/mywm"]
    assert f.origin == "desktop"


def _script(directory, name, first_line):
    directory.mkdir(exist_ok=True)
    path = directory / name
    path.write_text(first_line + "\nprint('hi')\n")
    path.chmod(0o755)
    return str(path)


def test_a_renamed_interpreter_s_program_is_inferred(tmp_path):
    """python3.13 calling itself mytool: found in its PATH, checked by
    its #! line, and taken for the program, marked inferred."""
    bin_ = tmp_path / "bin"
    script = _script(bin_, "mytool", "#!/usr/bin/env -S python3 -u")
    proc = tmp_path / "proc"
    add(proc, 10, 1, ["/bin/bash", "/s/job"], exe="/usr/bin/bash")
    add(
        proc,
        11,
        10,
        ["mytool", "--fast"],
        exe="/usr/bin/python3.13",
        environ={"HOME": "/home/u", "PATH": f"/nowhere:{bin_}"},
    )
    raw = chain(proc, 11)
    assert raw[0].inferred == script
    f = facts(raw)
    first = f.steps[0].recognized
    assert (first.role, first.name, first.args) == (
        RUNS, script, ("--fast",),
    )  # fmt: skip
    # The name and PATH are its own word: shown, never verified, and no
    # rule is made from it.
    assert not first.verified and first.inferred
    assert not f.steps[1].recognized.inferred
    from sesscred.always import CannotPropose, narrowest

    with pytest.raises(CannotPropose, match="inferred from the name"):
        narrowest(dataclasses.replace(f, steps=f.steps[:1]), "nas", None, {})


@pytest.mark.parametrize(
    "argv,line,environ,why",
    [
        (["mytool"], "#!/usr/bin/perl", None, "another interpreter"),
        (["mytool"], "echo no #! line", None, "not a script"),
        (["other"], "#!/usr/bin/python3", None, "not in its PATH"),
        (["mytool", "x.py"], "#!/usr/bin/python3", None, "runs a script"),
        (["my tool: worker"], "#!/usr/bin/python3", None, "not a name"),
        (["python3"], "#!/usr/bin/python3", None, "did not rename"),
    ],
)
def test_nothing_is_inferred_without_evidence(tmp_path, argv, line, environ,
                                              why):  # fmt: skip
    from sesscred.process import infer_program

    bin_ = tmp_path / "bin"
    _script(bin_, "mytool", line)
    _script(bin_, "my tool: worker", line)
    got = infer_program("/usr/bin/python3.13", argv, "/home/u", str(bin_))
    assert got is None, why


def test_a_path_is_checked_too(tmp_path):
    from sesscred.process import infer_program

    script = _script(tmp_path / "bin", "mytool", "#!/usr/bin/python3")
    assert infer_program("/usr/bin/python3.13", ["bin/mytool"],
                         str(tmp_path), "") == script  # fmt: skip
    # Another user's process: its environment is not read, nothing is
    # inferred.
    proc = tmp_path / "proc"
    add(proc, 11, 1, ["mytool"], exe="/usr/bin/python3.13", uid=0,
        environ={"PATH": str(tmp_path / "bin")})  # fmt: skip
    assert chain(proc, 11)[0].inferred is None


def test_a_renamed_interpreter_without_its_path(tmp_path):
    """Renaming wrote over its environment: the PATH it was started with
    is its parent's. Without either, nothing is inferred (no default
    PATH: /usr/bin may hold another program of that name)."""
    from sesscred.process import infer_program

    bin_ = tmp_path / "bin"
    script = _script(bin_, "mytool", "#!/usr/bin/python3")
    proc = tmp_path / "proc"
    add(proc, 10, 1, ["/bin/bash", "/s/job"], exe="/usr/bin/bash",
        environ={"PATH": str(bin_)})  # fmt: skip
    add(proc, 11, 10, ["mytool"], exe="/usr/bin/python3.13", environ={})
    assert chain(proc, 11)[0].inferred == script
    proc2 = tmp_path / "proc2"
    add(proc2, 10, 1, ["/bin/bash", "/s/job"], exe="/usr/bin/bash")
    add(proc2, 11, 10, ["mytool"], exe="/usr/bin/python3.13", environ={})
    assert chain(proc2, 11)[0].inferred is None
    assert infer_program("/usr/bin/python3.13", ["mytool"], None, None) is None


def test_no_inference_in_another_file_system(tmp_path):
    """A sandbox or container sees other files: its names are not looked
    for in ours."""
    import os

    bin_ = tmp_path / "bin"
    _script(bin_, "mytool", "#!/usr/bin/python3")
    proc = tmp_path / "proc"
    add(proc, 11, 1, ["mytool"], exe="/usr/bin/python3.13",
        environ={"PATH": str(bin_)})  # fmt: skip
    os.symlink("/var/lib/flatpak/app/x", proc / "11" / "root")
    assert chain(proc, 11)[0].inferred is None


def test_the_environment_is_read_only_when_needed(tmp_path, monkeypatch):
    """Not for a program that is not a renamed interpreter: environments
    hold secrets."""
    import sesscred.process as P

    read = []
    real = P._environment
    monkeypatch.setattr(
        P, "_environment", lambda *a: read.append(a) or real(*a)
    )
    add(tmp_path, 10, 1, ["kitty"], exe="/usr/bin/kitty",
        environ={"TOKEN": "x"})  # fmt: skip
    add(tmp_path, 11, 10, ["/bin/bash", "/s/job"], exe="/usr/bin/bash",
        environ={"TOKEN": "x"})  # fmt: skip
    chain(tmp_path, 11)
    assert read == []


def test_two_set_uid_processes_in_a_row(tmp_path):
    """firejail runs as root, then as root again, then our script: the
    terminal above is still the request's start."""
    add(tmp_path, 4, 1, ["/usr/lib/systemd/systemd", "--user"],
        exe="/usr/lib/systemd/systemd")  # fmt: skip
    add(tmp_path, 5, 4, ["kitty"], exe="/usr/bin/kitty")
    add(tmp_path, 6, 5, ["-bash"], exe="/usr/bin/bash", tty_nr=TTY)
    add(tmp_path, 7, 6, ["firejail", "job"], tty_nr=TTY)  # root
    add(tmp_path, 8, 7, ["firejail", "job"], tty_nr=TTY)  # root
    add(tmp_path, 9, 8, ["/bin/sh", "/home/u/bin/job"], exe="/usr/bin/dash",
        tty_nr=TTY)  # fmt: skip
    raw = chain(tmp_path, 9)
    assert [p.pid for p in raw] == [9, 8, 7, 6, 5, 4]
    assert facts(raw).origin == "terminal"


def test_a_copy_of_a_shipped_tool_keeps_its_check(tmp_path):
    """The editor's copy of the shipped sudo entry: a script of the
    user's called sudo is still a program, not the tool."""
    from sesscred.recognize import Table, check_entry

    add(tmp_path, 10, 1, ["/bin/bash", "/s/job"], exe="/usr/bin/bash")
    add(tmp_path, 11, 10, ["sudo", "apt", "update"], exe="/home/u/bin/sudo")
    mine = check_entry("sudo", {"path": "sudo", "role": "tool"})
    f = facts(chain(tmp_path, 11), Table([mine]))
    assert f.tool is None
    assert f.steps[0].name == "/home/u/bin/sudo"
    # A tool of the user's own NAME is the user's choice.
    own = check_entry("mysudo", {"path": "sudo", "role": "tool"})
    assert facts(chain(tmp_path, 11), Table([own])).tool == "sudo"


def test_a_name_rule_does_not_match_an_inferred_program():
    """[program] name = a path: matched by a recognizer's word, never by
    a program inferred from the name a process gave itself."""
    from sesscred.recognize import Step
    from sesscred.rulefiles import from_text

    program = from_text('[program.t]\nname = "/home/u/bin/mytool"\n').programs[
        None
    ]["t"]
    from helpers import step

    base = step("/usr/bin/python3.13")
    sure = Recognized(RUNS, "/home/u/bin/mytool", (), True, "builtin:python")
    assert program.fits(Step(base.process, sure)) == ((),)
    # Nor by a script whose place is not sure.
    unsure = dataclasses.replace(sure, verified=False)
    assert program.fits(Step(base.process, unsure)) == ()
    guess = dataclasses.replace(sure, inferred=True)
    assert program.fits(Step(base.process, guess)) == ()


def test_the_parent_s_path_only_when_the_environment_was_wiped(tmp_path):
    """A process whose environment is there but without PATH (env -i),
    or whose parent only adopted it (systemd --user): nothing inferred."""
    bin_ = tmp_path / "bin"
    _script(bin_, "mytool", "#!/usr/bin/python3")
    proc = tmp_path / "proc"
    add(proc, 10, 1, ["/bin/bash", "/s/job"], exe="/usr/bin/bash",
        environ={"PATH": str(bin_)})  # fmt: skip
    add(proc, 11, 10, ["mytool"], exe="/usr/bin/python3.13",
        environ={"HOME": "/home/u"})  # fmt: skip
    assert chain(proc, 11)[0].inferred is None
    proc2 = tmp_path / "proc2"
    add(
        proc2,
        10,
        1,
        ["/usr/lib/systemd/systemd", "--user"],
        exe="/usr/lib/systemd/systemd",
        environ={"PATH": str(bin_)},
    )
    add(proc2, 11, 10, ["mytool"], exe="/usr/bin/python3.13", environ={})
    assert chain(proc2, 11)[0].inferred is None


def test_inside_a_kept_run_only_shipped_tools_go_by_name(tmp_path):
    """Another user's processes with ours above: one calling itself cron
    does not make the request a cron job."""
    add(tmp_path, 4, 1, ["/usr/lib/systemd/systemd", "--user"],
        exe="/usr/lib/systemd/systemd")  # fmt: skip
    add(tmp_path, 5, 4, ["kitty"], exe="/usr/bin/kitty")
    add(tmp_path, 6, 5, ["-bash"], exe="/usr/bin/bash", tty_nr=TTY)
    add(tmp_path, 7, 6, ["cron"], tty_nr=TTY)  # another user's
    add(tmp_path, 8, 7, ["helper"], tty_nr=TTY)  # another user's
    add(tmp_path, 9, 8, ["/bin/sh", "/home/u/bin/job"], exe="/usr/bin/dash",
        tty_nr=TTY)  # fmt: skip
    f = facts(chain(tmp_path, 9))
    assert f.origin == "terminal"
    # At the end of the chain, where the system begins, it is cron.
    add(tmp_path / "b", 7, 1, ["cron"])
    add(tmp_path / "b", 9, 7, ["/bin/sh", "/home/u/bin/job"],
        exe="/usr/bin/dash")  # fmt: skip
    assert facts(chain(tmp_path / "b", 9)).origin == "cron"
