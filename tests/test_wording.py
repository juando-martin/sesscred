# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The short text of dialogs (DESIGN §7.2)."""

import dataclasses
import itertools
import os
import shlex

import pytest

from sesscred import engine as engine_module
from sesscred import wording
from sesscred.cache import make_entry
from sesscred.cache.memory import MemoryCache
from sesscred.config import parse
from sesscred.engine import Engine, Status
from sesscred.errors import ConfigError
from sesscred.policy import decide
from sesscred.process import Process, describe_command
from sesscred.prompt import EXTRA, MORE, NO, YES, Answer, Prompter, Request
from sesscred.requester import Requester, matching

TTY = (136 << 8) | 3
PIDS = itertools.count(100)


def proc(command, exe="", kind="program", path=None, tty=TTY):
    """A process; ``exe`` None means it cannot be read."""
    argv = tuple(shlex.split(command))
    if exe == "":
        exe = path or "/usr/bin/" + os.path.basename(argv[0])
    rest = argv[1:]
    if kind == "script":  # run by its interpreter
        exe, argv = "/usr/bin/bash", ("/bin/bash", *argv)
    return Process(
        next(PIDS), 0, 1, os.path.basename(argv[0])[:15], exe, argv, "/", tty,
        path or exe or argv[0], " ".join(rest), kind,
    )  # fmt: skip


def sudo(args):
    return proc(f"sudo {args}", exe=None)


SCRIPT = proc("/home/u/bin/mount-nas.sh --all", kind="script",
              path="/home/u/bin/mount-nas.sh")  # fmt: skip
OUTER = proc("/home/u/bin/nightly.sh", path="/home/u/bin/nightly.sh",
             kind="script")  # fmt: skip


# Commands of agents ----------------------------------------------------------


@pytest.mark.parametrize(
    "args,expected",
    [
        ("mount /mnt/nas", "mount /mnt/nas"),
        ("-A mount /mnt/nas", "mount /mnt/nas"),
        ("-nA -p 'say it: ' -- mount -o ro x", "mount -o ro x"),
        ("-u bob id", "id, as bob"),
        ("-ubob id", "id, as bob"),
        ("-Au bob id", "id, as bob"),
        ("--user=bob id", "id, as bob"),
        ("--user bob id", "id, as bob"),
        ("-T 5 id -u root", "id -u root"),
        ("sh -c 'rm -rf x'", "sh -c 'rm -rf x'"),
        ("A=1 B='x y' make", "A=1 B='x y' make"),
        ("A=1 -u bob make", "A=1 make, as bob"),
        ("-- A=1 make", "A=1 make"),
        ("/opt/a=b c", "/opt/a=b c"),
        ("-i", "a shell"),
        ("-s", "a shell"),
        ("-i -u bob", "a shell, as bob"),
        ("-i id", "id"),
        ("-e /etc/fstab", "edit /etc/fstab"),
        ("--edit -u bob f g", "edit f g, as bob"),
        # --preserve-env=LIST: sudo turns its commas into separators.
        # Only a word with "=" is not of the list.
        ("--preserve-env=A --user=bob id", "id, as bob"),
        ("--preserve-env=A --preserve-env=B --user=bob id", "id, as bob"),
        ("--preserve-env=A B=1 make", "B=1 make"),
        ("--preserve-env=A /opt/a=b c", "/opt/a=b c"),
        ("--preserve-env mount x", "mount x"),
        ("--preserve-env -A mount x", "mount x"),
        ("--preserve-env=A -A true", None),  # seen of "=A,-A true"
        ("--preserve-env=A -- mount x", None),  # seen of "=A,-- mount x"
        ("--preserve-env=A --preserve-env -A mount x", None),
        ("--preserve-env=A --preserve-env=B -A mount x", None),
        ("--preserve-env=A --preserve-env=B mount x", None),
        ("--preserve-env=A B=1 --preserve-env=C make", None),
        ("--preserve-env=A,B -A true", None),
        ("--preserve-env= -A true", None),
        ("-A --preserve-env=A -k -u bob id", None),
        ("--preserve-env=A B -A true", None),  # seen of "=A,B -A true"
        ("--preserve-env=A true", None),
        ("--preserve-env=A --preserve-env=B C -A true", None),
        ("--preserve-env=A -u bob id", None),
        ("--preserve-env=A -i", None),
        ("--preserve-env=A", None),
        # Unclear: everything is shown.
        ("", None),
        ("-v", None),
        ("-k", None),
        ("-l", None),
        ("-e", None),
        ("-e -i f", None),
        ("-h host id", None),
        ("-g wheel id", None),
        ("-D /tmp make", None),
        ("-R /mnt id", None),
        ("--chdir=/tmp make", None),
        ("--use=bob id", None),  # an abbreviation
        ("--login=x id", None),
        ("-Z id", None),
        ("-u", None),
        ("-u a -u b id", None),
    ],
)
def test_sudo(args, expected):
    expected = expected and "to run: " + expected
    assert wording.agent_command(sudo(args)) == expected
    if expected is None:
        assert wording.what_for(sudo(args)) == f"running: sudo {args}".strip()


@pytest.mark.parametrize(
    "command,expected",
    [
        ("doas mount x", "to run: mount x"),
        ("doas -n -u bob id", "to run: id, as bob"),
        ("doas -s", "to run: a shell"),
        ("doas", None),
        ("doas -C f id", None),
        ("doas --user bob id", None),
        ("pkexec id -u", "to run: id -u"),
        ("pkexec --user bob id", "to run: id, as bob"),
        ("pkexec --keep-cwd id", "to run: id"),
        ("pkexec", "to run: a shell"),
        ("pkexec --user=bob id", None),
        ("pkexec -u bob id", None),
        ("pkexec --version", None),
        ("su", "to run: a shell, as root"),
        ("su -", "to run: a shell, as root"),
        ("su - bob", "to run: a shell, as bob"),
        ("su -l bob", "to run: a shell, as bob"),
        ("su -c 'id -u'", "to run: id -u, as root"),
        ("su bob -c id", "to run: id, as bob"),
        ("su --command=id bob", "to run: id, as bob"),
        ("su bob x", None),
        ("su bob -- x", None),
        ("su -s /bin/sh bob", None),
        ("ssh nas", "to connect to: nas"),
        ("ssh -p 2222 alice@nas uptime -a",
         "to connect to: alice@nas port 2222"),
        ("ssh -l alice nas", "to connect to: alice@nas"),
        ("ssh nas -l alice uptime", "to connect to: alice@nas"),
        ("ssh -i k -v -oBatchMode=yes nas", "to connect to: nas"),
        ("ssh -o SendEnv=X git@host git-upload-pack y",
         "to connect to: git@host"),
        ("ssh", None),
        ("ssh -J hop nas", None),
        ("ssh -F conf nas", None),
        ("ssh -o ProxyCommand=x nas", None),
        ("ssh -o 'HostName evil' nas", None),
        ("ssh nas -o HostName=evil", None),
        ("ssh -l a bob@nas", None),
        ("ssh -p 1 nas -p 2", None),
        ("ssh -Q cipher", None),
    ],
)  # fmt: skip
def test_other_agents(command, expected):
    assert wording.agent_command(proc(command)) == expected


def test_a_wrapper_of_the_user_is_not_an_agent():
    mine = proc("sudo x", path="/home/u/bin/sudo")
    assert not wording.is_agent(mine)
    assert wording.what_for(mine) == "running: /home/u/bin/sudo x"
    assert wording.is_agent(sudo("x")) and wording.is_agent(proc("ssh x"))


# Lines -----------------------------------------------------------------------


def req(name, chain, *more):
    return f"[requester.{name}]\nchain = {chain}\n" + "".join(
        m + "\n" for m in more
    )


def lines(text, *chain, domain="nas", user="alice"):
    cfg = parse(text)
    matched = tuple(matching(cfg.definitions, chain))
    ruling = decide(cfg.resolve(domain, user).policy, matched, domain, user)
    r = Requester(chain, matched, chain)
    return wording.short(r, "the password of alice for nas", ruling)


WANTS = " wants the password of alice for nas"
MOUNT = req("mount", '["mount-nas.sh", "sudo"]', 'label = "NAS mount script"')
ANY_SUDO = req("any-sudo", '["...", "sudo"]')


def test_show_not_set():
    assert lines(MOUNT, sudo("mount /nas"), SCRIPT) == [
        "NAS mount script" + WANTS, "to run: mount /nas",
    ]  # fmt: skip
    text = req("m", '["mount-nas.sh"]')
    assert lines(text, SCRIPT) == [
        "m" + WANTS, "running: /home/u/bin/mount-nas.sh --all",
    ]  # fmt: skip


def test_show_label_and_command():
    assert lines(MOUNT + 'show = "label"\n', sudo("x"), SCRIPT) == [
        "NAS mount script" + WANTS
    ]
    shown = lines(
        MOUNT + 'show = "command of mount-nas.sh"\n', sudo("x"), SCRIPT
    )
    assert shown[1] == "running: /home/u/bin/mount-nas.sh --all"
    shown = lines(MOUNT + 'show = "command of sudo"\n', sudo("x y"), SCRIPT)
    assert shown[1] == "to run: x y"


@pytest.mark.parametrize(
    "show,match",
    [
        ('"nothing"', "expected .label. or"),
        ('"command of "', "expected .label. or"),
        ("3", "expected .label. or"),
        ('"command of sud"', 'no program of its chain.*did you mean "sudo"'),
        ('"command of /usr/bin/sudo"', "no program of its chain"),
        ('"command of *.sh"', "no program of its chain"),
    ],
)
def test_show_problems(show, match):
    with pytest.raises(ConfigError, match=match):
        parse(req("a", '["*.sh", "...", "sudo"]', f"show = {show}"))


def test_started_by_is_never_hidden():
    """Otherwise any script could run mount-nas.sh under its label."""
    for show in ("", 'show = "label"\n'):
        shown = lines(MOUNT + show, sudo("x"), SCRIPT, OUTER)
        assert shown[-1] == "started by: the script /home/u/bin/nightly.sh"
    # "..." outermost covers nothing.
    shown = lines(ANY_SUDO, sudo("x"), SCRIPT)
    assert shown[-1] == "started by: the script /home/u/bin/mount-nas.sh"
    # Covered by the match, even if not named by it.
    text = req("n", '["nightly.sh", "...", "sudo"]')
    assert len(lines(text, sudo("x"), SCRIPT, OUTER)) == 2
    # Also without a definition.
    assert lines("", sudo("x"), SCRIPT, OUTER)[-1].endswith("nightly.sh")


def test_started_by_stays_in_the_scope():
    far = dataclasses.replace(OUTER, tty_nr=0)
    assert len(lines(MOUNT, sudo("x"), SCRIPT, far)) == 2


def test_unverified_names_are_marked():
    hidden = proc("helper --x", exe=None)
    text = req("h", '["helper"]', 'label = "Helper"', 'show = "label"')
    assert lines(text, hidden) == ["Helper (name not verified)" + WANTS]
    assert "not verified" not in "".join(lines(MOUNT, sudo("x"), SCRIPT))
    # Only where the match relies on it.
    shown = lines(ANY_SUDO, sudo("x"), hidden)
    assert "not verified" not in shown[0]
    assert shown[-1] == "started by: helper (unverified)"


def test_without_a_definition():
    words = "the script /home/u/bin/mount-nas.sh"
    assert lines("", sudo("x"), SCRIPT) == [
        f"{words}, through sudo (run from a terminal)" + WANTS, "to run: x",
    ]  # fmt: skip
    assert lines("", SCRIPT)[1:] == ["with arguments: --all"]
    assert lines("", OUTER) == [
        "the script /home/u/bin/nightly.sh (run from a terminal)" + WANTS
    ]
    assert lines("", sudo("x"))[1:] == ["to run: x"]
    assert lines("") == ["an unknown program" + WANTS]


def test_who_with_several_definitions():
    both = ANY_SUDO + MOUNT
    chain = sudo("x"), SCRIPT
    assert lines(both, *chain)[0].startswith("any-sudo ")  # by name
    assert lines(both + "priority = 60\n", *chain)[0].startswith("NAS ")
    # On a tie, the one that decided.
    text = both + 'allow = ["nas"]\n'
    assert lines(text, *chain)[0].startswith("NAS ")


def test_long_text_is_cut_and_says_so():
    shown = lines(MOUNT, sudo("echo " + "x" * 200), SCRIPT)
    assert shown[1].endswith("… 105 more characters")
    long = lines(
        req("m", '["sudo"]', f'label = "{"L" * 130}"'), sudo("x"), SCRIPT
    )[0]
    assert "… 30 more characters wants the password of alice" in long


def test_text_is_sanitised():
    evil = proc("x", path="/home/u/a\x1b[2J‮\n.sh", kind="script")
    for chain in ((sudo("'a\x1b[2J\nb‮'"), evil), (evil, evil)):
        text = "".join(lines("", *chain) + lines(ANY_SUDO, *chain))
        assert not set(text) & {"\x1b", "\n", "‮"}


def test_named_processes():
    cfg = parse(
        req("a", '["mount-nas.sh", "sudo"]')
        + req("b", '["...", "sudo"]')
        + req("c", '["nightly.sh", "...", "sudo"]')
        + req("d", '["git"]')
        + req("e", '["...", "nightly.sh", "...", "sudo", "..."]')
    )
    chain = sudo("x"), SCRIPT, OUTER, OUTER
    named = {n: d.named(chain) for n, d in cfg.requesters.items()}
    assert named == {"a": (0, 1), "b": (0,), "c": (0, 3), "d": (), "e": (0, 3)}


def real(exe, *argv):
    """A process as read from /proc."""
    path, args, kind = describe_command(exe, argv, "/w")
    return Process(next(PIDS), 0, 1, "x", exe, argv, "/w", TTY,
                   path, args, kind)  # fmt: skip


@pytest.mark.parametrize(
    "process,verified,agent",
    [
        (real("/usr/bin/ssh", "ssh", "nas"), True, True),
        (real("/usr/bin/ssh", "anything", "nas"), True, True),
        (real(None, "sudo", "x"), False, True),
        (real("/home/u/bin/sudo", "sudo", "x"), True, False),
        (real("/usr/bin/bash", "/bin/bash", "/home/u/x.sh"), True, False),
        (real("/usr/bin/bash", "bash", "/usr/local/bin/ssh", "nas"),
         True, False),
        (real("/usr/bin/bash", "/bin/bash", "-e", "/usr/local/bin/sudo", "a"),
         True, False),
        # Renamed: argv[0] is whatever the program says.
        (real("/usr/bin/python3.11", "mount-nas.sh", "-c", "evil"),
         False, False),
        (real("/usr/bin/bash", "/usr/bin/sudo", "-s", "mount"), False, False),
        (real("/bin/busybox", "su", "bob"), False, False),
        (real("/bin/busybox", "sh", "/home/u/x.sh"), True, False),
        (real("/home/u/evil", "bash", "/home/u/mount-nas.sh"), False, False),
    ],
)  # fmt: skip
def test_names_that_can_be_believed(process, verified, agent):
    assert process.name_verified is verified
    assert wording.is_agent(process) is agent


def test_renamed_program_is_marked():
    fake = real("/usr/bin/python3.11", "mount-nas.sh", "-c", "evil")
    text = req("m", '["mount-nas.sh"]', 'label = "NAS"')
    assert lines(text, fake)[0].startswith("NAS (name not verified) wants")
    assert "mount-nas.sh (unverified)" in lines("", fake)[0]
    fake = real("/home/u/evil", "bash", "/home/u/mount-nas.sh")
    assert "NAS (name not verified)" in lines(text, fake)[0]
    assert "mount-nas.sh (unverified)" in lines("", fake)[0]
    fake = real("/usr/bin/bash", "/usr/bin/sudo", "-s", "mount")
    assert lines(ANY_SUDO, fake)[1] == "running: /usr/bin/sudo -s mount"


def test_a_script_called_like_an_agent_is_not_read_as_one():
    script = real("/usr/bin/bash", "/bin/bash", "/usr/local/bin/ssh", "nas")
    assert wording.what_for(script) == "running: /usr/local/bin/ssh nas"


def test_mark_only_for_named_processes():
    between = proc("helper", exe=None)
    text = req("n", '["nightly.sh", "...", "sudo"]', 'label = "N"')
    assert "not verified" not in lines(text, sudo("x"), between, OUTER)[0]
    text = req("n", '["nightly.sh", "helper", "sudo"]', 'label = "N"')
    assert "not verified" in lines(text, sudo("x"), between, OUTER)[0]


def test_the_user_is_never_cut():
    for command in ("sudo -u bob echo ", "doas -u bob echo ",
                    "pkexec --user bob echo "):  # fmt: skip
        p = proc(command + "y" * 120, exe=None)
        assert wording.agent_command(p).endswith("characters, as bob")
    p = proc("su bob -c '" + "y" * 120 + "'", exe=None)
    assert wording.agent_command(p).endswith("characters, as bob")
    p = proc("ssh -p 2222 " + "h" * 120)
    assert wording.agent_command(p).endswith("characters port 2222")


def test_odd_assignments_show_everything():
    assert wording.agent_command(sudo("'id; X=1' make")) is None
    assert wording.agent_command(sudo("1X=1 make")) is None


@pytest.fixture(autouse=True)
def nothing_to_save(monkeypatch):
    monkeypatch.setattr(engine_module.recent, "usable", lambda: False)


# Confirmations ---------------------------------------------------------------


class User(Prompter):
    name = "user"
    has_more = True

    def __init__(self, *choices):
        self.choices, self.shown, self.buttons = list(choices), [], []

    @classmethod
    def usable(cls):
        return True

    def ask_credentials(self, req):
        self.shown.append(req)
        return Answer("alice", "pw")

    def confirm(self, req):
        return False

    def choose(self, req, extra=None, more=None):
        self.shown.append(req)
        self.buttons.append((extra, more))
        answer = self.choices.pop(0) if self.choices else NO
        return answer() if callable(answer) else answer

    def ask_text(self, req, secret=True):
        return None


def ask(*choices, text="", cls=User):
    cfg = parse(MOUNT + ANY_SUDO + text)
    chain = (sudo("mount /nas"), SCRIPT, OUTER)
    cache = MemoryCache()
    cache.put(make_entry("nas", "alice", "pw", "keepassxc", "NAS"))
    user = cls(*choices)
    r = Requester(chain, tuple(matching(cfg.definitions, chain)), chain)
    e = Engine(cfg, cache=cache, prompter=user, requester=r)
    return e.get("nas"), user, cache


SHORT = [
    "any-sudo wants the password of alice for nas",
    "to run: mount /nas",
    "started by: the script /home/u/bin/mount-nas.sh",
]


def test_first_dialog_is_short():
    for choice, status in (
        (YES, Status.OK), (EXTRA, Status.OK), (NO, Status.DENIED),
    ):  # fmt: skip
        result, user, cache = ask(choice)
        assert result.status is status and len(user.shown) == 1
        assert user.shown[0].lines() == SHORT
        assert user.buttons == [("Allow for this session", "More…")]
        assert bool(cache.get("nas").allowed) is (choice == EXTRA)


@pytest.mark.parametrize("answer", [YES, EXTRA, NO, MORE])
def test_more_shows_everything_and_asks_again(answer):
    result, user, cache = ask(MORE, answer)
    assert len(user.shown) == 2
    assert result.ok is (answer in (YES, EXTRA))
    shown = user.shown[1].lines()
    assert shown[:3] == SHORT
    text = "\n".join(shown)
    assert "From: the session cache (keepassxc: NAS)" in text
    assert "Permission: ask (otherwise" in text
    assert "/home/u/bin/nightly.sh" in text and "Terminal:" in text
    assert "Requested by: NAS mount script, any-sudo" in text
    assert user.buttons[1] == ("Allow for this session", None)


def test_more_says_who_decided_and_what_it_overrode():
    text = (
        req("p", '["sudo"]', 'ask = ["*"]', "priority = 60")
        + req("q", '["sudo"]', 'deny = ["nas"]')
    )  # fmt: skip
    _, user, _ = ask(MORE, text=text)
    shown = user.shown[1].lines()
    assert 'Permission: ask (ask of requester "p" (priority 60))' in shown
    assert "It overrides: q" in shown


def test_both_dialogs_share_one_deadline(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(engine_module.time, "monotonic", lambda: now[0])

    def wait(seconds):
        def choose():
            now[0] += seconds
            return MORE

        return choose

    result, user, _ = ask(wait(50), YES, text="[prompt]\ntimeout = 60\n")
    assert result.ok and [r.timeout for r in user.shown] == [60, 10]
    result, user, _ = ask(wait(56), YES, text="[prompt]\ntimeout = 60\n")
    assert result.status is Status.DENIED and len(user.shown) == 1


def test_everything_at_once():
    class NoButton(User):  # kdialog, plug-ins
        has_more = False

    for kw in ({"text": "[prompt]\ndetails = true\n"}, {"cls": NoButton}):
        result, user, _ = ask(YES, **kw)
        assert result.ok and len(user.shown) == 1
        shown = user.shown[0].lines()
        assert shown[:3] == SHORT and "Terminal:" in "\n".join(shown)
        assert user.buttons == [("Allow for this session", None)]


def test_more_shows_long_commands():
    chain = (sudo("echo " + "x" * 300 + "END"), SCRIPT)
    r = Requester(chain, (), chain)
    cache = MemoryCache()
    cache.put(make_entry("nas", "alice", "pw", "prompt"))
    user = User(MORE)
    Engine(parse(""), cache=cache, prompter=user, requester=r).get("nas")
    first, second = ("\n".join(q.lines()) for q in user.shown)
    assert "END" not in first and "more characters" in first
    assert "xEND" in second
    # Longer ones are cut too, and say so: the dialog must fit.
    chain = (sudo("echo " + "x" * 3000), SCRIPT)
    text = "\n".join(Requester(chain, (), chain).describe(whole=True))
    assert "… 2205 more characters" in text
    assert len(text) < 2000


def test_no_time_for_two_dialogs():
    result, user, _ = ask(YES, text="[prompt]\ntimeout = 5\n")
    assert result.ok and len(user.shown) == 1
    assert "Permission:" in "\n".join(user.shown[0].lines())
    assert user.buttons == [("Allow for this session", None)]


def test_running_out_of_time_is_said(monkeypatch, caplog):
    now = [100.0]
    monkeypatch.setattr(engine_module.time, "monotonic", lambda: now[0])

    def late():
        now[0] += 58
        return MORE

    with caplog.at_level("WARNING", logger="sesscred"):
        result, _, _ = ask(late, YES, text="[prompt]\ntimeout = 60\n")
    assert result.status is Status.DENIED and "no time left" in caplog.text


def test_which_tools_have_the_button():
    from sesscred.prompt import prompter_classes

    has = {n: c.has_more for n, c in prompter_classes().items()}
    assert has == {"zenity": True, "yad": True, "tty": True, "kdialog": False}


@pytest.mark.parametrize("details", [False, True])
def test_typing_dialog(details):
    cfg = parse(MOUNT + f"[prompt]\ndetails = {str(details).lower()}\n")
    chain = (sudo("mount /nas"), SCRIPT, OUTER)
    r = Requester(chain, tuple(matching(cfg.definitions, chain)), chain)
    for user, what in (
        ("alice", "the password of alice for nas"),
        (None, "a user and password for nas"),
        ("", "the password for nas"),
    ):
        u = User()
        Engine(cfg, cache=MemoryCache(), prompter=u, requester=r).get(
            "nas", user
        )
        shown = u.shown[0].lines()
        assert shown[:3] == [
            f"NAS mount script wants {what}",
            "to run: mount /nas",
            "started by: the script /home/u/bin/nightly.sh",
        ]
        assert bool(shown[3:]) is details


def test_long_paths_keep_the_name():
    path = "/srv/" + "d" * 200 + "/backup.sh"
    long = proc(f"{path} -x", path=path, kind="script")
    shown = lines("", long, long)
    for line in (shown[0], shown[-1]):
        assert "the script (155\u00a0cut)…d" in line
        assert "d/backup.sh" in line
    shown = lines(req("b", '["backup.sh"]'), long)
    assert shown[1].startswith("running: (155\u00a0cut)…")
    assert shown[1].endswith("d/backup.sh -x")


def test_a_shell_is_not_its_terminal_emulator():
    shell = proc("bash", kind="interpreter")
    term = proc("xterm --title x", tty=0)
    r = Requester((term,), (), (shell, term))
    assert wording.short(r, "x") == ["a shell in a terminal wants x"]
    # A definition that names the terminal emulator still shows it.
    cfg = parse(req("t", '["xterm"]'))
    r = Requester((term,), cfg.definitions, (shell, term))
    assert wording.short(r, "x")[1] == "running: /usr/bin/xterm --title x"


def test_long_lines_wrap_so_that_nothing_is_off_the_screen():
    domain = "d" * 110 + ".example"
    r = Request("t", f"{'who ' * 30}wants x for {domain}\n\nlast",
                details=("  " + "p" * 100, "short"))  # fmt: skip
    text = r.text().split("\n")
    assert max(map(len, text)) <= 90
    joined = "".join(t.strip() for t in text)
    assert domain in joined and "p" * 100 in joined
    assert "" in text and text[-1] == "short"
    assert any(t.startswith("      pp") for t in text)  # indented under it


def test_leading_spaces_do_not_make_a_tall_dialog():
    text = Request("t", " " * 100 + "x" * 400).text().split("\n")
    assert len(text) < 8 and max(map(len, text)) <= 90


TEXT = MOUNT + "text = {}\n"


def test_own_text():
    chain = sudo("mount /nas"), SCRIPT

    def second(text):
        return lines(TEXT.format(text), *chain)[1]

    assert second('"Mounts the NAS"') == "Mounts the NAS"
    assert second('"Runs: {command}!"') == "Runs: mount /nas!"
    assert second('"{command} / {command}"') == "mount /nas / mount /nas"
    assert second('"{user} {0} %s"') == "{user} {0} %s"  # nothing else
    unclear = lines(TEXT.format('"Runs: {command}"'), sudo("-D /x y"), SCRIPT)
    assert unclear[1] == "Runs: sudo -D /x y"
    own = req("m", '["mount-nas.sh"]', 'text = "Runs: {command}"')
    assert lines(own, SCRIPT)[1] == ("Runs: /home/u/bin/mount-nas.sh --all")


def test_own_text_hides_nothing_else():
    shown = lines(TEXT.format('"T"'), sudo("x"), SCRIPT, OUTER)
    assert shown == [
        "NAS mount script" + WANTS, "T",
        "started by: the script /home/u/bin/nightly.sh",
    ]  # fmt: skip
    hidden = proc("helper --x", exe=None)
    text = req("h", '["helper"]', 'label = "H"', 'text = "T"')
    assert lines(text, hidden) == ["H (name not verified)" + WANTS, "T"]


def test_own_text_is_cut_and_sanitised():
    evil = sudo("'a\x1b[2J\nb'")
    shown = lines(TEXT.format('"x\\u001b {command}"'), evil, SCRIPT)
    assert not set("".join(shown)) & {"\x1b", "\n"}
    long = lines(TEXT.format(f'"{"L" * 150}: {{command}}"'), sudo("x"), SCRIPT)
    assert "52 more characters" in long[1] and long[1].endswith("charactersx")
    user = lines(TEXT.format('"R {command}"'), sudo("-u bob " + "y" * 150),
                 SCRIPT)  # fmt: skip
    assert user[1].endswith(", as bob")


@pytest.mark.parametrize(
    "text,match",
    [
        ('""', "non-empty string"),
        ("3", "non-empty string"),
        ('"T"\nshow = "label"', "show and text exclude each other"),
    ],
)
def test_own_text_problems(text, match):
    with pytest.raises(ConfigError, match=match):
        parse(TEXT.format(text))
