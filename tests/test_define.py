# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Recent requests and ``sesscred requester define`` (DESIGN §8.7)."""

import dataclasses
import json
import os
import stat
import sys
import tempfile
import time
import tomllib
from pathlib import Path

import pytest

from sesscred import define, recent
from sesscred.cache.memory import MemoryCache
from sesscred.config import _chain, parse
from sesscred.engine import Engine
from sesscred.prompt import Answer
from sesscred.recent import Seen, SeenProcess
from sesscred.requester import Definition, Requester
from test_session_allow import Asker, requester_chain, terminal_chain

SCRIPT = "/home/alice/bin/mount-nas.sh"
SUDO = SeenProcess("sudo", "mount", False)
MOUNT = SeenProcess(SCRIPT, "--all", True, True)
OUTER = SeenProcess("/usr/bin/xterm", "", True)
CHAIN = (SUDO, MOUNT, OUTER)


REMEMBER = "[prompt]\nremember_requests = true\n"
NONE = "[prompt]\nremember_requests = false\n"


def seen(domain="nas", processes=CHAIN, user="alice"):
    return Seen(time.time(), domain, user, processes, "words", "allowed")


def requester():
    raw = tuple(terminal_chain())
    return Requester(tuple(requester_chain(raw)), (), raw)


@pytest.fixture(autouse=True)
def runtime_on_tmpfs(isolated_env, monkeypatch):
    # Requests are only recorded on a tmpfs; tmp_path may not be one.
    with tempfile.TemporaryDirectory(dir="/dev/shm") as d:
        monkeypatch.setenv("XDG_RUNTIME_DIR", d)
        yield


# Recent requests ------------------------------------------------------------


def test_record_and_load():
    for i in range(25):
        recent.record(f"d{i}", "alice", requester(), "allowed")
    loaded = recent.load()
    assert len(loaded) == 20 and loaded[0].domain == "d24"
    sudo, mount = loaded[0].processes[:2]
    assert (sudo.path, sudo.verified) == ("sudo", False) and mount == MOUNT
    path = recent._path()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert recent.load(time.time() + 25 * 3600) == []
    path.write_text('[{"time": 1}, 3, null]')
    assert recent.load() == []
    path.write_text("not json")
    assert recent.load() == []


def test_not_recorded_outside_the_runtime_directory(monkeypatch):
    monkeypatch.delenv("XDG_RUNTIME_DIR")
    recent.record("d", "alice", requester(), "allowed")
    assert recent.load() == []


def test_not_recorded_unless_on_tmpfs(monkeypatch):
    assert recent._on_tmpfs("/dev/shm") and recent.usable()
    assert not recent._on_tmpfs("/proc")
    assert not recent._on_tmpfs("/nonexistent")
    path = recent._path()
    monkeypatch.setattr(recent, "_on_tmpfs", lambda path: False)
    recent.record("d", "alice", requester(), "allowed")
    assert not recent.usable() and not path.exists()


def old(**changes):
    return dataclasses.replace(
        seen("old"), time=time.time() - 25 * 3600, **changes
    )


def store(*records):
    path = recent._path()
    path.write_text(json.dumps([recent._encode(s) for s in records]))
    path.chmod(0o600)
    return path


def test_expired_records_are_erased(monkeypatch):
    path = store(seen("new"), old())
    recent.purge()
    assert "old" not in path.read_text()
    assert [s.domain for s in recent.load()] == ["new"]
    before = path.stat().st_ino
    recent.purge()
    assert path.stat().st_ino == before  # nothing to do: not rewritten
    store(old())
    recent.purge()
    assert not path.exists()
    huge = recent._encode(seen()) | {"time": 10**400}
    for text in ("not json", "[" * 200000, json.dumps([huge])):
        path.write_text(text)
        path.chmod(0o600)
        recent.purge()
        assert not path.exists()


def test_only_the_scope_is_recorded():
    recent.record("d", "alice", requester(), "allowed")
    (s,) = recent.load()
    assert [p.name for p in s.processes] == ["sudo", "mount-nas.sh"]
    assert "xterm" not in recent._path().read_text()
    # straight from a shell: nothing in scope
    recent.clear()
    raw = tuple(terminal_chain()[2:])
    recent.record(
        "d", None, Requester(tuple(requester_chain(raw)), (), raw), "allowed"
    )
    assert recent.load() == []


def test_clear(monkeypatch, capsys):
    from sesscred.cli import main
    from sesscred.errors import SessionError

    path = store(seen())
    assert main(["requester", "clear"]) == 0 and not path.exists()
    assert "erased" in capsys.readouterr().out
    assert main(["requester", "clear"]) == 0
    assert "No recorded" in capsys.readouterr().out
    path.write_text("not json")  # whatever is there, private or not
    assert recent.clear() and not path.exists()
    path = store(seen())
    monkeypatch.setattr(recent, "_on_tmpfs", lambda path: False)
    with pytest.raises(SessionError, match="XDG_RUNTIME_DIR"):
        recent.clear()
    assert main(["requester", "clear"]) not in (0, None)


def test_dialogs_erase_everything_when_not_recording(monkeypatch):
    from sesscred import askpass

    path = store(seen("kept"))
    confirm(REMEMBER, "no")
    assert "kept" in path.read_text()
    confirm(NONE, "no")
    assert not path.exists()
    # askpass builds its own dialogs
    path = store(seen())
    monkeypatch.setattr(Engine, "prompter", Asker("no"))
    monkeypatch.setattr(Asker, "ask_text", lambda *a, **kw: None,
                        raising=False)  # fmt: skip
    askpass.run("Some question nobody knows: ")
    assert not path.exists()  # not a saved one


def test_dialogs_and_commands_erase_expired_records(write_config, capsys):
    from sesscred.cli import main

    path = store(old())
    confirm("", "no")  # not recording
    assert not path.exists()
    cfg = write_config("")
    store(old())
    main(["--config", str(cfg), "requester", "recent"])
    assert not path.exists()
    assert "No saved requests" in capsys.readouterr().out
    store(old())
    assert drive(cfg)[0] is False
    assert not path.exists()


def test_engine_records_dialogs_without_secrets():
    class Typist(Asker):
        def ask_credentials(self, req):
            return Answer("slip-typed-as-user", "hunter2")

    def get(text):
        Engine(parse(text), cache=MemoryCache(), prompter=Typist(),
               requester=requester()).get("nas")  # fmt: skip

    get("")
    assert recent.load() == []
    get(REMEMBER)
    (s,) = recent.load()
    assert (s.domain, s.user, s.answer) == ("nas", None, "typed")
    raw = recent._path().read_text()
    assert "hunter2" not in raw and "slip" not in raw


def scripts():
    """sudo <- mount-nas.sh <- night.sh <- bash <- terminal <- session."""
    raw = terminal_chain()
    outer = dataclasses.replace(
        raw[1], pid=9, path="/home/alice/bin/night.sh", args="",
        argv=("bash", "/home/alice/bin/night.sh"),
    )  # fmt: skip
    return [*raw[:2], outer, *raw[2:]]


@pytest.mark.parametrize(
    "chain,start,defined",
    [
        (None, 0, False),
        (["sudo"], 0, False),  # the scripts are not
        (["...", "sudo"], 0, False),
        (["mount-nas.sh", "sudo"], 0, False),  # night.sh is not
        (["night.sh", "mount-nas.sh", "sudo"], 0, True),
        (["night.sh", "...", "sudo"], 0, True),
        (["night.sh", "..."], 0, True),
        (["xterm", "...", "sudo"], 0, True),  # beyond the scope
        (["sudo"], "prompt", True),
        (["...", "sudo"], "prompt", True),
        (["git"], "prompt", False),
    ],
)
def test_requests_that_are_wholly_defined_are_not_recorded(
    chain, start, defined
):
    raw = scripts()
    if start == "prompt":  # sudo, straight from the shell
        raw = [raw[0], *raw[3:]]
    text = "[defaults]\nconfirm = true\n" + REMEMBER
    if chain:
        text += f'[requester.r]\nchain = {json.dumps(chain)}\nlabel = "R"\n'
    cfg = parse(text)
    processes = tuple(requester_chain(raw))
    who = Requester(
        processes,
        tuple(d for d in cfg.definitions if d.match(processes)),
        tuple(raw),
    )
    assert who.defined is defined

    class Typist(Asker):
        def ask_credentials(self, req):
            return Answer("alice", "pw")

    cache = MemoryCache()
    Engine(cfg, cache=cache, prompter=Typist(), requester=who).get("nas")
    Engine(cfg, cache=cache, prompter=Typist("no"), requester=who).get("nas")
    assert bool(recent.load()) is not defined
    # Unless the user saves it.
    e = Engine(cfg, cache=cache, prompter=Typist("more", "yes"), requester=who)
    e.get("nas")
    (saved,) = [s for s in recent.load() if s.saved]
    assert saved.answer == "allowed"


def test_the_same_request_is_recorded_once():
    for answer in ("typed", "allowed", "refused"):
        recent.record("nas", "alice", requester(), answer)
    (s,) = recent.load()
    assert s.answer == "refused"
    recent.record("nas", None, requester(), "typed")
    recent.record("other", "alice", requester(), "typed")
    raw = tuple(terminal_chain(script_args="--one"))
    other = Requester(tuple(requester_chain(raw)), (), raw)
    recent.record("nas", "alice", other, "typed")
    assert len(recent.load()) == 4
    recent.record("nas", "alice", requester(), "allowed")
    loaded = recent.load()
    assert len(loaded) == 4  # and it is now the first
    assert (loaded[0].domain, loaded[0].answer) == ("nas", "allowed")


def test_saving_replaces_the_same_request_that_was_not_saved():
    recent.record("nas", "alice", requester(), "typed")
    recent.record("other", "alice", requester(), "typed")
    recent.save("nas", "alice", requester())
    saved, other = recent.load()
    assert saved.saved and saved.domain == "nas"
    assert not other.saved and other.domain == "other"


def test_a_request_that_cannot_be_saved_stays_recorded(monkeypatch):
    from sesscred.errors import SesscredError

    monkeypatch.setattr(recent, "MAX_SAVED", 0)
    recent.record("nas", "alice", requester(), "typed")
    with pytest.raises(SesscredError, match="already 0"):
        recent.save("nas", "alice", requester())
    (s,) = recent.load()
    assert s.answer == "typed"


def test_a_saved_request_stays_saved_when_seen_again():
    saved = recent.save("nas", "alice", requester())
    recent.record("other", None, requester(), "typed")
    recent.record("nas", "alice", requester(), "refused")
    first, second = recent.load()
    assert first.saved and first.id == saved and first.answer == "refused"
    assert second.domain == "other" and not second.saved


def test_a_mark_stays_one_when_answered():
    """So that define asks which program the script asks through."""
    marked = recent.save("nas", "alice", requester(), answer=recent.MARKED)
    recent.record("nas", "alice", requester(), "refused")
    (s,) = recent.load()
    assert s.marked and s.saved and s.answer == "refused" and s.id == marked
    recent.answer(marked, "allowed")
    assert recent.load()[0].marked
    recent.save("nas", "alice", requester())  # More…, Save request
    (s,) = recent.load()
    assert s.marked and s.answer == recent.UNANSWERED
    recent.save("other", "alice", requester())
    assert not recent.load()[0].marked


def test_a_mark_from_before():
    item = recent._encode(seen()) | {"answer": recent.MARKED}
    recent._path().write_text(json.dumps([item]))
    recent._path().chmod(0o600)
    assert recent.load()[0].marked


def test_a_mark_that_was_answered_asks_for_the_agent(write_config):
    path = write_config(BASE)
    raw = tuple(terminal_chain()[1:])
    script = Requester(tuple(requester_chain(raw)), (), raw)
    recent.save("nas", "alice", script, answer=recent.MARKED)
    recent.record("nas", "alice", script, "refused")
    ok, _ = drive(path, "1", "sudo", "", "", "mount", "", "d", "y")
    assert ok
    d = parse(path.read_text()).requesters["mount"]
    assert d.match((SeenProcess("sudo", "x y", False), MOUNT))


def test_the_diff_is_shown_whole(write_config):
    path = write_config(BASE)
    recent.save("nas", "alice", requester())
    label = "x" * 600 + " end"
    ok, shown = drive(path, "1", "", "", "", "mount", label, "n", "n")
    assert not ok and f'+label = "{label}"' in shown


def test_no_requests_mentions_those_covered_wholly(write_config):
    _, shown = drive(write_config(REMEMBER))
    assert "covers wholly" in shown


# Building ------------------------------------------------------------


def test_build_chain():
    E, A = define.EXACT, define.ANY_ARGS
    assert define.build_chain(CHAIN, {0: A, 1: E}) == [
        {"path": SCRIPT, "args": "--all"}, "sudo",
    ]  # fmt: skip
    assert define.build_chain(CHAIN, {2: E, 0: "mo*"}) == [
        {"path": "/usr/bin/xterm", "args": ""}, "...",
        {"path": "sudo", "args": "mo*"},
    ]  # fmt: skip
    assert define.build_chain(CHAIN, {1: A}) == [SCRIPT, "..."]
    with pytest.raises(define.Refused, match="at least one"):
        define.build_chain(CHAIN, {})
    with pytest.raises(define.Refused, match="wildcard"):
        define.build_chain((SeenProcess("/a*b", "", True),), {0: E})
    dots = SeenProcess("...", "", False)
    assert define.build_chain((dots,), {0: A}) == [{"path": "..."}]


def test_exact_means_exact():
    chain = define.build_chain(CHAIN, {0: define.EXACT, 1: define.EXACT})
    d = Definition("x", _chain(chain))
    assert d.match(CHAIN)
    assert not d.match((SUDO, SeenProcess(SCRIPT, "--one", True)))
    assert not d.match((SUDO, SeenProcess(SCRIPT, "--all", False)))
    none = Definition(
        "x", _chain(define.build_chain((OUTER,), {0: define.EXACT}))
    )
    assert none.match((OUTER,))
    assert not none.match((SeenProcess("/usr/bin/xterm", "-e", True),))


def test_warnings_and_preview():
    text = " ".join(define.warnings(CHAIN, {0: define.ANY_ARGS}, ["sudo"]))
    assert "only sudo/ssh-like" in text and "verified path" in text
    assert "any arguments" in text
    assert define.warnings(CHAIN, {1: define.EXACT}, []) == []
    other = seen(processes=(SUDO, OUTER))
    matched, commands = define.preview(["sudo"], [seen(), other], [CHAIN])
    assert len(matched) == 2 and commands == ["sudo mount"]
    assert define.running()  # the test itself, at least


# Editing ------------------------------------------------------------

BASE = """\
# my file
[defaults]
confirm = true          # ask
trusted = ["old"]

[requester.old]
chain = ["old.sh"]

# the nas
[[credential]]
domain = ["nas", "*.example.com"]
cache = "8h"   # short

[[credential]]
domain = "other"
"""


def edited(text, allow, domain="nas", chain=("x.sh", "...", "sudo"),
           user="alice"):  # fmt: skip
    new, table = define.change(
        tomllib.loads(text), "n", 'My "L"', list(chain), allow, domain, user
    )
    return define.edit(text, new, "n"), table


@pytest.mark.parametrize("allow", [None, "domain", "all"])
@pytest.mark.parametrize("domain", ["nas", "new[sudo]"])
@pytest.mark.parametrize("user", ["alice", "", None])
@pytest.mark.parametrize("text", [
    BASE, "", "[defaults]\nconfirm = true\n", "version = 1\n",
    'credential = [{domain = "nas"}]\n',
    BASE.replace('["old"]\n\n', '["old"]\n').replace("\n", "\r\n"),
])  # fmt: skip
def test_edit(text, domain, user, allow):
    result, _ = edited(text, allow, domain, user=user)
    cfg = parse(result)
    d = cfg.requesters["n"]
    assert d.title == 'My "L"'
    granted = "allow" if allow else None
    assert d.verdict(domain, user) == granted
    everywhere = "allow" if allow == "all" else None
    assert d.verdict("elsewhere", user) == everywhere
    named = allow == "domain" and user is not None
    assert d.verdict(domain, "bob") == (None if named else granted)
    trusted = ("old",) if "old" in text else ()
    assert cfg.resolve(domain, user).policy.trusted == trusted
    for comment in ("# my file", "# ask", "# the nas", "# short"):
        assert (comment in result) is (comment in text)


def test_change_refusals():
    data = tomllib.loads(BASE)
    with pytest.raises(define.Refused, match="already exists"):
        define.change(data, "old", None, ["a"], None, "nas", None)
    with pytest.raises(define.Refused, match="wildcard"):
        define.change(data, "n", None, ["a"], "domain", "x*", None)
    new, _ = define.change(data, "n", None, ["a"], None, "nas", None)
    assert data == tomllib.loads(BASE)  # not modified
    new["version"] = 1
    with pytest.raises(define.Refused, match="not be what was intended"):
        define.edit(BASE, new, "n")


def test_without_tomlkit(monkeypatch):
    monkeypatch.setitem(sys.modules, "tomlkit", None)
    with pytest.raises(define.Refused, match=r"sesscred\[edit\]"):
        edited(BASE, None)


def test_snippet_is_toml():
    chain = [{"path": 'a"b', "args": "x\\y"}, "...", "sudo"]
    _, table = edited("", "domain", chain=chain)
    data = tomllib.loads(define.snippet("n", table))
    assert data == {"requester": {"n": table}}
    assert table["allow"] == [{"domain": "nas", "user": "alice"}]


def test_write(tmp_path):
    real, link = tmp_path / "real.toml", tmp_path / "link.toml"
    real.write_text("old")
    real.chmod(0o640)
    link.symlink_to(real)
    define.write(link, "old", "new")
    assert link.is_symlink() and real.read_text() == "new"
    assert stat.S_IMODE(real.stat().st_mode) == 0o640
    with pytest.raises(define.Refused, match="changed meanwhile"):
        define.write(link, "old", "newer")
    assert real.read_text() == "new"
    fresh = tmp_path / "dir" / "c.toml"
    define.write(fresh, "", "x")
    assert stat.S_IMODE(fresh.stat().st_mode) == 0o600
    assert sorted(p.name for p in tmp_path.iterdir() if p.is_file()) == [
        "link.toml", "real.toml",
    ]  # fmt: skip


# The command ------------------------------------------------------------


def drive(path, *answers):
    answers, shown = list(answers), []
    ok = define.run(path, lambda text: answers.pop(0), shown.append)
    assert answers == []
    return ok, "\n".join(shown)


def test_run(write_config):
    path = write_config(BASE)
    recent.save("nas", "alice", requester())
    ok, shown = drive(path, "1", "", "", "*", "bad name", "old", "mount",
                      "NAS mount", "d", "y")  # fmt: skip
    assert ok and "already exists" in shown and "+allow" in shown
    assert "would be: allow" in shown
    cfg = parse(path.read_text())
    assert cfg.requesters["mount"].match(CHAIN[:2])
    assert cfg.resolve("nas").policy.trusted == ("old",)
    assert cfg.requesters["mount"].verdict("nas", "alice") == "allow"
    before = path.read_text()
    ok, shown = drive(path, "9", "1", "", "", "", "m2", "", "", "n")
    assert not ok and path.read_text() == before
    assert drive(path, "")[0] is False


def test_run_says_when_another_requester_still_decides(write_config):
    deny = '[requester.no]\nchain = ["sudo"]\ndeny = ["nas"]\n'
    path = write_config(BASE + deny)
    recent.save("nas", "alice", requester())
    ok, shown = drive(path, "1", "", "", "", "mount", "", "a", "n")
    assert not ok and 'would be: deny (deny of requester "no"' in shown


def test_run_notes_requesters_that_may_match_beyond_the_record(write_config):
    text = BASE + (
        '[requester.desk]\nchain = ["myterm", "...", "sudo"]\ndeny = ["*"]\n'
        '[requester.no]\nchain = ["myterm", "git"]\ndeny = ["*"]\n'
        '[requester.label]\nchain = ["myterm", "...", "sudo"]\n'
    )
    path = write_config(text)
    recent.save("nas", "alice", requester())
    _, shown = drive(path, "1", "", "", "", "mount", "", "d", "n")
    assert "would be: allow" in shown
    assert "were not recorded: desk." in shown


def test_run_writes_a_requester_file(isolated_env, monkeypatch):
    """When the configuration uses a directory of them; no tomlkit."""
    monkeypatch.setitem(sys.modules, "tomlkit", None)
    home = isolated_env / "config" / "sesscred"
    (home / "requesters.d").mkdir(parents=True, mode=0o700)
    main = home / "config.toml"
    main.write_text(BASE)
    main.chmod(0o600)
    recent.save("nas", "alice", requester())
    ok, shown = drive(None, "1", "", "", "", "mount", "L", "d", "y")
    target = home / "requesters.d" / "mount.toml"
    assert ok and f"Written: {target}" in shown and "would be: allow" in shown
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert main.read_text() == BASE
    from sesscred.config import load

    assert load().requesters["mount"].verdict("nas", "alice") == "allow"
    target.rename(home / "requesters.d" / "other.toml")
    target.write_text('[requester.x]\nchain = ["x"]\n')
    target.chmod(0o600)  # the name is free, the file is not
    with pytest.raises(define.Refused, match="mount2.toml|already exists"):
        target.rename(target.with_name("mount2.toml"))
        drive(None, "1", "", "", "", "mount2", "", "", "y")
    ok, _ = drive(None, "1", "", "", "", "second", "", "", "n")
    assert not ok and not (home / "requesters.d" / "second.toml").exists()


@pytest.mark.parametrize("name,label,text", [
    (".hid", "", "starting with . are ignored"),
    ("ok", "\udc80", "not valid UTF-8"),
    ("ok", "L" * 70000, "too large"),
])  # fmt: skip
def test_run_checks_a_requester_file(name, label, text, isolated_env):
    home = isolated_env / "config" / "sesscred"
    (home / "requesters.d").mkdir(parents=True, mode=0o700)
    recent.save("nas", "alice", requester())
    with pytest.raises(define.Refused, match=text):
        drive(None, "1", "", "", "", name, label, "d")
    assert list((home / "requesters.d").iterdir()) == []


def test_run_refuses_when_the_main_file_changed(isolated_env):
    home = isolated_env / "config" / "sesscred"
    (home / "requesters.d").mkdir(parents=True, mode=0o700)
    recent.save("nas", "alice", requester())
    answers = ["1", "", "", "", "mount", "", "d", "y"]

    def ask(text):
        if len(answers) == 1:
            main = home / "config.toml"
            main.write_text('[requester.mount]\nchain = ["x"]\n')
            main.chmod(0o600)
        return answers.pop(0)

    with pytest.raises(define.Refused, match="changed meanwhile"):
        define.run(None, ask, lambda line: None)
    assert list((home / "requesters.d").iterdir()) == []


def test_a_typed_pattern_is_never_a_choice(write_config):
    path = write_config(BASE)
    recent.save("nas", "alice", requester())
    drive(path, "1", "", "any", "exact", "mount", "", "n", "y")
    _, sudo = tomllib.loads(path.read_text())["requester"]["mount"]["chain"]
    assert sudo == {"path": "sudo", "args": "exact"}
    d = parse(path.read_text()).requesters["mount"]
    assert not d.match(CHAIN)


def test_run_refuses_an_invalid_file_and_no_requests(write_config):
    assert drive(write_config(BASE))[0] is False  # nothing recent
    recent.save("nas", "alice", requester())
    from sesscred.errors import ConfigError

    with pytest.raises(ConfigError):
        drive(write_config("nope = 1\n"))


def test_untrusted_text_is_sanitised(write_config):
    evil = SeenProcess("/tmp/e\x1b[2J", "‮x", True)
    path = recent._path()
    path.write_text(json.dumps([recent._encode(seen("d", (evil,)))]))
    path.chmod(0o600)
    assert "\x1b" not in "\n".join(define.lines(recent.load()))


def test_command_through_a_terminal(write_config):
    import pexpect

    command = str(Path(sys.executable).parent / "sesscred")
    if not os.path.exists(command):
        pytest.skip("sesscred is not installed")
    cfg = write_config("[defaults]\nconfirm = true\n")
    env = dict(os.environ, SESSCRED_CONFIG=str(cfg))
    recent.save("nas", "alice", requester())
    child = pexpect.spawn(command, ["requester", "define"], env=env,
                          encoding="utf-8", timeout=20)  # fmt: skip
    for expected, answer in [
        ("Which request", "1"), ("Numbers to change", ""),
        ("Arguments of", ""), ("Arguments of", ""), ("Name of", "mount"),
        ("Label", "NAS mount"), ("Allow without", "d"), ("Write this", "y"),
    ]:  # fmt: skip
        child.expect(expected)
        child.sendline(answer)
    child.expect("Written")
    child.expect(pexpect.EOF)
    child.close()
    assert child.exitstatus == 0
    made = parse(cfg.read_text()).requesters["mount"]
    assert made.verdict("nas", "alice") == "allow"


# "Save request" in the confirmation ------------------------------------


def confirm(text, *answers, prompter=None):
    from sesscred.stores import Found, Reader

    class Store(Reader):
        def find(self, domain, user, lookup):
            return Found("alice", "pw")

    class User(Asker):
        def __init__(self, *answers):
            super().__init__(*answers)
            self.shown, self.mores = [], []

        def choose(self, req, extra=None, more=None):
            self.shown.append("\n".join(req.lines()))
            self.mores.append(more)
            return super().choose(req, extra, more)

    prompter = User(*answers)
    cfg = parse("[defaults]\nconfirm = true\n" + text)
    object.__setattr__(cfg, "defaults", {**cfg.defaults, "stores": ("s",)})
    cache = MemoryCache()
    e = Engine(cfg, cache=cache, prompter=prompter, requester=requester(),
               stores={"s": Store})  # fmt: skip
    result = e.get("nas")
    return result, prompter, cache


@pytest.mark.parametrize("mode", ["", REMEMBER])
@pytest.mark.parametrize(
    "answer,ok,text",
    [
        ("yes", True, "allowed"),
        ("extra", True, "allowed for this session"),
        ("no", False, "refused"),
        ("more", False, "refused"),  # the button is gone
    ],
)
def test_save_then_answer(mode, answer, ok, text):
    result, p, _ = confirm(mode, "more", answer)
    assert result.ok is ok
    assert p.mores == ["Save request", None]
    assert "Saved, with its command lines" not in p.shown[0]
    assert "Saved, with its command lines" in p.shown[1]
    assert "sesscred requester define" in p.shown[1]
    (s,) = recent.load()  # once, also when all are remembered
    assert s.saved and s.id and (s.domain, s.user) == ("nas", "alice")
    assert s.answer == text


def test_saving_releases_nothing(monkeypatch):
    """A dialog that dies after saving: refused, and recorded as such."""
    seen_while = []

    def die(self, req, extra=None, more=None):
        if more is None:
            seen_while.extend(recent.load())
            return "no"
        return "more"

    monkeypatch.setattr(Asker, "choose", die)
    result, _, cache = confirm("", "more")
    assert result.status.value == "denied" and cache.entries() == []
    assert [s.answer for s in seen_while] == ["not answered"]


def test_without_saving():
    confirm("", "yes")
    assert recent.load() == []
    confirm(REMEMBER, "yes")
    (s,) = recent.load()
    assert not s.saved and s.answer == "allowed"


def test_save_is_offered_only_when_possible(monkeypatch):
    assert confirm("", "no")[1].mores == ["Save request"]
    assert confirm(NONE, "more")[1].mores == [None]
    short = "[prompt]\ntimeout = 10\n"  # no time to ask again
    assert confirm(short, "more")[1].mores == [None]
    monkeypatch.delenv("XDG_RUNTIME_DIR")
    result, p, _ = confirm("", "more")
    assert p.mores == [None] and result.status.value == "denied"


def test_a_request_that_cannot_be_saved_says_so(monkeypatch):
    monkeypatch.setattr(recent, "MAX_SAVED", 1)
    recent.save("another", "alice", requester())
    result, p, _ = confirm("", "more", "yes")
    assert result.ok and "Not saved: there are already 1;" in p.shown[1]
    assert len(recent.load()) == 1
    # One that never can is not offered.
    monkeypatch.setattr(recent, "MAX_TEXT", 3)
    assert confirm("", "more")[1].mores == [None]


def test_save_has_one_deadline(monkeypatch):
    from sesscred import engine

    now = [100.0]
    monkeypatch.setattr(engine.time, "monotonic", lambda: now[0])
    timeouts = []

    def slow(self, req, extra=None, more=None):
        timeouts.append(req.timeout)
        now[0] += 40
        return "more" if more else "yes"

    monkeypatch.setattr(Asker, "choose", slow)
    assert confirm("[prompt]\ntimeout = 60\n")[0].ok
    assert timeouts == [60, 20]
    # Saved at the last moment: asked again all the same.
    timeouts.clear()
    result, _, _ = confirm("[prompt]\ntimeout = 43\n")
    assert timeouts == [43, 15] and result.ok
    assert recent.load()[0].answer == "allowed"


# Saved records -------------------------------------------------------------


def test_saved_records_are_kept_apart(monkeypatch):
    first = recent.save("kept", "alice", requester())
    for i in range(25):
        recent.record(f"d{i}", "alice", requester(), "allowed")
    loaded = recent.load()
    assert sum(not s.saved for s in loaded) == 20
    assert [s.domain for s in loaded if s.saved] == ["kept"]
    # Not after a day either.
    (s,) = recent.load(time.time() + 25 * 3600)
    assert s.id == first
    recent.answer(first, "allowed")
    recent.answer("nonsense", "x")
    assert [s.answer for s in recent.load() if s.saved] == ["allowed"]
    # "saved" drops the others, "none" everything.
    recent.purge(mode="saved")
    assert [s.domain for s in recent.load()] == ["kept"]
    recent.purge(mode="all")
    assert [s.domain for s in recent.load()] == ["kept"]
    recent.purge(mode="none")
    assert recent.load() == []


def test_the_same_request_is_saved_once(monkeypatch):
    monkeypatch.setattr(recent, "MAX_SAVED", 2)
    for _ in range(60):
        last = recent.save("a", None, requester())
    assert [s.id for s in recent.load()] == [last]
    recent.save("a", "alice", requester())
    recent.save("a", None, requester())  # full, but it is there already
    assert [s.user for s in recent.load()] == [None, "alice"]


def test_impossible_times_are_dropped():
    for when in (1e300, -1e300, -1, 0, time.time() + 1e6):
        store(dataclasses.replace(seen(), time=when, saved=True, id="x"))
        assert recent.load() == []
        recent.purge(mode="saved")
        assert not recent._path().exists()


def test_old_records_show_the_date():
    then = dataclasses.replace(
        seen(), time=time.time() - 3 * 24 * 3600, saved=True
    )
    day = time.strftime("%Y-%m-%d", time.localtime(then.time))
    today, old_one = define.lines([seen(), then])
    assert day in old_one and time.strftime("%Y-") not in today


@pytest.mark.parametrize("mode", ["saved", "none"])
def test_commands_follow_the_setting(mode, write_config, capsys):
    from sesscred.cli import main

    cfg = write_config(f'[prompt]\nremember_requests = "{mode}"\n')
    commands = (
        lambda: main(["--config", str(cfg), "requester", "recent"]),
        lambda: drive(cfg, *([""] if mode == "saved" else [])),
    )
    for run in commands:
        recent.clear()
        recent.save("kept", None, requester())
        recent.record("other", None, requester(), "allowed")
        run()
        left = [s.domain for s in recent.load()]
        assert left == (["kept"] if mode == "saved" else [])
    assert "other" not in capsys.readouterr().out


def test_recording_off_says_how_to_turn_it_on(write_config):
    _, shown = drive(write_config(NONE))
    assert 'remember_requests in [prompt] to "saved"' in shown


def test_saved_records_are_limited(monkeypatch):
    from sesscred.errors import SesscredError

    monkeypatch.setattr(recent, "MAX_SAVED", 2)
    for d in ("a", "b"):
        recent.save(d, None, requester())
    with pytest.raises(SesscredError, match="already 2"):
        recent.save("c", None, requester())
    recent.record("d", None, requester(), "allowed")
    assert [s.domain for s in recent.load()] == ["d", "b", "a"]


def test_saving_in_saved_mode_drops_the_others():
    recent.record("other", None, requester(), "allowed")
    recent.save("a", None, requester(), unsaved=False)
    assert [s.domain for s in recent.load()] == ["a"]


def test_records_from_before():
    """Without "saved" and "id"; and odd values."""
    path = store(seen("old-style"))
    assert "saved" not in path.read_text()
    (s,) = recent.load()
    assert not s.saved and s.id == ""
    item = recent._encode(seen())
    for bad in ({"saved": 1}, {"saved": "true"}):
        path.write_text(json.dumps([item | bad]))
        assert not recent.load()[0].saved
    for bad in ("NaN", "Infinity"):
        path.write_text(
            json.dumps([item | {"saved": True}]).replace(
                json.dumps(item["time"]), bad
            )
        )
        assert recent.load() == []


def test_setting():
    for value, mode in (
        ("true", "all"), ("false", "none"), ('"all"', "all"),
        ('"saved"', "saved"), ('"none"', "none"),
    ):  # fmt: skip
        cfg = parse(f"[prompt]\nremember_requests = {value}\n")
        assert cfg.remember_requests == mode
    assert parse("").remember_requests == "saved"
    from sesscred.errors import ConfigError

    with pytest.raises(ConfigError, match='did you mean "saved"'):
        parse('[prompt]\nremember_requests = "save"\n')


# requester mark ------------------------------------------------------------


def mark(tmp_path, config, *args):
    """Run ``requester mark`` in a script; return the process."""
    import subprocess

    sesscred = str(Path(sys.executable).parent / "sesscred")
    script = tmp_path / "marked.sh"
    words = " ".join(f"'{a}'" for a in args)
    # Something after it, or the shell would be replaced by the command.
    script.write_text(
        f"#!/bin/sh\n{sesscred} requester mark {words}\nexit $?\n"
    )
    script.chmod(0o755)
    env = dict(os.environ, SESSCRED_CONFIG=str(config))
    return subprocess.run([str(script), "--all"], env=env,
                          capture_output=True, text=True)  # fmt: skip


def test_mark(write_config, tmp_path):
    cfg = write_config("")
    r = mark(tmp_path, cfg, "nas", "alice")
    assert r.returncode == 0 and "marked.sh" in r.stderr
    assert r.stdout == ""  # the script's own
    (s,) = recent.load()
    assert s.saved and (s.domain, s.user) == ("nas", "alice")
    assert s.answer == "marked"
    nearest = s.processes[0]
    assert nearest.path == str(tmp_path / "marked.sh")
    assert nearest.args == "--all" and nearest.script
    assert mark(tmp_path, cfg).returncode == 0
    assert recent.load()[0].domain == ""
    assert "(any domain)" in define.lines(recent.load())[0]
    r = mark(tmp_path, write_config(NONE, "none.toml"))
    assert r.returncode == 2 and "remember_requests" in r.stderr
    assert mark(tmp_path, cfg, "a b\x01").returncode == 2


def test_mark_needs_a_script(monkeypatch, write_config, capsys):
    from sesscred import cli, process

    cfg = write_config("")
    shell = terminal_chain()[2:]
    monkeypatch.setattr(process, "process_chain", lambda pid: shell)
    assert cli.main(["--config", str(cfg), "requester", "mark"]) == 3
    assert recent.load() == []
    monkeypatch.delenv("XDG_RUNTIME_DIR")
    assert cli.main(["--config", str(cfg), "requester", "mark"]) == 3


@pytest.mark.parametrize("agent", ["sudo", "ssh", ""])
def test_define_from_a_mark_adds_the_agent(agent, write_config):
    path = write_config(BASE)
    raw = tuple(terminal_chain()[1:])  # the script alone
    marked = Requester(tuple(requester_chain(raw)), (), raw)
    recent.save("nas", "alice", marked, answer=recent.MARKED)
    answers = ["nonsense", agent] if agent else [""]
    ok, shown = drive(path, "1", *answers, "", "", "mount", "", "d", "y")
    assert ok and "would be: allow" in shown
    d = parse(path.read_text()).requesters["mount"]
    with_agent = (SeenProcess(agent, "x y", False), MOUNT)
    assert d.match(with_agent) is bool(agent)
    assert d.match((MOUNT,)) is not bool(agent)


def test_define_from_a_mark_without_a_domain(write_config):
    path = write_config(BASE)
    recent.save("", None, requester())
    ok, shown = drive(path, "1", "", "", "*", "mount", "", "d", "y")
    assert ok and "would be" not in shown
    d = parse(path.read_text()).requesters["mount"]
    assert d.allow == ()  # there was no domain to allow


def test_more_button_in_each_tool(monkeypatch):
    import os as _os

    from sesscred.prompt import MORE, NO, YES, Request, gui, tty

    req, calls, replies = Request("t", "m"), [], []
    monkeypatch.setattr(gui._Tool, "run", lambda self, args, r: (
        calls.append(args), replies.pop(0))[1])  # fmt: skip
    replies += [
        (1, "Define…\n"),
        (1, ""),
        (3, ""),
        (1, ""),
        (3, ""),
        (1, "winId: 7\n"),
    ]
    z, y, k = gui.ZenityPrompter(), gui.YadPrompter(), gui.KdialogPrompter()
    assert z.choose(req, "S", "Define…") == MORE
    assert "--extra-button=Define…" in calls[0]
    assert z.choose(req, "S", "Define…") == NO
    assert y.choose(req, "S", "Define…") == MORE
    assert y.choose(req, "S", "Define…") == NO
    assert y.choose(req, "S") == NO  # code 3 without that button
    assert k.choose(req, None, "Define…") == YES  # kdialog's "no" (1)
    assert not any("Define" in a for a in calls[-1])
    master, slave = _os.openpty()
    monkeypatch.setattr(tty, "TTY", _os.ttyname(slave))
    monkeypatch.setattr(tty._Terminal, "flush_input", lambda self: None)
    try:
        _os.write(master, b"m\n")
        assert tty.TtyPrompter().choose(req, "S", "Define…") == MORE
        _os.write(master, b"m\n")
        assert tty.TtyPrompter().choose(req, "S") == NO
    finally:
        _os.close(master)
        _os.close(slave)
