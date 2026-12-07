# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The requester editor (DESIGN §8.8)."""

import dataclasses
import itertools
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import tomllib

import pytest

from sesscred import recent
from sesscred.config import load, parse
from sesscred.define import ANY_ARGS, EXACT, Changed, Refused
from sesscred.editor import model
from sesscred.editor.mainfile import toml_value
from sesscred.editor.model import Model, has_comments
from sesscred.process import Process
from sesscred.recent import Seen, SeenProcess
from sesscred.requester import Requester

SCRIPT = "/home/alice/bin/mount-nas.sh"
SUDO = SeenProcess("sudo", "mount /nas", False, False, ("mount", "/nas"))
MOUNT = SeenProcess(SCRIPT, "--all", True, True, ("--all",))
OUTER = SeenProcess("/home/alice/bin/nightly.sh", "", True, True, ())
CHAIN = (SUDO, MOUNT, OUTER)


def seen(domain="nas", user="alice", processes=CHAIN, answer="allowed", **kw):
    return Seen(time.time(), domain, user, processes, "words", answer, **kw)


@pytest.fixture(autouse=True)
def place(isolated_env, monkeypatch):
    """A runtime directory on a tmpfs; no running processes."""
    monkeypatch.setattr(model, "running", lambda wrappers: [])
    with tempfile.TemporaryDirectory(dir="/dev/shm") as d:
        monkeypatch.setenv("XDG_RUNTIME_DIR", d)
        yield


@pytest.fixture
def home(isolated_env):
    """The default configuration directory, with a main file."""
    home = isolated_env / "config" / "sesscred"
    home.mkdir(parents=True, mode=0o700)
    put(home / "config.toml", "")
    return home


def put(path, text, mode=0o600):
    path.parent.mkdir(mode=0o700, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)
    return path


def make(*records, config=None):
    m = Model(config)
    m.seen = list(records)
    return m


def draft(*records, name="mount", **fields):
    m = make(*(records or (seen(),)))
    d = m.from_request(m.seen[0])
    d.name = name
    for key, value in fields.items():
        assert hasattr(d, key)
        setattr(d, key, value)
    return d


# Writing TOML ---------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "", 'a"b', "a\\b", "a\nb\x7f\x01", "ñ€", True, False, 0, 50, [],
        ["a", ["b"]], {"a": 1, "b": ["x", {"c": True}]}, "''' # \"\"\"",
    ],
)  # fmt: skip
def test_toml_value(value):
    assert tomllib.loads("x = " + toml_value(value))["x"] == value


@pytest.mark.parametrize(
    "text,expected",
    [
        ("# c\n", True),
        ("a = 1 # c\n", True),
        ('a = "#"\n', False),
        ("a = '#'\n", False),
        ('a = "\\"#"\n', False),
        ('a = """\n# x\n"""\n', True),  # to be safe
        ("a = '''\n# x\n'''\n", True),
        ('a = """a"""" # say "hi"\n', True),
        ('a = """x"""\n', False),
        ('a = "\\"" # c\n', True),
        ("a = '\\' # c\n", True),
        ('a = """x""" # c\n', True),
        ("a = 1\n", False),
    ],
)
def test_has_comments(text, expected):
    tomllib.loads(text)
    assert has_comments(text) is expected


# From a request -------------------------------------------------------------


def test_no_permission_by_default(home):
    d = draft()
    assert d.permission == "" and d.problem() == ""
    table = d.table()
    assert set(table) == {"chain"}
    assert table["chain"] == [
        {"path": OUTER.path, "args": []},
        {"path": SCRIPT, "args": ["--all"]},
        {"path": "sudo", "args": ["mount", "/nas"]},
    ]


ARGS = (EXACT, ANY_ARGS, "m*")


@pytest.mark.parametrize("ticked", list(itertools.product((0, 1), repeat=3)))
@pytest.mark.parametrize("args", ARGS)
def test_what_is_written_matches_the_request(ticked, args, home):
    d = draft()
    for row, tick in zip(d.rows, ticked):
        row.ticked, row.args = bool(tick), args
    if not any(ticked):
        assert "at least one process" in d.problem()
        return
    cfg = parse(d.toml())
    matched = cfg.requesters["mount"].match(CHAIN)
    if args == "m*":  # only sudo's arguments start with m
        assert matched is (ticked == (1, 0, 0))
    else:
        assert matched
    if args == EXACT and ticked[1]:
        other = dataclasses.replace(MOUNT, args="--x", arg_list=("--x",))
        assert not cfg.requesters["mount"].match((SUDO, other, OUTER))


@pytest.mark.parametrize("permission", ["deny", "ask", "allow"])
@pytest.mark.parametrize("user", ["alice", "", None])
@pytest.mark.parametrize("this_user", [True, False])
def test_permission(permission, user, this_user, home):
    d = draft(seen(user=user), permission=permission, this_user=this_user)
    (item,) = parse(d.toml()).requesters["mount"].mentions("nas")
    assert item[0] == permission
    only = this_user and user is not None
    assert item[1].user == (user if only else None)
    assert item[1].domain.text == "nas"


def test_every_field(home):
    d = draft(
        label='My "L"', permission="deny", final=True, priority="70",
        show="command of sudo",
    )  # fmt: skip
    r = parse(d.toml()).requesters["mount"]
    assert (r.label, r.priority, r.final) == ('My "L"', 70, True)
    assert r.show == "command of sudo"
    assert d.shows() == [
        "", "label", "command of nightly.sh", "command of mount-nas.sh",
        "command of sudo",
    ]  # fmt: skip


@pytest.mark.parametrize(
    "fields,text",
    [
        ({"name": ""}, "the name: expected"),
        ({"name": "a b"}, "the name: expected"),
        ({"name": "../x"}, "the name: expected"),
        ({"name": ".x"}, "starting with . are ignored"),
        ({"priority": "x"}, "must be a number"),
        ({"priority": "101"}, "between 0 and 100"),
        ({"final": True}, "final needs a deny"),
        ({"label": "\udc80"}, "not valid UTF-8"),
        ({"show": "command of nope"}, "no program of its chain"),
    ],
)
def test_problems(fields, text, home):
    d = draft(**fields)
    assert text in d.problem()
    with pytest.raises(Refused):
        d.save()
    assert not (home / "requesters.d").exists()


def test_odd_requests(home):
    assert "a wildcard" in draft(seen("n*"), permission="allow").problem()
    assert draft(seen("n*")).problem() == ""
    nothing = draft(seen(""), permission="allow")
    assert "no domain" in nothing.problem() and nothing.target is None
    assert any("only be defined" in n for n in draft(seen("")).notes())
    starred = SeenProcess("/a*b", "", True, True, ())
    assert "wildcard" in draft(seen(processes=(starred,))).problem()
    d = draft()
    d.rows[1].args = "a\x01"
    assert "mount-nas.sh: " in d.problem()


def test_names_that_are_taken(home):
    put(home / "config.toml", '[requester.one]\nchain = ["x"]\n')
    assert "already exists" in draft(name="one").problem()
    put(
        home / "requesters.d" / "two.toml",
        '[requester.other]\nchain = ["x"]\n',
    )
    assert "other" in load().requesters
    assert "two.toml already exists" in draft(name="two").problem()
    os.symlink("gone", home / "requesters.d" / ".hidden")
    assert draft(name="three").problem() == ""


def test_marked_script(home):
    marked = seen(processes=(MOUNT,), marked=True)
    d = draft(marked)
    assert d.agents()[0] == "" and "sudo" in d.agents()
    d.agent = "sudo"
    r = parse(d.toml()).requesters["mount"]
    assert r.match((SUDO, MOUNT)) and not r.match((MOUNT,))
    assert d.shows()[-1] == "command of sudo"
    assert draft().agents() == ()


def test_notes_and_matches(home, monkeypatch):
    d = draft(seen(), seen(processes=(SUDO, OUTER)))
    assert d.matches()[0] == "Matches 1 of 2 recorded"
    assert d.matches()[1] == "Running now: none"
    d.rows[0].ticked = False
    assert any("anything these run" in n for n in d.notes())
    for row in d.rows:
        row.ticked = False
    d.rows[0].ticked, d.rows[0].args = True, ANY_ARGS
    text = " ".join(d.notes())
    assert "only sudo/ssh-like" in text and "any arguments" in text
    d.model._running = [[SUDO]] * 3 + [
        [SeenProcess("sudo", str(i), False, False, (str(i),))]
        for i in range(7)
    ]
    lines = d.matches()
    assert sum(x.startswith("Running now: ") for x in lines) == 5
    assert lines[-1] == "… and 3 more"


def test_rulings_before_and_after(home):
    d = draft(seen(), seen(processes=(OUTER,)), seen(""), permission="allow")
    one, two = d.rulings()
    assert [one[i].decision.value for i in (1, 2)] == ["ask", "allow"]
    assert [two[i].decision.value for i in (1, 2)] == ["ask", "ask"]
    assert d.overrides() == []


def test_allow_over_a_deny(home):
    put(
        home / "requesters.d" / "no.toml",
        '[requester.no]\nchain = ["sudo"]\ndeny = ["*"]\n',
    )
    d = draft(permission="allow")
    assert d.overrides() == []  # on a tie, the strictest
    d.priority = "60"
    (line,) = d.overrides()
    assert "allowed over the deny of no" in line
    d.permission = "ask"
    assert d.overrides() == []


def test_a_marked_script_is_judged_with_its_agent(home):
    put(
        home / "requesters.d" / "no.toml",
        '[requester.no]\nchain = ["sudo"]\ndeny = ["*"]\n',
    )
    marked = seen(processes=(MOUNT,), marked=True)
    d = draft(marked, permission="allow", priority="60", agent="sudo")
    ((_, before, after, _),) = d.rulings()
    assert (before.decision.value, after.decision.value) == ("deny", "allow")
    assert "deny of no" in d.overrides()[0]
    assert d.matches()[0] == "Matches 1 of 1 recorded"


def test_an_allow_for_any_user_over_a_deny_for_one(home):
    put(
        home / "requesters.d" / "no.toml",
        '[requester.no]\nchain = ["sudo"]\n'
        'deny = [{ domain = "nas", user = "root" }]\n',
    )
    d = draft(permission="allow", priority="60")
    assert d.overrides() == []  # only for alice
    d.this_user = False
    (line,) = d.overrides()
    assert "(root)" in line and "deny of no" in line
    d = draft(seen(user=None), permission="allow", priority="60")
    assert "(root)" in d.overrides()[0]


@pytest.mark.parametrize("pattern", ["any", "exact"])
def test_a_pattern_is_never_taken_for_a_choice(pattern, home):
    d = draft()
    d.rows[0].args = pattern
    assert d.chain()[-1] == {"path": "sudo", "args": pattern}
    assert not parse(d.toml()).requesters["mount"].match(CHAIN)


def test_an_empty_pattern(home):
    d = draft()
    d.rows[0].args = ""
    assert "sudo: type a pattern" in d.problem()
    d.rows[0].ticked = False
    assert d.problem() == ""


def test_one_file_too_many(home, monkeypatch):
    from sesscred import reqfiles

    monkeypatch.setattr(reqfiles, "MAX_FILES", 1)
    put(home / "requesters.d" / "one.toml", ONE)
    assert "more than 1 files" in draft().problem()
    m = Model()
    assert m.from_item(item(m)).problem() == ""  # no more than before
    assert m.removal(item(m)) == []


def test_the_main_file_changed_meanwhile(home):
    d = draft()
    put(home / "requesters.d" / "one.toml", ONE)
    m = Model()
    changed = m.from_item(item(m))
    put(home / "config.toml", '[requester.mount]\nchain = ["x"]\n')
    for one in (d, changed):
        with pytest.raises(Changed, match="config.toml changed meanwhile$"):
            one.save()
    with pytest.raises(Changed, match="config.toml changed meanwhile$"):
        m.remove_item(item(m))
    assert list((home / "requesters.d").iterdir()) == [
        home / "requesters.d" / "one.toml"
    ]
    m.reload()
    m.from_item(item(m)).save()
    m.remove_item(item(m))
    assert list((home / "requesters.d").iterdir()) == []


def test_the_change_is_shown_whole(home):
    long = SeenProcess("/x", "y" * 990, True, True, ("y" * 990,))
    ends = SeenProcess("/z", "END", True, True, ("END",))
    d = draft(seen(processes=(ends, long, long, long)))
    for row in d.rows:
        row.ticked = True
    (line,) = [x for x in d.diff() if x.startswith("+chain")]
    assert len(line) > 2900 and "END" in line


def test_what_may_match_is_said(home):
    put(
        home / "requesters.d" / "no.toml",
        '[requester.no]\nchain = ["kitty", "...", "sudo"]\ndeny = ["*"]\n',
    )
    ((_, _, after, maybe),) = draft(permission="allow").rulings()
    assert after.decision.value == "allow" and maybe == ["no"]


def test_dialog(home):
    d = draft(label="NAS mount")
    assert d.dialog() == [
        "NAS mount wants the password of alice for nas",
        "to run: mount /nas",
    ]
    d.rows[2].ticked = False
    assert d.dialog()[2] == (
        "started by: the script /home/alice/bin/nightly.sh"
    )
    d.show = "label"
    assert len(d.dialog()) == 2
    d.text = "Runs {command}"
    assert "exclude each other" in d.problem()
    d.show = ""
    assert d.dialog()[1] == "Runs mount /nas"
    d.text = " "  # none
    assert "text" not in d.table()
    d.show = "command of mount-nas.sh"
    assert d.dialog()[1] == f"running: {SCRIPT} --all"
    hidden = SeenProcess("helper", "", False, False, ())
    d = draft(seen(processes=(hidden,)), label="H")
    assert "H (name not verified) wants" in d.dialog()[0]


def test_the_dialog_is_the_one_shown(home):
    """The preview and the dialog of the real processes agree."""
    real = (
        Process(3, 2, 0, "sudo", None, ("sudo", "mount", "/nas"), "/", 0,
                "sudo", "mount /nas", "program", ("mount", "/nas")),
        Process(2, 1, 0, "bash", "/usr/bin/bash",
                ("bash", SCRIPT, "--all"), "/", 0, SCRIPT, "--all",
                "script", ("--all",)),
    )  # fmt: skip
    recent.save("nas", "alice", Requester(real, ()))
    m = Model()
    d = m.from_request(m.seen[0])
    d.name = "mount"
    from sesscred.wording import short

    after = d.config()
    assert d.dialog() == short(
        Requester(real, tuple(after.definitions)),
        "the password of alice for nas",
    )


def test_text_is_sanitised(home):
    evil = SeenProcess("/x/a\x1b[2J", "\u202e", True, True, ("\u202e",))
    d = draft(seen("d\x1b", "u\x1b", (evil, OUTER)))
    texts = [*d.matches(), *d.notes(), model.who(d.seen), d.problem()]
    d.rows[0].ticked = False
    d.rows[1].ticked = True
    texts += d.dialog() + d.diff()
    assert not set("".join(texts)) & {"\x1b", "\u202e"}


# Writing ---------------------------------------------------------------------


def test_save(home):
    d = draft(permission="allow", label="L")
    assert d.diff()[0] == "--- (no file)"
    path = d.save()
    assert path == home / "requesters.d" / "mount.toml"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert [p.name for p in path.parent.iterdir()] == ["mount.toml"]
    assert load().requesters["mount"].verdict("nas", "alice") == "allow"


def test_save_never_replaces(home):
    d = draft()
    assert d.problem() == ""
    other = put(home / "requesters.d" / "mount.toml", "# mine\n")
    with pytest.raises(Refused, match="already exists"):
        d.save()
    with pytest.raises(Refused, match="already exists"):
        model.create(other, "x")
    assert other.read_text() == "# mine\n"
    assert [p.name for p in other.parent.iterdir()] == ["mount.toml"]


def test_save_refuses_an_unsafe_directory(home):
    (home / "requesters.d").mkdir()
    (home / "requesters.d").chmod(0o777)
    m = Model()
    assert "writable by group or others" in m.error
    (home / "requesters.d").chmod(0o700)
    d = draft()
    (home / "requesters.d").chmod(0o777)
    with pytest.raises(Refused, match="writable by group or others"):
        d.save()
    assert list((home / "requesters.d").iterdir()) == []


def test_a_configuration_without_a_directory(tmp_path, write_config):
    m = make(seen(), config=write_config("", "other.toml"))
    d = m.from_request(m.seen[0])
    d.name = "x"
    assert "add requester_dir" in d.problem()
    (tmp_path / "reqs").mkdir(mode=0o700)
    path = write_config('requester_dir = "reqs"\n', "other.toml")
    m = make(seen(), config=path)
    d = m.from_request(m.seen[0])
    d.name = "x"
    assert d.save() == tmp_path / "reqs" / "x.toml"
    assert "x" in load(path).requesters


def test_without_a_main_file(home):
    (home / "config.toml").unlink()
    draft(name="x").save()
    assert "x" in load().requesters and load().path is None


def test_an_invalid_configuration_is_only_shown(home):
    put(home / "requesters.d" / "bad.toml", "nope")
    m = Model()
    assert "bad.toml: invalid TOML" in m.error
    assert m.cfg is None and m.seen == [] and m.items() == []


def test_a_configuration_that_became_invalid(home):
    d = draft()
    put(home / "requesters.d" / "bad.toml", "nope")
    with pytest.raises(Refused, match="invalid TOML"):
        d.save()
    assert not (home / "requesters.d" / "mount.toml").exists()


# Existing requesters ------------------------------------------------

ONE = (
    '[requester.one]\nlabel = "L"\nchain = ["a.sh", "sudo"]\n'
    'priority = 60\nallow = ["nas"]\n'
)


def item(m, name="one"):
    return next(i for i in m.items() if i.name == name)


def test_related_requesters_and_requests(home):
    put(
        home / "config.toml",
        """
[requester.mount]
chain = ["mount-nas.sh", "sudo"]
priority = 20
allow = ["nas"]

[requester.any_mount]
chain = ["...", "mount-nas.sh", "sudo"]
priority = 10
ask = ["nas"]

[requester.other]
chain = ["other"]
""",
    )
    m = Model()
    records = [
        seen(processes=CHAIN[:2]),
        seen(domain="web", processes=(SUDO, MOUNT)),
    ]
    m.seen = records
    matching, deciding = m.related_requesters(records[0])
    assert set(matching) == {"mount", "any_mount"}
    assert deciding == "mount"
    assert m.related_requests(item(m, "mount")) == (0, 1)
    assert m.related_requests(item(m, "other")) == ()


def test_items(home):
    put(home / "config.toml", '[requester.main]\nchain = ["x"]\n')
    d = home / "requesters.d"
    put(d / "one.toml", ONE)
    put(d / "two.toml", '# c\n[requester.two]\nchain = ["x"]\n')
    put(d / "both.toml", "".join(
        f'[requester.{n}]\nchain = ["x"]\ndeny = ["x"]\nfinal = true\n'
        for n in "ab"
    ))  # fmt: skip
    items = {i.name: i for i in Model().items()}
    assert list(items) == ["one", "a", "b", "main", "two"]
    assert items["one"].read_only == "" and items["a"].final
    assert items["main"].read_only == ""  # changed in place
    assert "comments" in items["two"].read_only
    assert "several" in items["a"].read_only
    m = Model()
    for name in ("two", "a"):
        with pytest.raises(Refused):
            m.from_item(item(m, name))
        with pytest.raises(Refused):
            m.removal(item(m, name))


MAIN = """\
# Mine.
[defaults]
trusted = []

# The mount script.
[requester.main]
label = "M"  # shown
chain = ["mount.sh", "sudo"]
deny = ["nas"]

[requester.other]
chain = ["x"]
"""


def test_change_a_requester_of_the_main_file(home):
    path = put(home / "config.toml", MAIN)
    m = Model()
    d = m.from_item(item(m, "main"))
    assert d.in_main and d.label == "M" and d.permission == "deny"
    d.label, d.permission = "Mount", "allow"
    assert d.problem() == ""
    diff = d.diff()
    assert [x for x in diff if x[:1] in "+-" and x[:3] not in "+++---"] == [
        '-label = "M"  # shown', '+label = "Mount"  # shown',
        '-deny = ["nas"]', '+allow = ["nas"]',
    ]  # fmt: skip
    assert d.save() == path
    assert path.read_text() == MAIN.replace('"M"', '"Mount"').replace(
        'deny = ["nas"]', 'allow = ["nas"]'
    )
    m.reload()
    assert m.cfg.requesters["main"].label == "Mount"


def test_remove_a_requester_of_the_main_file(home):
    path = put(home / "config.toml", MAIN)
    m = Model()
    assert m.removal(item(m, "main")) == []
    m.remove_item(item(m, "main"))
    assert "[requester.main]" not in path.read_text()
    assert "# Mine." in path.read_text() and "[requester.other]" in (
        path.read_text()
    )
    assert "# The mount script." not in path.read_text()


def test_a_requester_that_is_trusted_cannot_be_removed(home):
    put(
        home / "config.toml",
        MAIN.replace("trusted = []", 'trusted = ["main"]'),
    )
    m = Model()
    with pytest.raises(Refused, match="without it, .*main"):
        m.removal(item(m, "main"))
    with pytest.raises(Refused, match="main"):
        m.remove_item(item(m, "main"))


def test_a_requester_gone_from_the_main_file(home):
    path = put(home / "config.toml", MAIN)
    m = Model()
    path.write_text(MAIN.replace("[requester.main]", "[requester.mine]"))
    m.text = path.read_text()  # read again, but not the list
    with pytest.raises(Changed):
        m.removal(item(m, "main"))


def test_the_main_file_changed_before_a_requester_of_it_is_saved(home):
    path = put(home / "config.toml", MAIN)
    m = Model()
    d = m.from_item(item(m, "main"))
    path.write_text(MAIN + "\n")
    d.label = "N"
    with pytest.raises(Changed):
        d.save()
    with pytest.raises(Changed):
        m.remove_item(item(m, "main"))
    assert path.read_text() == MAIN + "\n"


def test_change(home):
    path = put(home / "requesters.d" / "one.toml", ONE, 0o640)
    m = Model()
    d = m.from_item(item(m))
    assert (d.label, d.priority, d.permission) == ("L", "60", "allow")
    assert tomllib.loads(d.toml()) == tomllib.loads(ONE)
    d.label, d.permission, d.priority, d.show = "M", "ask", "50", "label"
    d.text = "T"
    assert "exclude" in d.problem()
    d.show, d.text = "", "T"
    assert d.problem() == ""
    again = m.from_item(item(m))
    again.take(d.table())
    assert again.text == "T"
    d.show, d.text = "label", ""
    assert '+label = "M"' in d.diff()
    assert d.save() == path
    r = load().requesters["one"]
    assert (r.label, r.priority, r.show) == ("M", 50, "label")
    assert r.verdict("nas", None) == "ask"
    assert stat.S_IMODE(path.stat().st_mode) == 0o640


@pytest.mark.parametrize("permission", ["", "deny"])
def test_change_the_permission_away(permission, home):
    put(home / "requesters.d" / "one.toml", ONE)
    m = Model()
    d = m.from_item(item(m))
    d.permission = permission
    d.save()
    assert load().requesters["one"].verdict("nas", None) == (
        permission or None
    )


def test_permissions_too_complex_are_kept(home):
    text = ONE + 'deny = ["x*", { domain = "y", user = "u" }]\n'
    put(home / "requesters.d" / "one.toml", text)
    m = Model()
    d = m.from_item(item(m))
    assert d.kept and "only be changed in the file" in d.notes()[0]
    d.permission, d.label = "ask", "M"
    d.save()
    table = tomllib.loads(load().requester_files["one"].read_text())
    table = table["requester"]["one"]
    assert table["allow"] == ["nas"] and table["label"] == "M"
    assert table["deny"] == ["x*", {"domain": "y", "user": "u"}]
    assert "ask" not in table


def test_a_file_changed_meanwhile(home):
    path = put(home / "requesters.d" / "one.toml", ONE)
    m = Model()
    d = m.from_item(item(m))
    assert d.problem() == ""
    path.write_text(ONE.replace("60", "61"))
    d.label = "M"
    with pytest.raises(Changed):
        d.config()
    assert "changed meanwhile" in d.problem()
    with pytest.raises(Refused, match="changed meanwhile"):
        d.save()
    with pytest.raises(Refused, match="changed meanwhile"):
        m.remove_item(item(m))
    path.write_text("# c\n" + ONE)
    with pytest.raises(Changed, match="changed meanwhile: .*comments"):
        m.from_item(dataclasses.replace(item(m), read_only=""))
    assert path.exists()


def test_remove(home):
    path = put(home / "requesters.d" / "one.toml", ONE)
    s = seen(processes=(SUDO, SeenProcess("/b/a.sh", "", True, True, ())))
    m = make(s, seen(""))
    (line,) = m.removal(item(m))
    assert "allow → ask" in line
    m.remove_item(item(m))
    assert not path.exists()
    put(path, ONE)
    put(home / "config.toml", '[defaults]\ntrusted = ["one"]\n')
    m = Model()
    with pytest.raises(Refused, match="without it, .*no .requester.one."):
        m.remove_item(item(m))
    assert path.exists()


def test_remove_a_request():
    for domain in ("a", "b"):
        process = Process(
            1, 0, 0, "x", "/x", ("/x",), "/", 0, "/x", "", "program", ()
        )
        recent.save(domain, None, Requester((process,), ()))
    m = Model()
    m.remove_requests(m.seen[:1])
    assert [s.domain for s in m.seen] == ["a"]
    assert [s.domain for s in recent.load()] == ["a"]
    assert recent.remove([]) == []
    others = [seen("other"), seen("other", saved=True, id="x")]
    assert recent.remove(others) == others
    assert len(recent.load()) == 1


def test_remove_several_requests(write_config):
    """Saved or not; only those; also one answered meanwhile."""
    config = write_config("[prompt]\nremember_requests = true\n")
    process = Process(
        1, 0, 0, "x", "/x", ("/x",), "/", 0, "/x", "", "program", ()
    )
    requester = Requester((process,), ())
    for i in range(4):
        recent.record(f"plain{i}", None, requester, "allowed")
    saved = recent.save("saved", None, requester)
    m = Model(config)
    assert len(m.seen) == 5
    recent.answer(saved, "refused")
    chosen = [s for s in m.seen if s.domain in ("saved", "plain2")]
    assert m.remove_requests(chosen) == 0
    left = ["plain3", "plain1", "plain0"]
    assert [s.domain for s in m.seen] == left
    assert [s.domain for s in recent.load()] == left
    m.remove_requests(m.seen)
    assert recent.load() == [] == m.seen


def test_remove_requests_that_changed_meanwhile(write_config):
    """Seen or saved again: erased. Saved, or erased: said, and the list
    shows what is recorded."""
    config = write_config("[prompt]\nremember_requests = true\n")
    process = Process(
        1, 0, 0, "x", "/x", ("/x",), "/", 0, "/x", "", "program", ()
    )
    requester = Requester((process,), ())
    for domain in ("again", "now saved", "gone", "kept"):
        recent.record(domain, None, requester, "allowed")
    recent.save("saved", None, requester)
    m = Model(config)
    by = {s.domain: s for s in m.seen}
    recent.record("again", None, requester, "refused")
    recent.save("saved", None, requester)  # with another id
    recent.save("now saved", None, requester)
    assert recent.remove([by["gone"]]) == []
    recent.record("new", None, requester, "allowed")
    assert m.remove_requests([s for s in m.seen if s.domain != "kept"]) == 2
    left = [(s.domain, s.saved) for s in recent.load()]
    assert left == [("new", False), ("now saved", True), ("kept", False)]
    assert m.seen == recent.load()
    assert recent.remove([by["gone"]]) == [by["gone"]]


def test_remove_one_of_several_that_are_the_same():
    """As recorded before each request was recorded once, or before the
    argument lists were."""
    first, second = seen(answer="refused"), seen()
    recent._write(recent._path(), [second, first])
    assert recent.remove([first]) == []
    assert recent.load() == [second]
    old, one, two = (
        seen(processes=(SeenProcess("/x", "a b", True, False, args),))
        for args in (None, ("a b",), ("a", "b"))
    )
    recent._write(recent._path(), [old, one, two])
    assert recent.remove([old]) == []
    assert recent.load() == [one, two]


def test_the_list_is_kept_if_it_cannot_be_read_again(monkeypatch):
    process = Process(
        1, 0, 0, "x", "/x", ("/x",), "/", 0, "/x", "", "program", ()
    )
    for domain in ("a", "b"):
        recent.save(domain, None, Requester((process,), ()))
    m = Model()

    def fail(now=None):
        raise OSError("no")

    monkeypatch.setattr(recent, "load", fail)
    assert m.remove_requests(m.seen[:1]) == 0
    assert [s.domain for s in m.seen] == ["a"]


def test_remove_an_expired_request(write_config, monkeypatch):
    """It is not found, but is not left in the file either."""
    config = write_config("[prompt]\nremember_requests = true\n")
    process = Process(
        1, 0, 0, "x", "/x", ("/x",), "/", 0, "/x", "", "program", ()
    )
    recent.record("old", None, Requester((process,), ()), "allowed")
    m = Model(config)
    monkeypatch.setattr(recent, "MAX_AGE", -1)
    assert recent.remove(m.seen) == m.seen
    assert "old" not in recent._path().read_text()


def test_a_request_that_could_not_be_removed(monkeypatch):
    process = Process(
        1, 0, 0, "x", "/x", ("/x",), "/", 0, "/x", "", "program", ()
    )
    recent.save("a", None, Requester((process,), ()))
    m = Model()

    def full(path, kept):
        raise OSError("full")

    monkeypatch.setattr(recent, "_write", full)
    with pytest.raises(Refused, match="cannot erase it"):
        m.remove_requests(m.seen)
    assert len(m.seen) == 1


def test_the_model_needs_no_toolkit_nor_cache():
    code = "import sys, sesscred.editor.model; sys.exit('tkinter' in "
    code += "sys.modules)"
    subprocess.run([sys.executable, "-c", code], check=True)
    with open(model.__file__) as f:
        text = f.read()
    with open(model.__file__.replace("model.py", "credentials.py")) as f:
        text += f.read()
    for word in ("engine", "cache", "stores", "tkinter"):
        assert f"import {word}" not in text and f"..{word}" not in text


@pytest.mark.parametrize("words", [["requester", "edit"], ["edit"]])
def test_command_without_a_display(write_config, words):
    command = os.path.join(os.path.dirname(sys.executable), "sesscred")
    env = dict(os.environ, SESSCRED_CONFIG=str(write_config("")))
    r = subprocess.run([command, *words], env=env,
                       capture_output=True, text=True)  # fmt: skip
    assert r.returncode == 3 and "requester define" in r.stderr
    assert "Traceback" not in r.stderr


def test_the_editor_uses_the_safe_root(monkeypatch):
    """Neither profile files nor other programs run code in it."""
    tk = pytest.importorskip("tkinter")
    from sesscred.editor import view

    assert view.Root.readprofile is not tk.Tk.readprofile
    calls, made = [], []

    class Fake:
        def call(self, *args):
            calls.append(args)

    def create(self, **kw):
        self.tk = Fake()
        made.append(kw)

    monkeypatch.setattr(tk.Tk, "__init__", create)
    monkeypatch.setattr(tk.Tk, "mainloop", lambda self, n=0: None)
    monkeypatch.setattr(
        view, "Window", lambda root, model, name: calls.append(root)
    )
    monkeypatch.setattr(view, "Model", lambda config: None)
    view.run()
    assert calls[0] == ("rename", "send", "")  # before anything else
    assert isinstance(calls[1], view.Root)
    assert made == [{"className": "sesscred"}]


@pytest.mark.skipif(not shutil.which("Xvfb"), reason="Xvfb is missing")
def test_window(home, tmp_path):
    """The window opens, shows a request and a requester, and saves."""
    put(home / "requesters.d" / "one.toml", ONE)
    code = """
import tkinter as tk
from sesscred.editor import model, view
from test_editor import SeenProcess, seen
import os, pathlib, subprocess, sys
for name in (".victim.py", ".victim.tcl", ".Victim.py", ".Tk.py", ".Tk.tcl"):
    pathlib.Path(os.environ["HOME"], name).write_text("error ran")
root = view.Root(className="victim")
client = subprocess.Popen([sys.executable, "-I", "-c", '''
import sys, tkinter
root = tkinter.Tk(className="client")
names = root.tk.splitlist(root.tk.call("winfo", "interps"))
try:
    root.tk.call("send", "victim", "set ::ran 1")
except tkinter.TclError:
    sys.exit(7)
'''])
while client.poll() is None:
    root.update()
assert client.returncode == 7, client.returncode  # refused
assert not int(root.tk.call("info", "exists", "::ran"))
m = model.Model()
matching = seen(processes=(
    SeenProcess("sudo", "a.sh", False, False, ("a.sh",)),
    SeenProcess("a.sh", "", False, False, ()),
))
m.seen = [matching]
w = view.Window(root, m)
root.update()
assert root.winfo_width() >= 1000 and root.winfo_height() >= 650
style = view.ttk.Style(root)
assert style.lookup("TButton", "foreground", ["disabled"]) == "#595959"
w.requests.selection_set("0")
root.update()
assert w.save.cget("text") == "Save..."
assert "disabled" in w.save.state()  # no name yet
priority = next(
    x for x in w.right.winfo_children()[0].winfo_children()
    if isinstance(x, view.ttk.Spinbox)
    and str(x.cget("textvariable")) == str(w.vars["priority"])
)
before_priority = w.vars["priority"].get()
priority.event_generate("<Button-5>")
root.update()
assert w.vars["priority"].get() == before_priority
assert w.font_button.cget("text") == "Aa"
assert root.bind_all("<Control-plus>")
assert root.bind_all("<Control-minus>")
assert "decides" in w.items.item("0", "tags")
assert w.items.item("0", "values")[-1] == "Decides"
w.help_line.set("unchanged help")
w.requests.selection_set(())
root.update()
assert w.help_line.get() == "unchanged help"
assert not w.items.item("0", "tags")
w.requests.selection_set("0")
root.update()
w.items.selection_set("0")
root.update()
assert "related" in w.requests.item("0", "tags")
assert w.requests.item("0", "values")[-1] == "Matches"
w.requests.selection_set("0")
root.update()
w.vars["name"].set("mount")
w.update()
assert "disabled" not in w.save.state()
w._confirm = lambda summary, notes, diff: True
w._save()
assert "mount" in m.cfg.requesters
root.update()
w.items.selection_set("0")
root.update()
assert w.draft.name == "one"
m.seen = [seen()]  # saving read them again
w.refresh()
root.update()
assert "disabled" in w.delete.state()
w.requests.selection_set("0")
root.update()
assert "disabled" not in w.delete.state()
assert "disabled" in w.remove.state()
# A file that changes: said, and nothing else until it is read again.
config = pathlib.Path(m.path)
old = config.read_text() if config.exists() else ""
w.vars["name"].set("other")
w.update()
assert "disabled" not in w.save.state()
# The wheel passing over a choice does not change it.
def descendants(parent):
    out = list(parent.winfo_children())
    for child in list(out):
        out += descendants(child)
    return out
combos = [x for x in descendants(w.right)
          if isinstance(x, view.ttk.Combobox)]
assert any(str(x.cget("textvariable")) == str(w.vars["permission"])
           for x in combos)
for box in combos:
    if "disabled" in box.state():
        continue
    before = box.get()
    for event, kw in (("<Button-5>", {}), ("<MouseWheel>", {"delta": -120}),
                      ("<Button-4>", {}), ("<MouseWheel>", {"delta": 120})):
        box.event_generate(event, **kw)
        root.update()
        assert box.get() == before, (str(box), event, box.get(), before)
config.write_text(old + " ")
config.chmod(0o600)
w._save()
assert "Press Reload" in w.info.get("1.0", "end")
assert "disabled" in w.save.state()
meaning = w._meaning
def stale(draft):  # it changes after the first check
    raise view.Changed("y" * 900 + " x changed meanwhile")
w._meaning = stale
m.text = config.read_text()
w.update()
assert "x changed meanwhile. Press Reload" in w.info.get("1.0", "end")
assert "disabled" in w.save.state()
w._meaning = meaning
m.text = old
view.messagebox.askyesno = lambda *a, **kw: True
w._discard()
assert m.text == config.read_text() and w.draft is None
m.seen = [seen()]
w.refresh()
w.requests.selection_set("0")
root.update()
w.vars["name"].set("other")
w.update()
assert "disabled" not in w.save.state()
view.messagebox.askyesno = lambda *a, **kw: False
w._delete()
assert len(m.seen) == 1
view.messagebox.askyesno = lambda *a, **kw: True
said = []
view.messagebox.showwarning = lambda title, text, **kw: said.append(text)
w._delete()  # it is not in the file
assert m.seen == [] and "disabled" in w.delete_all.state()
assert len(said) == 1 and said[0].startswith("Not found: 1 of 1")
from sesscred.editor import fonts
old_font, old_text = fonts.current(root), pathlib.Path(m.path).read_text()
chosen = []
original_write_font = w._write_font
w._write_font = lambda spec: chosen.append(spec)
w._font_chosen("{DejaVu Sans} 15")
assert chosen == ["DejaVu Sans 15"], chosen
w._font_chosen("{DejaVu Sans} 12")
w._font_chosen("{DejaVu Sans} 12 bold")
assert chosen[-2:] == ["DejaVu Sans 12", "DejaVu Sans 12"], chosen
w._font_chosen("Cantarell 11")
assert chosen[-1] == "Cantarell 11"
errors = []
view.messagebox.showerror = lambda title, text, **kw: errors.append(text)
w._font_chosen("not-a-font")
assert errors and "not a Tk font description" in errors[-1]
# What Tk 9 may read back from the chooser: a tuple, or not a list.
w._font_chosen(("DejaVu Sans", 13))
assert chosen[-1] == "DejaVu Sans 13", chosen
errors.clear()
w._font_chosen(13)
assert errors and "not a Tk font description" in errors[-1]
# The chooser is given a family with spaces as one item.
spec = fonts.description("DejaVu Sans 14")
assert root.tk.call("font", "actual", spec, "-size") == 14
root.tk.call("tk", "fontchooser", "configure", "-font", spec)
assert fonts.from_tk(root, root.tk.call(
    "tk", "fontchooser", "configure", "-font")) == "DejaVu Sans 14"
w._write_font = original_write_font
w._confirm = lambda *a: (_ for _ in ()).throw(AssertionError("no change"))
w._write_font(old_font)
w._confirm = lambda *a: False
w._write_font("DejaVu Sans 17")
assert fonts.current(root) == old_font
assert pathlib.Path(m.path).read_text() == old_text
w._confirm = lambda summary, notes, diff: (
    "Appearance only" in notes[0]
    and any('font = "DejaVu Sans 17"' in line for line in diff)
)
w._write_font("DejaVu Sans 17")
assert m.cfg.font == "DejaVu Sans 17", m.cfg.font
assert fonts.current(root).rsplit(None, 1)[1] == "17"
assert "fixed" not in fonts.font.nametofont("TkDefaultFont").actual()["family"]
# The family is the one configured, not what Tk renders it with.
default = fonts.font.nametofont("TkDefaultFont")
default.configure(family="Helvetica")
assert fonts.current(root) == "Helvetica 17", fonts.current(root)
# Ctrl+plus keeps the family written in [look].
steps = []
w._write_font = steps.append
w._font_step(1)
w._font_step(-1)
assert steps == ["DejaVu Sans 18", "DejaVu Sans 16"], steps
# A desktop alias Tk does not list is not written: the face shown is.
default.configure(family="sans-serif")
assert not fonts.current(root).startswith("sans-serif"), fonts.current(root)
w._write_font = original_write_font
# At the size limit, a [look] family Tk substitutes changes nothing.
w._confirm = lambda summary, notes, diff: True
w._write_font("NoSuchFont 24")
assert m.cfg.font == "NoSuchFont 24", m.cfg.font
w._confirm = lambda *a: (_ for _ in ()).throw(AssertionError("no change"))
w._font_step(1)
# OK in the chooser with nothing changed: Tk gives the face it renders.
helvetica = fonts.font.Font(root=root, family="Helvetica", size=24).actual()
w._font_chosen((helvetica["family"], 24))
w._confirm = lambda summary, notes, diff: True
w._write_font("dejavu sans 17")
assert m.cfg.font == "dejavu sans 17", m.cfg.font
w._confirm = lambda *a: (_ for _ in ()).throw(AssertionError("no change"))
w._font_chosen("{DejaVu Sans} 17")
asked = []
w._confirm = lambda summary, notes, diff: asked.append(diff) or True
w._font_chosen("{DejaVu Sans} 18")
assert asked and m.cfg.font == "DejaVu Sans 18", m.cfg.font
# Tk 9 reads the choice back; an error doing so is shown.
class Failing:
    def __init__(self, tk):
        self.real = tk
    def __getattr__(self, name):
        return getattr(self.real, name)
    def call(self, *args):
        if args[:2] == ("tk", "fontchooser"):
            raise view.tk.TclError("no chooser")
        return self.real.call(*args)
real_tk = w.root.tk
w.root.tk = Failing(real_tk)
errors.clear()
try:
    w._font_chosen()
finally:
    w.root.tk = real_tk
assert errors == ["no chooser"], errors
w._confirm = lambda summary, notes, diff: True
w._write_font("DejaVu Sans 17")
assert m.cfg.font == "DejaVu Sans 17", m.cfg.font
root.destroy()
root = view.Root(className="victim")
again = view.Window(root, model.Model())
root.update()
assert fonts.current(root).rsplit(None, 1)[1] == "17"
assert "fixed" not in fonts.font.nametofont("TkDefaultFont").actual()["family"]
from sesscred.editor.mainfile import MainFile
file = MainFile(again.model.text)
file.unset(("look",), "font")
file.save(again.model.path)
again._reload()
assert again.model.cfg.font is None
assert fonts.current(root) == old_font, fonts.current(root)
root.destroy()
"""
    display = f":{90 + os.getpid() % 100}"
    server = subprocess.Popen(
        ["Xvfb", display, "-nolisten", "tcp"], stderr=subprocess.DEVNULL
    )
    try:
        time.sleep(2)
        env = dict(os.environ, DISPLAY=display, HOME=str(tmp_path),
                   PYTHONPATH=os.path.dirname(__file__))  # fmt: skip
        subprocess.run([sys.executable, "-c", code], env=env, check=True)
    finally:
        server.terminate()
        server.wait()


@pytest.mark.skipif(not shutil.which("Xvfb"), reason="Xvfb is missing")
def test_confirmation_shows_every_line(home, tmp_path):
    """What a change does is never hidden below the text's edge: a
    single red note, headings and wrapped lines included."""
    code = """
from sesscred.editor import model, view
root = view.Root(className="victim")
w = view.Window(root, model.Model())
root.update()
seen, heights = [], []
def look(tries=100):
    top = [x for x in root.winfo_children() if isinstance(x, view.tk.Toplevel)]
    if not top or not top[-1].grab_status():  # fitted once it grabs
        if not tries:
            raise SystemExit("the confirmation never showed")
        root.after(100, look, tries - 1)
        return
    top = top[-1]
    try:
        text = [x for x in top.winfo_children()[0].winfo_children()
                if isinstance(x, view.tk.Text)][0]
        top.update()
        # The last line with text, wholly inside the text's area.
        info = text.dlineinfo(text.index("end - 2 chars linestart"))
        inner = (text.winfo_height() - int(text.cget("pady"))
                 - int(text.cget("borderwidth"))
                 - int(text.cget("highlightthickness")))
        seen.append(info is not None and info[1] + info[3] <= inner)
        heights.append(int(text.cget("height")))
    finally:
        row = top.winfo_children()[1]
        [x for x in row.winfo_children()
         if x.cget("text") == "Cancel"][0].invoke()
for notes, summary in (
    (("Appearance only: this changes no credential permission.",),
     ["Look: Font Helvetica 14 -> Helvetica 15"]),
    (("a",), ["x" * 300, "", "last"]),
):
    root.after(100, look)
    measured = len(seen)
    assert w._confirm(summary, notes, ()) is False
    assert len(seen) == measured + 1, "not measured"
    assert seen[-1], (notes, summary)  # the last line is wholly shown
assert heights[0] == 5, heights  # note, blank, head, line: 72 of 80 px
root.destroy()
"""
    display = f":{90 + os.getpid() % 100}"
    server = subprocess.Popen(
        ["Xvfb", display, "-nolisten", "tcp"], stderr=subprocess.DEVNULL
    )
    try:
        time.sleep(2)
        env = dict(os.environ, DISPLAY=display, HOME=str(tmp_path),
                   PYTHONPATH=os.path.dirname(__file__))  # fmt: skip
        subprocess.run([sys.executable, "-c", code], env=env, check=True,
                       timeout=120)  # fmt: skip
    finally:
        server.terminate()
        server.wait()


# The review of ba4287f..dev ---------------------------------------------


def test_an_unreadable_list_is_said(monkeypatch):
    from sesscred.editor import view

    process = Process(
        1, 0, 0, "x", "/x", ("/x",), "/", 0, "/x", "", "program", ()
    )
    recent.save("a", None, Requester((process,), ()))
    m = Model()
    assert m.seen_error == ""

    def fail(now=None):
        raise OSError("not private")

    monkeypatch.setattr(recent, "load", fail)
    m.reload()
    assert [s.domain for s in m.seen] == ["a"]  # kept
    assert m.seen_error == "not private"
    m.seen = []
    text = view.idle_message(m)
    assert "cannot be read" in text and "not private" in text


def test_one_not_found_stays_if_the_list_cannot_be_read(monkeypatch):
    process = Process(
        1, 0, 0, "x", "/x", ("/x",), "/", 0, "/x", "", "program", ()
    )
    for domain in ("a", "b"):
        recent.save(domain, None, Requester((process,), ()))
    m = Model()
    monkeypatch.setattr(recent, "remove", lambda records: records[:1])

    def fail(now=None):
        raise OSError("no")

    monkeypatch.setattr(recent, "load", fail)
    assert m.remove_requests(list(m.seen)) == 1
    assert [s.domain for s in m.seen] == ["b"]  # "b" erased, "a" missing


def test_why_keeps_the_end_of_long_lines():
    from sesscred.editor import view

    e = Changed("/" + "y" * 5000 + " changed meanwhile")
    text = view._why(e)
    assert text.endswith("changed meanwhile. Press Reload to read it again")
    assert "characters" in text and len(text) < 700
    assert len(view._why(Refused("x" * 10**6), 4000)) < 4100


def test_a_file_is_read_again_only_if_it_changed(home, monkeypatch):
    path = put(home / "requesters.d" / "one.toml", ONE)
    old = time.time() - 60
    os.utime(path, (old, old))
    m = Model()
    d = m.from_item(item(m))
    reads = []
    real = model.check_unchanged
    monkeypatch.setattr(
        model, "check_unchanged", lambda *a: (reads.append(a[0]), real(*a))[1]
    )
    now = [0]
    monkeypatch.setattr(model, "_clock", lambda: now[0])
    d.config()
    n = reads.count(path)
    d.config()
    assert reads.count(path) > n  # not yet trusted
    now[0] += model.SETTLED
    d.config()  # read again, unchanged: now trusted
    n = reads.count(path)
    d.config(), d.problem(), d.config()
    assert reads.count(path) == n
    path.write_text(ONE + "\n")
    os.utime(path, (old, old))  # the same time, another size
    with pytest.raises(Changed):
        d.config()


# The review of a23f3ff..dev ---------------------------------------------


def _fail(now=None):
    raise OSError("not private")


def _one_seen(domain="a"):
    process = Process(
        1, 0, 0, "x", "/x", ("/x",), "/", 0, "/x", "", "program", ()
    )
    recent.save(domain, None, Requester((process,), ()))


def test_an_out_of_date_list_is_said(monkeypatch):
    from sesscred.editor import view

    _one_seen()
    m = Model()
    monkeypatch.setattr(recent, "load", _fail)
    m.reload()
    assert m.seen  # kept
    text = view.idle_message(m)
    assert "may be out of date" in text and "not private" in text
    assert "fix the problem below, then press Reload" in text
    assert text.endswith("Select a request to define a requester from it.")


def test_a_kept_list_drops_expired_requests(home, monkeypatch):
    _one_seen()
    put(home / "config.toml", '[prompt]\nremember_requests = "all"\n')
    m = Model()
    one = m.seen[0]
    stale = time.time() - recent.MAX_AGE - 60
    m.seen = [
        dataclasses.replace(one, saved=False),
        dataclasses.replace(one, saved=False, time=stale),
        dataclasses.replace(one, saved=True, time=stale),
    ]
    monkeypatch.setattr(recent, "load", _fail)
    m.reload()
    assert [(s.saved, s.time) for s in m.seen] == [
        (False, one.time),
        (True, stale),
    ]


def test_a_list_read_obeys_remember_requests(home, monkeypatch):
    _one_seen()
    m = Model()
    one = m.seen[0]
    records = [dataclasses.replace(one, saved=s) for s in (True, False)]
    monkeypatch.setattr(recent, "purge", lambda now=None, mode="all": None)
    monkeypatch.setattr(recent, "load", lambda now=None: list(records))
    m.reload()  # "saved", the default; the purge failed silently
    assert m.seen_error == "" and [s.saved for s in m.seen] == [True]
    put(home / "config.toml", '[prompt]\nremember_requests = "none"\n')
    m.reload()
    assert m.seen == []


def test_a_bad_configuration_clears_the_old_seen_error(home, monkeypatch):
    monkeypatch.setattr(recent, "load", _fail)
    m = Model()
    assert m.seen_error
    put(home / "config.toml", "[bad\n")
    m.reload()
    assert m.error and m.seen_error == ""


def test_a_kept_list_obeys_remember_requests(home, monkeypatch):
    _one_seen()
    m = Model()
    assert m.seen
    put(home / "config.toml", '[prompt]\nremember_requests = "saved"\n')
    monkeypatch.setattr(recent, "purge", lambda now=None, mode="all": None)
    monkeypatch.setattr(recent, "load", _fail)
    one = m.seen[0]
    m.seen = [dataclasses.replace(one, saved=s) for s in (True, False)]
    m.reload()
    assert m.seen_error and [s.saved for s in m.seen] == [True]
    put(home / "config.toml", '[prompt]\nremember_requests = "none"\n')
    m.reload()
    assert m.seen_error and m.seen == []


def test_a_file_put_back_with_its_old_time_is_read_again(home, monkeypatch):
    path = put(home / "requesters.d" / "one.toml", ONE)
    old = time.time() - 60
    os.utime(path, (old, old))
    m = Model()
    d = m.from_item(item(m))
    now = [0]
    monkeypatch.setattr(model, "_clock", lambda: now[0])
    d.config()
    now[0] += model.SETTLED
    d.config()  # trusted from now on
    before = os.stat(path).st_ctime_ns
    other = ONE.replace("one", "two", 1)[: len(ONE)].ljust(len(ONE))
    for _ in range(300):  # until the file system's clock has moved
        path.write_text(other)
        os.utime(path, (old, old))  # the same size and time
        if os.stat(path).st_ctime_ns != before:
            break
        time.sleep(0.01)
    else:
        pytest.skip("the file system's change time did not move")
    assert os.stat(path).st_size == len(ONE)
    with pytest.raises(Changed):
        d.config()


def test_a_write_in_the_clock_step_is_caught(home, monkeypatch):
    path = put(home / "requesters.d" / "one.toml", ONE)
    m = Model()
    d = m.from_item(item(m))
    now = [0]
    monkeypatch.setattr(model, "_clock", lambda: now[0])
    d.config()
    path.write_text(ONE.replace("one", "two", 1)[: len(ONE)].ljust(len(ONE)))
    # A write the stat cannot tell (within the file system's clock step,
    # or with its clock behind): the state is read until settled.
    st = os.stat(path)
    key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    d.checked = (key,) + d.checked[1:]
    now[0] += model.SETTLED - 1
    with pytest.raises(Changed):
        d.config()


def test_middle_with_small_limits():
    from sesscred.editor import view

    for limit in (0, 1, 2, 3):
        text = view.middle("x" * 1000, limit)
        assert len(text) < 40 and text.count("x") == 2
    assert view.middle("ab", 0) == "ab"
    for size in (601, 620, 700, 10**6):
        text = view.middle("x" * size)
        assert len(text) <= 600 and text.startswith("x") and text[-1] == "x"
        assert f" … {size - text.count('x')} characters … " in text


def test_why_keeps_to_its_lines():
    from sesscred.editor import view

    text = "\n".join(str(i) for i in range(40))
    assert view._why(Refused(text)) == text
    for size in (41, 42, 1000):
        text = "\n".join(str(i) for i in range(size))
        assert len(view._why(Refused(text)).split("\n")) <= 40
    assert len(view._why(Refused("a\nb\nc\nd"), lines=1).split("\n")) == 3


def test_why_cuts_many_lines():
    from sesscred.editor import view

    e = Refused("\n".join(f"line {i}" for i in range(10000)) + "\nend")
    text = view._why(e)
    assert len(text.split("\n")) == 39
    assert "… 9963 lines …" in text and text.endswith("end")
