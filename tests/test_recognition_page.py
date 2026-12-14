# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The Recognize page and a request's processes, without a toolkit."""

import pytest

from sesscred import recent
from sesscred.editor import recognition as G
from sesscred.editor.files import Refused
from sesscred.editor.model import Model
from sesscred.process import Process, identify
from sesscred.recognize import facts
from sesscred.requester import Requester

RULES = """\
otherwise = "ask"

[program.cin]
path = "/usr/bin/cinnamon"

[program.mkey]
path = "/home/alice/bin/mkey"

[[rule]]
program = "cin"
action = "deny"

[[rule]]
program = "mkey"
action = "allow"
"""
SCOPE = "/user.slice/user-1000.slice/session-2.scope"


def proc(pid, exe, argv, foreign=False, cgroup=SCOPE):
    path, args, kind = identify(exe, argv, "/home/alice")
    return Process(
        pid=pid, ppid=pid + 1, start=1, comm=argv[0][:15], exe=exe,
        argv=argv, cwd="/home/alice", tty_nr=0, path=path,
        args=" ".join(args), kind=kind, arg_list=args, foreign=foreign,
        cgroup=cgroup,
    )  # fmt: skip


#: A keyboard shortcut of Cinnamon running ~/bin/mkey.
CHAIN = (
    proc(9, "/usr/bin/dash", ("/bin/sh", "/home/alice/bin/mkey")),
    proc(8, "/usr/bin/cinnamon", ("cinnamon", "--replace")),
    proc(7, "/usr/bin/python3.13", ("cinnamon-launcher",)),
    proc(6, "/usr/lib/x86_64-linux-gnu/cinnamon-session-binary",
         ("cinnamon-session-binary", "--session", "cinnamon")),
    proc(5, None, ("lightdm", "--session-child", "13"), foreign=True,
         cgroup=None),
)  # fmt: skip


@pytest.fixture
def model(write_config, monkeypatch, tmpfs):
    def make(text=""):
        path = write_config(text, rules=RULES)
        monkeypatch.setenv("SESSCRED_CONFIG", str(path))
        recent.record("tdy", "alice", Requester(facts(CHAIN), CHAIN),
                      "allowed")  # fmt: skip
        return Model()

    return make


def test_the_list_has_yours_then_the_shipped_ones(model):
    m = model(
        '[recognize.mywm]\npath = "/usr/bin/mywm"\nrole = "origin"\n'
        'origin = "desktop"\n\n[recognize.nice]\noff = true\n'
        '\n[recognize.git]\npath = "git"\nrole = "tool"\n'
    )
    rows = G.rows(m)
    assert [(r.name, r.status) for r in rows[:3]] == [
        ("mywm", G.YOURS), ("nice", G.OFF), ("git", G.REPLACES),
    ]  # fmt: skip
    names = [r.name for r in rows]
    assert names.count("nice") == 1 and names.count("git") == 1
    cinnamon = next(r for r in rows if r.name == "cinnamon")
    assert cinnamon.status == G.SHIPPED and cinnamon.shipped
    assert cinnamon.role == "where requests start: desktop"
    python = next(r for r in rows if r.name == "python")
    assert python.matches == "pypy, python (with a version)"
    assert rows[1].matches == "nice"  # what the shipped one matched


def test_a_request_shows_its_processes(model):
    m = model()
    rows, note = G.chain(m.seen[0], m.cfg.table)
    assert note == ""
    assert [(r.name, r.inside, r.owner) for r in rows] == [
        ("/usr/bin/dash", True, "you"),
        ("/usr/bin/cinnamon", False, "you"),
        ("/usr/bin/python3.13 (as cinnamon-launcher)", False, "you"),
        ("/usr/lib/x86_64-linux-gnu/cinnamon-session-binary", False, "you"),
        ("lightdm", False, "another user"),
    ]  # fmt: skip
    assert rows[0].taken == "runs /home/alice/bin/mkey"
    assert rows[1].taken == "where it started (desktop)"
    assert rows[1].by == "shipped: cinnamon"
    # An older record: only its programs.
    old = recent.Seen(1.0, "tdy", "alice", m.seen[0].processes, "x", "y")
    rows, note = G.chain(old)
    assert [r.name for r in rows] == ["/home/alice/bin/mkey"]
    assert "older version" in note


def test_suggestions(model):
    m = model()
    rows, _ = G.chain(m.seen[0], m.cfg.table)
    name, table, note = G.suggestion(m, rows[1])
    assert (name, table) == ("cinnamon", None) and "shipped" in note
    # Without the shipped entry, the shell is a program of the system
    # in the login session: perhaps the desktop.
    m2 = model("[recognize.cinnamon]\noff = true\n")
    rows, _ = G.chain(m2.seen[0], m2.cfg.table)
    assert rows[1].taken == "a program of the request"
    name, table, note = G.suggestion(m2, rows[1])
    assert name == "cinnamon-2"  # the shipped NAME is taken
    assert table == {"path": "/usr/bin/cinnamon", "role": "origin",
                     "origin": "desktop"}  # fmt: skip
    assert "desktop" in note
    name, table, note = G.suggestion(m2, rows[4])
    assert table["path"] == "lightdm" and "not verified" in note


def test_a_new_entry_and_what_it_changes(model):
    m = model("[recognize.cinnamon]\noff = true\n")
    assert m.seen[0].facts(m.cfg.table).steps[1].name == "/usr/bin/cinnamon"
    table = {"path": "/usr/bin/cinnamon", "role": "origin"}
    d = G.EntryDraft.of(m, "mywm", table)
    assert d.new and d.fields["origin"] == "desktop"
    change = d.change()
    assert "[recognize.mywm]" in change.file.text
    (diff,) = change.differences()
    assert diff.was == "deny (rule 1)" and diff.now == "allow (rule 2)"
    assert diff.wider and diff.before[1] == "/usr/bin/cinnamon"
    assert any("deny (rule 1) → allow (rule 2)" in x
               for x in change.loosened())  # fmt: skip
    assert "Recorded requests it changes:" in change.summary()
    assert d.dangerous_changes() == []
    d.fields["role"] = "wrapper"
    assert d.dangerous_changes() == ["[recognize.mywm] role = wrapper"]


def test_turning_off_and_removing(model):
    m = model()
    change = G.turning_off(m, "cinnamon")
    assert "[recognize.cinnamon]\noff = true" in change.file.text
    (diff,) = change.differences()
    assert (diff.was, diff.now, diff.wider) == (
        "allow (rule 2)", "deny (rule 1)", False,
    )  # fmt: skip
    m2 = model("[recognize.cinnamon]\noff = true\n")
    (diff,) = G.removal(m2, "cinnamon").differences()
    assert diff.wider and diff.now == "allow (rule 2)"


def test_a_shipped_entry_changed_is_a_replacement(model):
    m = model()
    d = G.EntryDraft.of(m, "python")
    assert not d.new and d.base is None and d.shipped
    assert d.fields["path"] == "pypy, python" and d.fields["versions"]
    assert d.fields["role"] == "runs" and d.fields["program"] == ""
    assert d.dangerous_changes() == [
        "[recognize.python] changes a shipped entry"
    ]
    assert d.table()["path"] == ["pypy", "python"]
    d.fields["path"] = "python"
    assert d.table()["path"] == "python"


@pytest.mark.parametrize(
    "change,fragment",
    [
        (dict(path="", regex=""), 'expected "path" or "regex"'),
        (dict(path="x", regex="y"), "not both"),
        (dict(regex="(x"), "regex: "),
        (dict(role="runs", program="last x"), "program:"),
    ],
)
def test_a_wrong_form_is_refused(model, change, fragment):
    d = G.EntryDraft.of(model(), "mine", {"path": "x", "role": "wrapper"})
    if "regex" in change and "path" not in change:
        change["path"] = ""
    d.fields.update(change)
    with pytest.raises(Refused, match=fragment):
        d.table()
    d.name = "bad name"
    with pytest.raises(Refused, match="a name of"):
        d.table()
