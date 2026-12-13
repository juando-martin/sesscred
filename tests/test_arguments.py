# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Arguments matched one by one (DESIGN §8.4)."""

import json
import tempfile

import pytest
from fakeproc import add
from helpers import requester

from sesscred import recent
from sesscred.errors import ConfigError
from sesscred.process import describe_command, identify, read_process
from sesscred.recent import SeenProcess
from sesscred.recognize import facts
from sesscred.requester import argument_text, describe_process, fingerprint
from sesscred.rulefiles import from_text
from sesscred.wording import what_for


def program(value):
    return from_text(f"[program.r]\npath = 'x'\nargs = {value}\n").programs[
        None
    ]["r"]


def process(tmp_path, *argv, pid=[10]):
    pid[0] += 1
    add(tmp_path, pid[0], 1, list(argv), exe="/usr/bin/x")
    return read_process(pid[0], proc=str(tmp_path))


def fits(program, p):
    return program.fits(facts((p,)).steps[0]) is not None


@pytest.fixture
def tmpfs(monkeypatch):
    with tempfile.TemporaryDirectory(dir="/dev/shm") as d:
        monkeypatch.setenv("XDG_RUNTIME_DIR", d)
        yield


@pytest.mark.parametrize(
    "args,matches,others",
    [
        ('["--mount", "*"]',
         [["--mount", "x"], ["--mount", "a b"]],
         [["--mount"], ["--mount", "x", "--force"], ["--mount x"], []]),
        ('["--mount", "..."]',
         [["--mount"], ["--mount", "x"], ["--mount", "x", "y z"]],
         [["x", "--mount"], []]),
        ('["..."]', [[], ["a"], ["a", "b"]], []),
        ("[]", [[]], [["a"], ["", "a"]]),
        ('["a b"]', [["a b"]], [["a", "b"]]),
        ('["a", "b"]', [["a", "b"]], [["a b"]]),
        ('["", "a"]', [["", "a"]], [["a"], ["b", "a"]]),
        ('["*", "a"]', [["", "a"], ["b", "a"]], [["a"]]),
        ('["[x]?"]', [["[x]?"]], [["xa"]]),
        # The string form joins them.
        ('"--mount *"',
         [["--mount", "x"], ["--mount", "x", "--force"], ["--mount x"]],
         [["--mount"]]),
        ('"a b"', [["a", "b"], ["a b"]], []),
        ('""', [[]], [["a"]]),
    ],
)  # fmt: skip
def test_matching(args, matches, others, tmp_path):
    d = program(args)
    for argv in matches:
        assert fits(d, process(tmp_path, "x", *argv)), argv
    for argv in others:
        assert not fits(d, process(tmp_path, "x", *argv)), argv


@pytest.mark.parametrize(
    "args,match",
    [
        ('["...", "a"]', '"..." is only allowed at the end'),
        ('["a", 3]', "args"),
        ('["a\\u0007"]', "control"),
        ("3", "args"),
        ("[['a']]", "args"),
    ],
)
def test_problems(args, match):
    with pytest.raises(ConfigError, match=match):
        program(args)


def test_a_list_cannot_end_with_an_empty_argument():
    """It is never seen, so a deny written so would do nothing."""
    for args in ('["--user", ""]', '[""]'):
        with pytest.raises(ConfigError, match='"" cannot be the last'):
            program(args)
    program('["", "a"]')
    program('["a", "", "..."]')


def test_recorded_arguments_walk_the_rules_again(tmpfs, tmp_path):
    p = process(tmp_path, "x", "a b", "c")
    recent.save("nas", None, requester_of(p))
    (s,) = recent.load()
    (step,) = s.facts().steps
    assert step.args == ("a b", "c")
    assert fits(program('["a b", "c"]'), p)
    assert program('["a b", "c"]').fits(step) is not None


def requester_of(p):
    from sesscred.requester import Requester

    return Requester(facts((p,)), (p,))


def test_saved_again_after_an_upgrade(tmpfs, tmp_path):
    p = process(tmp_path, "x", "a b")
    recent.save("nas", None, requester_of(p))
    path = recent._path()
    items = json.loads(path.read_text())
    del items[0]["processes"][0]["arg_list"]
    path.write_text(json.dumps(items))
    recent.save("nas", None, requester_of(p))
    (s,) = recent.load()
    assert s.processes[0].arg_list == ("a b",)
    q = process(tmp_path, "x", "a", "b")
    recent.save("nas", None, requester_of(q))
    assert len(recent.load()) == 2


def test_where_arguments_begin_and_end_is_shown(tmp_path):
    one, two = process(tmp_path, "x", "a b"), process(tmp_path, "x", "a", "b")
    assert describe_process(one).startswith("/usr/bin/x 'a b'  (pid")
    assert describe_process(two).startswith("/usr/bin/x a b  (pid")
    assert what_for(one) == "running: /usr/bin/x 'a b'"


@pytest.mark.parametrize(
    "exe,argv,arguments",
    [
        ("/usr/bin/curl", ["curl", "a b", "c"], ("a b", "c")),
        ("/usr/bin/bash", ["bash", "-e", "/s.sh", "a b", "c"], ("a b", "c")),
        ("/usr/bin/bash", ["bash", "-c", "x y"], ("-c", "x y")),
        ("/bin/busybox", ["busybox", "timeout", "10", "x y"], ("10", "x y")),
        ("/usr/bin/python3.13", ["renamed", "-c", "a b"], ("-c", "a b")),
        (None, ["sudo", "a b"], ("a b",)),
    ],
)
def test_argument_lists(exe, argv, arguments):
    path, found, kind = identify(exe, argv, "/w")
    assert found == arguments
    assert describe_command(exe, argv, "/w") == (
        path, " ".join(arguments), kind,
    )  # fmt: skip


def test_fingerprint_tells_arguments_apart(tmp_path):
    prints = {
        fingerprint(facts((process(tmp_path, "x", *argv),)))
        for argv in (["a b"], ["a", "b"], ["a", "b", ""])
    }
    assert len(prints) == 2  # an empty one at the end is not seen


# Records and definitions ----------------------------------------------------


def test_recorded(tmpfs, tmp_path):
    p = process(tmp_path, "x", "a b", "", "c")
    recent.save("nas", None, requester_of(p))
    (s,) = recent.load()
    assert s.processes[0].arg_list == ("a b", "", "c")
    # Old records, and ones that contradict themselves.
    path = recent._path()
    item = json.loads(path.read_text())[0]
    for bad in (None, "a b  c", ["a b"], [1], {"a": 1}):
        item["processes"][0]["arg_list"] = bad
        path.write_text(json.dumps([item]))
        assert recent.load()[0].processes[0].arg_list is None
    del item["processes"][0]["arg_list"]
    path.write_text(json.dumps([item]))
    assert recent.load()[0].processes[0].arg_list is None


def test_question_shows_quoted_arguments():
    assert argument_text(SeenProcess("/x", "a b", True)) == "a b"
    p = SeenProcess("/x", "a b", True, False, ("a b",))
    assert argument_text(p) == "'a b'"
