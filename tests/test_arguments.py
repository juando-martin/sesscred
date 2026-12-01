# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Arguments matched one by one (DESIGN §8.4)."""

import dataclasses
import json
import tempfile
import tomllib

import pytest

from fakeproc import add
from sesscred import define, recent
from sesscred.config import parse
from sesscred.errors import ConfigError
from sesscred.process import describe_command, identify, read_process
from sesscred.recent import SeenProcess
from sesscred.requester import (
    Requester,
    argument_text,
    describe_process,
    fingerprint,
)
from sesscred.wording import what_for


def chain(value):
    return f"[requester.r]\nchain = [{{ path = 'x', args = {value} }}]\n"


def process(tmp_path, *argv, pid=[10]):
    pid[0] += 1
    add(tmp_path, pid[0], 1, list(argv), exe="/usr/bin/x")
    return read_process(pid[0], proc=str(tmp_path))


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
        # The string form is as before.
        ('"--mount *"',
         [["--mount", "x"], ["--mount", "x", "--force"], ["--mount x"]],
         [["--mount"]]),
        ('"a b"', [["a", "b"], ["a b"]], []),
        ('""', [[]], [["a"]]),
    ],
)  # fmt: skip
def test_matching(args, matches, others, tmp_path):
    d = parse(chain(args)).requesters["r"]
    for argv in matches:
        assert d.match([process(tmp_path, "x", *argv)]), argv
    for argv in others:
        assert not d.match([process(tmp_path, "x", *argv)]), argv


@pytest.mark.parametrize(
    "args,match",
    [
        ('["...", "a"]', 'args: "..." is only allowed at the end'),
        ('["a", 3]', "args, item 2: a pattern must be a string"),
        ('["a\\u0007"]', "args, item 1: .*control"),
        ("3", "a pattern must be a string"),
        ("[['a']]", "args, item 1"),
    ],
)
def test_problems(args, match):
    with pytest.raises(ConfigError, match=match):
        parse(chain(args))


def test_unknown_arguments_never_match_a_list():
    for args in ('["..."]', "[]", '["a"]'):
        d = parse(chain(args)).requesters["r"]
        assert not d.match([SeenProcess("x", "a", True)])
        assert not d.match([SeenProcess("x", "", True)])


def test_a_list_cannot_end_with_an_empty_argument():
    """It is never seen, so a deny written so would do nothing."""
    for args in ('["--user", ""]', '[""]'):
        with pytest.raises(ConfigError, match='"" cannot be the last'):
            parse(chain(args))
    parse(chain('["", "a"]'))
    parse(chain('["a", "", "..."]'))


def test_unknown_arguments_may_match():
    """So that ``define`` does not promise an allow."""
    old = SeenProcess("sudo", "mount /nas", False)
    agent = SeenProcess("sudo", None, False)
    for args, known in (('["mount", "..."]', False), ('"mount *"', True)):
        text = chain(args).replace("'x'", "'sudo'")
        d = parse(text).requesters["r"]
        assert d.match([old]) is known and d.may_match([old])
        assert not d.match([agent]) and d.may_match([agent])
    other = parse(chain('"umount"').replace("'x'", "'sudo'"))
    assert not other.requesters["r"].may_match([old])  # known: no


def test_define_names_a_deny_that_may_apply(tmpfs, tmp_path, write_config):
    deny = (
        "[requester.no]\nchain = [{ path = 'sudo', args = ['mount', '...'] }]"
        '\ndeny = ["nas"]\n'
    )
    p = process(tmp_path, "x", "a")
    recent.save("nas", "alice", Requester((p,), ()), answer=recent.MARKED)
    path, shown = write_config(deny), []
    answers = ["1", "sudo", "", "", "r", "", "d", "n"]
    assert not define.run(path, lambda text: answers.pop(0), shown.append)
    assert "that could change" in "\n".join(shown)
    assert "not recorded: no." in "\n".join(shown)


def ask_for_arguments(p, *answers):
    asked, shown, answers = [], [], list(answers)

    def ask(text):
        asked.append(text)
        return answers.pop(0)

    seen = SeenProcess(p.path, p.args, True, True, p.arg_list)
    choices = define._ask_processes((seen,), ask, shown.append)
    assert not answers
    return seen, choices, asked, "\n".join(shown)


def test_a_typed_pattern_is_for_the_text_shown(tmp_path):
    p = process(tmp_path, "x", "a b", "c")
    seen, choices, asked, _ = ask_for_arguments(p, "", "a b *")
    assert "exactly 'a b' c" in asked[1] and "for the text a b c" in asked[1]
    value = define.build_chain([seen], choices)
    assert (
        parse(define.snippet("r", {"chain": value})).requesters["r"].match([p])
    )
    plain = process(tmp_path, "x", "a", "c")
    assert "for the text" not in ask_for_arguments(plain, "", "")[2][1]


@pytest.mark.parametrize("bad", ["a\udc80", "a\nb"])
def test_arguments_that_cannot_be_written_are_asked_again(bad, tmp_path):
    p = process(tmp_path, "x", "a")
    p = dataclasses.replace(p, args=bad, arg_list=(bad,))
    seen, choices, _, shown = ask_for_arguments(p, "", "", "a*")
    assert "cannot be written" in shown and choices == {0: "a*"}
    # A path cannot be given otherwise: refused, not asked forever.
    odd = SeenProcess("/x\udc80", "", True, False, ())
    with pytest.raises(define.Refused, match="not valid UTF-8"):
        define.build_chain([odd], {0: define.ANY_ARGS})
    odd_process = dataclasses.replace(p, path="/x\udc80", args="", arg_list=())
    ask_for_arguments(odd_process, "", "")


def test_saved_again_after_an_upgrade(tmpfs, tmp_path):
    p = process(tmp_path, "x", "a b")
    recent.save("nas", None, Requester((p,), ()))
    path = recent._path()
    items = json.loads(path.read_text())
    del items[0]["processes"][0]["arg_list"]
    path.write_text(json.dumps(items))
    recent.save("nas", None, Requester((p,), ()))
    (s,) = recent.load()
    assert s.processes[0].arg_list == ("a b",)
    q = process(tmp_path, "x", "a", "b")
    recent.save("nas", None, Requester((q,), ()))
    assert len(recent.load()) == 2


def test_where_arguments_begin_and_end_is_shown(tmp_path):
    one, two = process(tmp_path, "x", "a b"), process(tmp_path, "x", "a", "b")
    assert describe_process(one).startswith("/usr/bin/x 'a b'  (pid")
    assert describe_process(two).startswith("/usr/bin/x a b  (pid")
    assert what_for(one) == "running: /usr/bin/x 'a b'"
    _, commands = define.preview(["/usr/bin/x"], [], [[one], [two]])
    assert commands == ["/usr/bin/x 'a b'", "/usr/bin/x a b"]


def test_element_text():
    def text(args):
        return str(parse(chain(args)).requesters["r"].chain[0])

    assert text('["a b", "", "..."]') == "x ['a b', '', '...']"
    assert text("[]") == "x (no arguments)" == text('""')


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
        fingerprint([process(tmp_path, "x", *argv)])
        for argv in (["a b"], ["a", "b"], ["a", "b", ""])
    }
    assert len(prints) == 2  # an empty one at the end is not seen


# Records and definitions ----------------------------------------------------


@pytest.fixture
def tmpfs(monkeypatch):
    with tempfile.TemporaryDirectory(dir="/dev/shm") as d:
        monkeypatch.setenv("XDG_RUNTIME_DIR", d)
        yield


def test_recorded(tmpfs, tmp_path):
    p = process(tmp_path, "x", "a b", "", "c")
    recent.save("nas", None, Requester((p,), ()))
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


def test_define_writes_lists(tmp_path):
    def element(*arguments):
        p = process(tmp_path, "x", *arguments)
        return p, define.element(
            SeenProcess(p.path, p.args, True, False, p.arg_list)
        )

    for arguments in ((), ("a",), ("a b", "", "c"), ("[x]", "?")):
        p, value = element(*arguments)
        assert value == {"path": "/usr/bin/x", "args": list(arguments)}
        cfg = parse(define.snippet("r", {"chain": [value]}))
        d = cfg.requesters["r"]
        assert d.match([p])
        assert not d.match([process(tmp_path, "x", *arguments, "more")])
    # "..." would not be literal in a list: the text, and it says so.
    for arguments in (("a", "..."), ("...", "a")):
        p, value = element(*arguments)
        assert value["args"] == " ".join(arguments)
        d = parse(define.snippet("r", {"chain": [value]})).requesters["r"]
        assert d.match([p])
        text = " ".join(define.warnings([p], {0: define.EXACT}, ["x"]))
        assert 'is "...", so they are matched joined' in text
    # Not known one by one: the text, as before.
    old = SeenProcess("/usr/bin/x", "a b", True)
    assert define.element(old)["args"] == "a b"
    with pytest.raises(define.Refused, match="cannot express"):
        define.build_chain(
            [SeenProcess("/x", "a\nb", True, False, ("a\nb",))],
            {0: define.EXACT},
        )
    starred = SeenProcess("/x", "a*", True, False, ("a*",))
    assert "matches anything" in " ".join(
        define.warnings([starred], {0: define.EXACT}, ["/x"])
    )


def test_define_in_the_file(tmpfs, tmp_path, write_config):
    p = process(tmp_path, "x", "a b", "c")
    recent.save("nas", "alice", Requester((p,), ()))
    path, shown = write_config("# mine\n"), []
    answers = ["1", "", "", "r", "", "d", "y"]
    assert define.run(path, lambda text: answers.pop(0), shown.append)
    assert "'a b' c" in "\n".join(shown)
    table = tomllib.loads(path.read_text())["requester"]["r"]
    assert table["chain"] == [{"path": "/usr/bin/x", "args": ["a b", "c"]}]
    assert "would be: allow" in "\n".join(shown)
    assert "# mine" in path.read_text()


def test_question_shows_quoted_arguments():
    assert argument_text(SeenProcess("/x", "a b", True)) == "a b"
    p = SeenProcess("/x", "a b", True, False, ("a b",))
    assert argument_text(p) == "'a b'"
