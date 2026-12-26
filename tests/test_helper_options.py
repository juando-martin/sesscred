# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""--help and --version of the two helpers, which other programs run
with texts of their own."""

import io

import pytest

from sesscred import __version__, askpass, gitcred, hardening

HELPERS = [
    (askpass, "sesscred-askpass"),
    (gitcred, "git-credential-sesscred"),
]


@pytest.fixture
def ran(monkeypatch):
    """What reached the helpers' work: (question or action)."""
    ran = []
    monkeypatch.setattr(hardening, "harden", lambda: None)
    monkeypatch.setattr(askpass, "run", lambda text: ran.append(text) or 0)
    monkeypatch.setattr(
        gitcred, "run", lambda action, *_: ran.append(action) or 0
    )
    monkeypatch.setattr("sys.stdin", io.StringIO("host=example.com\n\n"))
    return ran


@pytest.mark.parametrize("helper,name", HELPERS)
@pytest.mark.parametrize("option", ["--help", "-h"])
def test_help(helper, name, option, ran, capsys):
    assert helper.main([option]) == 0
    out, err = capsys.readouterr()
    assert out.startswith(f"usage: {name} ") and "--version" in out
    assert err == "" and ran == []


@pytest.mark.parametrize("helper,name", HELPERS)
@pytest.mark.parametrize("option", ["--version", "-V"])
def test_version(helper, name, option, ran, capsys):
    assert helper.main([option]) == 0
    assert capsys.readouterr() == (f"{name} {__version__}\n", "")
    assert ran == []


@pytest.mark.parametrize(
    "text", ["--help:", " --help", "--helper", "-hello", "--", "-v", "-V?", ""]
)
def test_any_other_text_is_a_question(text, ran, capsys):
    assert askpass.main([text]) == 0
    assert ran == [text] and capsys.readouterr().out == ""


def test_a_question_with_more_arguments(ran):
    """As before: the first argument is the question."""
    assert askpass.main(["--help", "x"]) == 0
    assert ran == ["--help"]


@pytest.mark.parametrize("args", [["approve"], ["--hel"], ["--help", "get"]])
def test_git_actions_not_known_are_ignored(args, ran, capsys):
    assert gitcred.main(args) == 0
    assert ran == [] and capsys.readouterr() == ("", "")


def test_git_actions_still_run(ran, capsys):
    for action in ("get", "store", "erase"):
        assert gitcred.main([action]) == 0
    assert ran == ["get", "store", "erase"]
