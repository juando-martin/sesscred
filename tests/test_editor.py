# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The editor's window and model, apart from its pages (DESIGN §8.8)."""

import dataclasses
import os
import subprocess
import sys
import tempfile
import time
import tomllib

import pytest
from helpers import requester

from sesscred import recent
from sesscred.editor import model
from sesscred.editor.files import Changed, Refused, has_comments
from sesscred.editor.mainfile import toml_value
from sesscred.editor.model import Model


@pytest.fixture(autouse=True)
def place(isolated_env, monkeypatch):
    """A runtime directory on a tmpfs."""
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
    assert r.returncode == 3 and "editor" in r.stderr
    assert "Traceback" not in r.stderr


def _fail(now=None, keep="session"):
    raise OSError("not private")


def _one_seen(domain="a"):
    recent.save(domain, None, requester("/x"))


def test_an_unreadable_list_is_kept():
    _one_seen()
    m = Model()
    assert m.seen_error == ""
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(recent, "load", _fail)
        m.reload()
    assert [s.domain for s in m.seen] == ["a"]  # kept
    assert m.seen_error == "not private"


def test_why_keeps_the_end_of_long_lines():
    from sesscred.editor import texts

    e = Changed("/" + "y" * 5000 + " changed meanwhile")
    text = texts.why(e)
    assert text.endswith("changed meanwhile. Press Reload to read it again")
    assert "characters" in text and len(text) < 700
    assert len(texts.why(Refused("x" * 10**6), 4000)) < 4100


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
    monkeypatch.setattr(
        recent, "purge", lambda now=None, mode="all", keep="session": None
    )
    monkeypatch.setattr(
        recent, "load", lambda now=None, keep="session": list(records)
    )
    m.reload()  # "asked", the default; the purge failed silently
    assert m.seen_error == "" and [s.saved for s in m.seen] == [True, False]
    put(home / "config.toml", '[prompt]\nremember_requests = "saved"\n')
    m.reload()
    assert [s.saved for s in m.seen] == [True]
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
    monkeypatch.setattr(
        recent, "purge", lambda now=None, mode="all", keep="session": None
    )
    monkeypatch.setattr(recent, "load", _fail)
    one = m.seen[0]
    m.seen = [dataclasses.replace(one, saved=s) for s in (True, False)]
    m.reload()
    assert m.seen_error and [s.saved for s in m.seen] == [True]
    put(home / "config.toml", '[prompt]\nremember_requests = "none"\n')
    m.reload()
    assert m.seen_error and m.seen == []


def test_middle_with_small_limits():
    from sesscred.editor import texts

    for limit in (0, 1, 2, 3):
        text = texts.middle("x" * 1000, limit)
        assert len(text) < 40 and text.count("x") == 2
    assert texts.middle("ab", 0) == "ab"
    for size in (601, 620, 700, 10**6):
        text = texts.middle("x" * size)
        assert len(text) <= 600 and text.startswith("x") and text[-1] == "x"
        assert f" … {size - text.count('x')} characters … " in text


def test_why_keeps_to_its_lines():
    from sesscred.editor import texts

    text = "\n".join(str(i) for i in range(40))
    assert texts.why(Refused(text)) == text
    for size in (41, 42, 1000):
        text = "\n".join(str(i) for i in range(size))
        assert len(texts.why(Refused(text)).split("\n")) <= 40
    assert len(texts.why(Refused("a\nb\nc\nd"), lines=1).split("\n")) == 3


def test_why_cuts_many_lines():
    from sesscred.editor import texts

    e = Refused("\n".join(f"line {i}" for i in range(10000)) + "\nend")
    text = texts.why(e)
    assert len(text.split("\n")) == 39
    assert "… 9963 lines …" in text and text.endswith("end")
