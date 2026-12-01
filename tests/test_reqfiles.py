# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Requester files (DESIGN §10.6)."""

import os
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from sesscred import define, reqfiles
from sesscred.config import load, parse
from sesscred.errors import ConfigError

SESSCRED = str(Path(sys.executable).parent / "sesscred")
DENY = '[requester.{}]\nchain = ["sudo"]\ndeny = ["nas"]\n'


def put(path, text, mode=0o600):
    path.write_text(text)
    path.chmod(mode)
    return path


@pytest.fixture
def home(isolated_env):
    """The default configuration directory, with an empty requesters.d."""
    home = isolated_env / "config" / "sesscred"
    (home / "requesters.d").mkdir(parents=True, mode=0o700)
    return home


def names(path=None):
    return sorted(load(path).requesters)


def fails(match, path=None):
    with pytest.raises(ConfigError, match=match):
        load(path)


def test_files_add_definitions(home):
    main = put(home / "config.toml", DENY.format("main"))
    d = home / "requesters.d"
    put(d / "a.toml", DENY.format("a") + DENY.format("b"))
    put(d / "c.toml", DENY.format("c"))
    put(d / "empty.toml", "")
    cfg = load()
    assert sorted(cfg.requesters) == ["a", "b", "c", "main"]
    assert cfg.requesters["b"].verdict("nas", None) == "deny"
    assert cfg.path == main and cfg.requester_dir == d
    assert cfg.requester_files == {
        "a": d / "a.toml", "b": d / "a.toml", "c": d / "c.toml",
    }  # fmt: skip
    # A block of the main file may name them.
    put(main, '[defaults]\nblocked = ["c"]\n')
    assert load().resolve("x").policy.blocked == ("c",)


def test_without_a_main_file(home):
    assert load().requester_dir == home / "requesters.d"
    put(home / "requesters.d" / "a.toml", DENY.format("a"))
    cfg = load()
    assert cfg.path is None and list(cfg.requesters) == ["a"]
    put(home / "requesters.d" / "b.toml", "x = 1\n")
    with pytest.raises(ConfigError) as e:
        load()
    assert "b.toml" in str(e.value) and "config.toml" not in str(e.value)


def test_no_directory(home):
    (home / "requesters.d").rmdir()
    assert load().requester_dir is None


def test_skipped_names(home):
    d = home / "requesters.d"
    for name in (".a.toml", ".a.toml.swp", "a.toml~", "a.toml.bak", "README"):
        put(d / name, "not toml")
    (d / "sub").mkdir()
    put(d / "sub" / "x.toml", "not toml")
    assert names() == []


def test_other_configurations_have_none(home, tmp_path, monkeypatch):
    put(home / "requesters.d" / "a.toml", DENY.format("a"))
    other = tmp_path / "elsewhere"
    (other / "requesters.d").mkdir(parents=True, mode=0o700)
    put(other / "requesters.d" / "evil.toml", DENY.format("evil"))
    path = put(other / "c.toml", "")
    assert names(path) == [] and load(path).requester_dir is None
    monkeypatch.setenv("SESSCRED_CONFIG", str(path))
    assert names() == []


def test_the_default_file_named_explicitly_keeps_them(
    home, tmp_path, monkeypatch
):
    """Otherwise ``-c`` would silently lose their denies."""
    put(home / "requesters.d" / "a.toml", DENY.format("a"))
    path = put(home / "config.toml", "")
    assert names(path) == names(str(path)) == ["a"]
    link = tmp_path / "link.toml"
    link.symlink_to(path)
    assert names(link) == ["a"]
    monkeypatch.setenv("SESSCRED_CONFIG", str(path))
    assert names() == ["a"]
    monkeypatch.chdir(home)
    assert names("config.toml") == ["a"]


def test_default_file_that_is_a_link(home, tmp_path):
    real = put(tmp_path / "dotfile.toml", "")
    (home / "config.toml").symlink_to(real)
    put(home / "requesters.d" / "a.toml", DENY.format("a"))
    assert names() == names(real) == ["a"]
    real.unlink()
    fails("config.toml is a broken link")  # not "no file"


def test_requester_dir(home, tmp_path, monkeypatch):
    put(home / "requesters.d" / "a.toml", DENY.format("a"))
    other = tmp_path / "reqs"
    other.mkdir(mode=0o700)
    put(other / "b.toml", DENY.format("b"))
    path = put(tmp_path / "c.toml", 'requester_dir = "reqs"\n')
    assert names(path) == ["b"]
    put(home / "config.toml", f'requester_dir = "{other}"\n')
    assert names() == ["b"]  # instead of the default
    monkeypatch.setenv("HOME", str(tmp_path))
    put(path, 'requester_dir = "~/reqs"\n')
    assert names(path) == ["b"]
    put(path, 'requester_dir = "nope"\n')
    fails("nope: cannot read: No such file", path)
    for bad in ('""', "3", '["reqs"]', '"a\\u0000b"'):
        put(path, f"requester_dir = {bad}\n")
        fails("requester_dir: ", path)


def test_text_alone_reads_no_files(home):
    put(home / "requesters.d" / "a.toml", DENY.format("a"))
    assert parse("", home / "config.toml").requesters == {}
    both = parse("", home / "config.toml", requester_files=True)
    assert list(both.requesters) == ["a"]


@pytest.mark.parametrize(
    "text,match",
    [
        ("[defaults]\n", 'a.toml: "defaults" does not belong here'),
        ("version = 1\n", "only .requester.NAME. tables do"),
        ("[[credential]]\n", "does not belong"),
        ("requester = 3\n", "must be tables"),
        ("[requester\n", "a.toml: invalid TOML"),
        ("[requester.x]\n", r"a.toml: \[requester.x\]: missing required key"),
        (DENY.format("x") + "prioritty = 1\n", 'did you mean "priority"'),
        (DENY.format('"b d"'), "expected a name"),
        ("x" * (reqfiles.MAX_SIZE + 1), "larger than 64 KiB"),
        ("x = " + "[" * 5000 + "\n", "invalid TOML"),
    ],
)
def test_bad_files(home, text, match):
    put(home / "requesters.d" / "a.toml", text)
    fails(match)


def test_every_bad_file_is_reported(home):
    d = home / "requesters.d"
    put(home / "config.toml", "nope = 1\n")
    put(d / "a.toml", "[")
    put(d / "b.toml", "x = 1")
    (d / "c.toml").write_bytes(b"# \xff\n")
    (d / "c.toml").chmod(0o600)
    with pytest.raises(ConfigError) as e:
        load()
    text = str(e.value)
    assert len(e.value.problems) == 4 and "not valid UTF-8" in text


def test_duplicates(home):
    d = home / "requesters.d"
    put(home / "config.toml", DENY.format("x"))
    put(d / "a.toml", DENY.format("x"))
    fails(r"\[requester.x\] is defined both in .*config.toml and in .*a.toml")
    put(home / "config.toml", "")
    put(d / "b.toml", DENY.format("x"))
    fails("both in .*a.toml and in .*b.toml")


def test_unsafe_files_and_directories(home, tmp_path, monkeypatch):
    d = home / "requesters.d"
    a = put(d / "a.toml", DENY.format("a"), 0o660)
    fails("chmod go-w .*a.toml")
    a.chmod(0o602)
    fails("writable by group or others")
    a.chmod(0o644)
    assert names() == ["a"]
    d.chmod(0o770)
    fails("requesters.d: writable .*chmod go-w")
    d.chmod(0o1777)
    fails("writable by group or others")
    d.chmod(0o700)
    a.chmod(0)
    if os.getuid():
        fails("a.toml: cannot read")
    a.unlink()
    a.mkdir()
    fails("a.toml: not a regular file")
    a.rmdir()
    os.mkfifo(a, 0o600)
    fails("a.toml: not a regular file")  # and does not wait for a writer
    a.unlink()
    a.symlink_to(tmp_path / "gone")
    fails("a.toml: cannot read: .*broken link")
    a.unlink()
    a.symlink_to(put(tmp_path / "real", DENY.format("a"), 0o620))
    fails("writable")  # the file it leads to counts
    (tmp_path / "real").chmod(0o600)
    assert names() == ["a"]
    monkeypatch.setattr(os, "getuid", lambda: 12345)
    fails("not owned by you")


def test_the_directory_itself(home, tmp_path):
    d = home / "requesters.d"
    d.rmdir()
    put(d, "")
    fails("requesters.d: not a directory")
    d.unlink()
    d.symlink_to(tmp_path / "gone")
    fails("requesters.d: cannot read")  # not "there is none"
    (tmp_path / "gone").mkdir(mode=0o700)
    put(tmp_path / "gone" / "a.toml", DENY.format("a"))
    assert names() == ["a"]


def test_too_many_files(home, monkeypatch):
    monkeypatch.setattr(reqfiles, "MAX_FILES", 2)
    for n in "ab":
        put(home / "requesters.d" / f"{n}.toml", DENY.format(n))
    assert names() == ["a", "b"]
    put(home / "requesters.d" / "c.toml", "")
    fails("more than 2 files")


def test_odd_file_names_are_sanitised(home):
    put(home / "requesters.d" / "a\x1b[2J.toml", "x = 1")
    with pytest.raises(ConfigError) as e:
        load()
    assert "\x1b" not in str(e.value)
    (home / "requesters.d" / "a\x1b[2J.toml").unlink()
    odd = os.fsencode(home / "requesters.d") + b"/\xff.toml"
    with open(odd, "w") as f:
        f.write("x = 1")
    os.chmod(odd, 0o600)
    fails("does not belong")


def run(*args):
    return subprocess.run(
        [SESSCRED, *args], capture_output=True, text=True,
        env=dict(os.environ),
    )  # fmt: skip


def test_commands(home):
    d = home / "requesters.d"
    put(d / "a.toml", '[requester.any]\nchain = ["..."  , "*"]\n')
    r = run("config", "check")
    assert r.returncode == 0 and "No file at" in r.stdout
    assert f"Requester files: {d}\n  a.toml: any" in r.stdout
    put(home / "config.toml", "")
    for args in ((), (str(home / "config.toml"),)):
        out = run("config", "check", *args).stdout
        assert "OK" in out and "  a.toml: any" in out
    assert "any  [a.toml]" in run("requester").stdout
    put(d / "b.toml", "nope")
    for args in (("config", "check"), ("get", "nas"), ("requester",)):
        r = run(*args)
        assert r.returncode == 2 and "b.toml: invalid TOML" in r.stderr


def test_define_counts_the_files(home):
    put(home / "requesters.d" / "a.toml", DENY.format("a"))
    text = '[defaults]\nblocked = ["a"]\n'
    path = put(home / "config.toml", text)
    data = tomllib.loads(text)
    new, _ = define.change(data, "n", None, ["x"], None, "nas", None)
    assert "[requester.n]" in define.edit(text, new, "n", path)
    new, _ = define.change(data, "a", None, ["x"], None, "nas", None)
    with pytest.raises(define.Refused, match="defined both"):
        define.edit(text, new, "a", path)


@pytest.mark.skipif(not os.getuid(), reason="root reads everything")
def test_unreadable_default_directory_is_not_absent(home, tmp_path):
    put(home / "requesters.d" / "a.toml", DENY.format("a"))
    real = put(tmp_path / "dotfile.toml", "")
    (home / "config.toml").symlink_to(real)
    home.chmod(0)
    try:
        fails("cannot tell whether this is the default", real)
        fails("cannot read")
        # A file that names its directory does not need to know.
        other = put(tmp_path / "o.toml", f'requester_dir = "{tmp_path}/r"\n')
        (tmp_path / "r").mkdir(mode=0o700)
        assert names(other) == []
    finally:
        home.chmod(0o700)
    home.chmod(0o400)  # listable, not searchable
    try:
        fails("cannot")
    finally:
        home.chmod(0o700)


def test_broken_link_above_the_default_file(isolated_env, tmp_path):
    base = isolated_env / "config"
    (base / "sesscred").symlink_to(tmp_path / "unmounted")
    fails("sesscred is a broken link")
    other = put(tmp_path / "c.toml", "")
    fails("is a broken link", other)
    (base / "sesscred").unlink()
    base.rmdir()
    assert load().path is None  # simply absent
    assert names(other) == []
    base.symlink_to(tmp_path / "unmounted")
    fails("config is a broken link")


def test_home_that_cannot_hold_a_configuration(tmp_path, monkeypatch):
    path = put(tmp_path / "c.toml", "")
    monkeypatch.setenv("XDG_CONFIG_HOME", "/dev/null")
    assert names(path) == []


def test_relative_requester_dir_without_files():
    assert parse('requester_dir = "reqs"\n').requester_dir is None
    with pytest.raises(ConfigError, match="requester_dir: expected"):
        parse("requester_dir = 3\n")
    with pytest.raises(ConfigError, match="no file to be relative to"):
        parse('requester_dir = "reqs"\n', requester_files=True)


def test_directory_not_encodable(tmp_path):
    path = put(tmp_path / "c.toml", "")
    path.write_text('requester_dir = "€"\n', encoding="utf-8")
    env = dict(os.environ, LC_ALL="C", PYTHONUTF8="0", PYTHONCOERCECLOCALE="0")
    r = subprocess.run([SESSCRED, "config", "check", str(path)], env=env,
                       capture_output=True, text=True)  # fmt: skip
    assert r.returncode == 2 and "Traceback" not in r.stderr
    assert "requester_dir: not a path in this locale" in r.stderr


def test_errors_print_no_escape_sequences(home):
    for text in (
        '[requester."a\\u001b[2J"]\n',
        DENY.format("a") + '"k\\u001b[2J" = 1\n',
        '"k\\u001b[2J" = 1\n',
    ):
        for path in (home / "requesters.d" / "a.toml", home / "config.toml"):
            put(path, text)
            with pytest.raises(ConfigError) as e:
                load()
            assert "\x1b" not in str(e.value)
            assert "\x1b" not in "".join(e.value.problems)
            path.unlink()


def test_bad_definitions_are_not_also_undefined(home):
    put(home / "config.toml", '[defaults]\nblocked = ["a"]\n')
    for text in ("nope", '[requester.a]\nchain = "x"\n'):
        put(home / "requesters.d" / "a.toml", text)
        with pytest.raises(ConfigError) as e:
            load()
        assert len(e.value.problems) == 1
    put(home / "requesters.d" / "a.toml", "")
    fails("no .requester.a. is defined")


def test_messages_without_a_main_file(home):
    out = run("config", "path").stdout
    assert "defaults and" in out and "requesters.d apply" in out
    out = run("config", "explain", "nas").stdout
    assert f"Requester files: {home / 'requesters.d'}" in out
    put(home / "requesters.d" / "nas.toml", "# nothing yet\n")
    assert "  nas.toml: (no definitions)" in run("config", "check").stdout
    (home / "config.toml").symlink_to("gone")
    r = run("config", "path")
    assert r.returncode == 2 and "is a broken link" in r.stderr
