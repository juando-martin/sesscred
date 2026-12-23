# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Bash completion: installer, completers and argcomplete integration."""

import argparse
import os
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import linux_keyctl as K
import pytest

from sesscred import completion
from sesscred.cache import make_entry
from sesscred.cache.keyring import KeyringCache
from sesscred.completion import (
    alias_script,
    completion_dir,
    domain_completer,
    install,
    name_completer,
    registration,
    user_completer,
)

SESSCRED = str(Path(sys.executable).parent / "sesscred")


@pytest.fixture
def home(tmp_path):
    return {"HOME": str(tmp_path / "home")}


def test_directory_follows_bash_completion(home):
    base = Path(home["HOME"]) / ".local/share/bash-completion/completions"
    assert completion_dir(home) == base
    assert completion_dir(home | {"XDG_DATA_HOME": "/d"}) == Path(
        "/d/bash-completion/completions"
    )
    assert completion_dir(
        home | {"XDG_DATA_HOME": "/d", "BASH_COMPLETION_USER_DIR": "/u"}
    ) == Path("/u/completions")


def test_alias_script():
    text = alias_script("sg")
    assert "_sg_sesscred_complete()" in text
    assert "${COMP_LINE#sg}" in text and "${#prefix} - 2))" in text
    assert "_python_argcomplete sesscred" in text
    assert "_my_get_sesscred_complete()" in alias_script("my-get")
    for bad in ("", "sesscred", "a b", "x;rm", "9x"):
        with pytest.raises(ValueError):
            alias_script(bad)


def test_install_update_and_dry_run(home):
    lines = []
    out = lines.append
    directory = completion_dir(home)
    assert install(aliases=["sg"], dry_run=True, environ=home, out=out) == 0
    assert "sesscred: would install" in "\n".join(lines)
    assert not directory.exists()
    lines.clear()
    install(aliases=["sg"], environ=home, out=out)
    assert "sg: installed" in "\n".join(lines)
    assert (directory / "sesscred").read_text() == registration()
    assert (directory / "sg").read_text() == alias_script("sg")
    lines.clear()
    install(aliases=["sg"], environ=home, out=out)
    assert "\n".join(lines).count(": unchanged") == 2
    (directory / "sesscred").write_text("# old\n")
    lines.clear()
    install(environ=home, out=out)
    assert "sesscred: updated" in "\n".join(lines)
    with pytest.raises(ValueError):
        install(aliases=["bad name"], environ=home, out=out)


@pytest.fixture
def cache_name(write_config, monkeypatch):
    name = "comp-" + uuid.uuid4().hex[:8]
    cfg = write_config(
        f'[session]\nname = "{name}"\n'
        '[[credential]]\ndomain = "myhost[sudo]"\nuser = "alice"\n'
        '[[credential]]\ndomain = "*.example.com"\n'
    )
    monkeypatch.setenv("SESSCRED_CONFIG", str(cfg))
    cache = KeyringCache(name)
    cache.put(make_entry("nas.home", "admin", "pw", "prompt"))
    cache.put(make_entry("nas.home", "backup", "pw", "prompt"))
    yield name
    K.invalidate(cache._keyring(create=False))


def test_completers(cache_name, monkeypatch):
    def no_passwords(self, serial):
        raise AssertionError("completion must not read passwords")

    monkeypatch.setattr(KeyringCache, "_read", no_passwords)
    args = argparse.Namespace()
    assert domain_completer("", args) == ["myhost[sudo]", "nas.home"]
    assert domain_completer("n", args) == ["nas.home"]
    args.domain = "nas.home"
    assert user_completer("", args) == ["admin", "backup"]
    args.domain = "myhost[sudo]"
    assert user_completer("", args) == ["alice"]
    assert cache_name in name_completer("comp-", argparse.Namespace())
    # Commands acting on cached entries complete only those.
    for command in ("forget", "list", "save"):
        args = argparse.Namespace(command=command)
        assert domain_completer("", args) == ["nas.home"]
        args.domain = "myhost[sudo]"
        assert user_completer("", args) == []
    args = argparse.Namespace(command="get")
    assert domain_completer("", args) == ["myhost[sudo]", "nas.home"]


def test_completers_are_quiet_on_errors(write_config, monkeypatch, capsys):
    bad = write_config("[defaults]\nconfirm = 1\n", "bad.toml")
    monkeypatch.setenv("SESSCRED_CONFIG", str(bad))
    assert domain_completer("", argparse.Namespace()) == []
    assert user_completer("", argparse.Namespace(domain="x")) == []
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""


def test_completion_never_opens_stores_or_dialogs(cache_name, monkeypatch):
    def forbidden(*a, **k):
        raise AssertionError("no stores or dialogs during completion")

    monkeypatch.setattr("sesscred.prompt.select", forbidden)
    monkeypatch.setattr("sesscred.engine.Engine.get", forbidden)
    monkeypatch.setattr(
        "sesscred.stores.keepassxc.KeePassXCStore.find", forbidden
    )
    assert domain_completer("", argparse.Namespace())


def argcomplete(line, env):
    """Ask the installed command for completions, as Bash would."""
    env = dict(
        env,
        COMP_LINE=line,
        COMP_POINT=str(len(line)),
        _ARGCOMPLETE="1",
        _ARGCOMPLETE_IFS="\n",
    )
    # argcomplete writes its answer to file descriptor 8.
    r = subprocess.run(
        ["/bin/sh", "-c", '"$0" 8>&1 9>/dev/null', SESSCRED],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        stdin=subprocess.DEVNULL,
    )
    return [item.rstrip(" ") for item in r.stdout.split("\n")]


@pytest.mark.skipif(not os.path.exists(SESSCRED), reason="not installed")
def test_argcomplete_end_to_end(cache_name):
    env = dict(os.environ)
    assert "completion" in argcomplete("sesscred ", env)
    assert argcomplete("sesscred get nas.home ", env) == ["admin", "backup"]
    assert argcomplete("sesscred forget n", env) == ["nas.home"]
    assert "--no-input" in argcomplete("sesscred get --", env)


def test_command_writes_files_without_config(tmp_path, monkeypatch):
    from sesscred import cli, hardening
    from sesscred.cli import main

    # main() in-process must not harden pytest itself (umask, signal
    # handlers, PR_SET_DUMPABLE) nor take over the "sesscred" logger.
    monkeypatch.setattr(hardening, "harden", lambda: None)
    monkeypatch.setattr(cli, "setup_logging", lambda verbose: None)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.delenv("BASH_COMPLETION_USER_DIR", raising=False)
    monkeypatch.setattr(
        "sesscred.config.load",
        lambda *a: (_ for _ in ()).throw(AssertionError("no config")),
    )
    assert main(["completion", "install", "--alias", "sg"]) == 0
    directory = tmp_path / ".local/share/bash-completion/completions"
    assert (directory / "sg").is_file()
    assert main(["completion", "install", "--alias", "a b"]) == 2


@pytest.mark.skipif(not shutil.which("bash"), reason="bash is missing")
def test_alias_script_completes_the_expansion_in_bash(home):
    install(aliases=["sg"], environ=home, out=lambda line: None)
    directory = completion_dir(home)
    script = (
        '_python_argcomplete() { echo "$COMP_LINE|$COMP_POINT|$1"; }\n'
        'source "$1/sg" 2>/dev/null\n'
        '_python_argcomplete() { echo "$COMP_LINE|$COMP_POINT|$1"; }\n'
        "shopt -s expand_aliases\n"
        "alias sg='sesscred get'\n"
        "COMP_LINE='sg nas'; COMP_POINT=6\n"
        "_sg_sesscred_complete\n"
    )
    r = subprocess.run(
        ["bash", "-c", script, "bash", str(directory)],
        capture_output=True,
        text=True,
        timeout=10,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
    )
    assert r.stdout.strip() == "sesscred get nas|16|sesscred"


def test_completion_module_has_no_side_effects_on_import():
    import importlib

    importlib.reload(completion)


def test_brackets_are_plain_unless_a_file_matches(tmp_path, monkeypatch):
    from sesscred.completion import bracket_is_literal, finder

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("_ARGCOMPLETE_SHELL", "bash")
    names = ["myhost[sudo]", "/home/alice/.ssh/id[ssh]", "a b", "x*[y]"]
    quote = finder().quote_completions
    assert bracket_is_literal("myhost[sudo]")
    assert quote(names, "", None) == [
        "myhost[sudo]", "/home/alice/.ssh/id[ssh]", "a\\ b", "x\\*[y]",
    ]  # fmt: skip
    (tmp_path / "myhosts").touch()  # matches the pattern myhost[sudo]
    assert not bracket_is_literal("myhost[sudo]")
    assert quote(names[:1], "", None) == ["myhost\\[sudo\\] "]
    # Inside quotes nothing is escaped anyway.
    assert quote(names[:1], "'", None) == ["myhost[sudo]"]


def test_requester_show_completes_domains_and_users():
    from sesscred.cli import build_parser

    def sub(parser, name):
        (action,) = [
            a
            for a in parser._actions
            if isinstance(a, argparse._SubParsersAction)
        ]
        return action.choices[name]

    show = sub(sub(build_parser(), "requester"), "show")
    found = {a.dest: getattr(a, "completer", None) for a in show._actions}
    assert found["domain"].__name__ == "domain_completer"
    assert found["user"].__name__ == "user_completer"


def test_an_alias_file_of_yours_is_not_replaced(home):
    directory = completion_dir(home)
    directory.mkdir(parents=True)
    mine = directory / "git"
    for text in ("# My own.\ncomplete -W 'a b' git\n", "", "\n\xff\n"):
        mine.write_bytes(text.encode("latin-1"))
        for dry_run in (True, False):
            with pytest.raises(ValueError, match="not a file sesscred"):
                install(aliases=["sg", "git"], dry_run=dry_run, environ=home,
                        out=lambda line: None)  # fmt: skip
        assert mine.read_bytes() == text.encode("latin-1")
    assert os.listdir(directory) == ["git"]  # nothing written
    # One of sesscred's, older, is updated.
    mine.write_text(alias_script("git") + "# older\n")
    install(aliases=["git"], environ=home, out=lambda line: None)
    assert mine.read_text() == alias_script("git")
