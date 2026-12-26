# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
import io
import sys

import pytest

from fakeproc import add
from sesscred import askpass
from sesscred.askpass import (
    Kind,
    answered,
    classify,
    cleanup,
    is_sudo_password,
    remember,
)
from sesscred.process import read_process
from sesscred.runtime import runtime_dir


@pytest.fixture
def me(monkeypatch):
    monkeypatch.setattr(askpass, "login_name", lambda: "me")
    monkeypatch.setattr(askpass, "short_hostname", lambda: "box")


def proc(tmp_path, argv, exe=None, comm=None):
    add(tmp_path, 50, 1, argv, exe=exe, comm=comm)
    return read_process(50, proc=str(tmp_path))


@pytest.mark.parametrize(
    "prompt,expected",
    [
        ("alice@nas's password: ", Kind("password", "nas[ssh]", "alice")),
        ("(alice@10.0.0.1) Password: ",
         Kind("password", "10.0.0.1[ssh]", "alice")),
        ("Enter passphrase for key '/home/me/.ssh/id_ed25519': ",
         Kind("password", "/home/me/.ssh/id_ed25519[ssh]", "me")),
        ("Enter passphrase for /home/me/.ssh/id_rsa: ",
         Kind("password", "/home/me/.ssh/id_rsa[ssh]", "me")),
        ("Enter passphrase for /k (will confirm each use): ",
         Kind("password", "/k[ssh]", "me")),
        ("Are you sure you want to continue connecting "
         "(yes/no/[fingerprint])? ", Kind("confirm")),
        ("Enter PIN for authenticator: ", Kind("text")),
        # Logins may contain "@": ssh splits at the last one.
        ("alice@corp.example.com@server's password: ",
         Kind("password", "server[ssh]", "alice@corp.example.com")),
        ("(alice@corp.example.com@server) Password: ",
         Kind("password", "server[ssh]", "alice@corp.example.com")),
        # ssh-add: a wrong passphrase, relative key paths.
        ("Bad passphrase, try again for /home/me/.ssh/id_ed25519: ",
         Kind("password", "/home/me/.ssh/id_ed25519[ssh]", "me", retry=True)),
        ("Enter passphrase for id_ed25519: ",
         Kind("password", "/home/u/id_ed25519[ssh]", "me")),
        ("Enter passphrase for the vault: ", Kind("text")),
    ],
)  # fmt: skip
def test_ssh_prompts(me, tmp_path, prompt, expected):
    parent = proc(tmp_path, ["ssh", "nas"], exe="/usr/bin/ssh")
    assert classify(prompt, parent, {}) == expected


def test_ssh_askpass_prompt_variable(me):
    assert classify("x", None, {"SSH_ASKPASS_PROMPT": "confirm"}).action == (
        "confirm"
    )
    assert classify("x", None, {"SSH_ASKPASS_PROMPT": "none"}).action == (
        "notify"
    )


def test_sudo_any_language(me, tmp_path, monkeypatch):
    import pwd

    real = pwd.getpwnam

    def getpwnam(name):
        if name in ("root", "bob"):
            return real("root")
        raise KeyError(name)

    monkeypatch.setattr(askpass.pwd, "getpwnam", getpwnam)
    sudo = proc(tmp_path, ["sudo", "-A", "ls"], comm="sudo")
    assert classify("[sudo] password for bob: ", sudo, {}) == Kind(
        "password", "box[sudo]", "bob"
    )
    assert classify("[sudo] contraseña para root: ", sudo, {}).user == "root"
    assert classify("Password: ", sudo, {}).user == "me"
    # /proc hidden (hidepid): the parent cannot be read.
    assert classify("[sudo] password for bob: ", None, {}) == Kind(
        "password", "box[sudo]", "bob"
    )
    assert classify("Password: ", None, {}).action == "text"


def test_sudo_further_pam_questions():
    first = "[sudo] password for me:"
    assert is_sudo_password(first, [])
    assert is_sudo_password("Password:", [])  # custom passprompt
    done = [("box[sudo]", "me", first)]
    assert is_sudo_password(first, done)  # a retry
    assert not is_sudo_password("Verification code:", done)
    custom = [("box[sudo]", "me", "Password:")]
    assert is_sudo_password("Password:", custom)
    assert not is_sudo_password("Verification code:", custom)


def test_retry_state(tmp_path):
    rt = runtime_dir()
    parent = proc(tmp_path, ["sudo"], comm="sudo")
    assert answered(rt, parent) == []
    remember(rt, parent, "d", "u", "p:")
    remember(rt, parent, "d", "u", "p:")
    remember(rt, parent, "d", "other", "q:")
    # Every answer counts, also to the same prompt: it is the attempt.
    assert answered(rt, parent) == [
        ("d", "u", "p:"), ("d", "u", "p:"), ("d", "other", "q:")
    ]  # fmt: skip
    cleanup(rt, lambda pid, start: True)
    assert list(rt.glob("askpass-*.json"))
    cleanup(rt, lambda pid, start: False)
    assert not list(rt.glob("askpass-*.json"))


def test_the_helper_counts_sudos_attempts(tmp_path, monkeypatch, write_config):
    """A third wrong password is the third attempt: sudo ending after it
    gave up, so a pending save must not be written (DESIGN §7a.3)."""
    from sesscred import engine, process

    parent = proc(tmp_path, ["sudo", "-A", "ls"], comm="sudo")
    monkeypatch.setattr(process, "process_chain", lambda pid: [parent])
    monkeypatch.setattr(process, "is_alive", lambda pid, start: True)
    seen = []

    def get(self, domain, user, retry=False):
        seen.append((self.asker.attempt, retry))
        return engine.Result(
            engine.Status.OK, engine.Credential(user, "wrong")
        )

    monkeypatch.setattr(engine.Engine, "get", get)
    config = write_config("")
    for _ in range(3):
        monkeypatch.setattr(sys, "stdout", io.StringIO())
        assert askpass.run("[sudo] password for root: ", config=config) == 0
    assert seen == [(1, False), (2, True), (3, True)]


def test_two_sudos_with_the_same_wrong_password(
    tmp_path, monkeypatch, write_config
):
    """The second to ask again gets the password typed for the first."""
    from sesscred import engine, process
    from sesscred.cache import make_entry
    from sesscred.cache.memory import MemoryCache

    parents = {}
    for pid in (60, 61):
        add(tmp_path, pid, 1, ["sudo", "-A", "ls"], comm="sudo")
        parents[pid] = read_process(pid, proc=str(tmp_path))
    monkeypatch.setattr(process, "is_alive", lambda pid, start: True)
    monkeypatch.setattr(engine, "is_alive", lambda pid, start: True)
    cache = MemoryCache()
    monkeypatch.setattr(engine, "open_cache", lambda backend, name: cache)
    typed = []

    def ask_user(self, res, user, interactive, previous=None, **kw):
        typed.append(previous.password)
        cache.put(make_entry(res.domain, user, "new", "prompt"))
        self._handout_entry = cache.get(res.domain, user)
        return engine.Result(engine.Status.OK, engine.Credential(user, "new"))

    monkeypatch.setattr(engine.Engine, "_ask_user", ask_user)
    prompt = "[sudo] password for root: "
    cache.put(make_entry(f"{askpass.short_hostname()}[sudo]", "root", "old",
                         "prompt"))  # fmt: skip
    config = write_config("")

    def ask(pid):
        monkeypatch.setattr(process, "process_chain", lambda _: [parents[pid]])
        out = io.StringIO()
        monkeypatch.setattr(sys, "stdout", out)
        assert askpass.run(prompt, config=config) == 0
        return out.getvalue()

    assert [ask(60), ask(61)] == ["old\n", "old\n"]
    assert [ask(60), ask(61)] == ["new\n", "new\n"]
    assert typed == ["old"]
    assert ask(61) == "new\n" and typed == ["old", "new"]  # that is wrong too


def test_sudoedit_asks_for_sudos_password(me, tmp_path):
    parent = proc(tmp_path, ["sudoedit", "/etc/fstab"], comm="sudoedit")
    assert classify("[sudo] password for me: ", parent, {}) == Kind(
        "password", "box[sudo]", "me"
    )


@pytest.mark.parametrize("password", ["one\ntwo", "pw\n", "pw\r", "a\0b"])
def test_a_password_with_a_line_break_is_not_given(
    tmp_path, monkeypatch, write_config, password, caplog
):
    """sudo and ssh would take its first line for the password."""
    from sesscred import engine, process

    parent = proc(tmp_path, ["sudo", "-A", "ls"], comm="sudo")
    monkeypatch.setattr(process, "process_chain", lambda pid: [parent])
    monkeypatch.setattr(
        engine.Engine, "get",
        lambda self, domain, user, retry=False: engine.Result(
            engine.Status.OK, engine.Credential(user, password)
        ),
    )  # fmt: skip
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    assert askpass.run("[sudo] password: ", config=write_config("")) == 1
    assert out.getvalue() == "" and "line break" in caplog.text
    assert "one" not in caplog.text
    assert not list(runtime_dir().glob("askpass-*.json"))  # no attempt
