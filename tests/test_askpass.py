# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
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
    assert answered(rt, parent) == [("d", "u", "p:"), ("d", "other", "q:")]
    cleanup(rt, lambda pid, start: True)
    assert list(rt.glob("askpass-*.json"))
    cleanup(rt, lambda pid, start: False)
    assert not list(rt.glob("askpass-*.json"))
