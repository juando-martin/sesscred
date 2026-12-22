# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Front ends for other programs: the python-keyring backend and the git
credential helper (DESIGN §12.11, §13a)."""

import io
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from sesscred import gitcred
from test_secretservice import keyring, private_bus  # noqa: F401 fixtures
from sesscred.cache import make_entry
from sesscred.config import load

BIN = Path(sys.executable).parent
HELPER = BIN / "git-credential-sesscred"


@pytest.fixture
def config(write_config, isolated_env, monkeypatch):
    """A configuration with no dialogs and a cache of this test's own."""
    name = "t" + isolated_env.name[-40:].replace("_", "-")
    path = write_config(
        "[defaults]\nconfirm = false\n[prompt]\nui = []\n"
        f'[session]\nname = "{name}"\n'
    )
    monkeypatch.setenv("SESSCRED_CONFIG", str(path))
    return path


def cache():
    from sesscred.engine import Engine

    return Engine(load()).cache


def seed(domain, user, password):
    cache().put(make_entry(domain, user, password, "prompt"))


# python-keyring backend ------------------------------------------------------


@pytest.fixture
def backend(config):
    pytest.importorskip("keyring")
    from sesscred.pykeyring import SesscredKeyring

    return SesscredKeyring()


def test_backend_is_never_chosen_on_its_own():
    keyring = pytest.importorskip("keyring")
    from keyring.backend import get_all_keyring
    from keyring.backends.chainer import ChainerBackend

    from sesscred.pykeyring import SesscredKeyring

    assert SesscredKeyring.priority < 0
    assert any(isinstance(k, SesscredKeyring) for k in get_all_keyring())
    assert not isinstance(keyring.get_keyring(), SesscredKeyring)
    assert not any(
        isinstance(k, SesscredKeyring) for k in ChainerBackend.backends
    )


def test_backend_get_set_delete(backend, monkeypatch):
    from keyring.errors import PasswordDeleteError

    assert backend.get_password("pypi.example.com", "alice") is None
    backend.set_password("pypi.example.com", "alice", "s3cret")
    assert backend.get_password("pypi.example.com", "alice") == "s3cret"
    cred = backend.get_credential("pypi.example.com", None)
    assert (cred.username, cred.password) == ("alice", "s3cret")
    hit = cache().get("pypi.example.com", "alice")
    assert hit.password == "s3cret"
    backend.delete_password("pypi.example.com", "alice")
    assert cache().get("pypi.example.com", "alice") is None
    from sesscred.refusals import contains, digest, take_retry

    assert contains("pypi.example.com", "alice", digest(cache(), "s3cret"))
    from sesscred.engine import Engine

    original_get = Engine.get
    retries = []

    def get(engine, domain, user=None, *, retry=False, **kw):
        retries.append((retry, kw["refused_from"]))
        return original_get(engine, domain, user, retry=retry, **kw)

    monkeypatch.setattr(Engine, "get", get)
    assert backend.get_password("pypi.example.com", "alice") is None
    # Where it came from goes with the retry, to offer the update (F3).
    assert retries == [(True, ("prompt", None, None))]
    assert not take_retry("keyring", "pypi.example.com", "alice")
    with pytest.raises(PasswordDeleteError):
        backend.delete_password("pypi.example.com", "alice")


def test_git_and_keyring_signals_are_apart(isolated_env):
    from sesscred.refusals import mark_retry, origin, take_retry

    mark_retry("git", "d", "u", now=1000)
    mark_retry("keyring", "d", "u", now=1000, origin=("vault", "NAS", "r"))
    signal = take_retry("git", "d", "u", now=1001)
    assert signal is not None and origin(signal) is None
    assert take_retry("git", "d", "u", now=1001) is None
    signal = take_retry("keyring", "d", "u", now=1001)
    assert origin(signal) == ("vault", "NAS", "r")


def test_backend_errors_are_keyring_errors(backend):
    from keyring.errors import KeyringError, PasswordSetError

    with pytest.raises(KeyringError):
        backend.get_password("", "alice")
    with pytest.raises(PasswordSetError):
        backend.set_password("bad\x1bdomain", "alice", "pw")


def test_backend_through_the_keyring_api(config, monkeypatch):
    keyring = pytest.importorskip("keyring")
    from sesscred.pykeyring import SesscredKeyring

    seed("index.example.com", "bob", "token")
    previous = keyring.get_keyring()
    keyring.set_keyring(SesscredKeyring())
    try:
        assert keyring.get_password("index.example.com", "bob") == "token"
    finally:
        keyring.set_keyring(previous)


# git credential helper -------------------------------------------------------


def test_parse():
    text = (
        "protocol=https\nhost=git.example.com:8443\nusername=al=ice\n"
        "capability[]=authtype\n\nhost=ignored\n"
    )
    request = gitcred.parse(text)
    assert request == {"protocol": "https", "host": "git.example.com:8443",
                       "username": "al=ice"}  # fmt: skip
    assert gitcred.domain_of(request) == "git.example.com:8443"
    assert gitcred.domain_of({"protocol": "cert", "path": "/x"}) is None


class FakeEngine:
    calls = []
    credential = ("alice", "pw")

    cached = None  # what refuse() finds: an Entry, or None

    def get(self, domain, user, retry=False, refused_from=None):
        FakeEngine.calls.append(("get", domain, user, retry))
        FakeEngine.refused_from = refused_from
        from sesscred.engine import Credential, Result, Status

        if FakeEngine.credential is None:
            return Result(Status.NOT_FOUND, message="not found")
        return Result(Status.OK, Credential(*FakeEngine.credential))

    def put(self, domain, user, password, works=False, known=False):
        FakeEngine.calls.append(("put", domain, user, password, works, known))

    def remember_given(self):
        pass

    def refuse_given(self, domain, user, password):
        FakeEngine.calls.append(("refuse", domain, user, password))
        hit = FakeEngine.cached
        if hit is None:
            return None, False
        if hit.password != password:
            return None, True
        return hit, False


@pytest.fixture
def fake_engine(isolated_env, monkeypatch):
    FakeEngine.calls = []
    FakeEngine.credential = ("alice", "pw")
    FakeEngine.cached = None
    monkeypatch.setattr(gitcred, "_engine", FakeEngine)
    return FakeEngine


def answer(action, text):
    out = io.StringIO()
    assert gitcred.run(action, text, out) == 0
    return out.getvalue()


def test_get_store_erase(fake_engine):
    request = "protocol=https\nhost=git.example.com\nusername=alice\n\n"
    assert answer("get", request) == "username=alice\npassword=pw\n"
    answer("store", request + "password=pw\n")  # git adds the password
    answer("store", "protocol=https\nhost=git.example.com\nusername=alice\n"
           "password=pw\n\n")  # fmt: skip
    answer("erase", request)
    answer("get", request)
    answer("get", request)
    assert fake_engine.calls == [
        ("get", "git.example.com", "alice", False),
        ("put", "git.example.com", "alice", "pw", True, True),
        ("get", "git.example.com", "alice", True),  # after the erase
        ("get", "git.example.com", "alice", False),  # only once
    ]


def test_erase_without_user_marks_any_user(fake_engine):
    answer("erase", "host=git.example.com\n\n")
    answer("get", "host=git.example.com\n\n")
    assert fake_engine.calls[-1] == ("get", "git.example.com", None, True)


def test_get_without_user_after_erase_of_a_user(fake_engine):
    # git may send erase with the user, then get with only the host.
    answer("erase", "host=git.example.com\nusername=alice\n\n")
    answer("get", "host=git.example.com\n\n")
    # The retry is alice's, not whoever's password was cached last.
    assert fake_engine.calls[-1] == ("get", "git.example.com", "alice", True)


def test_a_retry_without_user_takes_one_users_signal(isolated_env):
    from sesscred.refusals import mark_retry, signal_user, take_retry

    mark_retry("keyring", "d", "alice", now=1000)
    mark_retry("keyring", "d", "bob", now=1001)
    signal = take_retry("keyring", "d", None, now=1002)
    assert signal_user(signal, None) == "bob"
    assert signal_user(take_retry("keyring", "d", "", now=1002), "") == "alice"
    assert take_retry("keyring", "d", None, now=1002) is None
    mark_retry("keyring", "d", "", now=1000)
    assert (
        signal_user(take_retry("keyring", "d", None, now=1002), None) is None
    )
    # One without a user goes with the user's taken after it.
    mark_retry("keyring", "d", "", now=1000)
    mark_retry("keyring", "d", "alice", now=1001)
    signal = take_retry("keyring", "d", None, now=1002)
    assert signal_user(signal, None) == "alice"
    assert take_retry("keyring", "d", "bob", now=1002) is None


def test_erase_of_the_cached_password_forgets_it_then(fake_engine):
    from sesscred.cache import make_entry

    FakeEngine.cached = make_entry("git.example.com", "alice", "pw",
                                   "vault", "Git", ref="r")  # fmt: skip
    answer("erase", "host=git.example.com\npassword=pw\n\n")
    assert ("refuse", "git.example.com", None, "pw") in fake_engine.calls
    answer("get", "host=git.example.com\n\n")
    assert fake_engine.calls[-1] == ("get", "git.example.com", "alice", True)
    assert FakeEngine.refused_from == ("vault", "Git", "r")
    # Another password is cached since: the next get is no retry.
    FakeEngine.cached = make_entry("git.example.com", "alice", "new", "git")
    answer("erase", "host=git.example.com\nusername=alice\npassword=pw\n\n")
    answer("get", "host=git.example.com\nusername=alice\n\n")
    assert fake_engine.calls[-1] == ("get", "git.example.com", "alice", False)


@pytest.fixture
def git_engine(config, monkeypatch):
    """The real engine of the helper, without dialogs."""
    from sesscred.engine import Engine

    monkeypatch.setattr(Engine, "ui", None)
    return gitcred._engine()


ALICE = "protocol=https\nhost=git.example.com\nusername=alice\n"


def test_erase_of_another_helpers_password_is_ignored(git_engine):
    # git tells every helper, also those that did not give it.
    answer("erase", ALICE + "password=theirs\n\n")
    assert gitcred.take_erased("git.example.com", "alice") is None


def test_a_password_cached_after_the_erase_is_kept(git_engine):
    from sesscred.cache import make_entry

    cache = git_engine.cache
    cache.put(make_entry("git.example.com", "alice", "old", "vault", "Git",
                         ref="r"))  # fmt: skip
    assert "password=old" in answer("get", ALICE + "\n")
    cache.remove("git.example.com")  # expired, say, before the erase
    answer("erase", ALICE + "password=old\n\n")
    cache.put(make_entry("git.example.com", "alice", "good", "prompt"))
    assert "password=good" in answer("get", ALICE + "\n")
    assert cache.get("git.example.com", "alice").password == "good"


def test_erase_of_a_password_given_but_not_cached_is_a_retry(git_engine):
    from sesscred.cache import make_entry
    from sesscred.refusals import origin

    cache = git_engine.cache
    cache.put(make_entry("git.example.com", "alice", "old", "vault", "Git",
                         ref="r"))  # fmt: skip
    answer("get", ALICE + "\n")
    cache.remove("git.example.com")
    answer("erase", ALICE + "password=old\n\n")
    signal = gitcred.take_erased("git.example.com", "alice")
    assert origin(signal) == ("vault", "Git", "r")
    assert git_engine._was_refused("git.example.com", "alice", "old")


def test_what_was_given_to_git_expires(isolated_env):
    from sesscred.refusals import any_given, given, remember_given

    where = ("vault", None, None)
    remember_given("d", "u", "0" * 64, where, now=1000)
    assert given("d", None, "0" * 64, now=1001) == ("u", where)
    assert given("d", "other", "0" * 64, now=1001) is None
    assert given("d", "u", "1" * 64, now=1001) is None
    assert any_given("d", now=1001) and not any_given("x", now=1001)
    assert not any_given("d", now=1000 + gitcred.ERASED_FOR)


def test_erase_is_signalled_even_if_the_cache_fails(fake_engine):
    def broken(self, domain, user, password):
        raise OSError("no keyring")

    FakeEngine.refuse_given = broken
    try:
        answer("erase", "host=git.example.com\nusername=a\npassword=p\n\n")
    finally:
        del FakeEngine.refuse_given
    answer("get", "host=git.example.com\nusername=a\n\n")
    assert fake_engine.calls[-1] == ("get", "git.example.com", "a", True)


def test_erase_expires(fake_engine):
    gitcred.mark_erased("d", "u", now=1000)
    assert not gitcred.take_erased("d", "u", now=1000 + gitcred.ERASED_FOR)
    gitcred.mark_erased("d", "u", now=1000)
    assert gitcred.take_erased("d", "u", now=1001)
    assert not gitcred.take_erased("d", "u", now=1002)


def test_nothing_without_host_or_credential(fake_engine):
    assert answer("get", "protocol=cert\npath=/x\n\n") == ""
    FakeEngine.credential = None
    assert answer("get", "host=git.example.com\n\n") == ""
    FakeEngine.credential = ("alice", "pw\nprotocol=evil")
    assert answer("get", "host=git.example.com\n\n") == ""


@pytest.mark.parametrize(
    "request_, domain",
    [
        ("protocol=https\nhost=git.example.com", "git.example.com"),
        ("protocol=http\nhost=git.example.com", "git.example.com[http]"),
        ("protocol=HTTP\nhost=nas:8080", "nas:8080[http]"),
        ("host=git.example.com", "git.example.com"),
        ("protocol=http\nhost=", None),
    ],
)
def test_http_has_a_domain_of_its_own(request_, domain):
    """Sent unencrypted: never the https password, nor its rules."""
    from sesscred.values import Pattern

    assert gitcred.domain_of(gitcred.parse(request_ + "\n\n")) == domain
    if domain and domain.endswith("[http]"):
        assert not Pattern("*.example.com").match(domain)


def test_main_ignores_unknown_actions(monkeypatch):
    monkeypatch.setattr(gitcred.sys, "stdin", io.StringIO(""))
    assert gitcred.main(["frobnicate"]) == 0
    assert gitcred.main([]) == 2


# With a real git ----------------------------------------------------------


def git_env(tmp_path):
    """git's environment: no user or system configuration, no prompts;
    the rest (SESSCRED_CONFIG, the D-Bus address) as the test set it."""
    return dict(os.environ, HOME=str(tmp_path), GIT_CONFIG_NOSYSTEM="1",
                GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0",
                GIT_ASKPASS="", SSH_ASKPASS="")  # fmt: skip


@pytest.fixture
def git(config, tmp_path):
    if shutil.which("git") is None or not HELPER.exists():
        pytest.skip("git or the installed helper is missing")

    def run(*args, input):
        return subprocess.run(
            ["git", "-c", f"credential.helper={HELPER}", "credential", *args],
            input=input, env=git_env(tmp_path), capture_output=True,
            text=True, timeout=60,
        )  # fmt: skip

    return run


def test_real_git_fill_approve_reject(git):
    seed("git.example.com", "alice", "from-sesscred")
    request = "protocol=https\nhost=git.example.com\nusername=alice\n\n"
    r = git("fill", input=request)
    assert r.returncode == 0, r.stderr
    assert "password=from-sesscred" in r.stdout.splitlines()
    # git approve: the credential worked (sesscred already has it).
    r = git("approve", input=request + "password=from-sesscred\n")
    assert r.returncode == 0
    # git reject: refused; the next fill is a retry, which forgets the
    # cached entry and, with no dialog here, has nothing to answer.
    r = git("reject", input=request + "password=from-sesscred\n")
    assert r.returncode == 0
    assert gitcred._read_erased(time.time())
    r = git("fill", input=request)
    assert r.returncode != 0  # no helper answer and no terminal prompt
    assert cache().get("git.example.com", "alice") is None


def test_real_git_store_ignores_other_helpers_credentials(git):
    request = "protocol=https\nhost=new.example.com\nusername=bob\n"
    r = git("approve", input=request + "password=from-another-helper\n\n")
    assert r.returncode == 0, r.stderr
    assert cache().get("new.example.com", "bob") is None


# Cloning from a real HTTP server ------------------------------------------


@pytest.fixture
def server(config, tmp_path):
    if shutil.which("git") is None or not HELPER.exists():
        pytest.skip("git or the installed helper is missing")
    from githttp import GitServer

    root = tmp_path / "server"
    root.mkdir()
    srv = GitServer(root, "alice", "right-pw").start()
    yield srv
    srv.close()


def clone(server, tmp_path, name):
    url = server.url.replace("http://", "http://alice@")
    return subprocess.run(
        ["git", "-c", f"credential.helper={HELPER}", "clone", "-q", url,
         str(tmp_path / name)],
        env=git_env(tmp_path), capture_output=True, text=True, timeout=120,
    )  # fmt: skip


def test_clone_with_the_cached_password(server, tmp_path):
    seed(server.domain, "alice", "right-pw")
    r = clone(server, tmp_path, "one")
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "one" / "README").exists()
    assert (200, "GET", "/test.git/info/refs?service=git-upload-pack") in (
        server.log
    )
    assert cache().get(server.domain, "alice").password == "right-pw"


def test_clone_with_a_wrong_password_then_retry(server, tmp_path):
    seed(server.domain, "alice", "wrong-pw")
    r = clone(server, tmp_path, "one")
    assert r.returncode != 0 and not (tmp_path / "one" / "README").exists()
    assert server.log[-1][0] == 401
    assert gitcred._read_erased(time.time())  # git's erase was recorded
    # The next attempt is a retry: the wrong entry is forgotten; with no
    # dialog here, nothing is answered and git gives up.
    r = clone(server, tmp_path, "two")
    assert r.returncode != 0
    assert cache().get(server.domain, "alice") is None
    assert not gitcred._read_erased(time.time())


def test_clone_success_writes_the_pending_save(
    server, tmp_path, keyring, write_config, monkeypatch
):
    import dataclasses

    from sesscred.engine import Engine
    from sesscred.process import read_process

    name = load().name
    text = ('[defaults]\nconfirm = false\nsave = ["secretservice"]\n'
            f'[prompt]\nui = []\n[session]\nname = "{name}"\n')  # fmt: skip
    monkeypatch.setenv("SESSCRED_CONFIG", str(write_config(text, "s.toml")))
    me = read_process(os.getpid())
    entry = dataclasses.replace(
        make_entry(server.domain, "alice", "right-pw", "prompt"),
        pending={"to": "secretservice", "kind": "exit", "pid": me.pid,
                 "start": me.start, "attempt": 1, "at": time.time(),
                 "values": {"label": "sesscred: test", "collection":
                            "default"}},
    )  # fmt: skip
    Engine(load()).cache.put(entry)
    r = clone(server, tmp_path, "one")
    assert r.returncode == 0, r.stderr
    # git's store (the login worked) wrote it, without any dialog.
    (item,) = keyring.get_all_items()
    assert item.get_label() == "sesscred: test"
    assert item.get_secret() == b"right-pw"
    hit = cache().get(server.domain, "alice")
    assert hit.source == "secretservice" and hit.pending is None
