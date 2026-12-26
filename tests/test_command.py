# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The ``command`` store, with small fake password-manager scripts."""

import json
import os
import stat
import sys

import pytest
from helpers import allowing, requester

from sesscred.cache.memory import MemoryCache
from sesscred.config import describe_stores, parse
from sesscred.engine import Asker, Engine
from sesscred.errors import ConfigError, StoreUnavailable
from sesscred.prompt import Answer, Prompter
from sesscred.stores import Conflict, StoreContext, capabilities
from sesscred.stores.command import MAX_OUTPUT, CommandStore, expand

# A fake "pass": entries in STORE (a JSON file), every argv in LOG.
FAKE_PASS = r"""
import json, os, sys
store, log = os.environ["FAKE_STORE"], os.environ["FAKE_LOG"]
with open(log, "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\n")
entries = json.load(open(store)) if os.path.exists(store) else {}
cmd, name = sys.argv[1], sys.argv[-1]
if cmd == "show":
    if name not in entries:
        sys.stderr.write("Error: not in the password store (secret-ish)\n")
        sys.exit(1)
    sys.stdout.write(entries[name])
elif cmd == "insert":
    entries[name] = sys.stdin.read()
    json.dump(entries, open(store, "w"))
elif cmd == "fail":
    sys.exit(2)
elif cmd == "locked":
    sys.stderr.write("Error: the vault is locked\n")
    sys.exit(1)
elif cmd == "slow":
    import time; time.sleep(30)
elif cmd == "json":
    print(json.dumps({"data": {"username": "carol", "password": "j-pw"}}))
"""


@pytest.fixture
def fake_pass(tmp_path, monkeypatch):
    script = tmp_path / "fakepass"
    script.write_text(f"#!{sys.executable}\n{FAKE_PASS}")
    script.chmod(stat.S_IRWXU)
    store, log = tmp_path / "store.json", tmp_path / "argv.log"
    monkeypatch.setenv("FAKE_STORE", str(store))
    monkeypatch.setenv("FAKE_LOG", str(log))

    class Fake:
        path = str(script)

        @staticmethod
        def entries():
            return json.loads(store.read_text()) if store.exists() else {}

        @staticmethod
        def put(name, text):
            data = Fake.entries()
            data[name] = text
            store.write_text(json.dumps(data))

        @staticmethod
        def argvs():
            if not log.exists():
                return []
            return [json.loads(line) for line in log.read_text().splitlines()]

    return Fake


def settings(fake, **extra):
    base = {
        "get": [fake.path, "show", "{lookup}"],
        "save": [fake.path, "insert", "-m", "-f", "{lookup}"],
        "format": "lines",
        "json_password": "password",
        "json_user": "username",
        "save_input": "password",
        "not_found": {"exit": (1,),
                      "message": "not in the password store"},  # fmt: skip
        "timeout": 5,
    }
    base.update(extra)
    return base


def store(fake, **extra):
    ctx = StoreContext(timeout=5, state_dir=None, runtime_dir=None,
                       name="pass")  # fmt: skip
    return CommandStore(settings(fake, **extra), ctx)


# Templates and configuration -----------------------------------------------


def test_expand():
    argv = ["op", "read", "op://Private/{lookup}/password", "{user}",
            "--x={domain}", "{{literal}}"]  # fmt: skip
    assert expand(argv, {"lookup": "NAS", "user": None, "domain": "d"}) == [
        "op", "read", "op://Private/NAS/password", "--x=d", "{literal}",
    ]  # fmt: skip
    with pytest.raises(StoreUnavailable, match="starting with '-'"):
        expand(["pass", "show", "{domain}"], {"domain": "--help"})


CONFIG = '[store.pass]\ntype = "command"\nget = ["pass", "show", "{lookup}"]\n'


@pytest.mark.parametrize(
    "text, fragment",
    [
        ('[store.pass]\ntype = "command"\n', 'missing required key "get"'),
        (CONFIG.replace("{lookup}", "{path}"), 'unknown placeholder "{path}"'),
        (CONFIG.replace("{lookup}", "{lookup"), "unbalanced brace"),
        ('[store.pass]\ntype = "command"\nget = []\n', "expected a command"),
        ('[defaults]\nstores = ["command"]\n', "needs a table"),
        (CONFIG + '[defaults]\nsave = ["pass"]\n', '"pass" cannot save'),
        (CONFIG + "format = 'xml'\n", 'expected one of "lines", "json"'),
        (CONFIG + 'save = ["pass", "insert", "{lookup}"]\n',
         'with "save", not_found needs the message'),
        (CONFIG + "not_found = { exit = [1], text = 'x' }\n",
         'unknown key "text"'),
        (CONFIG + "not_found = { exit = [] , message = 'x' }\n",
         "needs at least one exit code"),
    ],
)  # fmt: skip
def test_configuration_problems(text, fragment):
    with pytest.raises(ConfigError) as e:
        parse(text)
    assert fragment in str(e.value)


def test_not_found_forms():
    cfg = parse(CONFIG + "not_found = [1, 3]\n")
    assert cfg.store_settings("pass")["not_found"] == {
        "exit": (1, 3), "message": None,
    }  # fmt: skip
    cfg = parse(CONFIG + "not_found = { exit = 1, message = 'no entry' }\n")
    assert cfg.store_settings("pass")["not_found"] == {
        "exit": (1,), "message": "no entry",
    }  # fmt: skip
    assert parse(CONFIG).store_settings("pass")["not_found"] == {
        "exit": (1,), "message": None,
    }  # fmt: skip


def test_capabilities_follow_the_save_command():
    bw = ('[store.bw]\ntype = "command"\nget = ["rbw"]\n'
          'save = ["rbw", "add"]\n'
          "not_found = { exit = [1], message = 'no entry' }\n")  # fmt: skip
    cfg = parse(CONFIG + bw)
    lines = describe_stores(cfg)
    assert "  pass: read  (type command)" in lines
    assert "  bw: read, write  (type command)" in lines
    assert not any(line.startswith("  command:") for line in lines)
    assert capabilities(CommandStore) == ("read", "write")
    assert capabilities(CommandStore, {"save": None}) == ("read",)
    cfg = parse(CONFIG + '[[credential]]\ndomain = "d"\npass = "web/d"\n')
    assert cfg.resolve("d").lookups == {"pass": "web/d"}


# Reading ---------------------------------------------------------------------


def test_find_lines_format(fake_pass):
    fake_pass.put("web/nas", "s3cret\nlogin: alice\nurl: x\n")
    found = store(fake_pass).find("nas.example.com", None, "web/nas")
    assert (found.user, found.password, found.ref) == ("alice", "s3cret",
                                                       "web/nas")  # fmt: skip
    assert store(fake_pass).find("x", "alice", "web/nas").password == "s3cret"
    assert store(fake_pass).find("x", "bob", "web/nas") is None
    # Without a lookup, the domain is the entry name.
    fake_pass.put("myhost[sudo]", "sudo-pw\n")
    found = store(fake_pass).find("myhost[sudo]", "root", None)
    assert (found.user, found.password) == ("root", "sudo-pw")


def test_find_json_format(fake_pass):
    src = store(fake_pass, get=[fake_pass.path, "json", "{lookup}"],
                format="json", json_password="data.password",
                json_user="data.username")  # fmt: skip
    found = src.find("d", None, None)
    assert (found.user, found.password) == ("carol", "j-pw")


def test_not_found_failure_and_timeout(fake_pass):
    assert store(fake_pass).find("missing", None, None) is None
    with pytest.raises(StoreUnavailable, match=r"failed \(exit 2\)"):
        store(fake_pass, get=[fake_pass.path, "fail", "x"]).find(
            "d", None, None
        )
    with pytest.raises(StoreUnavailable, match="did not finish in 1s"):
        store(fake_pass, get=[fake_pass.path, "slow", "x"],
              timeout=1).find("d", None, None)  # fmt: skip
    with pytest.raises(StoreUnavailable, match="not found"):
        store(fake_pass, get=["/nonexistent/tool"]).find("d", None, None)


def test_exit_code_alone_is_not_not_found(fake_pass):
    locked = [fake_pass.path, "locked", "{lookup}"]
    with pytest.raises(StoreUnavailable, match=r"failed \(exit 1\)"):
        store(fake_pass, get=locked).find("d", None, None)
    # So a save never overwrites an entry it could not read.
    fake_pass.put("web/nas", "real\n")
    with pytest.raises(StoreUnavailable):
        store(fake_pass, get=locked).save("nas", "a", "new", None,
                                          {"entry": "web/nas"})  # fmt: skip
    assert fake_pass.entries()["web/nas"] == "real\n"
    # The short form trusts the exit code alone (no save then).
    short = store(fake_pass, get=locked, save=None,
                  not_found={"exit": (1,), "message": None})  # fmt: skip
    assert short.find("d", None, None) is None


def test_error_output_is_not_logged(fake_pass, caplog):
    import logging

    caplog.set_level(logging.DEBUG, logger="sesscred")
    store(fake_pass).find("missing", None, None)
    assert "secret-ish" not in caplog.text


# Writing ---------------------------------------------------------------------


def test_save_writes_through_stdin_only(fake_pass):
    src = store(fake_pass, save_input="password-and-login")
    saved = src.save("nas", "alice", "new-pw", None, {"entry": "web/nas"})
    assert saved.ref == "web/nas"
    assert fake_pass.entries()["web/nas"] == "new-pw\nlogin: alice\n"
    assert not any("new-pw" in arg for a in fake_pass.argvs() for arg in a)


def test_save_never_overwrites_another_password(fake_pass):
    fake_pass.put("web/nas", "theirs\n")
    src = store(fake_pass)
    with pytest.raises(Conflict, match="already holds another password"):
        src.save("nas", "alice", "mine", None, {"entry": "web/nas"})
    assert src.save("nas", "a", "theirs", None, {"entry": "web/nas"}).ref
    assert fake_pass.entries()["web/nas"] == "theirs\n"
    with pytest.raises(StoreUnavailable, match="must not start with '-'"):
        src.save("nas", "a", "pw", None, {"entry": "-rf"})
    with pytest.raises(StoreUnavailable, match="no save command"):
        store(fake_pass, save=None).save("nas", "a", "pw", None, {})


def test_update(fake_pass):
    fake_pass.put("web/nas", "old\n")
    src = store(fake_pass)
    src.update("web/nas", "nas", "alice", "fixed", None)
    assert fake_pass.entries()["web/nas"] == "fixed\n"
    with pytest.raises(Conflict, match="no longer exists"):
        src.update("web/gone", "nas", "alice", "x", None)
    fake_pass.put("web/nas", "pw\nlogin: bob\n")
    with pytest.raises(Conflict, match="no longer matches"):
        src.update("web/nas", "nas", "alice", "x", None)


@pytest.mark.parametrize(
    "old, new",
    [
        ("old\nlogin: alice\nurl: https://nas\notpauth://totp/x?secret=A\n",
         "fixed\nlogin: alice\nurl: https://nas\notpauth://totp/x?secret=A\n"),
        ("old\nlogin: alice\n\nno final newline",
         "fixed\nlogin: alice\n\nno final newline"),
        ("old\nurl: https://nas\n", "fixed\nurl: https://nas\n"),
        ("old", "fixed\n"),
    ],
)  # fmt: skip
def test_update_keeps_the_other_lines(fake_pass, old, new):
    fake_pass.put("web/nas", old)
    src = store(fake_pass, save_input="entry")
    src.update("web/nas", "nas", "alice", "fixed", None)
    assert fake_pass.entries()["web/nas"] == new


@pytest.mark.parametrize(
    "save_input, old",
    [
        ("password", "old\nlogin: alice\n"),
        ("password", "old\nurl: https://nas\n"),
        ("password-and-login", "old\nlogin: alice\nurl: https://nas\n"),
        ("password-and-login", "old\nurl: https://nas\n"),
    ],
)
def test_update_with_other_lines_needs_save_input_entry(
    fake_pass, save_input, old
):
    # The command may take all it reads for the password.
    fake_pass.put("web/nas", old)
    src = store(fake_pass, save_input=save_input)
    with pytest.raises(Conflict, match=r'save_input = "entry" in \[store'):
        src.update("web/nas", "nas", "alice", "fixed", None)
    assert fake_pass.entries()["web/nas"] == old
    assert [a[0] for a in fake_pass.argvs()] == ["show"]


def test_update_of_an_entry_as_sesscred_writes_it(fake_pass):
    src = store(fake_pass, save_input="password-and-login")
    src.save("nas", "alice", "old", None, {"entry": "web/nas"})
    src.update("web/nas", "nas", "alice", "fixed", None)
    assert fake_pass.entries()["web/nas"] == "fixed\nlogin: alice\n"
    new = store(fake_pass, save_input="entry")
    new.save("nas", "alice", "pw", None, {"entry": "web/new"})
    assert fake_pass.entries()["web/new"] == "pw\nlogin: alice\n"


def test_update_keeps_bytes_that_are_not_text(tmp_path):
    entry = tmp_path / "entry"
    entry.write_bytes(b"old\nnote: caf\xe9\n")
    src = CommandStore(
        {"get": ["cat", str(entry)], "save": ["tee", str(entry)],
         "save_input": "entry",
         "not_found": {"exit": (1,), "message": "No such file"}},
        StoreContext(timeout=5, state_dir=None, runtime_dir=None),
    )  # fmt: skip
    src.update("x", "nas", None, "fixed", None)
    assert entry.read_bytes() == b"fixed\nnote: caf\xe9\n"


def test_update_refuses_what_it_cannot_write_back(fake_pass):
    long = "old\n" + "x" * MAX_OUTPUT
    fake_pass.put("web/nas", long)
    with pytest.raises(Conflict, match="too long"):
        store(fake_pass).update("web/nas", "nas", "alice", "x", None)
    fake_pass.put("web/js", '{"password": "old", "notes": "keep"}')
    with pytest.raises(Conflict, match="JSON"):
        store(fake_pass, format="json").update("web/js", "nas", "alice", "x",
                                               None)  # fmt: skip
    fake_pass.put("web/empty", "\nnotes: keep\n")
    with pytest.raises(Conflict, match="no password was found"):
        store(fake_pass).update("web/empty", "nas", "alice", "x", None)
    assert fake_pass.entries() == {
        "web/nas": long,
        "web/js": '{"password": "old", "notes": "keep"}',
        "web/empty": "\nnotes: keep\n",
    }


@pytest.mark.parametrize(
    "form, text",
    [
        ("lines", "\nlogin: alice\nnotes: keep me\n"),
        ("json", '{"data": {"password": "real", "notes": "keep"}}'),
        ("json", '{"password": 1234}'),
    ],
)
def test_save_never_overwrites_an_entry_it_does_not_understand(
    fake_pass, caplog, form, text
):
    fake_pass.put("web/nas", text)
    src = store(fake_pass, format=form)
    assert src.find("nas", "alice", "web/nas") is None
    assert "exists, but no password was found" in caplog.text
    with pytest.raises(Conflict, match="no password was found"):
        src.save("nas", "alice", "new", None, {"entry": "web/nas"})
    assert fake_pass.entries()["web/nas"] == text


def test_a_password_of_spaces_is_a_password(fake_pass):
    fake_pass.put("web/nas", "   \n")
    src = store(fake_pass)
    assert src.find("nas", None, "web/nas").password == "   "
    with pytest.raises(Conflict, match="another password"):
        src.save("nas", "alice", "new", None, {"entry": "web/nas"})


@pytest.mark.parametrize("form, text", [("lines", "\n"), ("json", "[]\n")])
def test_save_takes_an_empty_output_for_no_entry(fake_pass, form, text):
    # Some tools say "nothing found" so, and there is nothing to lose.
    fake_pass.put("web/nas", text)
    store(fake_pass, format=form).save("nas", "alice", "new", None,
                                       {"entry": "web/nas"})  # fmt: skip
    assert fake_pass.entries()["web/nas"] == "new\n"


# Through the engine ----------------------------------------------------------


class Typist(Prompter):
    name = "typist"

    def __init__(self, *typed, confirm=True):
        self.typed = list(typed)
        self.confirmed = confirm

    @classmethod
    def usable(cls):
        return True

    def ask_credentials(self, req):
        return Answer("alice", self.typed.pop(0))

    def confirm(self, req):
        return self.confirmed and req.accept == "Update"

    def ask_text(self, req, secret=True):
        return None

    def show_form(self, req, fields):
        return ["now" if f.key == "when" else "" for f in fields]


def test_engine_reads_saves_and_updates(fake_pass, monkeypatch):
    text = (f'[store.pass]\ntype = "command"\n'
            f'get = ["{fake_pass.path}", "show", "{{lookup}}"]\n'
            f'save = ["{fake_pass.path}", "insert", "-m", "-f",'
            ' "{lookup}"]\n'
            'not_found = { exit = [1], message = "not in the password'
            ' store" }\n'
            '[[credential]]\ndomain = "myhost[sudo]"\nstores = ["pass"]\n'
            'save = ["pass"]\npass = "system/sudo"\n')  # fmt: skip
    cache = MemoryCache()
    me = os.getpid()

    def engine(*typed):
        return Engine(allowing(text), cache=cache,
                      prompter=Typist(*typed),
                      requester=requester(),
                      asker=Asker(me, 0))  # fmt: skip

    # Not in pass: typed, then saved (form: "now").
    r = engine("first").get("myhost[sudo]", "alice")
    assert r.source == "prompt"
    assert fake_pass.entries()["system/sudo"] == "first\n"
    hit = cache.get("myhost[sudo]", "alice")
    assert (hit.source, hit.ref) == ("pass", "system/sudo")
    # Found in pass next time (another session: empty cache).
    cache.clear()
    r = engine().get("myhost[sudo]", "alice")
    assert r.source == "pass" and r.credential.password == "first"
    # A retry offers to update that entry.
    r = engine("second").get("myhost[sudo]", "alice", retry=True)
    assert r.credential.password == "second"
    assert fake_pass.entries()["system/sudo"] == "second\n"


# With the real pass ---------------------------------------------------------


@pytest.fixture
def real_pass(tmp_path, monkeypatch):
    """A throwaway GPG home (a key without passphrase) and password
    store; the user's own keys and store are never used."""
    import shutil
    import subprocess

    if not (shutil.which("pass") and shutil.which("gpg")):
        pytest.skip("pass or gpg is not installed")
    gnupg = tmp_path / "gnupg"
    gnupg.mkdir(mode=0o700)
    store = tmp_path / "store"
    monkeypatch.setenv("GNUPGHOME", str(gnupg))
    monkeypatch.setenv("PASSWORD_STORE_DIR", str(store))
    monkeypatch.delenv("PASSWORD_STORE_GPG_OPTS", raising=False)
    subprocess.run(
        ["gpg", "--batch", "--passphrase", "", "--quick-gen-key",
         "sesscred test <test@example.com>", "default", "default", "never"],
        check=True, capture_output=True, timeout=120,
    )  # fmt: skip
    subprocess.run(["pass", "init", "test@example.com"], check=True,
                   capture_output=True, timeout=60)  # fmt: skip
    yield store
    subprocess.run(["gpgconf", "--kill", "gpg-agent"], capture_output=True)


def test_real_pass(real_pass):
    ctx = StoreContext(timeout=60, state_dir=None, runtime_dir=None,
                       name="pass")  # fmt: skip
    src = CommandStore({
        "get": ["pass", "show", "{lookup}"],
        "save": ["pass", "insert", "-m", "-f", "{lookup}"],
        "format": "lines", "save_input": "entry",
        "not_found": {"exit": (1,), "message": "is not in the password store"},
        "timeout": 60,
    }, ctx)  # fmt: skip
    assert src.find("nas", None, "web/nas") is None
    src.save("nas", "alice", "s3cret pw", None, {"entry": "web/nas"})
    assert (real_pass / "web" / "nas.gpg").exists()
    found = src.find("nas", None, "web/nas")
    assert (found.user, found.password) == ("alice", "s3cret pw")
    more = b"s3cret pw\nlogin: alice\nurl: https://nas.example.com\n"
    assert src._run(["pass", "insert", "-m", "-f", "web/nas"], more)[0] == 0
    src.update("web/nas", "nas", "alice", "fixed", None)
    assert src.find("nas", "alice", "web/nas").password == "fixed"
    assert src._run(["pass", "show", "web/nas"])[1] == more.replace(
        b"s3cret pw", b"fixed"
    )


# Review of 0.12.2 ----------------------------------------------------------


def shell(script, timeout=5, **extra):
    """A store whose ``get`` is a shell script."""
    ctx = StoreContext(timeout=timeout, state_dir=None, runtime_dir=None,
                       name="sh")  # fmt: skip
    return CommandStore({"get": ["sh", "-c", script], **extra}, ctx)


def test_a_program_left_running_does_not_block(tmp_path):
    """An agent the tool starts keeps its output open: the password was
    printed, and the tool has ended."""
    import time

    pid = tmp_path / "pid"
    script = f"echo pw; sleep 30 & echo $! > {pid}; echo login: bob"
    start = time.monotonic()
    try:
        found = shell(script, timeout=20).find("nas", None, None)
        assert (found.user, found.password) == ("bob", "pw")
        assert time.monotonic() - start < 10
    finally:
        os.kill(int(pid.read_text()), 15)


def test_input_and_output_of_a_slow_tool(tmp_path):
    """Longer than one look at it, with input."""
    got = tmp_path / "got"
    s = shell(
        "echo is not in >&2; exit 1",
        save=["sh", "-c", f"sleep 0.4; cat > {got}"],
        not_found={"exit": (1,), "message": "is not in"},
    )
    s.save("nas", "alice", "pw", None, {})
    assert got.read_bytes() == b"pw\n"
    assert shell("sleep 0.4; echo pw").find("n", None, None).password == "pw"


def test_a_tool_that_takes_too_long_is_killed(tmp_path):
    import time

    pid = tmp_path / "pid"
    start = time.monotonic()
    with pytest.raises(StoreUnavailable, match="did not finish in 1s"):
        shell(f"echo $$ > {pid}; exec sleep 30", timeout=1).find("n", "", None)
    assert time.monotonic() - start < 10
    with pytest.raises(ProcessLookupError):
        os.kill(int(pid.read_text()), 0)


def test_a_password_that_is_not_utf8_is_refused(tmp_path):
    out = tmp_path / "out"

    def printed(data, **extra):
        out.write_bytes(data)
        return shell(f"cat {out}", **extra).find("nas", None, None)

    with pytest.raises(StoreUnavailable, match="not UTF-8"):
        printed(b"contrase\xf1a\n")
    with pytest.raises(StoreUnavailable, match="not UTF-8"):
        printed(b'{"password": "a\xf1"}', format="json")
    with pytest.raises(StoreUnavailable, match="not UTF-8"):
        printed(rb'{"password": "a\ud800"}', format="json")
    # Another line may be in another encoding: the password is whole.
    assert printed(b"pw\nnota: a\xf1o\n").password == "pw"


@pytest.mark.parametrize("password", ["one\ntwo", "pw\n", "pw\r"])
def test_a_password_with_a_line_break_is_not_saved(fake_pass, password):
    """It would be read back as its first line."""
    fake_pass.put("old", "wrong\n")
    with pytest.raises(StoreUnavailable, match="line break"):
        store(fake_pass).save("nas", "alice", password, None, {})
    with pytest.raises(StoreUnavailable, match="line break"):
        store(fake_pass).update("old", "old", "alice", password, None)
    assert fake_pass.entries() == {"old": "wrong\n"}


def test_a_password_still_being_printed_is_not_cut():
    """By a program the tool left running: wait for the whole line."""
    script = "(printf se; sleep 1.2; echo cret) &"
    assert shell(script).find("nas", None, None).password == "secret"
    with pytest.raises(StoreUnavailable, match="did not finish"):
        shell("(printf se; sleep 3) &", timeout=1).find("nas", None, None)
