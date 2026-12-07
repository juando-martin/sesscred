# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""End-to-end tests of the commands, through a pseudo-terminal."""

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import pexpect
import pytest

BIN = Path(sys.executable).parent
SESSCRED = str(BIN / "sesscred")
ASKPASS = str(BIN / "sesscred-askpass")

pytestmark = pytest.mark.skipif(
    not os.path.exists(SESSCRED), reason="sesscred is not installed"
)


@pytest.fixture
def env(write_config, isolated_env):
    cfg = write_config(
        '[defaults]\nconfirm = false\n[prompt]\nui = ["tty"]\ntimeout = 10\n'
    )
    e = dict(os.environ, SESSCRED_CONFIG=str(cfg), PATH=f"{BIN}:/usr/bin:/bin")
    e["SESSCRED_TEST_NAME"] = isolated_env.name  # unique cache per test
    return e


def name_args(env):
    return ["-n", "t" + env["SESSCRED_TEST_NAME"][-40:].replace("_", "-")]


def run(env, *args, input=None):
    return subprocess.run(
        [SESSCRED, *args, *name_args(env)],
        env=env,
        capture_output=True,
        text=True,
        input=input,
        timeout=30,
    )


def spawn(env, command):
    return pexpect.spawn(
        "/bin/sh", ["-c", command], env=env, encoding="utf-8", timeout=15
    )


def sh(env, *args, out=None):
    words = [SESSCRED, *args, *name_args(env)]
    text = " ".join(shlex.quote(w) for w in words)
    return text + (f" > {shlex.quote(str(out))}" if out else "")


def test_version_and_usage(env):
    assert run(env, "--version").stdout.startswith("sesscred ")
    r = subprocess.run([SESSCRED], capture_output=True, text=True, env=env)
    assert r.returncode == 2


def test_bad_config_exit_2(env, write_config):
    bad = write_config("[defaults]\ncahce = true\n", "bad.toml")
    r = run(env, "-c", str(bad), "config", "check")
    assert r.returncode == 2 and 'did you mean "cache"' in r.stderr


def test_not_found_without_input(env):
    r = run(env, "get", "nothing.here", "--no-input")
    assert r.returncode == 1 and "not found" in r.stderr and r.stdout == ""


def test_typed_then_cached_list_forget(env, tmp_path):
    out = tmp_path / "out"
    child = spawn(env, sh(env, "get", "host.example", "alice", out=out))
    child.expect("password of alice for host.example")
    child.expect("Password: ")
    child.sendline("s3cret")
    child.expect(pexpect.EOF)
    child.close()
    assert child.exitstatus == 0
    assert out.read_text() == "alice\ns3cret\n"

    r = run(env, "get", "host.example", "--no-input", "--format", "json")
    assert json.loads(r.stdout) == {"user": "alice", "password": "s3cret"}

    r = run(env, "list")
    assert "host.example" in r.stdout and "prompt" in r.stdout
    assert "s3cret" not in r.stdout

    assert run(env, "forget", "host.example").returncode == 0
    assert run(env, "forget", "host.example").returncode == 1
    assert run(env, "get", "host.example", "--no-input").returncode == 1


def test_ssh_key_asks_for_a_passphrase_and_a_retry_says_why(env):
    key = "/home/alice/.ssh/id_ed25519[ssh]"
    child = spawn(env, sh(env, "get", key, "alice"))
    child.expect("passphrase of the ssh key /home/alice/.ssh/id_ed25519\r")
    child.expect("Passphrase: ")
    child.sendline("old")
    child.expect(pexpect.EOF)
    assert "refused" not in child.before
    child = spawn(env, sh(env, "get", key, "alice", "--retry"))
    child.expect("The last passphrase was refused.")
    child.expect("Passphrase: ")
    child.sendline("new")
    child.expect(pexpect.EOF)
    # Nothing cached to forget: still a retry, and said so.
    child = spawn(env, sh(env, "get", "h3", "alice", "--retry"))
    child.expect("password of alice for h3")
    child.expect("The last password was refused.")
    child.expect("Password: ")
    child.sendline("pw")
    child.expect(pexpect.EOF)


def test_password_masked_on_terminal(env):
    child = spawn(env, sh(env, "get", "h2", "alice"))
    child.expect("Password: ")
    child.sendline("visible?")
    child.expect(pexpect.EOF)
    assert "********" in child.before and "visible?" not in child.before


def test_confirmation_on_cache_hit(env, write_config, tmp_path):
    cfg = write_config('[prompt]\nui = ["tty"]\ntimeout = 10\n'
                       "[defaults]\nconfirm = true\n", "c.toml")  # fmt: skip
    env = dict(env, SESSCRED_CONFIG=str(cfg))
    child = spawn(env, sh(env, "get", "h3", "alice", out=tmp_path / "o"))
    child.expect("Password: ")
    child.sendline("pw")
    child.expect(pexpect.EOF)

    child = spawn(env, sh(env, "get", "h3", "alice", out=tmp_path / "o"))
    child.expect("wants the password of alice for h3")
    child.expect(r"Allow\? \[y(/[sm])*/N\] ")
    child.sendline("")
    child.expect(pexpect.EOF)
    child.close()
    assert child.exitstatus == 1

    child = spawn(env, sh(env, "get", "h3", "alice", out=tmp_path / "o"))
    child.expect(r"Allow\? \[y(/[sm])*/N\] ")
    child.sendline("y")
    child.expect(pexpect.EOF)
    child.close()
    assert child.exitstatus == 0
    assert (tmp_path / "o").read_text() == "alice\npw\n"


def test_askpass_ssh_and_retry(env, tmp_path):
    prompt = shlex.quote("alice@nas's password: ")
    name = " ".join(name_args(env))
    script = (
        f"{ASKPASS} {prompt} > {tmp_path}/a1; "
        f"{ASKPASS} {prompt} > {tmp_path}/a2"
    )
    env = dict(env)
    # The helper takes no options: select the test cache via the config.
    cfg = tmp_path / "ap.toml"
    cfg.write_text(
        '[defaults]\nconfirm = false\n[prompt]\nui = ["tty"]\ntimeout = 10\n'
        f'[session]\nname = "{name.split()[1]}"\n'
    )
    cfg.chmod(0o600)
    env["SESSCRED_CONFIG"] = str(cfg)
    child = spawn(env, script)
    child.expect("password of alice for nas\\[ssh\\]")
    child.expect("Password: ")
    child.sendline("first")
    # Same parent asks again: the first password was wrong.
    child.expect("password of alice for nas\\[ssh\\]")
    child.expect("Password: ")
    child.sendline("second")
    child.expect(pexpect.EOF)
    assert (tmp_path / "a1").read_text() == "first\n"
    assert (tmp_path / "a2").read_text() == "second\n"
    r = subprocess.run([SESSCRED, "get", "nas[ssh]", "alice", "--no-input",
                        "--format", "password"], env=env, capture_output=True,
                       text=True)  # fmt: skip
    assert r.stdout == "second\n"


def test_askpass_refusal_is_not_a_retry(env, write_config, tmp_path):
    name = name_args(env)[1]
    cfg = write_config('[prompt]\nui = ["tty"]\ntimeout = 10\n'
                       "[defaults]\nconfirm = true\n"
                       f'[session]\nname = "{name}"\n', "r.toml")  # fmt: skip
    env = dict(env, SESSCRED_CONFIG=str(cfg))
    child = spawn(env, sh(env, "get", "nas[ssh]", "alice", out=tmp_path / "o"))
    child.expect("Password: ")
    child.sendline("pw")
    child.expect(pexpect.EOF)
    prompt = shlex.quote("alice@nas's password: ")
    child = spawn(env, f"{ASKPASS} {prompt} > {tmp_path}/a1; "
                       f"{ASKPASS} {prompt} > {tmp_path}/a2")  # fmt: skip
    child.expect("wants the password of alice for nas\\[ssh\\]")
    child.expect(r"Allow\? \[y(/[sm])*/N\] ")
    child.sendline("n")
    # ssh asks again after the refusal: still a confirmation, and the
    # cached password is kept.
    child.expect("wants the password of alice for nas\\[ssh\\]")
    child.expect(r"Allow\? \[y(/[sm])*/N\] ")
    child.sendline("y")
    child.expect(pexpect.EOF)
    assert (tmp_path / "a1").read_text() == ""
    assert (tmp_path / "a2").read_text() == "pw\n"


def test_askpass_masks_on_terminal(env, tmp_path):
    child = pexpect.spawn(ASKPASS, ["Enter PIN for authenticator: "],
                          env=env, encoding="utf-8", timeout=15)  # fmt: skip
    child.expect("Enter PIN for authenticator:")
    child.expect("> ")
    child.sendline("4711")
    child.expect(pexpect.EOF)
    assert "********" in child.before and "4711" not in child.before


def test_run_gives_a_private_cache(env, tmp_path):
    out = tmp_path / "o"
    child = spawn(env, sh(env, "get", "h4", "alice", out=out))
    child.expect("Password: ")
    child.sendline("pw")
    child.expect(pexpect.EOF)
    inner = " ".join(
        shlex.quote(w)
        for w in [SESSCRED, "run", "--", SESSCRED, "get", "h4", "alice",
                  "--no-input", *name_args(env)]
    )  # fmt: skip
    r = subprocess.run(["/bin/sh", "-c", inner], env=env, capture_output=True,
                       text=True)  # fmt: skip
    assert r.returncode == 1
    assert run(env, "get", "h4", "alice", "--no-input").returncode == 0


def test_requester_command(env):
    r = run(env, "requester")
    assert r.returncode == 0 and "nearest first" in r.stdout


def test_config_explain_and_example(env):
    r = run(env, "config", "explain", "anything")
    assert "Matching block: none" in r.stdout
    assert "[[credential]]" in run(env, "config", "example").stdout


def test_run_restores_umask_and_core_limit(env):
    probe = "umask; ulimit -c"
    outside = subprocess.run(
        ["/bin/sh", "-c", probe], env=env, capture_output=True, text=True
    ).stdout
    inside = subprocess.run(
        [SESSCRED, "run", "--", "/bin/sh", "-c", probe],
        env=env,
        capture_output=True,
        text=True,
    ).stdout
    assert inside == outside  # fmt: skip


def test_run_restores_signals_and_locale(env):
    probe = (
        "grep -E '^Sig(Ign|Cgt):' /proc/self/status; echo ${LC_CTYPE-unset}"
    )
    e = {k: v for k, v in env.items() if not k.startswith("LC_")}
    e["LANG"] = "C"
    for prefix in ([], ["nohup"]):
        outside = subprocess.run(
            [*prefix, "/bin/sh", "-c", probe], env=e, capture_output=True,
            text=True,
        ).stdout  # fmt: skip
        inside = subprocess.run(
            [*prefix, SESSCRED, "run", "--", "/bin/sh", "-c", probe],
            env=e, capture_output=True, text=True,
        ).stdout  # fmt: skip
        assert inside == outside and outside.endswith("unset\n")


def test_closed_pipe_exits_3_quietly(env):
    script = (
        f"{shlex.quote(SESSCRED)} config example | (exec 0<&-; sleep 0.5)"
        '; echo "status ${PIPESTATUS[0]}"'
    )
    r = subprocess.run(["/bin/bash", "-c", script], env=env,
                       capture_output=True, text=True)  # fmt: skip
    assert "Exception ignored" not in r.stderr
    assert r.stdout == "status 3\n"


def test_unusable_runtime_dir_exits_3(env, tmp_path):
    locked = tmp_path / "ro"
    locked.mkdir(mode=0o500)
    r = run(dict(env, XDG_RUNTIME_DIR=str(locked)), "get", "--no-input",
            "example.com")  # fmt: skip
    assert r.returncode == 3 and "Traceback" not in r.stderr
    assert "cannot use" in r.stderr


def test_askpass_refused_confirmation_exits_1(env):
    e = dict(env, SSH_ASKPASS_PROMPT="confirm")
    child = pexpect.spawn(ASKPASS, ["Allow use of key?"], env=e,
                          encoding="utf-8", timeout=15)  # fmt: skip
    child.expect(r"Allow\? \[y(/[sm])*/N\] ")
    child.sendline("n")
    child.expect(pexpect.EOF)
    child.close()
    assert child.exitstatus == 1 and "no" in child.before


def test_terminated_dialog_is_cleaned_up(env, tmp_path):
    import signal
    import time

    child = spawn(env, sh(env, "get", "h5", "alice", out=tmp_path / "o"))
    child.expect("Password: ")
    # Signal only the spawned process tree (never match by name).
    todo, tree = [child.pid], []
    while todo:
        pid = todo.pop()
        tree.append(pid)
        kids = subprocess.run(
            ["pgrep", "-P", str(pid)], capture_output=True, text=True
        ).stdout.split()
        todo.extend(int(k) for k in kids)
    target = tree[-1]  # the sesscred process (sh may exec it directly)
    os.kill(target, signal.SIGTERM)
    child.expect(pexpect.EOF)
    time.sleep(0.2)
    child.close()
    assert child.exitstatus == 1  # terminated: no credential


def test_save_needs_a_cached_credential(env):
    r = run(env, "save", "nothing.here", "--to", "secretservice")
    assert r.returncode == 1 and "not in the cache" in r.stderr
    r = run(env, "save", "nothing.here")  # nothing configured: any store
    assert r.returncode == 1 and "not in the cache" in r.stderr


def test_list_marks_updatable_entries(env, write_config):
    import dataclasses

    from sesscred.cache import make_entry
    from sesscred.cache.keyring import KeyringCache

    cfg = write_config('[prompt]\nui = ["tty"]\ntimeout = 10\n'
                       '[defaults]\nsave = ["keepassxc"]\n',
                       "save.toml")  # fmt: skip
    env = dict(env, SESSCRED_CONFIG=str(cfg))
    cache = KeyringCache(name_args(env)[1])
    for domain, source, ref in [
        ("a.example.com", "keepassxc", "uuid-1"),  # in save, linked
        ("b.example.com", "secretservice", "/path"),  # not in save
        ("c.example.com", "keepassxc", None),  # no item known
    ]:
        entry = make_entry(domain, "alice", "pw", source, "label")
        cache.put(dataclasses.replace(entry, ref=ref))
    entry = make_entry("d.example.com", "alice", "pw", "prompt")
    cache.put(dataclasses.replace(entry, allowed=("ab" * 32, "cd" * 32)))
    out = run(env, "list").stdout.splitlines()
    marked = [line.split()[0] for line in out if "(updatable)" in line]
    assert marked == ["a.example.com"]
    assert any("d.example.com" in line
               and "(allowed for 2 requesters this session)" in line
               for line in out)  # fmt: skip
    assert "uuid-1" not in "\n".join(out)  # the handle is never shown
