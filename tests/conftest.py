# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
import os
import stat
import tempfile
from pathlib import Path

import linux_keyctl as K
import pytest

# Never touch the user's real cache: the whole test process (and the
# commands it starts) gets a fresh, private session keyring.
K.join_session_keyring(None)

ROOT = Path(__file__).resolve().parent.parent


def pytest_addoption(parser):
    parser.addoption(
        "--no-skips",
        action="store_true",
        help="a skipped test or test file fails (for CI, where every "
        "test must run)",
    )


def _refuse_skip(config, report):
    if config.getoption("--no-skips") and report.skipped:
        if not hasattr(report, "wasxfail"):
            report.outcome = "failed"
            report.longrepr = f"skipped, with --no-skips: {report.longrepr}"
    return report


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item):
    return _refuse_skip(item.config, (yield))


@pytest.hookimpl(wrapper=True)
def pytest_make_collect_report(collector):
    return _refuse_skip(collector.config, (yield))


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    for name in ("runtime", "state", "config"):
        d = tmp_path / name
        d.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "runtime"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.delenv("SESSCRED_CONFIG", raising=False)
    monkeypatch.delenv("SSH_ASKPASS_PROMPT", raising=False)
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    return tmp_path


@pytest.fixture
def tmpfs(isolated_env, monkeypatch):
    """A runtime directory on a tmpfs (/dev/shm), where requests are
    recorded in the session: the test's own directory may be on disk,
    as on CI runners."""
    with tempfile.TemporaryDirectory(dir="/dev/shm") as d:
        monkeypatch.setenv("XDG_RUNTIME_DIR", d)
        yield d


@pytest.fixture
def write_config(tmp_path):
    """Write a configuration file, each in a directory of its own with
    its rules file: ``rules`` (rules.toml text), else "otherwise" as
    ``confirm = false`` or ``true`` in the text says (taken out of it),
    else "allow"."""

    def write(text, name="config.toml", rules=None):
        base = tmp_path / ("conf-" + name.replace(".", "-"))
        base.mkdir(mode=0o700, exist_ok=True)
        path = base / name
        if rules is None:
            ask = "confirm = true\n" in text
            text = text.replace("confirm = true\n", "")
            text = text.replace("confirm = false\n", "")
            rules = f'otherwise = "{"ask" if ask else "allow"}"\n'
        path.write_text(text)
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
        found = base / "rules.toml"
        found.write_text(rules)
        found.chmod(stat.S_IRUSR | stat.S_IWUSR)
        return path

    return write


def pytest_report_header(config):
    return f"session keyring: {K.key_info(K.KEY_SPEC_SESSION_KEYRING)}"


os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
