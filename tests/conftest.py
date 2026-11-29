# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
import os
import stat
from pathlib import Path

import linux_keyctl as K
import pytest

# Never touch the user's real cache: the whole test process (and the
# commands it starts) gets a fresh, private session keyring.
K.join_session_keyring(None)

ROOT = Path(__file__).resolve().parent.parent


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
def write_config(tmp_path):
    def write(text, name="config.toml"):
        path = tmp_path / name
        path.write_text(text)
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
        return path

    return write


def pytest_report_header(config):
    return f"session keyring: {K.key_info(K.KEY_SPEC_SESSION_KEYRING)}"


os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
