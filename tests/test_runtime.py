# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
import os

import pytest

from sesscred.errors import SessionError
from sesscred.runtime import FileLock, runtime_dir


def test_runtime_dir_errors_are_session_errors(tmp_path, monkeypatch):
    locked = tmp_path / "ro"
    locked.mkdir(mode=0o500)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(locked))
    if os.access(locked, os.W_OK):
        pytest.skip("running as root")
    with pytest.raises(SessionError, match="cannot use"):
        runtime_dir()
    with pytest.raises(SessionError, match="lock file"):
        FileLock(locked / "x.lock", 1).acquire()
