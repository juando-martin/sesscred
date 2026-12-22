# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The --no-skips option of the test suite (conftest.py), used in CI."""

import subprocess
import sys
from pathlib import Path

import pytest

CONFTEST = Path(__file__).with_name("conftest.py")

IN_A_TEST = """
import pytest
def test_runs(): pass
def test_skips(): pytest.skip("no tool")
"""
BY_MARK = """
import pytest
@pytest.mark.skipif(True, reason="no tool")
def test_skips(): pass
"""
WHOLE_FILE = """
import pytest
pytest.importorskip("no_such_module", reason="no tool")
"""
EXPECTED_FAILURE = """
import pytest
@pytest.mark.xfail
def test_known(): assert False
"""


def run(folder, text, *options):
    (folder / "conftest.py").write_text(CONFTEST.read_text())
    (folder / "test_it.py").write_text(text)
    (folder / "test_other.py").write_text("def test_other(): pass\n")
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider",
         "--rootdir", str(folder), *options, str(folder)],
        cwd=folder, capture_output=True, text=True, timeout=60,
    )  # fmt: skip


@pytest.mark.parametrize("text", [IN_A_TEST, BY_MARK, WHOLE_FILE])
def test_a_skip_fails_only_with_the_option(tmp_path, text):
    assert run(tmp_path, text).returncode == 0
    out = run(tmp_path, text, "--no-skips")
    assert out.returncode != 0
    assert "skipped, with --no-skips" in out.stdout
    assert "no tool" in out.stdout


def test_an_expected_failure_is_not_a_skip(tmp_path):
    out = run(tmp_path, EXPECTED_FAILURE, "--no-skips")
    assert out.returncode == 0, out.stdout
