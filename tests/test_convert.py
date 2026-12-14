# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""tools/convert-rules.py: 0.10 permissions to rules (DESIGN §7b.11)."""

import importlib.util
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _tagged():
    if not shutil.which("git"):
        return False
    r = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "-q", "--verify",
         "refs/tags/v0.10.0"], capture_output=True,
    )  # fmt: skip
    return r.returncode == 0


pytestmark = pytest.mark.skipif(not _tagged(), reason="no v0.10.0 tag")


@pytest.fixture(scope="module")
def convert():
    spec = importlib.util.spec_from_file_location(
        "convert_rules", ROOT / "tools" / "convert-rules.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(convert, tmp_path, text):
    home = tmp_path / "in"
    home.mkdir(mode=0o700)
    config = home / "config.toml"
    config.write_text(text)
    config.chmod(0o600)
    out = tmp_path / "out"
    code = convert.main([str(config), "--out", str(out)])
    return code, out


SIMPLE = """\
# Mine.
[defaults]
stores = ["keepassxc"]
otherwise = "deny"   # careful
trusted = ["backup"]

[[credential]]
domain = "myhost[sudo]"
user = "alice"
otherwise = "ask"
blocked = [
    "evil",
]

[requester.backup]
label = "Nightly backup"
chain = ["...", "backup.sh", "...", "sudo"]

[requester.mount]
chain = ["...", "/home/alice/bin/mount-nas.sh", "...", "sudo"]
priority = 60
allow = ["myhost[sudo]"]
deny = [{ domain = "nas", user = "bob" }]

[requester.evil]
chain = ["evil.sh", "..."]
deny = ["*"]
final = true

[requester.low]
chain = ["...", "sudo"]
priority = 10
allow = ["*"]
"""


def test_a_configuration_that_converts_exactly(convert, tmp_path):
    code, out = run(convert, tmp_path, SIMPLE)
    report = (out / "report.txt").read_text()
    assert code == 0, report
    assert "decide as the old ones" in report
    rules = tomllib.loads((out / "rules.toml").read_text())
    assert rules["version"] == 2 and rules["otherwise"] == "deny"
    # backup's own allows are left out: "low" allows anything through
    # sudo after them, and backup runs sudo.
    assert "8 rules were left out" in report
    # ...each named by where it came from, what it said, and for what.
    left = [line for line in report.splitlines() if line.startswith("  - ")]
    assert len(left) == 8, report
    assert "  - trusted in [defaults]: allow backup for any password" in left
    assert set(rules["program"]) == {"evil", "mount"}
    assert [(r.get("program"), r["action"]) for r in rules["rule"]] == [
        ("evil", "deny"), (None, "allow"), (None, "ask"),
        ("mount", "deny"), (None, "allow"),
    ]  # fmt: skip
    config = (out / "config.toml").read_text()
    assert config.startswith("# Mine.\n") and "requester" not in config
    for key in ("otherwise", "trusted", "blocked", "evil"):
        assert key not in config, key
    assert oct((out / "rules.toml").stat().st_mode & 0o777) == "0o600"


def test_what_cannot_be_said_is_reported(convert, tmp_path):
    text = """\
wrappers = ["chronic"]
scope_limits = ["/usr/bin/mywm"]

[requester.deep]
chain = ["a", "b", "c"]
allow = ["nas"]

[requester.near]
chain = ["backup.sh", "sudo"]
label = "Backup"
allow = ["nas"]
"""
    code, out = run(convert, tmp_path, text)
    report = (out / "report.txt").read_text()
    assert code == 1
    assert 'NOT CONVERTED: requester "deep"' in report
    assert "backup.sh also fits when it is not the program that ran sudo" in (
        report
    )
    assert "nas for someone, asked by /usr/bin/c" in report
    config = tomllib.loads((out / "config.toml").read_text())
    assert config["recognize"] == {
        "wrapper-1": {"path": "chronic", "role": "wrapper"},
        "desktop-1": {"path": "/usr/bin/mywm", "role": "origin",
                      "origin": "desktop"},
    }  # fmt: skip


def test_an_earlier_block_keeps_its_domains(convert, tmp_path):
    """A later block's trusted must not reach domains an earlier block
    resolves."""
    text = """\
[[credential]]
domain = "*.example.com"
otherwise = "ask"

[[credential]]
domain = "a.example.com"
otherwise = "allow"
trusted = ["t"]

[requester.t]
chain = ["tool.sh", "..."]
"""
    code, out = run(convert, tmp_path, text)
    assert code == 0, (out / "report.txt").read_text()


def test_the_output_must_be_new(convert, tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "x").write_text("")
    with pytest.raises(SystemExit, match="not empty"):
        convert.main([str(tmp_path / "config.toml"), "--out", str(out)])


@pytest.mark.parametrize(
    "text",
    [
        'a = 1\nwrappers = [\n  "x",  # c\n  "y",\n]\nb = 2\n',
        '[defaults]\ntrusted = ["a", "b"] # c\nstores = []\n',
        "[requester.x]\nchain = ['a']\n\n[prompt]\ntimeout = 5\n",
        '[[credential]]\ndomain = "d"\nconfirm = true\n',
    ],
)
def test_strip_keeps_everything_else(convert, text):
    out, exact = convert.strip_config(text)
    assert exact
    assert tomllib.loads(out) == convert._without(tomllib.loads(text))
