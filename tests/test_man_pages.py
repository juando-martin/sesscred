# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The man pages in man/ say what the program and the manual say."""

import argparse
import importlib.util
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

from sesscred import cli, config, recognize, rulefiles, rules
from sesscred.stores import command, keepassxc, secretservice

ROOT = Path(__file__).resolve().parents[1]
MAN = ROOT / "man"
PAGES = {
    "sesscred.1",
    "sesscred-askpass.1",
    "git-credential-sesscred.1",
    "sesscred.5",
}


def plain(source):
    """The words of a page, without roff's fonts, escapes and macros:
    versions of Sphinx differ in these."""
    source = source.split('\n.TH "', 1)[1]
    lines = []
    for line in source.splitlines():
        if line.startswith('.\\"') or re.fullmatch(r"\.[a-zA-Z]*", line):
            continue
        lines.append(re.sub(r"^\.(SH|SS|TH|B|IP) ", "", line))
    text = "\n".join(lines)
    text = re.sub(r"\\f(\[[A-Z]*\]|\(..|.)|\\&|\\c|\\%", "", text)
    for old, new in (
        ("\\-", "-"), ("\\(aq", "'"), ("\\(dq", '"'), ("\\(ga", "`"),
        ("\\(ha", "^"), ("\\(ti", "~"), ("\\e", "\\"), ("\\(rs", "\\"),
    ):  # fmt: skip
        text = text.replace(old, new)
    return text


def page(name):
    return plain((MAN / name).read_text())


def parsers(parser, name="sesscred"):
    """Every command, found without the documentation's own code."""
    yield name, parser
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for child, sub in action.choices.items():
                yield from parsers(sub, f"{name} {child}")


def test_every_page_is_there_and_installed():
    assert {p.name for p in MAN.iterdir()} == PAGES
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())
    installed = project["tool"]["setuptools"]["data-files"]
    assert {
        (target, file) for target, files in installed.items() for file in files
    } == {(f"share/man/man{p[-1]}", f"man/{p}") for p in PAGES}
    for script in project["project"]["scripts"]:
        assert f"{script}.1" in PAGES


@pytest.mark.skipif(
    not importlib.util.find_spec("sphinx"),
    reason="optional docs extra not installed",
)
def test_the_pages_are_those_of_the_manual(tmp_path):
    """If this fails, run tools/man.py."""
    from tools import man

    built = man.build(tmp_path / "man")
    assert {p.name for p in built} == PAGES
    for new in built:
        words = plain(new.read_text()).split()
        assert page(new.name).split() == words, f"{new.name} is out of date"


def test_every_command_and_option_is_described():
    text = page("sesscred.1")
    sections = dict(
        re.findall(r"(?ms)^(sesscred [a-z ]+)\n(.*?)(?=^sesscred [a-z ]+$|\Z)",
                   text[text.index("\nCOMMANDS\n"):])
    )  # fmt: skip
    options = text[text.index("\nOPTIONS\n") : text.index("\nCOMMANDS\n")]
    seen = 0
    for name, parser in parsers(cli.build_parser()):
        where = options if name == "sesscred" else sections[name]
        for action in parser._actions:
            for option in action.option_strings:
                seen += 1
                pattern = rf"(?<![\w-]){option}(?![\w-])"
                assert re.search(pattern, where + options), (name, option)
    assert seen > 100 and len(sections) > 20


@pytest.mark.parametrize(
    "name", ["sesscred-askpass", "git-credential-sesscred"]
)
def test_the_helpers_options(name):
    text = page(f"{name}.1")
    for word in ("-h, --help", "-V, --version", "SESSCRED_CONFIG",
                 "SESSCRED_VERBOSE", "EXIT STATUS"):  # fmt: skip
        assert word in text


def test_every_setting_is_described():
    source = (MAN / "sesscred.5").read_text()
    literal = plain(
        'x\n.TH "' + "\n".join(re.findall(r"\\fB(.+?)\\f[PR]", source))
    )
    # "type" is for kinds of rules, of which none exists.
    assert not rules.KINDS
    keys = {
        *config.TOP, *config.POLICY, *config.SESSION, *config.PROMPT,
        *config.LOOK, "domain", "user", "text",
        *rulefiles.TOP_KEYS, *rules.PROGRAM_KEYS,
        *(set(rules.RULE_KEYS) - {"type"}),
        *keepassxc.KeePassXCStore.SETTINGS, *keepassxc.LOOKUP_KEYS,
        *secretservice.SecretServiceStore.SETTINGS,
        *command.CommandStore.SETTINGS,
    }  # fmt: skip
    missing = {
        key
        for key in keys | recognize.ENTRY_KEYS
        if not re.search(rf"(?<![\w-]){key}(?![\w-])", literal)
    }
    assert missing == set()


@pytest.mark.parametrize("name", sorted(PAGES))
def test_the_pages_have_their_sections_and_no_warnings(name):
    source = (MAN / name).read_text()
    title, section = name.rsplit(".", 1)
    wanted = ["NAME", "DESCRIPTION", "SEE ALSO"]
    if section == "1":
        wanted += ["SYNOPSIS", "OPTIONS", "EXIT STATUS", "ENVIRONMENT"]
    for heading in wanted:
        assert source.count(f"\n.SH {heading}\n") == 1, heading
    assert f"\n.SH NAME\n{title}" in source.replace("\\-", "-")
    others = PAGES - {name}
    text = page(name)
    for other in others if name.startswith("sesscred.") else {"sesscred.5"}:
        assert "{}({})".format(*other.rsplit(".", 1)) in text
    if not shutil.which("groff"):
        pytest.skip("groff is not installed")
    done = subprocess.run(
        ["groff", "-t", "-man", "-wmac", "-Tutf8", str(MAN / name)],
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0 and done.stderr == ""
