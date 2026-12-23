# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Programs, rules, the walk, the warnings and the rules files
(DESIGN §7b)."""

import os
import tomllib

import pytest
from helpers import requester, step

from sesscred import rulefiles
from sesscred.errors import ConfigError
from sesscred.rulefiles import Stale, from_text
from sesscred.rules import (
    EXAMPLE,
    KINDS,
    Decision,
    DependsOnUser,
    Holds,
    Ignore,
    Kind,
    Request,
    check_args,
    decide,
    warnings,
)

ALLOW, ASK, DENY = Decision.ALLOW, Decision.ASK, Decision.DENY

PROGRAMS = """
[program.nas]
label = "NAS mount script"
path = "/home/alice/bin/nas.sh"

[program.backup]
path = "/home/alice/bin/backup.sh"

[program.rsync]
path = "rsync"
"""


def rules(text, otherwise="ask"):
    return from_text(f'otherwise = "{otherwise}"\n' + PROGRAMS + text)


def ruling(text, req, domain="nas", user="alice", **kw):
    rs = rules(text, **kw)
    return decide(rs.rules, rs.programs, Request(req.facts, domain, user),
                  rs.otherwise)  # fmt: skip


NAS = step("/home/alice/bin/nas.sh", "--mount", "nightly")
BACKUP = step("/home/alice/bin/backup.sh")
RSYNC = step("/usr/bin/rsync", "-a", "x", "nas:y")


def test_the_example_is_valid_and_warned_about():
    rs = from_text(EXAMPLE)
    assert len(rs.rules) == 4 and rs.otherwise == "ask"
    found = [str(w) for w in warnings(rs.rules, rs.programs)]
    assert found == [
        "rule 2 is partly overridden: rule 1 (allow) comes first for some "
        "requests"
    ]


def test_first_rule_that_fits_decides():
    text = (
        '[[rule]]\nprogram = "nas"\ntool = "sudo"\ncommand = "mount /mnt/*"\n'
        'action = "allow"\n'
        '[[rule]]\nprogram = "nas"\naction = "deny"\n'
    )
    mount = requester(NAS, tool="sudo", command=("mount", "/mnt/nas"))
    r = ruling(text, mount)
    assert r.decision is ALLOW and r.rule.index == 1 and r.named == (0,)
    assert r.program.title == "NAS mount script"
    other = requester(NAS, tool="sudo", command=("rm", "-r", "/"))
    r = ruling(text, other)
    assert r.decision is DENY and r.rule.index == 2
    assert r.walk[0][1].reason == "another command"
    r = ruling(text, requester(BACKUP))
    assert r.decision is ASK and r.rule is None
    assert r.explain() == 'no rule covers it; otherwise = "ask"'


def test_program_none_and_tool_none():
    text = (
        '[[rule]]\nprogram = "none"\ntool = "sudo"\naction = "allow"\n'
        '[[rule]]\ntool = "none"\naction = "deny"\n'
    )
    assert ruling(text, requester(tool="sudo")).decision is ALLOW
    assert ruling(text, requester(NAS, tool="sudo")).decision is ASK
    assert ruling(text, requester(NAS)).decision is DENY


def test_a_program_fits_by_its_own_executable_too():
    java = step("/usr/bin/java", "-jar", "app.jar", role="program")
    from dataclasses import replace

    from sesscred.recognize import Recognized

    jar = replace(java, recognized=Recognized(
        "runs", "/opt/app.jar", (), True, "java"))  # fmt: skip
    text = '[program.java]\npath = "java"\n[[rule]]\nprogram = "java"\n'
    text += 'action = "deny"\n'
    assert ruling(text, requester(jar)).decision is DENY


def test_under_and_only():
    text = (
        '[[rule]]\nprogram = "rsync"\nunder = "backup"\nonly = true\n'
        'action = "allow"\n'
        '[[rule]]\nprogram = "rsync"\nunder = "backup"\naction = "ask"\n'
        '[[rule]]\nprogram = "rsync"\naction = "deny"\n'
    )
    assert ruling(text, requester(RSYNC, BACKUP)).decision is ALLOW
    assert ruling(text, requester(RSYNC, NAS, BACKUP)).decision is ASK
    assert ruling(text, requester(RSYNC, NAS)).decision is DENY
    assert ruling(text, requester(BACKUP, RSYNC)).decision is DENY  # order


def test_args_patterns_lists_and_exact_values():
    assert check_args("--mount *", "a").match(("--mount", "nightly"))
    assert not check_args("--mount *", "a").match(("--other",))
    listed = check_args(["--mount", "*"], "a")
    assert listed.match(("--mount", "a b"))
    assert not listed.match(("--mount", "a", "b"))
    more = check_args(["--mount", "..."], "a")
    assert more.match(("--mount", "a", "b")) and more.match(("--mount",))
    exact = check_args({"exact": ["a*b"]}, "a")
    assert exact.match(("a*b",)) and not exact.match(("aXb",))
    assert check_args("", "a").match(())
    assert not check_args("", "a").match(("x",))
    for bad in (["...", "x"], ["x", ""], 3, {"exact": "x"}, [3]):
        with pytest.raises(ValueError):
            check_args(bad, "a")


def test_origins_domains_and_users():
    text = (
        '[[rule]]\nfrom = ["cron", "service"]\ndomain = ["nas", "*.nas"]\n'
        'user = { exact = "a*" }\naction = "allow"\n'
    )
    cron = requester(NAS)
    cron = type(cron)(type(cron.facts)(None, None, (NAS,), "cron"))
    assert ruling(text, cron, user="a*").decision is ALLOW
    assert ruling(text, cron, user="ab").decision is ASK
    assert ruling(text, cron, domain="x.nas", user="a*").decision is ALLOW
    assert ruling(text, cron, domain="other", user="a*").decision is ASK
    terminal = type(cron)(type(cron.facts)(None, None, (NAS,), "terminal"))
    assert ruling(text, terminal, user="a*").decision is ASK


def test_an_unknown_user_is_decided_late():
    text = (
        '[[rule]]\ndomain = "nas"\nuser = "bob"\naction = "allow"\n'
        '[[rule]]\ndomain = "nas"\naction = "deny"\n'
    )
    r = ruling(text, requester(NAS), user=None)
    assert r.decision is DENY and r.provisional
    assert r.possible == {ALLOW, DENY}
    r = ruling(text, requester(NAS), user="alice")
    assert r.decision is DENY and not r.provisional
    r = ruling(text.split("[[rule]]\ndomain")[0] + '[[rule]]\ndomain = "nas"'
               '\naction = "deny"\n', requester(NAS), user=None)  # fmt: skip
    assert not r.provisional


def test_lowered_allow():
    r = ruling('[[rule]]\naction = "allow"\n', requester(NAS))
    low = r.lower("the processes changed")
    assert low.decision is ASK and "ask, since the processes changed" in (
        low.explain()
    )
    deny = ruling('[[rule]]\naction = "deny"\n', requester(NAS))
    assert deny.lower("x") is deny


def test_notes_in_the_explanation():
    r = ruling('[[rule]]\naction = "ask"\nnote = "check it"\n', requester(NAS))
    assert r.explain() == "rule 1 says ask. Note: check it"


@pytest.mark.parametrize(
    "text,fragment",
    [
        ('[[rule]]\nprogram = "nas"\n', 'missing required key "action"'),
        ('[[rule]]\naction = "maybe"\n', "action: expected"),
        ('[[rule]]\nprogram = "nsa"\naction = "ask"\n',
         'no [program.nsa] is defined (did you mean "nas"?)'),
        ('[[rule]]\nargs = "x"\naction = "ask"\n', "args: needs a program"),
        ('[[rule]]\ncommand = "x"\naction = "ask"\n', "command: needs a tool"),
        ('[[rule]]\nfrom = "moon"\naction = "ask"\n', "from: expected"),
        ('[[rule]]\nprogram = "nas"\nunder = 3\naction = "ask"\n', "under:"),
        ('[[rule]]\nonly = true\naction = "ask"\n', "only: needs a program"),
        ('[[rule]]\nacton = "ask"\n', 'did you mean "action"'),
        ('[[rule]]\ntype = "hours"\naction = "ask"\n', "no kind of rule"),
        ('[[rule]]\nid = "a b"\naction = "ask"\n', "id: expected"),
        ('[[rule]]\nid = "x"\naction = "ask"\n[[rule]]\nid = "x"\n'
         'action = "ask"\n', "id x is used twice"),
        ('[program.x]\nlabel = "x"\n', 'needs one of "path"'),
        ('[program.none]\npath = "x"\n', "expected a name"),
        ("[rule]\n", "double brackets"),
        ('otherwise = "maybe"\n', "otherwise: expected"),
        ("version = 1\n", "only version = 2"),
        ("approved = 3\n", "approved: expected"),
        ("colour = 1\n", 'unknown key "colour"'),
    ],
)  # fmt: skip
def test_problems(text, fragment):
    with pytest.raises(ConfigError) as e:
        from_text(text + PROGRAMS)
    assert fragment in str(e.value)


def test_warnings():
    text = (
        '[[rule]]\nprogram = "nas"\naction = "allow"\n'
        '[[rule]]\nprogram = "nas"\ndomain = "nas"\naction = "deny"\n'
        '[[rule]]\ndomain = "*.example.com"\naction = "deny"\n'
        '[[rule]]\ndomain = "a.example.com"\naction = "allow"\n'
        '[[rule]]\nprogram = "backup"\ndomain = "x"\naction = "ask"\n'
        '[[rule]]\ndomain = "x"\naction = "allow"\n'
    )
    rs = rules(text)
    found = [(w.rule.index, w.kind, w.by.index)
             for w in warnings(rs.rules, rs.programs)]  # fmt: skip
    assert found == [
        (2, "never", 1),
        (3, "partly", 1),  # rule 1's program, on any domain
        (4, "never", 3),
        (6, "partly", 5),
    ]


def test_a_rule_with_a_kind_hides_nothing():
    class Always(Kind):
        def check(self, request, memory):
            return Holds()

    KINDS["always"] = Always
    try:
        rs = rules('[[rule]]\ntype = "always"\naction = "allow"\n'
                   '[[rule]]\naction = "deny"\n')  # fmt: skip
        assert [w.kind for w in warnings(rs.rules, rs.programs)] == ["partly"]
    finally:
        del KINDS["always"]


class Hours(Kind):
    TITLE = "Only between some hours"

    def __init__(self, settings):
        super().__init__(settings)

    def check(self, request, memory):
        if request.domain == "late":
            return Ignore("not now")
        if request.user is None:
            return DependsOnUser("which user")
        return Holds("within the hours")


def test_kinds():
    KINDS["hours"] = Hours
    try:
        text = '[[rule]]\ntype = "hours"\naction = "allow"\n'
        r = ruling(text, requester(NAS))
        assert r.decision is ALLOW and "within the hours" in r.explain()
        r = ruling(text, requester(NAS), domain="late")
        assert r.decision is ASK and r.walk[0][1].reason == "not now"
        r = ruling(text, requester(NAS), user=None)
        assert r.decision is ASK and r.possible == {ALLOW, ASK}
        with pytest.raises(ConfigError, match="not a setting|unknown key"):
            from_text('[[rule]]\ntype = "hours"\nstart = 1\naction = "ask"\n')
    finally:
        del KINDS["hours"]


# The files ---------------------------------------------------------------


def put(path, text):
    path.write_text(text)
    path.chmod(0o600)
    return path


PACKAGE = """
[program.tool]
label = "Backup tool"
path = "/usr/bin/backup-tool"

[[rule]]
program = "tool"
domain = "backup[ssh]"
action = "allow"
"""


def test_package_files_are_read_in_order_and_need_approval(tmp_path):
    os.chmod(tmp_path, 0o700)
    put(tmp_path / "rules.toml", 'otherwise = "deny"\n[[rule]]\n'
        'domain = "x"\naction = "ask"\n')  # fmt: skip
    (tmp_path / "rules.d").mkdir(mode=0o700)
    put(tmp_path / "rules.d" / "50-backup.toml", PACKAGE)
    put(tmp_path / "rules.d" / "10-other.toml",
        PACKAGE.replace("tool", "other"))  # fmt: skip
    problems = []
    rs = rulefiles.load(tmp_path, problems)
    assert problems == []
    assert [r.where() for r in rs.rules] == [
        "rule 1", "rule 1 of 10-other.toml", "rule 1 of 50-backup.toml",
    ]  # fmt: skip
    assert rs.otherwise == "deny" and len(rs.unapproved()) == 2
    req = requester(step("/usr/bin/backup-tool"))
    r = decide(rs.rules, rs.programs, Request(req.facts, "backup[ssh]", "u"))
    assert r.decision is ASK and "not approved" in r.explain()
    pkg = rs.packages[1]
    rs = rulefiles.approve(tmp_path, pkg.path.name, pkg.digest, rs.digest)
    assert rs.packages[1].approved and not rs.packages[0].approved
    r = decide(rs.rules, rs.programs, Request(req.facts, "backup[ssh]", "u"))
    assert r.decision is ALLOW
    data = tomllib.loads((tmp_path / "rules.toml").read_text())
    # Only the approval is added: the rest stays as it was written.
    assert data["approved"] == {pkg.path.name: pkg.digest}
    assert "version" not in data and "id" not in data["rule"][0]
    # A changed file must be approved again.
    put(pkg.path, PACKAGE + "\n")
    rs = rulefiles.load(tmp_path, [])
    assert not rs.packages[1].approved


@pytest.mark.parametrize(
    "text,fragment",
    [
        ('[[rule]]\ndomain = "x"\naction = "allow"\n', "must name one of"),
        ('[program.p]\npath = "p"\n[[rule]]\nprogram = "p"\naction = "ask"\n',
         "full path"),
        ('[program.p]\npath = "/usr/bin/*"\n', "full path"),
        ("otherwise = \"allow\"\n", "does not belong here"),
    ],
)  # fmt: skip
def test_package_file_limits(text, fragment, tmp_path):
    os.chmod(tmp_path, 0o700)
    (tmp_path / "rules.d").mkdir(mode=0o700)
    put(tmp_path / "rules.d" / "50-x.toml", text)
    problems = []
    rulefiles.load(tmp_path, problems)
    assert any(fragment in p for p in problems), problems


def test_a_package_rule_cannot_name_your_programs(tmp_path):
    os.chmod(tmp_path, 0o700)
    put(tmp_path / "rules.toml", PROGRAMS)
    (tmp_path / "rules.d").mkdir(mode=0o700)
    put(tmp_path / "rules.d" / "50-x.toml",
        PACKAGE + '[[rule]]\nprogram = "nas"\naction = "allow"\n')  # fmt: skip
    problems = []
    rulefiles.load(tmp_path, problems)
    assert any("no [program.nas]" in p for p in problems), problems


def test_unsafe_files_are_refused(tmp_path):
    os.chmod(tmp_path, 0o700)
    path = put(tmp_path / "rules.toml", 'otherwise = "allow"\n')
    path.chmod(0o666)
    problems = []
    rulefiles.load(tmp_path, problems)
    assert any("writable by group or others" in p for p in problems)
    path.unlink()
    os.symlink(tmp_path / "gone", path)
    problems = []
    rulefiles.load(tmp_path, problems)
    assert any("broken link" in p for p in problems)


def test_a_change_on_a_stale_copy_is_refused(tmp_path):
    os.chmod(tmp_path, 0o700)
    put(tmp_path / "rules.toml", 'otherwise = "ask"\n')
    rs = rulefiles.load(tmp_path, [])
    put(tmp_path / "rules.toml", 'otherwise = "deny"\n')

    def add(data):
        data.setdefault("rule", []).append({"action": "allow"})

    with pytest.raises(Stale):
        rulefiles.change(tmp_path, add, rs.digest)
    assert (tmp_path / "rules.toml").read_text() == 'otherwise = "deny"\n'
    with pytest.raises(ConfigError, match='unknown key "x"'):
        rulefiles.change(tmp_path, lambda d: {"rule": [{"x": 1}]}, False)
    rs = rulefiles.change(tmp_path, add, False)
    assert rs.otherwise == "deny" and rs.rules[0].action == "allow"
    assert oct((tmp_path / "rules.toml").stat().st_mode & 0o777) == "0o600"


@pytest.mark.parametrize(
    "value",
    ["", 'a"b', "a\\b", "a\nb\x7f\x01", "ñ€\U0001f600", True, 3, [],
     ["a", {"exact": ["*"]}], {"a b": 1}],
)  # fmt: skip
def test_toml_values_are_written_back_as_they_were(value):
    text = "x = " + rulefiles.toml_value(value)
    assert tomllib.loads(text)["x"] == value


def test_a_broken_link_for_the_package_folder_is_an_error(tmp_path):
    """Taken for "no folder", its denies would be lost."""
    (tmp_path / "rules.d").symlink_to(tmp_path / "gone")
    problems = []
    rulefiles.load(tmp_path, problems)
    assert len(problems) == 1 and "is a broken link" in problems[0]
    (tmp_path / "rules.d").unlink()
    problems = []
    rulefiles.load(tmp_path, problems)
    assert problems == []


def test_a_rule_for_a_password_without_a_user():
    from sesscred.editor.rules_edit import form_of, table_of
    from sesscred.rules import describe_rule

    rule = {"user": {"exact": ""}, "action": "allow"}
    text = '[[rule]]\nuser = { exact = "" }\naction = "allow"\n'
    rs = from_text(text)
    assert "no user @ " in describe_rule(rs.rules[0], rs.programs)
    assert table_of(form_of(rule)) == rule
    for user, wanted in (("", ALLOW), ("alice", ASK)):
        r = decide(rs.rules, rs.programs,
                   Request(requester(NAS).facts, "h", user))  # fmt: skip
        assert r.decision is wanted
    with pytest.raises(ConfigError):
        from_text('[[rule]]\nuser = ""\naction = "allow"\n')


def test_paths_with_home_and_links(tmp_path, monkeypatch):
    from sesscred import rules as R

    monkeypatch.setattr(R, "home", lambda: str(tmp_path))
    monkeypatch.setenv("HOME", "/elsewhere")  # never used
    real = tmp_path / "real" / "nas.sh"
    real.parent.mkdir()
    real.write_text("")
    (tmp_path / "bin").symlink_to(tmp_path / "real")
    for path in ("~/bin/nas.sh", "~/real/nas.sh"):
        rs = from_text(f'[program.n]\npath = "{path}"\n')
        program = rs.programs[None]["n"]
        assert program.path.text.startswith(str(tmp_path) + "/")
        for seen in (tmp_path / "bin" / "nas.sh", real):
            assert program.fits(step(str(seen))) == ((),), (path, seen)
    # A name a process gave itself is not resolved.
    program = from_text('[program.n]\npath = "~/real/nas.sh"\n').programs[
        None
    ]["n"]
    link = str(tmp_path / "bin" / "nas.sh")
    assert program.fits(step(link, verified=False)) == ()


def test_a_kind_that_fails_denies():
    class Broken(Kind):
        def check(self, request, memory):
            raise KeyError("x")

    KINDS["broken"] = Broken
    try:
        text = '[[rule]]\ntype = "broken"\naction = "allow"\n'
        r = ruling(text, requester(NAS))
        assert r.decision is DENY and r.possible == {DENY}
        assert r.explain() == (
            "rule 1 could not be checked (its kind broken failed: "
            "KeyError): deny"
        )
    finally:
        del KINDS["broken"]


def test_an_identity_only_from_a_recognizer_or_verified():
    """A process cannot take a recognizer's identity by its own name."""
    from sesscred.recognize import Recognized, Step

    text = '[program.app]\nname = "flatpak:org.example.App"\n' + (
        '[[rule]]\nprogram = "app"\naction = "allow"\n'
    )
    claim = step("flatpak:org.example.App", verified=False)
    assert ruling(text, requester(claim)).decision is ASK
    given = Step(
        claim.process,
        Recognized("program", "flatpak:org.example.App", (), False, "flatpak"),
    )
    assert ruling(text, requester(given)).decision is ALLOW


def test_change_follows_a_link_and_makes_the_folder(tmp_path):
    def add(data):
        data.setdefault("rule", []).append({"action": "deny"})

    real = tmp_path / "dotfiles" / "rules.toml"
    real.parent.mkdir()
    real.write_text('otherwise = "ask"\n')
    real.chmod(0o640)
    base = tmp_path / "conf"
    base.mkdir(mode=0o700)
    (base / "rules.toml").symlink_to(real)
    rulefiles.change(base, add, False)
    assert (base / "rules.toml").is_symlink()
    assert "deny" in real.read_text()
    assert oct(real.stat().st_mode & 0o777) == "0o640"
    fresh = tmp_path / "new" / "sesscred"
    rulefiles.change(fresh, add, None)
    assert oct(fresh.stat().st_mode & 0o777) == "0o700"
    assert oct((fresh / "rules.toml").stat().st_mode & 0o777) == "0o600"


def test_approving_without_tomlkit_keeps_the_old_file(
    tmp_path, monkeypatch, capsys
):
    """Without tomlkit the comments of rules.toml are lost: the command
    says so, and the file as it was stays as rules.toml.bak."""
    import sys

    from sesscred.cli import main

    os.chmod(tmp_path, 0o700)
    # Approved before, and changed since.
    text = f'# Mine.\n[approved]\n"50-backup.toml" = "{"0" * 64}"\n'
    put(tmp_path / "config.toml", "")
    put(tmp_path / "rules.toml", text)
    (tmp_path / "rules.d").mkdir(mode=0o700)
    put(tmp_path / "rules.d" / "50-backup.toml", PACKAGE)
    monkeypatch.setitem(sys.modules, "tomlkit", None)
    config = str(tmp_path / "config.toml")
    args = ["-c", config, "rule", "approve", "50-backup.toml", "--yes"]
    assert main(args) == 0
    out = capsys.readouterr().out
    assert "comments of rules.toml could not be kept" in out
    assert "rules.toml.bak" in out
    assert (tmp_path / "rules.toml.bak").read_text() == text
    assert "# Mine." not in (tmp_path / "rules.toml").read_text()
