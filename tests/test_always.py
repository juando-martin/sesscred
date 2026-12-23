"""Rules made from a confirmation: "Always…"."""

import tomllib
from types import SimpleNamespace

import pytest
from helpers import requester, step

from sesscred import rulefiles
from sesscred.always import CannotPropose, propose
from sesscred.errors import SesscredError
from sesscred.rules import Decision, Request, decide

ALLOW, ASK, DENY = Decision.ALLOW, Decision.ASK, Decision.DENY

NAS = step("/home/alice/bin/nas.sh", "--mount", "*")
RULES = """\
[program.backup]
path = "/home/alice/bin/backup.sh"

[[rule]]
program = "backup"
action = "allow"

[[rule]]
domain = "nas"
action = "ask"
"""


def write(tmp_path, text):
    path = tmp_path / "rules.toml"
    path.write_text(text)
    path.chmod(0o600)


def setup(tmp_path, text=RULES):
    if text is not None:
        write(tmp_path, text)
    problems = []
    rules = rulefiles.load(tmp_path, problems)
    assert problems == []
    return SimpleNamespace(rules_dir=tmp_path, rules=rules)


def asked(cfg, req, domain="nas", user="alice"):
    rs = cfg.rules
    ruling = decide(rs.rules, rs.programs, Request(req.facts, domain, user),
                    rs.otherwise)  # fmt: skip
    assert ruling.decision is ASK
    return ruling


def again(tmp_path, req, domain="nas", user="alice"):
    cfg = setup(tmp_path, None)
    rs = cfg.rules
    return decide(rs.rules, rs.programs, Request(req.facts, domain, user),
                  rs.otherwise)  # fmt: skip


@pytest.mark.parametrize("action,decision", [("allow", ALLOW),
                                             ("deny", DENY)])  # fmt: skip
def test_the_narrowest_rule_goes_above_the_one_that_asked(
    tmp_path, action, decision
):
    cfg = setup(tmp_path)
    req = requester(NAS, tool="sudo", command=("mount", "/mnt"),
                    origin="terminal")  # fmt: skip
    p = propose(cfg, req, "nas", "alice", asked(cfg, req))
    assert p.lines[0] == "Add a rule to rules.toml, before rule 2:"
    assert p.lines[2] == "  (a new program, nas.sh: /home/alice/bin/nas.sh)"
    assert p.add(action).startswith(f"Rule added: always {action}")
    data = tomllib.loads((tmp_path / "rules.toml").read_text())
    assert data["program"]["nas.sh"] == {"path": "/home/alice/bin/nas.sh"}
    rule = data["rule"][1]
    assert rule["program"] == "nas.sh"
    assert rule["args"] == {"exact": ["--mount", "*"]}  # literally
    assert (rule["tool"], rule["command"]) == (
        "sudo",
        {"exact": ["mount", "/mnt"]},
    )
    assert (rule["from"], rule["domain"], rule["user"]) == (
        "terminal", "nas", "alice")  # fmt: skip
    assert rule["action"] == action
    r = again(tmp_path, req)
    assert r.decision is decision and r.rule.index == 2
    other = requester(step("/home/alice/bin/nas.sh", "--mount", "x"),
                      tool="sudo", command=("mount", "/mnt"),
                      origin="terminal")  # fmt: skip
    assert again(tmp_path, other).decision is ASK  # other arguments


def test_without_a_rule_it_goes_at_the_end_and_reuses_a_program(tmp_path):
    cfg = setup(tmp_path, '[program.nas]\npath = "/home/alice/bin/nas.sh"\n')
    req = requester(NAS)
    p = propose(cfg, req, "nas", "", asked(cfg, req, user=None))
    assert p.lines[0] == "Add a rule to rules.toml, at the end of rules.toml:"
    p.add("allow")
    data = tomllib.loads((tmp_path / "rules.toml").read_text())
    assert list(data["program"]) == ["nas"]
    assert data["rule"][0]["program"] == "nas"
    assert data["rule"][0]["tool"] == "none"
    # A password without a user: not a rule for every user, and the
    # dialog says so.
    assert data["rule"][0]["user"] == {"exact": ""}
    assert "no user @ " in p.lines[1]
    assert again(tmp_path, req, user="").decision is ALLOW
    assert again(tmp_path, req, user="bob").decision is ASK
    assert again(tmp_path, req, user=None).provisional is False


def test_no_file_yet(tmp_path):
    cfg = setup(tmp_path, None)
    req = requester(NAS)
    propose(cfg, req, "nas", "alice", asked(cfg, req)).add("deny")
    assert again(tmp_path, req).decision is DENY


def test_what_cannot_be_a_rule(tmp_path):
    cfg = setup(tmp_path)
    req = requester(step("/home/alice/bin/nas.sh", verified=False))
    with pytest.raises(CannotPropose, match="not verified"):
        propose(cfg, req, "nas", "alice", asked(cfg, req))
    req = requester(NAS)
    ruling = asked(cfg, req)
    write(tmp_path, RULES + "\n")
    with pytest.raises(CannotPropose, match="changed since"):
        propose(cfg, req, "nas", "alice", ruling)


def test_a_change_meanwhile_adds_nothing(tmp_path):
    cfg = setup(tmp_path)
    req = requester(NAS)
    p = propose(cfg, req, "nas", "alice", asked(cfg, req))
    write(tmp_path, RULES + "\n")
    with pytest.raises(SesscredError, match="nothing was added"):
        p.add("allow")
    assert (tmp_path / "rules.toml").read_text() == RULES + "\n"


def test_warnings_are_shown(tmp_path):
    """The narrowest rule for a request with no program can hide a rule
    as narrow as itself."""
    text = (
        '[[rule]]\nprogram = "none"\ntool = "none"\nfrom = "unknown"\n'
        'domain = "nas"\nuser = "alice"\naction = "ask"\n'
    )
    cfg = setup(tmp_path, text)
    req = requester()
    p = propose(cfg, req, "nas", "alice", asked(cfg, req))
    assert p.lines[0].endswith("before rule 1:")
    assert any(line.startswith("Warning: rule 2") for line in p.lines), p.lines


def test_from_the_engine(write_config):
    """A confirmation offers "Always…"; "Always allow" adds the rule and
    allows this request; the next one is not asked."""
    from sesscred.cache.memory import MemoryCache
    from sesscred.config import load
    from sesscred.engine import Engine, Status
    from sesscred.prompt import ALWAYS, NO, YES, Prompter
    from sesscred.stores import Found, Reader, register, unregister

    class User(Prompter):
        name, has_more, has_always = "user", True, True

        def __init__(self, *choices):
            self.choices, self.asked = list(choices), []

        @classmethod
        def usable(cls):
            return True

        def ask_credentials(self, req):
            return None

        def confirm(self, req):
            return False

        def choose(self, req, extra=None, more=None, always=None):
            self.asked.append((req, always))
            return self.choices.pop(0) if self.choices else NO

        def ask_text(self, req, secret=True):
            return None

    class Vault(Reader):
        def find(self, domain, user, lookup):
            return Found("alice", "from-vault", "NAS")

    path = write_config('[defaults]\nstores = ["vault"]\n',
                        rules='otherwise = "ask"\n')  # fmt: skip
    req = requester(NAS, tool="sudo", command=("mount",), origin="terminal")
    register("vault", Vault)
    try:
        user = User(ALWAYS, YES)
        e = Engine(load(path), cache=MemoryCache(), prompter=user,
                   requester=req)  # fmt: skip
        assert e.get("nas", "alice").status is Status.OK
        assert [a for _, a in user.asked] == ["Always…", None]
        assert 'action = "allow"' in (path.parent / "rules.toml").read_text()
        user = User()
        e = Engine(load(path), cache=MemoryCache(), prompter=user,
                   requester=req)  # fmt: skip
        assert e.get("nas", "alice").status is Status.OK
        assert user.asked == []
        e = Engine(load(path), cache=MemoryCache(), prompter=user,
                   requester=req)  # fmt: skip
        assert e.get("db", "alice").status is not Status.OK  # asked: no
        assert user.asked[0][1] == "Always…"
    finally:
        unregister("vault")


def test_an_empty_rules_file(tmp_path):
    cfg = setup(tmp_path, "")
    req = requester(NAS)
    propose(cfg, req, "nas", "alice", asked(cfg, req)).add("deny")
    assert again(tmp_path, req).decision is DENY


def test_comments_are_kept(tmp_path):
    text = "# My rules.\n" + RULES.replace(
        "[[rule]]\ndomain", "# Ask for the NAS.\n[[rule]]\ndomain"
    )
    cfg = setup(tmp_path, text)
    req = requester(NAS, tool="sudo", command=("mount",))
    propose(cfg, req, "nas", "alice", asked(cfg, req)).add("allow")
    after = (tmp_path / "rules.toml").read_text()
    assert after.startswith("# My rules.\n")
    assert "# Ask for the NAS.\n[[rule]]\ndomain" in after
    assert after.index("nas.sh") < after.index("# Ask for the NAS.")
    assert again(tmp_path, req).decision is ALLOW


def test_comments_that_cannot_be_kept(tmp_path, monkeypatch, caplog):
    """The dialog says so before the rule is added, and the old file is
    kept, beside any other rules.toml.bak."""
    text = '# Mine.\nrule = [{ domain = "x", action = "ask" }]\n'
    cfg = setup(tmp_path, text)
    req = requester(NAS)
    (tmp_path / "rules.toml.bak").write_text("another\n")
    p = propose(cfg, req, "nas", "alice", asked(cfg, req))
    assert any(
        "comments of rules.toml cannot" in line
        and line.endswith("kept as rules.toml.bak2")
        for line in p.lines
    )
    p.add("allow")
    new = (tmp_path / "rules.toml").read_text()
    assert "# Mine." not in new and "nas.sh" in new
    assert (tmp_path / "rules.toml.bak").read_text() == "another\n"
    assert (tmp_path / "rules.toml.bak2").read_text() == text
    assert "rules.toml.bak2" in caplog.text


def test_comments_that_can_be_kept(tmp_path):
    cfg = setup(tmp_path, "# Mine.\n" + RULES)
    req = requester(NAS)
    p = propose(cfg, req, "nas", "alice", asked(cfg, req))
    assert not any("comments" in line for line in p.lines)
    p.add("allow")
    assert "# Mine." in (tmp_path / "rules.toml").read_text()
    assert not (tmp_path / "rules.toml.bak").exists()


def test_a_link_is_not_the_backup(tmp_path):
    """A rules.toml.bak that leads to rules.toml would lose the comments
    with it."""
    text = '# Mine.\nrule = [{ domain = "x", action = "ask" }]\n'
    cfg = setup(tmp_path, text)
    (tmp_path / "rules.toml.bak").symlink_to("rules.toml")
    req = requester(NAS)
    propose(cfg, req, "nas", "alice", asked(cfg, req)).add("allow")
    assert (tmp_path / "rules.toml.bak2").read_text() == text
