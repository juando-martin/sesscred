# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""``[[question]]`` and ``credentials.d`` (DESIGN §10.7, §13.4)."""

import contextlib
import io
import os
import sys
import time
import tomllib

import pytest

from fakeproc import add
from sesscred import askpass, cli, config, engine, process, questions
from sesscred.cache.memory import MemoryCache
from sesscred.errors import ConfigError
from sesscred.process import read_process
from sesscred.prompt import Answer
from sesscred.questions import NoAnswer
from sesscred.stores import Found, Saved
from sesscred.stores.keepassxc import KeePassXCStore
from sesscred.stores.secretservice import SecretServiceStore
from sesscred.ui import Form, Text, Type, YesNo
from sesscred.ui.base import UI

SOURCE = """
[[question]]
text = '''vaultbox: passphrase of the source folder (?P<path>/.+), to .+:'''
domain = "{path}[vaultbox]"
"""
KPXC_BLOCK = """
[[credential]]
domain = "*[vaultbox]"
stores = ["keepassxc"]
keepassxc = { url = "https://vault.example.com", title = "Vault" }
cache = false
"""
PROMPT = "vaultbox: passphrase of the source folder /srv/data, to nas: "


def ask_text(text="p (?P<x>.+):", domain="{x}[box]", more=""):
    return f"[[question]]\ntext = '''{text}'''\ndomain = \"{domain}\"\n{more}"


def meant(text, prompt):
    """(domain, user) that a configuration's questions make of a
    prompt."""
    kind = askpass.configured(prompt, config.parse(text).questions)
    return kind.domain, kind.user


# Checking ------------------------------------------------------------------


@pytest.mark.parametrize(
    "text,why",
    [
        (ask_text("p (?P<x>.+"), "not a valid regular expression"),
        (ask_text("(a" + "b" * 1000 + ")"), "longer than 1000"),
        (ask_text(domain="{y}[box]"), 'text has no group "y"'),
        (ask_text(more='user = "{who}"'), 'user: text has no group "who"'),
        (ask_text(more='user = ""'), "user: "),
        (ask_text(domain=""), "domain: "),
        (ask_text(domain="{x}"), "in brackets"),
        (ask_text(domain="{x}[box"), "in brackets"),
        (ask_text(domain="{x}[{x}]"), "in brackets"),
        (ask_text(domain="{x}[box]{x}"), "in brackets"),
        (ask_text(domain="{x}[sudo]"), "sudo, ssh and git"),
        (ask_text(domain="{x}[SSH]"), "sudo, ssh and git"),
        (ask_text(domain="{x}[http]"), "sudo, ssh and git"),
        (ask_text(domain="*{x}[box]"), '"*"'),
        (ask_text(domain="{x[box]"), "expected {group}"),
        (ask_text(domain="{0}[box]"), "expected {group}"),
        (ask_text(more="stores = []"), 'unknown key "stores"'),
        ('[[question]]\ntext = "a"\n', 'missing required key "domain"'),
        ('[[question]]\ndomain = "[a]"\n', 'missing required key "text"'),
        ("[question]\n", "write [[question]]"),
        ("question = 1\n", "must be [[question]]"),
    ],
)
def test_bad_questions(text, why):
    with pytest.raises(ConfigError) as e:
        config.parse(text)
    assert len(e.value.problems) == 1 and why in e.value.problems[0]


# What a prompt means -------------------------------------------------------


def test_the_whole_prompt_must_match(monkeypatch):
    monkeypatch.setattr(askpass, "login_name", lambda: "me")
    assert meant(SOURCE, PROMPT) == ("/srv/data[vaultbox]", "me")
    for other in (
        "vaultbox: new passphrase for the source folder /srv/data, to nas:",
        "x" + PROMPT,
        PROMPT + "x",
        PROMPT.replace("/srv", "\n/srv"),
        "",
    ):
        assert meant(SOURCE, other) == (None, None), other


def test_the_user_and_braces():
    q = ask_text("(?P<u>.+)@(?P<x>.+):", "{{{x}}}[box]", 'user = "{u}"')
    assert meant(q, "alice@nas:") == ("{nas}[box]", "alice")
    fixed = ask_text(more='user = "bob"')
    assert meant(fixed, "p nas:") == ("nas[box]", "bob")


def test_the_first_question_that_matches():
    both = ask_text(domain="{x}[one]") + ask_text(domain="{x}[two]")
    assert meant(both, "p nas:")[0] == "nas[one]"


@pytest.mark.parametrize(
    "value,why",
    [
        ("*", "any text"),
        ("/srv/*", "any text"),
        ("a\tb", "cannot be seen"),
        ("a\u2028b", "cannot be seen"),
        ("a\u202eb", "cannot be seen"),  # turns the text around
        ("a\u200bb", "cannot be seen"),
        ("a\udce9b", "cannot be seen"),  # an undecodable byte
        (" /srv", "a space"),
        ("a" * 300, "longer than 255"),
    ],
)
def test_values_that_could_mean_another_password(value, why):
    with pytest.raises(NoAnswer, match=why):
        meant(ask_text("(?s)p (?P<x>.+):"), f"p {value}:")


def test_a_group_that_captured_nothing():
    q = ask_text("p(?: (?P<x>.*))?:")
    for prompt in ("p:", "p :"):
        with pytest.raises(NoAnswer, match="captured nothing"):
            meant(q, prompt)


@pytest.mark.parametrize("path", ["/a[ssh]", "/a[sudo]", "/[b]/c", "nas[ssh]"])
def test_brackets_in_a_path_are_literal(path):
    """The question's own ending comes last, so sudo's and ssh's
    passwords, and blocks for them, are never meant."""
    text = (
        ask_text()
        + '[[credential]]\ndomain = ["*[ssh]", "*[sudo]"]\ncache = "5m"\n'
        + f'[[credential]]\ndomain = "{path}[box]"\ncache = "1h"\n'
    )
    domain, _ = meant(text, f"p {path}:")
    assert domain == f"{path}[box]"
    assert config.parse(text).resolve(domain).block.index == 2


def test_a_slow_expression_is_stopped():
    slow = config.parse(ask_text("(?P<x>(a+)+)b")).questions
    begin = time.monotonic()
    with pytest.raises(NoAnswer, match="more than 0.3 seconds"):
        questions.match(slow, "a" * 60, timeout=0.3)
    assert time.monotonic() - begin < 5
    with pytest.raises(ChildProcessError):  # killed, and reaped
        os.waitpid(-1, os.WNOHANG)


def test_a_long_prompt_is_not_compared():
    q = config.parse(ask_text()).questions
    longest = "p " + "a" * (questions.MAX_PROMPT - 3) + ":"
    assert questions.match(q, longest)[1] == {"x": longest[2:-1]}
    with pytest.raises(NoAnswer, match="longer than 4096"):
        questions.match(q, longest + ":")


# The helper ------------------------------------------------------------------


class Person(UI):
    """Answers each kind of question as told, and keeps them."""

    name = "person"

    def __init__(self):
        self.asked = []
        self.password = "typed"
        self.saves = True

    def ask(self, q):
        self.asked.append(q)
        if isinstance(q, Type):
            return Answer(q.user or "someone", self.password)
        if isinstance(q, Text):
            return "free text"
        if isinstance(q, Form):
            if not self.saves:
                return None
            return {f.key: f.default for f in q.fields}
        if isinstance(q, YesNo):
            return True
        return None

    def kinds(self):
        out = [type(q).__name__ for q in self.asked]
        self.asked.clear()
        return out


class Helper:
    """``sesscred-askpass`` run by a program, with fake stores."""

    def __init__(self, tmp_path, monkeypatch):
        self.tmp_path, self.monkeypatch = tmp_path, monkeypatch
        self.person, self.cache = Person(), MemoryCache()
        self.calls, self.stored = [], {}
        self.parent(50)
        monkeypatch.setattr(process, "is_alive", lambda pid, start: True)
        monkeypatch.setattr(engine, "is_alive", lambda pid, start: True)
        monkeypatch.setattr(engine, "open_cache", lambda *a: self.cache)
        monkeypatch.setattr(engine.Engine, "ui",
                            property(lambda _: self.person))  # fmt: skip
        for name, cls in (("keepassxc", KeePassXCStore),
                          ("secretservice", SecretServiceStore)):  # fmt: skip
            self.fake(name, cls)

    def fake(self, name, cls):
        def find(store, domain, user, lookup):
            self.calls.append((name, "find", domain, lookup))
            password = self.stored.get(name)
            return password and Found(user, password, "Entry")

        def save(store, domain, user, password, lookup, values):
            self.calls.append((name, "save", domain, password))
            self.stored[name] = password
            return Saved("ref", "Entry")

        patch = self.monkeypatch.setattr
        patch(cls, "find", find)
        patch(cls, "save", save)
        patch(cls, "save_fields", lambda *a: [])

    def parent(self, pid, argv=("vaultbox", "seal"), comm="vaultbox"):
        proc = self.tmp_path / f"proc-{pid}-{comm}"
        add(proc, pid, 1, list(argv), exe=f"/usr/bin/{comm}", comm=comm)
        found = read_process(pid, proc=str(proc))
        self.monkeypatch.setattr(process, "process_chain", lambda _: [found])

    def __call__(self, prompt, path):
        out = io.StringIO()  # not a terminal
        with contextlib.redirect_stdout(out):
            status = askpass.run(prompt, config=path)
        return out.getvalue().rstrip("\n") if status == 0 else None

    def told(self):
        out, self.calls[:] = list(self.calls), []
        return out


@pytest.fixture
def helper(tmp_path, monkeypatch):
    monkeypatch.setattr(askpass, "login_name", lambda: "me")
    return Helper(tmp_path, monkeypatch)


def test_a_password_from_the_store_named(helper, write_config):
    path = write_config(SOURCE + KPXC_BLOCK)
    helper.stored["keepassxc"] = "from kpxc"
    assert helper(PROMPT, path) == "from kpxc"
    lookup = {"url": "https://vault.example.com", "title": "Vault"}
    assert helper.told() == [
        ("keepassxc", "find", "/srv/data[vaultbox]", lookup)
    ]
    assert helper.person.kinds() == [] and not helper.cache.entries()
    # The question about a new one is another: a plain window.
    new = "vaultbox: new passphrase for the source folder /srv/data, to nas:"
    assert helper(new, path) == "free text"
    assert helper.told() == [] and helper.person.kinds() == ["Text"]


def test_rules_decide_and_the_question_is_shown(helper, write_config):
    config_text = SOURCE + KPXC_BLOCK
    helper.stored["keepassxc"] = "from kpxc"
    deny = write_config(config_text, "deny.toml", 'otherwise = "deny"\n')
    assert helper(PROMPT, deny) is None and helper.person.kinds() == []
    ask = write_config(config_text, "ask.toml", 'otherwise = "ask"\n')
    assert helper(PROMPT, ask) is None  # Person refuses what it asks
    (question,) = helper.person.asked
    assert type(question).__name__ == "Confirm"
    assert question.subject.question == PROMPT.strip()


def test_the_question_shown_is_made_safe(helper, write_config):
    from sesscred.wording import lines

    path = write_config(ask_text("(?s)p (?P<x>\\S+) .*:"))
    helper("p nas \x1b[2J\nIt is safe" + "!" * 500 + ":", path)
    (question,) = helper.person.asked
    line = lines(question.subject)[-1]
    assert line.startswith("Its question: “p nas ?[2J?It is safe!")
    assert len(line) < 400


def test_asked_again_means_wrong(helper, write_config, monkeypatch):
    path = write_config(SOURCE + KPXC_BLOCK)
    helper.stored["keepassxc"] = "stored"
    now = [time.time()]
    monkeypatch.setattr(askpass.time, "time", lambda: now[0])
    assert helper(PROMPT, path) == "stored"
    # Much later, or another process: it is only needed again.
    now[0] += askpass.ASKED_AGAIN + 1
    assert helper(PROMPT, path) == "stored"
    helper.parent(51)
    assert helper(PROMPT, path) == "stored"
    assert helper.person.kinds() == []
    now[0] += 5
    assert helper(PROMPT, path) == "typed"  # the same process, again
    assert helper.person.asked[0].retry


def test_two_questions_for_one_password_are_no_retry(helper, write_config):
    path = write_config(ask_text("(open|close) (?P<x>.+):") + KPXC_BLOCK)
    path.write_text(path.read_text().replace("*[vaultbox]", "*[box]"))
    helper.stored["keepassxc"] = "right"
    assert helper("open nas:", path) == "right"
    assert helper("close nas:", path) == "right"
    assert helper.person.kinds() == []


def test_a_question_refused_is_no_answer(helper, write_config):
    path = write_config(SOURCE + "[defaults]\n")
    helper.person.password = "a\nb"  # refused by the helper
    assert helper(PROMPT, path) is None
    helper.person.password = "typed"
    helper.cache = MemoryCache()
    helper.person.asked.clear()
    assert helper(PROMPT, path) == "typed"
    assert not helper.person.asked[0].retry


def test_saving_says_that_nothing_proved_it(helper, write_config):
    path = write_config(SOURCE + '[defaults]\nsave = ["secretservice"]\n')
    assert helper(PROMPT, path) == "typed"
    form = helper.person.asked[-1]
    assert isinstance(form, Form) and "It may be wrong" in form.message
    (when,) = [f for f in form.fields if f.key == "when"]
    assert when.default == engine.WHEN_NOW
    assert helper.told()[-1][:2] == ("secretservice", "save")


def test_a_program_that_ends_does_not_save(helper, write_config, monkeypatch):
    """ "When it works" waits for another process to use it again: the
    program ends after a wrong passphrase too."""
    path = write_config(SOURCE + '[defaults]\nsave = ["secretservice"]\n')
    later = engine.WHEN_WORKS
    fields = {"when": later}
    real = helper.person.ask
    monkeypatch.setattr(
        helper.person, "ask",
        lambda q: fields if isinstance(q, Form) else real(q),
    )  # fmt: skip
    assert helper(PROMPT, path) == "typed"
    monkeypatch.setattr(engine, "is_alive", lambda pid, start: False)
    fields["when"] = later
    assert helper("something else:", path) == "free text"
    assert ("secretservice", "save") not in [c[:2] for c in helper.told()]
    helper.parent(51)
    assert helper(PROMPT, path) == "typed"
    assert helper.told()[-1][:2] == ("secretservice", "save")


def test_only_the_store_a_block_names(helper, write_config):
    """A host key's passphrase: never looked up in, or offered to,
    KeePassXC, whatever [defaults] says."""
    path = write_config("""
[defaults]
stores = ["keepassxc"]
save = ["keepassxc"]
[[credential]]
domain = "/etc/ssh/ssh_host_ed25519_key[ssh]"
stores = ["secretservice"]
save = ["secretservice"]
""")
    helper.stored["keepassxc"] = "not this one"
    helper.parent(50, ("ssh-keygen", "-y"), "ssh-keygen")
    prompt = "Enter passphrase for key '/etc/ssh/ssh_host_ed25519_key': "
    assert helper(prompt, path) == "typed"
    # Asked again: the retry's update or save goes there too.
    helper.person.password = "typed better"
    assert helper(prompt, path) == "typed better"
    assert {c[0] for c in helper.told()} == {"secretservice"}
    for q in helper.person.asked:
        assert "keepassxc" not in getattr(q, "message", "").lower()


def test_sudo_and_ssh_first_and_without_a_child(
    helper, write_config, monkeypatch
):
    def no_child(*a):
        raise AssertionError("no child process is needed")

    monkeypatch.setattr(questions, "_in_child", no_child)
    monkeypatch.setattr(askpass, "short_hostname", lambda: "box")
    everything = write_config(ask_text("(?P<x>.+)"))
    helper.parent(50, ("ssh", "nas"), "ssh")
    helper("alice@nas's password: ", everything)
    helper.parent(51, ("sudo", "-A", "ls"), "sudo")
    helper("[sudo] password for me: ", everything)
    helper("Verification code: ", everything)  # PAM's: never kept
    domains = [q.subject and q.subject.domain for q in helper.person.asked]
    assert domains == ["nas[ssh]", "box[sudo]", None]
    helper.parent(52)
    assert helper(PROMPT, write_config("", "none.toml")) == "free text"


def test_a_value_refused_gets_a_plain_window(helper, write_config, caplog):
    path = write_config(ask_text())
    assert helper("p /srv/*:", path) == "free text"
    (question,) = helper.person.asked
    assert isinstance(question, Text) and "any text" in caplog.text
    assert "No stored password is used" in question.details.notes[0]


# credentials.d ---------------------------------------------------------------


@pytest.fixture
def files(write_config):
    """A configuration whose ``credentials.d`` is written by
    ``files.add(name, text)``."""

    class Files:
        path = write_config("[defaults]\nstores = ['keepassxc']\n")
        directory = path.parent / "credentials.d"

        def add(self, name, text):
            self.directory.mkdir(mode=0o700, exist_ok=True)
            file = self.directory / name
            file.write_text(text)
            file.chmod(0o600)
            return file

        def cli(self, *args):
            return cli.main(["-c", str(self.path), "config", *args])

    return Files()


def test_an_unapproved_file_leaves_only_typing(helper, files, capsys):
    """Without its block, [defaults] would look it up in KeePassXC."""
    helper.stored["keepassxc"] = "not this one"
    text = '[[credential]]\ndomain = "nas[ssh]"\nuser = "alice"\n'
    text += 'stores = ["secretservice"]\nsave = ["secretservice"]\n'
    files.add("50-nas.toml", text + SOURCE)
    helper.parent(50, ("ssh", "nas"), "ssh")
    prompt = "alice@nas's password: "
    assert helper(prompt, files.path) == "typed"
    assert helper.told() == [] and not helper.cache.entries()
    (asked,) = helper.person.asked
    assert not asked.stored and "is not approved" in asked.details.notes[0]
    helper.person.asked.clear()
    # Its questions get the plain window, which says why.
    assert helper(PROMPT, files.path) == "free text"
    (note,) = helper.person.asked[-1].details.notes
    assert "50-nas.toml matches, but that file is not approved" in note
    assert "sesscred config approve 50-nas.toml" in note
    assert files.cli("approve", "50-nas.toml", "--yes") == 0
    out = capsys.readouterr().out
    assert 'domain = "nas[ssh]"' in out and "passphrase of the source" in out
    helper.stored["secretservice"] = "that one"
    helper.parent(51, ("ssh", "nas"), "ssh")
    assert helper(prompt, files.path) == "that one"
    assert [c[0] for c in helper.told()] == ["secretservice"]
    assert helper(PROMPT, files.path) == "not this one"  # [defaults]


def test_what_was_cached_is_not_given_while_a_file_waits(helper, files):
    from sesscred.cache import make_entry

    helper.cache.put(make_entry("nas[ssh]", "alice", "old", "prompt"))
    file = '[[credential]]\ndomain = "nas[ssh]"\n'
    files.add("50-nas.toml", file)
    helper.parent(50, ("ssh", "nas"), "ssh")
    assert helper("alice@nas's password: ", files.path) == "typed"
    cfg = config.load(files.path)
    eng = engine.Engine(cfg, cache=helper.cache, ui=helper.person)
    assert not eng.save("nas[ssh]", "alice").ok


def test_approval_is_of_the_contents(files):
    first = '[[credential]]\ndomain = "one"\n'
    file = files.add("50-a.toml", first)

    def approved():
        cfg = config.load(files.path)
        return [f.approved for f in cfg.credential_files]

    assert approved() == [False]
    assert files.cli("approve", "50-a.toml", "-y") == 0
    assert approved() == [True]
    file.write_text(first + "# changed\n")
    assert approved() == [False]
    # Gone, and then another file of that name.
    file.unlink()
    assert approved() == []
    files.add("50-a.toml", '[[credential]]\ndomain = "*"\n')
    assert approved() == [False]
    # A file of rules.d of the same name is another file.
    rules = files.path.parent / "rules.d"
    rules.mkdir(mode=0o700)
    (rules / "50-a.toml").write_text("")
    assert [p.approved for p in config.load(files.path).rules.packages] == [
        False
    ]


def test_approve_goes_through_those_that_wait(files, monkeypatch, capsys):
    for name in ("10-a", "20-b", "30-c"):
        files.add(f"{name}.toml", f'[[credential]]\ndomain = "{name}"\n')
    rules = files.path.parent / "rules.toml"
    rules.write_text("# mine\n" + rules.read_text())
    assert files.cli("approve") == 2  # no terminal to ask in
    assert files.cli("approve", "--yes") == 2  # never all of them unseen
    assert files.cli("approve", "no.toml", "--yes") == 2
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    answers = iter(["y", "", "y"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    assert files.cli("approve") == 1  # one was not
    cfg = config.load(files.path)
    assert [f.name for f in cfg.waiting_files()] == ["credentials.d/20-b.toml"]
    assert rules.read_text().startswith("# mine\n")
    capsys.readouterr()
    assert files.cli("check") == 0
    out = capsys.readouterr().out
    assert "20-b.toml: 1 credential, 0 questions, NOT APPROVED" in out
    assert "10-a.toml: 1 credential, 0 questions, approved" in out


def test_the_order_of_files(files):
    files.path.write_text('[[credential]]\ndomain = "a"\n' + ask_text())
    both = '[[credential]]\ndomain = ["a", "b"]\ncache = "{}"\n'
    files.add("20-x.toml", both.format("2h") + ask_text(domain="{x}[z]"))
    files.add("10-x.toml", both.format("1h"))
    files.add(".10-x.toml.swp", "not TOML")
    for name in ("10-x.toml", "20-x.toml"):
        files.cli("approve", name, "-y")
    cfg = config.load(files.path)
    assert cfg.resolve("a").block.file is None
    assert cfg.resolve("b").policy.cache == 3600
    assert cfg.resolve("b").policy.origins["cache"] == (
        "block #1 of credentials.d/10-x.toml"
    )
    assert [q.file for q in cfg.questions] == [
        None, "credentials.d/20-x.toml"
    ]  # fmt: skip


@pytest.mark.parametrize(
    "text,why",
    [
        ("[defaults]\n", "does not belong here"),
        ("not TOML", "invalid TOML"),
        ('[[credential]]\ndomain = "a"\nstore = 1\n', "unknown key"),
        ('[[credential]]\ndomain = "a"\nstores = ["x"]\n', "no store named"),
        (ask_text("("), "not a valid regular expression"),
        ("[credential]\n", "write [[credential]]"),
    ],
)
def test_a_problem_in_a_file_stops(files, text, why):
    files.add("50-x.toml", text)
    with pytest.raises(ConfigError) as e:
        config.load(files.path)
    assert "50-x.toml" in str(e.value) and why in str(e.value)


def test_unsafe_files_stop(files):
    file = files.add("50-x.toml", "")
    config.load(files.path)
    file.chmod(0o620)
    with pytest.raises(ConfigError, match="writable by group"):
        config.load(files.path)
    file.unlink()
    file.symlink_to("nowhere")
    with pytest.raises(ConfigError, match="broken link"):
        config.load(files.path)
    file.unlink()
    files.directory.chmod(0o777)
    with pytest.raises(ConfigError, match="writable by group"):
        config.load(files.path)
    files.directory.rmdir()
    files.directory.symlink_to("nowhere")
    with pytest.raises(ConfigError, match="broken link"):
        config.load(files.path)


def test_without_a_main_file(isolated_env):
    base = isolated_env / "config" / "sesscred"
    (base / "credentials.d").mkdir(mode=0o700, parents=True)
    (base / "credentials.d" / "a.toml").write_text(ask_text())
    cfg = config.load()
    assert cfg.path is None and len(cfg.questions) == 1
    assert cli.main(["config", "approve", "a.toml", "-y"]) == 0
    assert config.load().questions[0].approved


def test_a_stored_entry_remembered_goes_to_the_main_file(files):
    pytest.importorskip("tomlkit")
    from sesscred import pointing

    file = files.add("50-x.toml", '[[credential]]\ndomain = "*.example.com"\n'
                     'cache = "1h"\nsave = ["secretservice"]\n')  # fmt: skip
    files.cli("approve", "50-x.toml", "-y")
    before = file.read_text()
    cfg = config.load(files.path)
    res = cfg.resolve("nas.example.com", "alice")
    pointing.plan(cfg, res, "alice", "keepassxc", "box.example.com").save()
    assert file.read_text() == before
    (block,) = tomllib.loads(files.path.read_text())["credential"]
    assert block == {
        "domain": "nas.example.com", "user": "alice", "cache": "1h",
        "save": ["secretservice"], "keepassxc": "box.example.com",
    }  # fmt: skip
    after = config.load(files.path).resolve("nas.example.com", "alice")
    assert after.block.file is None and after.policy.cache == 3600


# config question ------------------------------------------------------------


def test_config_question(files, capsys, monkeypatch):
    monkeypatch.setattr(askpass, "login_name", lambda: "me")
    files.path.write_text(SOURCE + KPXC_BLOCK)

    def show(text):
        status = files.cli("question", text)
        return status, capsys.readouterr().out

    status, out = show(PROMPT)
    assert status == 0
    for line in (
        "Matching question: [[question]] #1",
        "Domain: /srv/data[vaultbox]",
        "User: me",
        "Matching block: [[credential]] #1",
        "sesscred forget '/srv/data[vaultbox]' me",
    ):
        assert line in out
    status, out = show("vaultbox: new passphrase for /srv/data:")
    assert status == 1 and "No question matches" in out
    status, out = show(PROMPT.replace("data", "*"))
    assert status == 1 and 'contains "*"' in out
    status, out = show("alice@nas's password:")
    assert status == 0 and "Domain: nas[ssh]" in out
    files.path.write_text("")
    files.add("50-v.toml", SOURCE)
    status, out = show(PROMPT)
    assert status == 1 and "config approve 50-v.toml" in out


def test_the_editor_shows_and_keeps_them(files):
    pytest.importorskip("tomlkit")
    from sesscred.editor import credentials as C
    from sesscred.editor.model import Model

    main = '# Mine.\n[[credential]]\ndomain = "one"\n' + SOURCE + "# End.\n"
    files.path.write_text(main)
    files.add("50-x.toml", '[[credential]]\ndomain = "two"\ncache = false\n')
    model = Model(str(files.path))
    assert [b.title for b in C.blocks(model.cfg)] == ["one"]
    block, question = C.shown(model.cfg)
    assert (
        block.title == "two  (not approved)" and "cache = false" in block.lines
    )
    assert "is not approved" in block.lines[-1]
    assert question.name == "Question #1"
    change = C.Change(
        model, lambda f: f.set(("credential", 0), "cache", "1h")
    )  # fmt: skip
    assert change.config().questions and SOURCE in change.file.text


# Changes while something waits (the review of 2026-12) ----------------------


def saving_later(helper, monkeypatch, path):
    """Answer PROMPT, to be saved "when it works"; then another process
    is the one that asks."""
    real = helper.person.ask
    monkeypatch.setattr(
        helper.person, "ask",
        lambda q: {"when": engine.WHEN_WORKS} if isinstance(q, Form)
        else real(q),
    )  # fmt: skip
    assert helper(PROMPT, path) == "typed"
    assert not [c for c in helper.told() if c[1] == "save"]
    (entry,) = helper.cache.entries()
    assert entry.pending
    helper.parent(51)


SAVED_IN = """
[[credential]]
domain = "*[vaultbox]"
stores = []
save = ["{}"]
"""


def saved(helper):
    return [c[0] for c in helper.told() if c[1] == "save"]


def test_a_pending_save_waits_for_approval(helper, files, monkeypatch):
    files.path.write_text(SOURCE)
    text = SAVED_IN.format("secretservice")
    file = files.add("50-v.toml", text)
    files.cli("approve", "50-v.toml", "-y")
    saving_later(helper, monkeypatch, files.path)
    file.write_text(text + "# changed\n")
    cfg = config.load(files.path)
    eng = engine.Engine(cfg, cache=helper.cache, ui=helper.person)
    hit = helper.cache.get("/srv/data[vaultbox]", "me")
    # Said to work, as git does; and judged by sudo's or ssh's end.
    assert eng.put(hit.domain, hit.user, hit.password, works=True).ok
    assert saved(helper) == []
    assert helper.cache.get(hit.domain, hit.user).pending  # it waits
    files.cli("approve", "50-v.toml", "-y")
    assert helper(PROMPT, files.path) == "typed"
    assert saved(helper) == ["secretservice"]


def test_a_pending_save_to_a_store_not_allowed_any_more(
    helper, write_config, monkeypatch, caplog
):
    path = write_config(SOURCE + SAVED_IN.format("keepassxc"))
    saving_later(helper, monkeypatch, path)
    path.write_text(SOURCE + SAVED_IN.format("secretservice"))
    assert helper(PROMPT, path) == "typed"
    assert saved(helper) == [] and "does not allow it" in caplog.text
    (entry,) = helper.cache.entries()
    assert not entry.pending  # dropped, not tried for ever


def test_a_pending_save_goes_by_the_request_it_was_made_for(
    helper, write_config
):
    """The request, which named no user, was for the first block; the
    user typed has another one, that does not save."""
    from dataclasses import replace

    from sesscred.cache import make_entry

    cfg = config.load(
        write_config(
            '[[credential]]\ndomain = "nas"\nuser = "bob"\n'
            'save = ["secretservice"]\n'
            '[[credential]]\ndomain = "nas"\nuser = "carol"\n'
        )
    )
    eng = engine.Engine(cfg, cache=helper.cache, ui=helper.person)
    pending = eng._pending("secretservice", {}, cfg.resolve("nas"))
    entry = make_entry("nas", "carol", "pw", "prompt")
    entry = replace(entry, pending=pending)
    helper.cache.put(entry)
    assert eng._commit(entry) == "secretservice"


@pytest.mark.parametrize("when", ["planning", "saving"])
def test_a_block_is_not_copied_from_a_file_that_changed(files, when):
    pytest.importorskip("tomlkit")
    from sesscred import pointing
    from sesscred.errors import SesscredError

    text = '[[credential]]\ndomain = "nas"\ncache = "1h"\n'
    file = files.add("50-x.toml", text)
    files.cli("approve", "50-x.toml", "-y")
    before = files.path.read_text()
    cfg = config.load(files.path)
    res = cfg.resolve("nas", "alice")
    if when == "planning":
        file.write_text(text + "save = ['keepassxc']\n")
        assert pointing.plan(cfg, res, "alice", "keepassxc", "x") is None
        # Approved again: still not the one the request was resolved with.
        files.cli("approve", "50-x.toml", "-y")
        assert pointing.plan(cfg, res, "alice", "keepassxc", "x") is None
        return
    for change in (
        lambda: file.write_text(text + "# changed\n"),
        lambda: file.unlink(),
    ):
        plan = pointing.plan(cfg, res, "alice", "keepassxc", "x")
        assert plan is not None
        change()
        with pytest.raises(SesscredError, match="changed meanwhile"):
            plan.save()
        assert files.path.read_text() == before
        file.write_text(text)


def test_approval_shows_everything(files, capsys):
    names = [f"host{i}.example.com" for i in range(1000)]
    domains = ", ".join(f'"{n}"' for n in [*names, "a\u202eb", "*"])
    files.add("50-x.toml", f"[[credential]]\ndomain = [{domains}]\n")
    assert files.cli("approve", "50-x.toml", "-y") == 0
    out = capsys.readouterr().out
    assert '"host999.example.com", "a\\u202eb", "*"]' in out
    assert "\u202e" not in out


# Retries (the same review) ---------------------------------------------------


def test_the_answer_is_recorded_before_it_can_be_read(
    helper, write_config, monkeypatch
):
    path = write_config(SOURCE + KPXC_BLOCK)
    helper.stored["keepassxc"] = "stored"
    parent = process.process_chain(0)[0]
    records = []

    class Pipe(io.StringIO):
        gone = False

        def flush(self):
            records.append(len(askpass.answered(askpass_dir(), parent)))
            if self.gone:
                raise BrokenPipeError("gone")

    def askpass_dir():
        from sesscred.runtime import runtime_dir

        return runtime_dir()

    pipe = Pipe()
    monkeypatch.setattr(sys, "stdout", pipe)
    pipe.gone = True
    assert askpass.run(PROMPT, config=path) == 1
    assert askpass.answered(askpass_dir(), parent) == []  # it got nothing
    pipe.gone = False
    assert askpass.run(PROMPT, config=path) == 0
    assert records == [1, 1] and helper.person.kinds() == []


def test_two_helpers_record_at_once(helper):
    from threading import Thread

    from sesscred.runtime import runtime_dir

    parent, rt = process.process_chain(0)[0], runtime_dir()
    threads = [
        Thread(target=askpass.remember, args=(rt, parent, "d", "u", str(i)))
        for i in range(20)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    prompts = {p for _, _, p in askpass.answered(rt, parent)}
    assert prompts == {str(i) for i in range(20)}


def test_a_late_retry_marks_the_stored_password(
    helper, write_config, monkeypatch
):
    """Also after the 60 seconds in which "sesscred get" asks."""
    path = write_config(SOURCE + KPXC_BLOCK)
    helper.stored["keepassxc"] = "wrong"
    now = [time.time()]
    monkeypatch.setattr(time, "time", lambda: now[0])
    assert helper(PROMPT, path) == "wrong"
    now[0] += 300
    assert helper(PROMPT, path) == "typed"
    # The next process does not get the refused one either.
    helper.parent(51)
    assert helper(PROMPT, path) == "typed"


def test_a_retry_refuses_the_password_its_question_had(
    helper, write_config, monkeypatch
):
    text = ask_text("(open|close) (?P<x>.+):")
    block = KPXC_BLOCK.replace("*[vaultbox]", "*[box]")
    path = write_config(text + block.replace("cache = false\n", ""))
    monkeypatch.setattr(MemoryCache, "secret", lambda self: b"k" * 32)
    helper.stored["keepassxc"] = "old"
    assert helper("open nas:", path) == "old"
    helper.cache = MemoryCache()  # forgotten, and corrected in the store
    helper.stored["keepassxc"] = "new"
    assert helper("close nas:", path) == "new"
    assert helper("open nas:", path) == "new"
    from sesscred import refusals

    mark = refusals.digest(helper.cache, "new")
    assert not refusals.contains("nas[box]", "me", mark)


def test_config_question_and_a_relative_key(files, capsys):
    ask = "Enter passphrase for key '{}': "
    assert files.cli("question", ask.format("id_ed25519")) == 1
    out = capsys.readouterr().out
    assert "relative" in out and "Domain:" not in out
    assert files.cli("question", ask.format("/k/id_ed25519")) == 0
    assert "Domain: /k/id_ed25519[ssh]" in capsys.readouterr().out


def test_a_later_question_does_not_hide_one_that_waits(helper, files):
    """The user must know that a file not approved changes what happens."""
    files.add("10-a.toml", SOURCE)
    files.add("20-b.toml", SOURCE)
    files.cli("approve", "20-b.toml", "-y")
    assert helper(PROMPT, files.path) == "free text"
    assert "10-a.toml" in helper.person.asked[-1].details.notes[0]


def test_a_rule_that_waits_says_so(helper, files, caplog):
    from helpers import requester, step
    from sesscred.wording import lines

    rules = files.path.parent / "rules.d"
    rules.mkdir(mode=0o700)
    file = rules / "50-v.toml"
    file.write_text(
        '[program.vaultbox]\npath = "/usr/bin/vaultbox"\n'
        '[[rule]]\nprogram = "vaultbox"\ndomain = "nas"\n'
        'action = "allow"\n'
    )
    file.chmod(0o600)
    helper.stored["keepassxc"] = "stored"

    person = helper.person

    def get(ui):
        helper.person = ui
        return engine.Engine(
            config.load(files.path), cache=helper.cache,
            requester=requester(step("/usr/bin/vaultbox")),
        ).get("nas", "alice")  # fmt: skip

    assert not get(person).ok
    (question,) = person.asked
    last = lines(question.subject)[-1]
    assert "rules.d/50-v.toml is not approved" in last
    assert "sesscred rule approve 50-v.toml" in last
    assert not get(None).ok
    assert "sesscred rule approve 50-v.toml" in caplog.text
    assert config.describe_waiting(config.load(files.path)) == [
        "rules.d/50-v.toml is not approved: its allow rules ask. To see and "
        "approve the file: sesscred rule approve 50-v.toml"
    ]
    rule = ["-c", str(files.path), "rule", "approve", "50-v.toml", "-y"]
    assert cli.main(rule) == 0
    person.asked.clear()
    assert get(person).ok and person.kinds() == []


def test_a_script_is_told(files, capsys, caplog):
    files.add("50-x.toml", '[[credential]]\ndomain = "nas"\n')
    assert cli.main(["-c", str(files.path), "get", "--no-input", "nas"]) == 1
    said = capsys.readouterr().err + caplog.text
    assert "50-x.toml is not approved" in said


# The second review -----------------------------------------------------------


def test_a_file_edited_while_a_dialog_is_open(helper, files, monkeypatch):
    """The pending save goes by the files as they are when it is
    written, not when the command started."""
    from sesscred.ui import base

    files.path.write_text(SOURCE)
    text = SAVED_IN.format("secretservice")
    file = files.add("50-v.toml", text)
    files.cli("approve", "50-v.toml", "-y")
    saving_later(helper, monkeypatch, files.path)
    rules = files.path.parent / "rules.toml"
    rules.write_text(rules.read_text().replace('"allow"', '"ask"'))
    real = helper.person.ask

    def edit_and_allow(q):
        if type(q).__name__ != "Confirm":
            return real(q)
        file.write_text(text + "# changed\n")
        return base.ONCE

    monkeypatch.setattr(helper.person, "ask", edit_and_allow)
    assert helper(PROMPT, files.path) == "typed"
    assert saved(helper) == []
    (entry,) = helper.cache.entries()
    assert entry.pending
    # A configuration that cannot be read: it waits as well.
    files.cli("approve", "50-v.toml", "-y")

    def break_and_allow(q):
        file.write_text("not TOML")
        return base.ONCE

    monkeypatch.setattr(helper.person, "ask", break_and_allow)
    helper.parent(52)
    assert helper(PROMPT, files.path) == "typed" and saved(helper) == []


def test_a_pending_save_to_another_entry(
    helper, write_config, monkeypatch, caplog
):
    """The user agreed to save in the entry that the form was for."""
    block = SAVED_IN.format("keepassxc") + "keepassxc = {{ url = '{}' }}\n"
    path = write_config(SOURCE + block.format("https://one.example.com"))
    saving_later(helper, monkeypatch, path)
    path.write_text(SOURCE + block.format("https://two.example.com"))
    assert helper(PROMPT, path) == "typed"
    assert saved(helper) == [] and "names another entry" in caplog.text
    (entry,) = helper.cache.entries()
    assert not entry.pending


def test_a_pending_save_to_a_store_with_other_settings(
    helper, write_config, monkeypatch
):
    path = write_config(SOURCE + SAVED_IN.format("keepassxc"))
    saving_later(helper, monkeypatch, path)
    path.write_text(path.read_text() + "[store.keepassxc]\nsocket = '/x'\n")
    assert helper(PROMPT, path) == "typed" and saved(helper) == []


@pytest.mark.parametrize("approve", [True, False])
def test_a_block_does_not_override_a_file_added_meanwhile(files, approve):
    pytest.importorskip("tomlkit")
    from sesscred import pointing
    from sesscred.errors import SesscredError

    before = files.path.read_text()
    cfg = config.load(files.path)
    plan = pointing.plan(cfg, cfg.resolve("nas"), None, "keepassxc", "x")
    assert plan is not None
    files.add("50-x.toml", '[[credential]]\ndomain = "nas"\nstores = []\n')
    if approve:
        files.cli("approve", "50-x.toml", "-y")
    with pytest.raises(SesscredError, match="50-x.toml changed meanwhile"):
        plan.save()
    assert files.path.read_text() == before


def test_right_is_said_of_one_password(tmp_path, monkeypatch):
    from sesscred.cache import make_entry

    cache = MemoryCache()
    eng = engine.Engine(
        config.Config(path=None), cache=cache, ui=None,
        asker=engine.Asker(os.getpid(), 1), record_handouts=True,
    )  # fmt: skip
    monkeypatch.setattr(engine, "is_alive", lambda pid, start: True)

    def hand_out(password):
        eng._handout_entry = make_entry("nas", "alice", password, "prompt")
        eng._record_handed(
            engine.Result(engine.Status.OK,
                          engine.Credential("alice", password))
        )  # fmt: skip
        return eng._given("nas", "alice")

    eng._answered(hand_out("one"), False)  # "It was right"
    assert hand_out("one")["right"]
    assert not hand_out("two")["right"]


def test_the_same_question_twice_at_once_is_no_retry(
    helper, write_config, monkeypatch
):
    """Two helpers of one process: the second starts while the first
    one's dialog is open. It waits for it, and gets the same answer."""
    from threading import Event, Thread

    path = write_config(SOURCE)
    out, second, retries, threads = io.StringIO(), Event(), [], []
    monkeypatch.setattr(sys, "stdout", out)
    real = engine.Engine.get

    def get(self, *args, retry=False, **kw):
        retries.append(retry)
        if len(retries) == 2:
            second.set()
        return real(self, *args, retry=retry, **kw)

    monkeypatch.setattr(engine.Engine, "get", get)

    class Slow(Person):
        def ask(self, q):
            if not threads:
                threads.append(
                    Thread(target=askpass.run, args=(PROMPT,),
                           kwargs={"config": path})
                )  # fmt: skip
                threads[0].start()
                assert second.wait(20)
            return super().ask(q)

    helper.person = Slow()
    assert askpass.run(PROMPT, config=path) == 0
    threads[0].join(20)
    assert retries == [False, False]
    assert out.getvalue() == "typed\ntyped\n"
    assert helper.person.kinds() == ["Type"]
