# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Source types, instances and capabilities (DESIGN §12.7)."""

import json

import pytest

from fakekpxc import FakeKeePassXC
from sesscred.cache.memory import MemoryCache
from sesscred.config import describe_sources, explain, parse
from sesscred.engine import Engine
from sesscred.errors import ConfigError
from sesscred.requester import Requester
from sesscred.runtime import state_dir
from sesscred.schema import Setting, string
from sesscred.sources import (
    Found,
    Reader,
    Saved,
    Source,
    Writer,
    capabilities,
    notes,
    register,
    unregister,
)


class Echo(Reader):
    """Returns its ``user`` setting and instance name; records itself."""

    SETTINGS = {"user": Setting(string, "nobody", "User to return.")}
    made = []

    @classmethod
    def check_lookup(cls, value):
        return string(value)

    def find(self, domain, user, lookup):
        Echo.made.append(self)
        return Found(self.settings["user"], f"pw-{self.name}", lookup)


class Legacy(Source):
    """A sesscred 0.1 plug-in: plain Source with find, own __init__."""

    def __init__(self, settings, context):
        self.settings = settings

    def find(self, domain, user, lookup):
        return Found("old", f"pw-{self.name}")


class Store(Writer):
    """Can write, cannot read."""

    def save(self, domain, user, password, lookup):
        return Saved()

    def update(self, ref, domain, user, password):
        return Saved()


class Both(Reader, Writer):
    def find(self, domain, user, lookup):
        return None

    def save(self, domain, user, password, lookup):
        return Saved()

    def update(self, ref, domain, user, password):
        return Saved()


@pytest.fixture(autouse=True)
def types():
    Echo.made = []
    for name, cls in [("echo", Echo), ("legacy", Legacy), ("store", Store)]:
        register(name, cls)
    yield
    for name in ("echo", "legacy", "store"):
        unregister(name)


def engine(text):
    return Engine(
        parse(text),
        cache=MemoryCache(),
        prompter=None,
        requester=Requester((), ()),
    )


# Capabilities ------------------------------------------------------------


def test_capabilities():
    assert capabilities(Echo) == ("read",)
    assert capabilities(Legacy) == ("read",)
    assert capabilities(Store) == ("write",)
    assert capabilities(Both) == ("read", "write")
    assert notes(Echo) == () and "Reader" in notes(Legacy)[0]


def test_register_refuses_unusable_classes():
    class Nothing(Source):
        pass

    class Typed(Reader):
        SETTINGS = {"type": Setting(string, None, "")}

        def find(self, domain, user, lookup):
            return None

    with pytest.raises(TypeError, match="neither read nor write"):
        register("nothing", Nothing)
    with pytest.raises(TypeError, match='setting named "type"'):
        register("typed", Typed)
    with pytest.raises(ValueError, match="reserved"):
        register("save", Echo)


# Configuration -----------------------------------------------------------

TWO = """
[defaults]
sources = ["a", "echo"]
[source.a]
type = "echo"
user = "alice"
[[credential]]
domain = "x.example.com"
a = "for-a"
echo = "for-echo"
"""


def test_instances_have_their_own_settings_and_lookups():
    cfg = parse(TWO)
    assert cfg.source_type("a") == "echo" and cfg.source_type("echo") == "echo"
    assert cfg.source_class("a") is Echo
    assert cfg.source_settings("a") == {"user": "alice"}
    assert cfg.source_settings("echo") == {"user": "nobody"}
    res = cfg.resolve("x.example.com")
    assert res.lookups == {"a": "for-a", "echo": "for-echo"}
    lines = explain(cfg, "x.example.com")
    assert '  a: "for-a"  (type echo)' in lines
    assert '  echo: "for-echo"' in lines


def test_describe_sources_lists_instances_and_types():
    lines = describe_sources(parse(TWO))
    assert lines[0] == "Sources:"
    assert "  a: read  (type echo)" == lines[1]  # configured first
    assert "  echo: read" in lines and "  store: write" in lines
    assert "  legacy: read" in lines
    assert any("note:" in line and "Reader" in line for line in lines)


@pytest.mark.parametrize(
    "text, fragment",
    [
        ('[source.a]\ntype = "nope"\n', 'no source type "nope"'),
        ('[source.echo]\ntype = "store"\n', "give the instance another"),
        ('[source.user]\ntype = "echo"\n', "reserved"),
        ('[source."a b"]\ntype = "echo"\n', "expected a name"),
        ('[source.a]\ntype = 3\n', "expected a name"),
        ('[source.a]\ntype = "echo"\nusr = "x"\n', 'did you mean "user"'),
        ('[defaults]\nsources = ["store"]\n', '"store" cannot read'),
        ('[defaults]\nsources = ["b"]\n', 'no source named "b"'),
        ('[[credential]]\ndomain = "d"\nb = "x"\n', 'unknown key "b"'),
    ],
)  # fmt: skip
def test_instance_problems(text, fragment):
    with pytest.raises(ConfigError) as e:
        parse(text)
    assert fragment in str(e.value)


def test_broken_instance_is_reported_once():
    text = '[source.a]\ntype = "nope"\n[defaults]\nsources = ["a"]\n'
    with pytest.raises(ConfigError) as e:
        parse(text)
    assert len(e.value.problems) == 1


def test_lookup_of_a_typed_instance_is_checked_by_its_type():
    with pytest.raises(ConfigError, match=r"#1\.a: expected a string"):
        parse(
            '[source.a]\ntype = "echo"\n[[credential]]\ndomain = "d"\na = 1\n'
        )


# Engine ------------------------------------------------------------------


def test_engine_creates_each_instance_with_its_name_and_settings():
    r = engine(TWO.replace('"a", "echo"', '"a"')).get("x.example.com")
    assert r.ok and r.source == "a"
    assert r.credential == ("alice", "pw-a")
    (src,) = Echo.made
    assert src.name == "a" and type(src).type == "echo"
    assert src.context.name == "a"
    r = engine(TWO.replace('"a", "echo"', '"echo"')).get("x.example.com")
    assert r.credential == ("nobody", "pw-echo")


def test_legacy_plugin_still_works_and_gets_its_name():
    r = engine(
        '[defaults]\nsources = ["old"]\n[source.old]\ntype = "legacy"\n'
    )
    result = r.get("host")
    assert result.ok and result.credential == ("old", "pw-old")


def test_each_instance_has_its_own_state_directory():
    e = engine('[source.a]\ntype = "echo"\n')
    assert e._source("echo").context.state_dir() == state_dir()
    a = e._source("a").context.state_dir()
    assert a == state_dir() / "source" / "a"
    assert a.stat().st_mode & 0o777 == 0o700


# Two KeePassXC instances ----------------------------------------------------


@pytest.fixture
def servers(tmp_path):
    made = [FakeKeePassXC(tmp_path / f"kpxc{i}.sock") for i in (1, 2)]
    yield made
    for s in made:
        s.close()


def test_two_keepassxc_instances(servers):
    home, work = servers
    home.entries["https://nas.example.com"] = [
        {"login": "alice", "name": "NAS", "password": "home-pw", "uuid": "1"}
    ]
    work.entries["https://intranet.example.com"] = [
        {
            "login": "bob",
            "name": "Intranet",
            "password": "work-pw",
            "uuid": "2",
        }
    ]
    text = f"""
[defaults]
sources = ["keepassxc", "work"]
[source.keepassxc]
socket = "{home.path}"
[source.work]
type = "keepassxc"
socket = "{work.path}"
"""
    e = engine(text)
    r = e.get("nas.example.com")
    assert r.source == "keepassxc" and r.credential == ("alice", "home-pw")
    r = e.get("intranet.example.com")
    assert r.source == "work" and r.credential == ("bob", "work-pw")
    # Each instance associated with its own server and kept its own key.
    own = json.loads((state_dir() / "keepassxc.json").read_text())
    other = state_dir() / "source" / "work" / "keepassxc.json"
    other = json.loads(other.read_text())
    (own_db,) = own["databases"].values()
    (other_db,) = other["databases"].values()
    assert home.assoc[own_db["id"]] == own_db["key"]
    assert work.assoc[other_db["id"]] == other_db["key"]
    assert own_db["key"] != other_db["key"]
