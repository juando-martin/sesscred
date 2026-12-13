# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The General and Cached pages of the editor (DESIGN §8.11)."""

import tempfile

import pytest

from sesscred import schema as S
from sesscred.cache import make_entry
from sesscred.cache.memory import MemoryCache
from sesscred.config import POLICY, PROMPT, SESSION
from sesscred.editor.files import Refused
from sesscred.editor import general as G
from sesscred.editor.cached import Cached
from sesscred.editor.model import Model
from sesscred.schema import Setting

TEXT = """\
# Mine.

[defaults]
cache = "8h"  # be careful
stores = ["keepassxc"]

[prompt]
timeout = 60

[store.mycmd]
type = "command"
get = ["pass", "show", "{lookup}"]
save = ["pass", "insert", "-m", "{lookup}"]
not_found = { exit = [1], message = "missing" }

[[credential]]
domain = "nas"
input = false
"""


@pytest.fixture(autouse=True)
def place(isolated_env, monkeypatch):
    with tempfile.TemporaryDirectory(dir="/dev/shm") as d:
        monkeypatch.setenv("XDG_RUNTIME_DIR", d)
        yield


@pytest.fixture
def m(isolated_env):
    home = isolated_env / "config" / "sesscred"
    home.mkdir(parents=True, mode=0o700)
    path = home / "config.toml"
    path.write_text(TEXT)
    path.chmod(0o600)
    out = Model()
    assert out.cfg is not None, out.error
    out.seen = []
    return out


@pytest.mark.parametrize(
    "setting,text,value",
    [
        (PROMPT["timeout"], "90", 90),
        (PROMPT["timeout"], "soon", "soon"),  # left for the check
        (PROMPT["details"], "true", True),
        (PROMPT["ui"], "zenity, tty", ["zenity", "tty"]),
        (PROMPT["ui"], '["zenity"]', ["zenity"]),
        (PROMPT["ui"], "[]", []),
        (PROMPT["remember_requests"], "all", "all"),
        (PROMPT["remember_requests"], "false", False),
        (POLICY["cache"], "8h", "8h"),
        (POLICY["cache"], "3600", 3600),
        (POLICY["cache"], "false", False),
        (SESSION["backend"], "keyring", "keyring"),
        (PROMPT["timeout"], "  ", None),
        (PROMPT["timeout"], "--5", "--5"),  # left for the check
        (PROMPT["timeout"], "-5", -5),
        (SESSION["name"], "123", "123"),
        (SESSION["name"], "inf", "inf"),
    ],
)
def test_value_of(setting, text, value):
    assert G.value_of(setting, text) == value


def test_text_of_and_back():
    for setting, value in (
        (PROMPT["ui"], ["zenity", "tty"]),
        (PROMPT["ui"], []),
        (PROMPT["ui"], ["a,b", " c"]),  # not plain: TOML
        (POLICY["cache"], 7200),
        (Setting(lambda v: v), {"a": [1, "x"]}),
    ):
        text = G.text_of(setting, value)
        assert G.value_of(setting, text) == value, text


def test_bad_toml_is_refused():
    with pytest.raises(Refused, match="TOML"):
        G.value_of(PROMPT["ui"], '["zenity"')
    with pytest.raises(Refused, match="TOML"):
        G.value_of(Setting(lambda v: v), "{ a = ")


def test_every_default_can_be_shown():
    from sesscred.stores import registry

    schemas = [POLICY, PROMPT, SESSION] + [
        r.cls.SETTINGS for r in registry().values() if r.cls is not None
    ]
    for schema in schemas:
        for setting in schema.values():
            assert G.default_text(setting) != "(see the manual)"


def test_kinds():
    assert G.kind(PROMPT["details"]) == "bool"
    assert G.kind(PROMPT["timeout"]) == "int"
    assert G.kind(SESSION["backend"]) == "choice"
    assert G.options(SESSION["backend"]) == ("keyring",)
    assert G.kind(PROMPT["ui"]) == "list"
    assert G.kind(POLICY["cache"]) == "cache"
    assert G.kind(PROMPT["remember_requests"]) == "choice"
    assert G.options(PROMPT["remember_requests"]) == (
        "asked", "saved", "all", "none",
    )  # fmt: skip
    assert S.list_of(S.boolean).item is S.boolean


def test_the_dangerous_ones():
    """As decided (PROPOSAL-settings §4)."""
    from sesscred.stores import registry

    marked = {k for k, s in POLICY.items() if s.dangerous}
    assert marked == set()  # who gets what is in the rules files
    assert SESSION["backend"].dangerous and not SESSION["name"].dangerous
    stores = {
        (n, k)
        for n, r in registry().items() if r.cls is not None
        for k, s in r.cls.SETTINGS.items() if s.dangerous
    }  # fmt: skip
    assert {("command", "get"), ("command", "save"),
            ("keepassxc", "socket")} <= stores  # fmt: skip


def test_the_form(m):
    d = G.GeneralDraft.of(m)
    titles = [s.title for s in d.sections()]
    assert titles[:3] == [
        "Defaults for every credential",
        "Dialogs",
        "Cache",
    ]
    assert d.fields[("defaults",), "cache"] == "8h"
    assert d.fields[("prompt",), "timeout"] == "60"
    assert d.fields[("session",), "name"] == ""
    assert d.unchanged()


def test_change_settings_keeping_comments(m):
    d = G.GeneralDraft.of(m)
    d.fields[("prompt",), "timeout"] = ""
    d.fields[("prompt",), "details"] = "true"
    d.fields[("session",), "name"] = "work"
    d.fields[("defaults",), "cache"] = "1h"
    assert not d.unchanged()
    change = d.change()
    cfg = change.config()
    assert (cfg.timeout, cfg.details, cfg.name) == (120, True, "work")
    assert change.loosened() == []
    change.save()
    m.reload()
    assert "# Mine." in m.text and "# be careful" in m.text
    assert 'cache = "1h"  # be careful' in m.text
    assert "timeout" not in m.text


def test_loosening_defaults_is_said(m):
    d = G.GeneralDraft.of(m)
    d.fields[("defaults",), "save"] = "keepassxc"
    assert any(
        "what you type may be saved in keepassxc" in x
        for x in d.change().loosened()
    )


def test_a_wrong_value_is_refused_by_the_check(m):
    d = G.GeneralDraft.of(m)
    d.fields[("prompt",), "timeout"] = "1"
    with pytest.raises(Refused, match="timeout"):
        d.change().config()


def test_add_and_remove_a_store(m):
    d = G.GeneralDraft.of(m)
    d.add_store("pass", "command")
    assert any(s.store == "pass" for s in d.sections())
    with pytest.raises(Refused, match="already"):
        d.add_store("pass", "command")
    with pytest.raises(Refused, match="store name"):
        d.add_store("a b", "command")
    with pytest.raises(Refused):  # get is required
        d.change().config()
    d.fields[("store", "pass"), "get"] = '["pass", "show", "{lookup}"]'
    d.change().save()
    m.reload()
    assert (
        '[store.pass]\ntype = "command"\nget = ["pass", "show", "{lookup}"]'
        in m.text
    )
    d = G.GeneralDraft.of(m)
    d.remove_store("pass")
    d.change().save()
    m.reload()
    assert "[store.pass]" not in m.text


def test_a_store_start_command_is_dangerous(m):
    d = G.GeneralDraft.of(m)
    section = [s for s in d.sections() if s.store == "mycmd"][0]
    assert section.schema["start"].dangerous
    d.fields[("store", "mycmd"), "start"] = '["open-it", "--now"]'
    assert d.dangerous_changes()
    d.change().save()
    m.reload()
    assert 'start = ["open-it", "--now"]' in m.text
    assert m.cfg.store_start("mycmd") == ("open-it", "--now")


def test_a_store_removal_can_be_undone(m):
    d = G.GeneralDraft.of(m)
    d.add_store("pass", "command")
    d.remove_store("pass")
    assert d.added == [] and not any(s.store == "pass" for s in d.sections())
    d.add_store("pass", "command")  # again
    d.remove_store("keepassxc")
    assert d.removed == ["keepassxc"]
    d.keep_store("keepassxc")
    assert d.removed == []


def test_a_store_in_use_cannot_be_removed(m):
    d = G.GeneralDraft.of(m)
    d.add_store("pass", "command")
    d.fields[("store", "pass"), "get"] = '["pass", "show", "{lookup}"]'
    d.fields[("defaults",), "stores"] = "keepassxc, pass"
    d.change().save()
    m.reload()
    d = G.GeneralDraft.of(m)
    d.remove_store("pass")
    with pytest.raises(Refused, match="pass"):
        d.change().config()


# The Cached page -------------------------------------------------------


class Spy(MemoryCache):
    """A cache that fails if a password is read."""

    def get(self, *a, **kw):
        raise AssertionError("a password was read")

    def entries(self):
        raise AssertionError("a password was read")

    def keys(self):
        """As the keyring's: from the names only."""
        return sorted(self._live())


def cache_with(*pairs):
    c = Spy()
    for d, u in pairs:
        MemoryCache.put(c, make_entry(d, u, "secret", "typed"))
    return c


def test_cached_lists_names_only(m):
    c = cache_with(("nas", "alice"), ("nas", ""), ("b", "x"))
    opened = []

    def opener(backend, name):
        opened.append((backend, name))
        return c

    cached = Cached(m.cfg, "other", opener)
    assert cached.keys() == [("b", "x"), ("nas", ""), ("nas", "alice")]
    assert opened == [("keyring", "other")]
    assert cached.forget([("nas", "")]) == 1
    assert cached.keys() == [("b", "x"), ("nas", "alice")]
    assert cached.forget_all() == 2
    assert cached.keys() == []


def test_a_cache_that_cannot_be_opened(m):
    from sesscred.errors import SessionError

    def opener(backend, name):
        raise SessionError("no session keyring")

    with pytest.raises(Refused, match="no session keyring"):
        Cached(m.cfg, None, opener).keys()


# Old names, the toggle, and the rest of the second review --------------

OLD = """\
[defaults]
sources = ["pass"]  # mine

[source.pass]
type = "command"
get = ["pass", "show", "{lookup}"]

[[credential]]
domain = "nas"
sources = ["pass"]
"""


@pytest.fixture
def old(isolated_env, write_config):
    m = Model(str(write_config(OLD)))
    assert m.cfg is not None, m.error
    m.seen = []
    return m


def test_old_names_are_read(old):
    d = G.GeneralDraft.of(old)
    assert d.fields[("defaults",), "stores"] == "pass"
    assert d.fields[("source", "pass"), "get"].startswith('["pass"')
    sections = {s.store: s for s in d.sections() if s.store}
    assert sections["pass"].where == ("source", "pass")
    assert d.has_table(sections["pass"])
    assert d.unchanged()


def test_an_old_name_is_replaced_when_changed(old):
    d = G.GeneralDraft.of(old)
    d.fields[("defaults",), "stores"] = "pass, keepassxc"
    d.fields[("source", "pass"), "timeout"] = "30"
    change = d.change()
    cfg = change.config()
    assert cfg.defaults["stores"] == ("pass", "keepassxc")
    text = change.file.text
    assert "sources" not in text.split("[source")[0]
    assert 'stores = ["pass", "keepassxc"]' in text
    assert "[source.pass]" in text and "timeout = 30" in text


def test_old_names_in_a_block(old):
    from sesscred.editor import credentials as C

    d = C.BlockDraft.of(old, 0)
    assert d.policy["stores"] == "pass"
    assert "sources" not in d.stores()
    assert d.table() == {"domain": "nas", "sources": ["pass"]}
    d.policy["stores"] = "keepassxc"
    assert d.table() == {"domain": "nas", "stores": ["keepassxc"]}
    settings = d.change().config().blocks[0].settings
    assert settings == {"stores": ("keepassxc",)}


def test_dangerous_changes(m, old):
    from sesscred.editor import credentials as C

    d = G.GeneralDraft.of(m)
    assert d.dangerous_changes() == []
    d.fields[("session",), "backend"] = "keyring"
    d.fields[("prompt",), "timeout"] = "30"
    assert d.dangerous_changes() == ["[session] backend"]
    d = G.GeneralDraft.of(m)
    d.add_store("pass", "command")
    d.fields[("store", "pass"), "get"] = '["pass", "show", "{lookup}"]'
    assert d.dangerous_changes() == ["[store.pass] get"]
    d = G.GeneralDraft.of(old)
    d.fields[("defaults",), "stores"] = ""
    d.remove_store("pass")
    assert d.dangerous_changes() == ["[source.pass] (get)"]
    b = C.BlockDraft.of(old, 0)
    assert b.dangerous_changes() == []
    assert C.dangerous_keys({"sources": ["pass"], "cache": True}) == []


def test_text_is_stripped():
    assert G.value_of(POLICY["cache"], " 8h ") == "8h"
    assert G.value_of(SESSION["name"], " work ") == "work"


def test_store_settings_have_kinds():
    from sesscred.stores import registry

    reg = registry()
    ss = reg["secretservice"].cls.SETTINGS
    assert G.value_of(ss["search"], "keyring, network") == [
        "keyring", "network"
    ]  # fmt: skip
    assert G.value_of(ss["timeout"], "30") == 30
    cmd = reg["command"].cls.SETTINGS
    assert G.value_of(cmd["json_password"], "0") == "0"
    assert G.value_of(cmd["timeout"], "30") == 30


def test_a_store_without_a_table_is_reset(m):
    d = G.GeneralDraft.of(m)
    resets = {s.store: s.resets for s in d.sections() if s.store}
    assert resets["keepassxc"] is True
    d.add_store("command", "command")
    resets = {s.store: s.resets for s in d.sections() if s.store}
    assert resets["command"] is False
    assert not d.unchanged()  # its table is written
    assert '[store.command]\ntype = "command"' in d.change().file.text


def test_reload_keeps_the_requests_it_cannot_read(m, monkeypatch):
    from types import SimpleNamespace

    from sesscred import recent

    kept = SimpleNamespace(saved=True)  # remember_requests is "saved"
    m.seen = [kept]

    def fail(*a, **kw):
        raise OSError("busy")

    monkeypatch.setattr(recent, "load", fail)
    m.reload()
    assert m.seen == [kept]
