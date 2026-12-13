# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
import os

import pytest

from sesscred import config
from sesscred.config import EXAMPLE, explain, load, parse
from sesscred.errors import ConfigError

GOOD = """
[recognize.chronic]
path = "chronic"
role = "wrapper"

[session]
name = "work"

[prompt]
ui = ["tty"]
timeout = 30

[defaults]
stores = ["keepassxc"]

[[credential]]
domain = "myhost[sudo]"
user = "alice"
keepassxc = { url = "http://myhost.example", title = "My laptop" }

[[credential]]
domain = ["example.com", "*.example.com"]
keepassxc = "https://example.com"
cache = "8h"

[store.keepassxc]
unlock = false
"""


def test_good_config():
    cfg = parse(GOOD)
    assert cfg.name == "work" and cfg.ui == ("tty",) and cfg.timeout == 30
    assert [e.name for e in cfg.recognize] == ["chronic"]
    assert cfg.recognize[0].role == "wrapper"
    assert cfg.store_settings("keepassxc")["unlock"] is False
    assert cfg.font is None

    r = cfg.resolve("myhost[sudo]")
    assert r.user == "alice" and r.user_origin == "block"
    assert r.policy.origins["stores"] == "[defaults]"
    assert r.lookups["keepassxc"]["title"] == "My laptop"

    r = cfg.resolve("api.example.com", "bob")
    assert r.policy.ttl == 8 * 3600
    assert r.lookups["keepassxc"] == {"url": "https://example.com"}

    r = cfg.resolve("other")
    assert r.block is None and r.policy.cache is True
    assert r.policy.origins["cache"] == "built-in"


def test_block_user_must_match_when_given():
    cfg = parse(GOOD)
    assert cfg.resolve("myhost[sudo]", "root").block is None
    assert cfg.resolve("myhost[sudo]", "alice").block.index == 1


def test_empty_config_is_defaults():
    cfg = parse("")
    p = cfg.resolve("x").policy
    assert (p.cache, p.input, cfg.otherwise) == (True, True, "ask")
    assert p.stores == () and p.origins["cache"] == "built-in"


def test_font_look_setting():
    cfg = parse('[look]\nfont = "DejaVu Sans 11"\n')
    assert cfg.font == "DejaVu Sans 11"


@pytest.mark.parametrize(
    "value",
    ['"Ubuntu 7"', '"Ubuntu 25"', '"Ubuntu"', '" Ubuntu 12"', '""'],
)
def test_bad_font_look_setting(value):
    with pytest.raises(ConfigError, match="font"):
        parse(f"[look]\nfont = {value}\n")


@pytest.mark.parametrize(
    "text,fragment",
    [
        ("[defualts]\n", 'did you mean "defaults"'),
        ("[defaults]\ncahce = true\n", 'did you mean "cache"'),
        ("[defaults]\nconfirm = true\n", "Convert the file"),
        ("[defaults]\ninput = 1\n", "expected true or false"),
        ("[defaults]\ncache = \"8 hours\"\n", "invalid duration"),
        ("[defaults]\ntrusted = [\"nobody\"]\n", "now rules"),
        ("[defaults]\nstores = [\"keepasxc\"]\n", "is installed"),
        ("[credential]\ndomain = \"x\"\n", "double brackets"),
        ("[[credential]]\nuser = \"x\"\n", 'missing required key "domain"'),
        ("[[credential]]\ndomain = \"x\"\nkeepassxc = 3\n", "expected"),
        ("[[credential]]\ndomain = \"x\"\nkeepassxc = { titel = \"a\" }\n",
         'did you mean "title"'),
        ("[[credential]]\ndomain = \"x\"\ncahce = true\n",
         'did you mean "cache"'),
        ("[requester.a]\nchain = [\"a\"]\n", "tools/convert-rules.py"),
        ("wrappers = []\n", 'role = \"wrapper\"'),
        ("[recognize.a]\npath = \"a\"\n", "role: expected"),
        ("[recognize.a]\npth = \"a\"\n", 'did you mean "path"'),
        ("[prompt]\nui = [\"qt\"]\n", "expected one of"),
        ("[prompt]\ntimeout = 1\n", "between 5 and 3600"),
        ("[session]\nbackend = \"memory\"\n", "expected one of"),
        ("version = 3\n", "expected 1 or 2"),
        ("[store.nope]\n", "no store named"),
        ("x = [\n", "invalid TOML"),
    ],
)  # fmt: skip
def test_problems_are_reported(text, fragment):
    with pytest.raises(ConfigError) as e:
        parse(text)
    assert fragment in str(e.value)


def test_all_problems_reported_at_once():
    with pytest.raises(ConfigError) as e:
        parse('[defaults]\ninput = 1\ncache = "x"\n[prompt]\ntimeout = 0\n')
    assert len(e.value.problems) == 3


def test_example_is_valid():
    cfg = parse(EXAMPLE)
    assert cfg.resolve("myhost[sudo]").user == "me"


def test_missing_default_file_means_defaults():
    cfg = load()
    assert cfg.path is None


def test_missing_explicit_file_is_error(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load(tmp_path / "nope.toml")


def test_env_variable_names_the_file(write_config, monkeypatch):
    path = write_config('[session]\nname = "fromenv"\n')
    monkeypatch.setenv("SESSCRED_CONFIG", str(path))
    assert load().name == "fromenv"
    monkeypatch.setenv("SESSCRED_CONFIG", str(path) + ".missing")
    with pytest.raises(ConfigError, match="not found"):
        load()


def test_writable_by_others_is_refused(write_config):
    path = write_config("")
    os.chmod(path, 0o664)
    with pytest.raises(ConfigError, match="chmod go-w"):
        load(path)


def test_default_location(isolated_env):
    path = isolated_env / "config" / "sesscred" / "config.toml"
    path.parent.mkdir()
    path.write_text('[session]\nname = "xdg"\n')
    path.chmod(0o600)
    assert config.default_path() == path
    assert load().name == "xdg"


def test_explain_shows_origins():
    lines = explain(parse(GOOD), "myhost[sudo]")
    text = "\n".join(lines)
    assert "[[credential]] #1" in text
    assert "User: alice  (from the block)" in text
    assert "([defaults])" in text and "otherwise: ask" in text
    assert 'keepassxc: { url = "http://myhost.example"' in text
    text = "\n".join(explain(parse(GOOD), "www.example.com"))
    assert "(block #2)" in text


def test_relative_xdg_config_home_is_ignored(monkeypatch, tmp_path):
    from sesscred.config import default_path

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", "relative/dir")
    assert default_path() == tmp_path / ".config/sesscred/config.toml"


def test_store_title_names_the_type_for_its_own_name():
    cfg = parse(
        '[store.keepassxc]\nstart = ["kp"]\n'
        '[store.work]\ntype = "keepassxc"\n'
    )
    assert cfg.store_title("keepassxc") == "KeePassXC"
    assert cfg.store_title("secretservice") == "Secret Service"
    assert cfg.store_title("work") == "work"  # the name the user gave
    assert cfg.store_title("nosuchstore") == "nosuchstore"


def test_store_title_ignores_a_title_that_is_not_text(monkeypatch):
    from sesscred.stores.keepassxc import KeePassXCStore

    monkeypatch.setattr(KeePassXCStore, "TITLE", 1)
    assert parse("").store_title("keepassxc") == "keepassxc"
