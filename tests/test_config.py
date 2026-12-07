# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
import os

import pytest

from sesscred import config
from sesscred.config import EXAMPLE, explain, load, parse
from sesscred.errors import ConfigError

GOOD = """
wrappers = ["chronic"]

[session]
name = "work"

[prompt]
ui = ["tty"]
timeout = 30

[defaults]
stores = ["keepassxc"]
confirm = true
trusted = ["typer"]

[[credential]]
domain = "myhost[sudo]"
user = "alice"
keepassxc = { url = "http://myhost.example", title = "My laptop" }
trusted = ["typer", "mount"]

[[credential]]
domain = ["example.com", "*.example.com"]
keepassxc = "https://example.com"
cache = "8h"
confirm = false

[requester.typer]
chain = ["typer"]

[requester.mount]
label = "Mount script"
chain = ["mount-nas.sh", "...", { path = "sudo", args = "-A *" }]

[store.keepassxc]
unlock = false
"""


def test_good_config():
    cfg = parse(GOOD)
    assert cfg.name == "work" and cfg.ui == ("tty",) and cfg.timeout == 30
    assert [w.text for w in cfg.wrappers] == ["chronic"]
    assert set(cfg.requesters) == {"typer", "mount"}
    assert cfg.store_settings("keepassxc")["unlock"] is False
    assert cfg.font is None

    r = cfg.resolve("myhost[sudo]")
    assert r.user == "alice" and r.user_origin == "block"
    assert r.policy.otherwise == "ask"
    assert r.policy.origins["otherwise"] == "[defaults]"
    assert r.policy.trusted == ("typer", "mount")
    assert r.lookups["keepassxc"]["title"] == "My laptop"

    r = cfg.resolve("api.example.com", "bob")
    assert r.policy.ttl == 8 * 3600 and r.policy.otherwise == "allow"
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
    assert (p.cache, p.otherwise, p.input) == (True, "ask", True)
    assert p.stores == () and p.origins["otherwise"] == "built-in"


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
        ("[defaults]\notherwize = \"ask\"\n", 'did you mean "otherwise"'),
        ("[defaults]\nconfirm = 1\n", "expected true or false"),
        ("[defaults]\ncache = \"8 hours\"\n", "invalid duration"),
        ("[defaults]\ntrusted = [\"nobody\"]\n", "no [requester.nobody]"),
        ("[defaults]\nstores = [\"keepasxc\"]\n", "is installed"),
        ("[credential]\ndomain = \"x\"\n", "double brackets"),
        ("[[credential]]\nuser = \"x\"\n", 'missing required key "domain"'),
        ("[[credential]]\ndomain = \"x\"\nkeepassxc = 3\n", "expected"),
        ("[[credential]]\ndomain = \"x\"\nkeepassxc = { titel = \"a\" }\n",
         'did you mean "title"'),
        ("[[credential]]\ndomain = \"x\"\ncahce = true\n",
         'did you mean "cache"'),
        ("[requester.a]\nlabel = \"x\"\n", 'missing required key "chain"'),
        ("[requester.a]\nchain = [\"...\"]\n", "at least one pattern"),
        ("[requester.a]\nchain = [{ pth = \"x\" }]\n", 'did you mean "path"'),
        ("[prompt]\nui = [\"gtk\"]\n", "expected one of"),
        ("[prompt]\ntimeout = 1\n", "between 5 and 3600"),
        ("[session]\nbackend = \"memory\"\n", "expected one of"),
        ("version = 2\n", "only version = 1"),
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
        parse('[defaults]\nconfirm = 1\ncache = "x"\n[prompt]\ntimeout = 0\n')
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
    assert "(block #1)" in text and "([defaults])" in text
    assert 'keepassxc: { url = "http://myhost.example"' in text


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
