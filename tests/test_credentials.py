# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The credential blocks in the editor (DESIGN §8.10)."""

import tempfile
import time

import pytest

from sesscred.editor.files import Changed, Refused
from sesscred.editor import credentials as C
from sesscred.editor.mainfile import MainFile
from sesscred.editor.model import Model
from sesscred.recent import Seen, SeenProcess

TEXT = """\
# Mine.
[defaults]
input = true

# The NAS.
[[credential]]
domain = "nas"
user = "alice"
cache = "8h"

[[credential]]
domain = ["*.example.com", "example.com"]
keepassxc = { url = "https://example.com", title = "Example" }

[[credential]]
domain = "nas"  # never: the first takes it
user = "alice"
"""

PROC = (SeenProcess("/usr/bin/mount.sh", "", True, True, ()),)


def seen(domain="nas", user="alice"):
    return Seen(time.time(), domain, user, PROC, "words", "allowed")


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
    out.seen = [seen(), seen("other", None)]
    return out


def test_blocks(m):
    blocks = C.blocks(m.cfg)
    assert [b.title for b in blocks] == [
        "nas  (alice)", "*.example.com, example.com", "nas  (alice)"
    ]  # fmt: skip
    assert [b.hidden for b in blocks] == [False, False, True]


@pytest.mark.parametrize(
    "earlier,later,hidden",
    [
        ('"*"', '"x"', True),
        ('"*.a"', '"b.a"', True),
        ('"*.a"', '"*.a"', True),
        ('"*.a"', '"*b.a"', False),  # not certain: not said
        ('["x", "y"]', '["y", "x"]', True),
        ('"x"', '["x", "y"]', False),
        ('{ d = "x", user = "u" }', '"x"', False),
    ],
)
def test_hidden(earlier, later, hidden, write_config):
    from sesscred.config import load

    def block(value):
        if value.startswith("{"):
            return '[[credential]]\ndomain = "x"\nuser = "u"\n'
        return f"[[credential]]\ndomain = {value}\n"

    cfg = load(write_config(block(earlier) + block(later)))
    assert C.hidden(cfg) == ({1} if hidden else set())


def test_a_block_with_a_user_hides_only_that_user(write_config):
    from sesscred.config import load

    text = '[[credential]]\ndomain = "x"\nuser = "u"\n'
    cfg = load(write_config(text * 2 + '[[credential]]\ndomain = "x"\n'))
    assert C.hidden(cfg) == {1}


def test_the_form_of_a_block(m):
    d = C.BlockDraft.of(m, 0)
    assert (d.domain, d.user) == ("nas", "alice")
    assert d.policy["cache"] == "8h" and d.policy["input"] == ""
    assert d.default("input") == "true ([defaults])"
    assert d.default("stores") == "none (built-in)"
    assert d.table() == {"domain": "nas", "user": "alice", "cache": "8h"}
    d = C.BlockDraft.of(m, 1)
    assert d.domain == "*.example.com, example.com"
    assert d.lookups["keepassxc"].startswith("{")
    assert d.table() == {
        "domain": ["*.example.com", "example.com"],
        "keepassxc": {"url": "https://example.com", "title": "Example"},
    }


@pytest.mark.parametrize(
    "key,text,value",
    [
        ("domain", "a", "a"),
        ("domain", "a, b", ["a", "b"]),
        ("stores", "keepassxc, other", ["keepassxc", "other"]),
        ("stores", "[]", []),
        ("cache", "false", False),
        ("cache", "8h", "8h"),
        ("input", "true", True),
        ("input", "false", False),
        ("keepassxc", "https://x", "https://x"),
        ("keepassxc", '{ url = "u" }', {"url": "u"}),
        ("user", "", None),
        ("user", '""', ""),
        ("user", " me", " me"),
        ("user", " ", " "),
        ("user", '"" ', '"" '),
        ("keepassxc", "web/nas ", "web/nas "),
        ("keepassxc", "[1]", "[1]"),
        ("cache", "7200", 7200),
        ("cache", "  ", None),
    ],
)
def test_form_values(key, text, value):
    assert C.form_value(key, text) == value


def test_a_lookup_that_is_not_a_table():
    with pytest.raises(Refused, match="keepassxc: not a valid"):
        C.form_value("keepassxc", '{ url = "nas.example" ')


def test_an_empty_user_can_become_any(write_config):
    text = '[[credential]]\ndomain = "y"\nuser = ""\n'
    m = Model(str(write_config(text)))
    d = C.BlockDraft.of(m, 0)
    assert d.user == '""' and d.unchanged()
    d.user = ""
    assert d.table() == {"domain": "y"} and not d.unchanged()


def test_unchanged_when_only_spaces_differ(m):
    d = C.BlockDraft.of(m, 0)
    d.policy["cache"] = "8h "
    assert d.unchanged()
    d.policy["cache"] = "9h"
    assert not d.unchanged()
    assert not C.BlockDraft.of(m).unchanged()


@pytest.mark.parametrize(
    "before,after,said",
    [
        ('["*"]', '["*", "keepassxc"]', []),
        ('["keepassxc"]', '["*"]', ["secretservice"]),
        ("[]", '["keepassxc"]', ["keepassxc"]),
    ],
)
def test_saving_with_any_store(before, after, said, write_config, monkeypatch):
    from sesscred.config import Config, load

    monkeypatch.setattr(
        Config, "writers",
        lambda self, names: sorted({
            n for x in names
            for n in (["keepassxc", "secretservice"] if x == "*" else [x])
        }),
    )  # fmt: skip
    text = '[[credential]]\ndomain = "y"\nsave = %s\n'
    lines = C.loosened(
        load(write_config(text % before, "a.toml")),
        load(write_config(text % after, "b.toml")),
        [],
    )
    assert sorted({x.split("in ")[-1] for x in lines if "save" in x}) == said


def test_try_user():
    assert C.try_user("") is None
    assert C.try_user('""') == ""
    assert C.try_user(" ") == " "


def test_an_unchanged_text_keeps_the_value():
    assert C.form_value("domain", "a", ["a"]) == ["a"]
    assert C.form_value("cache", "8h", "8h") == "8h"


def test_untouched_fields_are_kept(write_config):
    from sesscred.config import load

    text = (
        '[[credential]]\ndomain = "x"\nuser = " me"\n'
        'keepassxc = "web/nas "\ncache = 3600\n'
        '[[credential]]\ndomain = "y"\nuser = ""\n'
    )
    m = Model(str(write_config(text)))
    assert m.cfg is not None
    for index, user in ((0, " me"), (1, '""')):
        d = C.BlockDraft.of(m, index)
        assert d.user == user
        assert d.table() == MainFile(text).data["credential"][index]
    d = C.BlockDraft.of(m, 0)
    d.policy["cache"] = "7200"
    assert d.change().config().blocks[0].settings["cache"] == 7200


def test_a_new_block_with_no_user(m):
    d = C.BlockDraft.of(m)
    d.domain, d.user = "secret.example", '""'
    assert d.table() == {"domain": "secret.example", "user": ""}


def test_saving_typed_ones_is_loosening(m):
    d = C.BlockDraft.of(m, 0)
    d.policy["save"] = "keepassxc"
    assert any("what you type may be saved in keepassxc" in x
               for x in d.change().loosened())  # fmt: skip


def test_change_a_block(m):
    d = C.BlockDraft.of(m, 0)
    d.policy["cache"] = ""
    d.policy["save"] = "keepassxc"
    change = d.change()
    assert change.config().blocks[0].settings == {"save": ("keepassxc",)}
    assert '+save = ["keepassxc"]' in change.diff()
    assert '-cache = "8h"' in change.diff()
    assert any(
        "what you type may be saved in keepassxc" in x
        for x in change.loosened()
    )
    change.save()
    m.reload()
    assert m.cfg.blocks[0].settings == {"save": ("keepassxc",)}
    assert "# The NAS." in m.text


def test_add_a_block(m):
    d = C.BlockDraft.of(m)
    d.domain, d.policy["input"] = "new.example", "false"
    d.lookups["keepassxc"] = "https://new.example"
    change = d.change()
    assert change.loosened() == []
    change.save()
    m.reload()
    block = m.cfg.blocks[-1]
    assert [p.text for p in block.domains] == ["new.example"]
    assert block.lookups == {"keepassxc": {"url": "https://new.example"}}


def test_a_block_needs_a_domain(m):
    d = C.BlockDraft.of(m)
    with pytest.raises(Refused, match="domain"):
        d.change()


def test_an_invalid_block_is_refused(m):
    d = C.BlockDraft.of(m, 0)
    d.policy["cache"] = "soon"
    with pytest.raises(Refused, match="cache"):
        d.change().config()
    d = C.BlockDraft.of(m, 0)
    d.policy["stores"] = "nobody"
    with pytest.raises(Refused, match="nobody"):
        d.change().config()


def test_loosened(m):
    d = C.BlockDraft.of(m, 0)
    d.policy["save"] = "keepassxc"
    d.policy["cache"] = ""  # longer: until logout
    lines = d.change().loosened()
    assert any("may be saved in keepassxc" in x for x in lines)
    assert any("cached until logout (was: cached for 8h)" in x for x in lines)


def test_remove_and_move(m):
    change = C.removal(m, 0)
    # The third block takes over, without its cache setting.
    assert change.loosened() == [
        "nas: cached until logout (was: cached for 8h)",
        "nas for alice: cached until logout (was: cached for 8h)",
    ]
    change.save()
    m.reload()
    assert len(m.cfg.blocks) == 2 and "# The NAS." not in m.text
    C.move(m, 1, 0).save()
    m.reload()
    assert m.cfg.blocks[0].user == "alice"
    assert "# never: the first takes it" in m.text


def test_a_changed_file_is_not_written(m):
    change = C.removal(m, 0)
    m.path.write_text(TEXT + "\n")
    with pytest.raises(Changed):
        change.save()


def test_explained(m):
    lines = C.explained(m.cfg, "nas", "alice")
    assert any("Matching block" in x and "#1" in x for x in lines)
    with pytest.raises(Refused):
        C.explained(m.cfg, "")


def test_no_password_is_read(m, monkeypatch):
    from sesscred import cache, stores

    def no(*a, **kw):
        raise AssertionError("not allowed")

    monkeypatch.setattr(cache, "open_cache", no)
    monkeypatch.setattr(stores, "registry", stores.registry)
    d = C.BlockDraft.of(m, 1)
    d.policy["cache"] = "1h"
    d.change().save()


def test_every_setting_has_help():
    from sesscred.config import POLICY
    from sesscred.editor import help as H

    for key in POLICY:
        assert H.policy(key).startswith(POLICY[key].help)
    for keys in (H.BLOCKS, H.GENERAL, H.CACHED):
        assert all(text.strip() for text in keys.values())
