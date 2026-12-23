# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Changes to the main configuration file (DESIGN §8.9)."""

import copy
import datetime
import random
import stat
import sys
import tomllib

import pytest

from sesscred.editor.files import Changed, Refused
from sesscred.editor import mainfile
from sesscred.editor.mainfile import MainFile, same, scan, sections

TEXT = """\
# About the file.

scope_limits = ["x"]  # limits

# General.
[defaults]
stores = ["keepassxc"]  # ask it first
# about otherwise
otherwise = "ask"

# cache = "8h"

# First: A
[[credential]]
domain = "a"  # dom a
user = "me"

# Second: B
[[credential]]
# inside B
domain = "b"
# sub-table of B
[credential.keepassxc]
url = "https://b"  # url of B
# below B

# Work.

# Third: C
[[credential]]
domain = "c"
keepassxc = { url = "https://c", title = "t" }  # inline

# About dialogs
[prompt]
timeout = 120

[store.keepassxc]
group = "g"  # group

# Last: D
[[credential]]
domain = "d"
"""


def blocks(f):
    return [b["domain"] for b in f.data["credential"]]


def removed(f):
    """The lines that a change took out, and those it added."""
    lines = [
        d for d in f.diff("f") if d[0] in "+-" and d[:3] not in ("+++", "---")
    ]
    minus = [d[1:] for d in lines if d[0] == "-"]
    return minus, [d[1:] for d in lines if d[0] == "+"]


# The text --------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "",
        "\n",
        "# c",
        TEXT,
        TEXT.replace("\n", "\r\n"),
        TEXT.rstrip(),
        'a = [\n  ["x"],\n  ["y"]\n]\n[t]\n',
        'a = """\n[[credential]]\n# no\n"""\n[t]  # c\n',
        "a = '''\n[x]'''''\n[t]\n",
        'a = """x\\"""" # c"""\n[t]\n',
        'a = """x"""""  # c\n[t]\n',
        'a = \'b#c\'  # d\n"e#" = 1\n[ t . "x.y" ] # z\n',
        "a = { b = [1, # c\n 2] }\n",
        "\t[t]\n\tb = 1\n",
    ],
)
def test_sections_are_the_text(text):
    parts = sections(text)
    assert "".join(s.lead + s.body + s.gap for s in parts) == text
    assert "".join(line for line, _ in scan(text)[0]) == text


def test_sections():
    text = (
        'a = """\n[[credential]]\n# no\n"""  # yes\n\n# t\n[t."x.y"] # z\n'
        'b = [\n  ["x"]  # in\n]\n# below\n\n# loose\n\n# u\n[[u]]\n'
    )
    root, t, u = sections(text)
    assert (root.path, t.path, t.array) == ((), ("t", "x.y"), False)
    assert (u.path, u.array) == (("u",), True)
    assert t.lead == "# t\n" and t.body.endswith("# below\n")
    assert t.gap == "\n# loose\n\n" and u.lead == "# u\n"
    assert scan(text)[1] == [
        "# yes", "# t", "# z", "# in", "# below", "# loose", "# u"
    ]  # fmt: skip


def test_same():
    assert not same(1, True) and not same([1], [True])
    assert not same({"a": 0}, {"a": False}) and not same([1], [1, 2])
    assert same({"a": [{"b": 1}]}, {"a": [{"b": 1}]})


# Keys ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "where,key,value,minus,plus",
    [
        ((), "scope_limits", ["y", "z"],
         ['scope_limits = ["x"]  # limits'],
         ['scope_limits = ["y", "z"]  # limits']),
        ((), "wrappers", ["w"], [], ['wrappers = ["w"]']),
        (("defaults",), "otherwise", "deny",
         ['otherwise = "ask"'], ['otherwise = "deny"']),
        (("defaults",), "cache", False, [], ["cache = false"]),
        (("prompt",), "timeout", 60, ["timeout = 120"], ["timeout = 60"]),
        (("session",), "name", "n", [], ["", "[session]", 'name = "n"']),
        (("store", "keepassxc"), "unlock", False, [], ["unlock = false"]),
        (("store", "pass"), "type", "command", [],
         ["", "[store.pass]", 'type = "command"']),
        (("credential", 0), "user", "you", ['user = "me"'],
         ['user = "you"']),
        (("credential", 0), "domain", ["a", "b"], ['domain = "a"  # dom a'],
         ['domain = ["a", "b"]  # dom a']),
        (("credential", 0), "keepassxc", {"url": "u"}, [],
         ['keepassxc = {url = "u"}']),
        (("credential", 1), "cache", "8h", [], ['cache = "8h"']),
        (("credential", 2), "user", "x\"\n", [], ['user = "x\\"\\u000a"']),
        (("credential", 3), "user", "", [], ['user = ""']),
        (("credential", 1, "keepassxc"), "title", "t", [], ['title = "t"']),
        (("credential", 2, "keepassxc"), "title", "n",
         ['keepassxc = { url = "https://c", title = "t" }  # inline'],
         ['keepassxc = { url = "https://c", title = "n" }  # inline']),
    ],
)  # fmt: skip
def test_set(where, key, value, minus, plus):
    f = MainFile(TEXT)
    f.set(where, key, value)
    got = removed(f)
    assert got[0] == minus
    assert [x.replace("{ ", "{").replace(" }", "}") for x in got[1]] == [
        x.replace("{ ", "{").replace(" }", "}") for x in plus
    ]
    assert scan(f.text)[1] == scan(TEXT)[1]


def test_a_new_key_goes_with_the_others_of_its_table():
    f = MainFile(TEXT)
    f.set(("defaults",), "cache", False)
    assert 'otherwise = "ask"\ncache = false\n\n# cache' in f.text
    f.set(("credential", 1), "user", "u")
    assert 'domain = "b"\nuser = "u"\n# sub-table' in f.text
    f.set((), "wrappers", [])
    assert 'scope_limits = ["x"]  # limits\nwrappers = []\n\n' in f.text


def test_set_again_changes_nothing():
    f = MainFile(TEXT)
    f.set(("defaults",), "otherwise", "ask")
    f.unset(("defaults",), "cache")
    f.unset(("nope",), "cache")
    assert f.text == TEXT and f.diff("f") == []


@pytest.mark.parametrize(
    "where,key,minus",
    [
        ((), "scope_limits", ['scope_limits = ["x"]  # limits']),
        (("defaults",), "otherwise", ['otherwise = "ask"']),
        (("prompt",), "timeout", ["timeout = 120"]),
        (("credential", 0), "user", ['user = "me"']),
        (("credential", 2), "keepassxc",
         ['keepassxc = { url = "https://c", title = "t" }  # inline']),
        (("credential", 1), "keepassxc",
         ["# sub-table of B", "[credential.keepassxc]",
          'url = "https://b"  # url of B', "# below B"]),
    ],
)  # fmt: skip
def test_unset(where, key, minus):
    f = MainFile(TEXT)
    f.unset(where, key)
    assert removed(f) == (minus, [])


def test_keys_without_a_header():
    text = "# c\ndefaults.otherwise = 'ask'  # d\n\n[prompt]\n"
    f = MainFile(text)
    f.set(("defaults",), "otherwise", "deny")
    assert f.data["defaults"] == {"otherwise": "deny"}
    assert "# d" in f.text and f.text.endswith("\n\n[prompt]\n")
    f.unset(("defaults",), "otherwise")
    assert "otherwise" not in f.text and "defaults" not in f.data


def test_a_table_of_which_only_a_sub_table_has_a_header():
    f = MainFile("[a.b]\nc = 1\n")
    f.set(("a",), "d", 2)
    assert f.text == "[a.b]\nc = 1\n\n[a]\nd = 2\n"


def test_a_table_with_a_header_becomes_a_value():
    f = MainFile(TEXT)
    f.set(("credential", 1), "keepassxc", "https://new")
    assert 'domain = "b"\nkeepassxc = "https://new"\n' in f.text
    gone = {"# sub-table of B", "# url of B", "# below B"}
    assert gone == set(scan(TEXT)[1]) - set(scan(f.text)[1])


def test_remove_a_requester():
    text = '[requester.a]\nchain = ["x"]\n\n# b\n[requester.b]\nchain = []\n'
    f = MainFile(text)
    f.unset(("requester",), "a")
    assert f.text == "# b\n[requester.b]\nchain = []\n"


@pytest.mark.parametrize(
    "text,where,key,left",
    [
        ('[store.x]\nkind = "c"\n', ("store",), "x", ""),
        ("a = 1\n\n[requester.x]\nb = 1\n", ("requester",), "x", "a = 1\n"),
        ("[a.b.c]\nd = 1\n", ("a", "b"), "c", ""),
        ("[a]\n[a.b.c]\nd = 1\n", ("a", "b"), "c", "[a]\n"),
    ],
)
def test_remove_the_only_sub_table(text, where, key, left):
    f = MainFile(text)
    f.unset(where, key)
    assert f.text == left


def test_change_a_table_that_has_a_header():
    text = (
        '[store.x]\n# important\nkind = "a"  # why\nold = 1\n\n'
        '[store.y]\nkind = "b"\n'
    )
    f = MainFile(text)
    f.set(("store",), "x", {"kind": "z", "new": 2})
    assert f.text == text.replace('"a"', '"z"').replace(
        "old = 1\n", "new = 2\n"
    )
    assert list(f.data["store"]) == ["x", "y"]


def test_tables_stay_in_their_order(monkeypatch):
    f = MainFile("[store.x]\na = 1\n[store.y]\na = 2\n")
    swapped = "[store.y]\na = 2\n[store.x]\na = 1\nb = 1\n"
    monkeypatch.setattr(f, "_added", lambda *a: swapped)
    with pytest.raises(Refused, match="another order"):
        f.set(("store", "x"), "b", 1)


@pytest.mark.parametrize("index", [0, 1])
def test_a_new_sub_table_of_a_block(index):
    text = (
        "[[credential]]\na = 1\n\n[[credential]]\nb = 2\n\n[store.x]\nk = 1\n"
    )
    f = MainFile(text)
    f.set(("credential", index, "match"), "user", "u")
    assert f.data["credential"][index]["match"] == {"user": "u"}
    assert f.text.index("[credential.match]") < f.text.index("[store.x]")
    f.move_block(index, 1 - index)
    assert f.data["credential"][1 - index]["match"] == {"user": "u"}


@pytest.mark.parametrize(
    "text,where",
    [
        ("x = [1]\n", ("x", "y")),
        ("[[credential]]\na = 1\n", ("credential", "y")),
        ("x = 1\n", ("x",)),
    ],
)
def test_places_of_another_kind(text, where):
    with pytest.raises(Refused):
        MainFile(text).set(where, "k", 1)


def test_credentials_that_are_one_table():
    with pytest.raises(Refused, match="not blocks"):
        MainFile("[credential]\n").add_block({"a": 1})


def test_negative_indexes_are_no_place():
    f = MainFile("[[credential]]\na = 1\n[[credential]]\na = 2\n")
    for change in (
        lambda: f.set(("credential", -1), "a", 5),
        lambda: f.set(("credential", -1), "b", 5),
    ):
        with pytest.raises(Refused):
            change()
    with pytest.raises(Refused):
        f.unset(("credential", -1), "a")
    assert f.data["credential"][1] == {"a": 2}


@pytest.mark.parametrize(
    "value,text",
    [
        (1.5, "1.5"), (1e100, "1e+100"), (float("inf"), "inf"),
        (datetime.date(2026, 12, 2), "2026-12-02"),
    ],
)  # fmt: skip
def test_other_values(value, text):
    f = MainFile("a = 1\n")
    f.set((), "t", value)
    assert f.text == f"a = 1\nt = {text}\n"


def test_values_that_toml_has_not():
    for value in (None, object(), {"a": None}):
        with pytest.raises(Refused, match="cannot be written"):
            MainFile("").set((), "t", value)


@pytest.mark.parametrize(
    "text,result",
    [
        ("[b]\nc = 2\n", "d = 3\n\n[b]\nc = 2\n"),
        # The comment may be the table's: it stays with it.
        ("# hdr\n[b]\nc = 2\n", "d = 3\n\n# hdr\n[b]\nc = 2\n"),
        ("# file\n\n[b]\nc = 2\n", "# file\n\nd = 3\n\n[b]\nc = 2\n"),
    ],
)
def test_a_key_before_the_first_table(text, result):
    f = MainFile(text)
    f.set((), "d", 3)
    assert f.text == result


def test_a_comment_at_the_top_goes_with_its_block():
    f = MainFile("# my token\n[[credential]]\na = 1\n[[credential]]\nb = 1\n")
    f.set((), "d", 3)
    f.remove_block(0)
    assert "# my token" not in f.text


def test_nan():
    f = MainFile("a = nan\n")
    f.set((), "t", 1)
    f.set((), "u", float("nan"))
    assert f.text == "a = nan\nt = 1\nu = nan\n"


def test_more_that_toml_cannot_have():
    tz = datetime.time(1, 2, tzinfo=datetime.timezone.utc)
    for value in ({1: "a"}, tz):
        with pytest.raises(Refused, match="cannot"):
            MainFile("a = 1\n").set((), "t", value)


def test_sub_tables_go_after_their_parent():
    text = (
        "[[credential]]\na = 1\n[credential.m]\nq = 1\n"
        "[[credential]]\nb = 1\n"
    )
    f = MainFile(text)
    f.set(("credential", 0, "m", "n"), "x", 1)
    assert "[credential.m.n]\nx = 1\n\n[[credential]]\nb = 1" in f.text
    f = MainFile("[store.x]\nk = 1\n[requester.r]\nq = 1\n")
    f.set(("store", "x", "sub"), "y", 2)
    assert f.text.index("[store.x.sub]") < f.text.index("[requester.r]")


def test_a_table_into_a_value_with_no_parent_header():
    """Refused (it would have to move the parent's other tables)."""
    f = MainFile("[a.b]\nx = 1\n[c]\ny = 1\n")
    with pytest.raises(Refused):
        f.set(("a",), "b", "s")


# Blocks ----------------------------------------------------------------------


def test_remove_a_block():
    f = MainFile(TEXT)
    f.remove_block(1)
    assert blocks(f) == ["a", "c", "d"]
    assert removed(f) == (
        ["", "# Second: B", "[[credential]]", "# inside B", 'domain = "b"',
         "# sub-table of B", "[credential.keepassxc]",
         'url = "https://b"  # url of B', "# below B"],
        [],
    )  # fmt: skip
    assert "\n\n\n" not in f.text
    for _ in range(3):
        f.remove_block(0)
    assert "credential" not in f.data
    assert "# Work." in f.text and "# About dialogs\n[prompt]" in f.text
    assert f.text.endswith("# group\n")


def test_move_a_block():
    f = MainFile(TEXT)
    f.move_block(1, 0)
    assert blocks(f) == ["b", "a", "c", "d"]
    assert "# Second: B\n[[credential]]\n# inside B" in f.text
    assert "# First: A\n[[credential]]\n" in f.text
    assert f.text.index("# below B") < f.text.index("# First: A")
    assert "\n\n\n" not in f.text
    f.move_block(0, 1)
    assert f.text == TEXT
    f.move_block(3, 0)  # over other tables
    assert blocks(f) == ["d", "a", "b", "c"]
    assert "# About dialogs\n[prompt]" in f.text


@pytest.mark.parametrize("index", [None, 0, 1, 3, 4])
def test_add_a_block(index):
    f = MainFile(TEXT)
    f.add_block({"domain": ["n", "m"], "keepassxc": {"url": "u"}}, index)
    i = 4 if index is None else index
    assert f.data["credential"][i]["domain"] == ["n", "m"]
    minus, plus = removed(f)
    assert minus == [] and "\n\n\n" not in f.text
    assert sorted(plus) == sorted(
        ["", "[[credential]]", 'domain = ["n", "m"]',
         'keepassxc = { url = "u" }']
    )  # fmt: skip


@pytest.mark.parametrize(
    "text", ["", "a = 1", "[defaults]\n", "# c\n\n[defaults]\ncache = true"]
)
def test_the_first_block(text):
    f = MainFile(text)
    f.add_block({"domain": "a"})
    assert blocks(f) == ["a"]
    assert f.text.startswith(text)
    f.remove_block(0)
    assert f.data == tomllib.loads(text)


def test_blocks_that_are_not_blocks():
    text = 'credential = [{ domain = "a" }, { domain = "b" }]  # c\n'
    f = MainFile(text)
    for change in (
        lambda: f.add_block({"domain": "c"}),
        lambda: f.remove_block(0),
        lambda: f.move_block(0, 1),
    ):
        with pytest.raises(Refused, match="not blocks"):
            change()
    f.set(("credential", 1), "domain", "z")
    assert f.text == text.replace('"b"', '"z"')


def test_places_that_do_not_exist():
    f = MainFile(TEXT)
    for change in (
        lambda: f.add_block({"domain": "c"}, 5),
        lambda: f.add_block({"domain": "c"}, -1),
        lambda: f.remove_block(4),
        lambda: f.remove_block(-1),
        lambda: f.move_block(0, 4),
        lambda: f.move_block(-1, 0),
        lambda: f.set(("credential", 4), "user", "u"),
        lambda: f.set(("credential", -1), "user", "u"),
        lambda: f.set(("scope_limits",), "user", "u"),
        lambda: f.set(("defaults", "cache", "x"), "y", object()),
    ):
        with pytest.raises(Refused):
            change()
        assert f.text == TEXT and f.data == tomllib.loads(TEXT)


def test_a_sub_table_after_another_table_is_not_moved_wrongly():
    """[credential.x] is of the last block, wherever it is."""
    text = (
        '[[credential]]\ndomain = "a"\n[prompt]\ntimeout = 9\n'
        '[credential.keepassxc]\nurl = "u"\n[[credential]]\ndomain = "b"\n'
    )
    f = MainFile(text)
    with pytest.raises(Refused, match="not be what was intended"):
        f.move_block(0, 1)
    assert f.text == text


# The file --------------------------------------------------------------------


def test_newlines():
    text = TEXT.replace("\n", "\r\n").rstrip()
    f = MainFile(text)
    f.set(("defaults",), "cache", False)
    f.set(("session",), "name", "n")
    f.set(("defaults",), "otherwise", "deny")
    f.add_block({"domain": "z"}, 0)
    f.move_block(0, 2)
    f.remove_block(1)
    assert f.text.count("\n") == f.text.count("\r\n")


def test_tomlkit_is_only_needed_for_what_is_there(monkeypatch):
    monkeypatch.setitem(sys.modules, "tomlkit", None)
    f = MainFile(TEXT)
    f.set(("defaults",), "cache", False)
    f.unset(("defaults",), "otherwise")
    f.move_block(0, 1)
    with pytest.raises(Refused, match="tomlkit"):
        f.set(("prompt",), "timeout", 60)


def test_bugs_of_the_editing_are_refused(monkeypatch):
    f = MainFile(TEXT)
    for wrong in ("[[", TEXT, TEXT.replace('"ask"', '"deny" # x')):
        monkeypatch.setattr(f, "_added", lambda *a, wrong=wrong: wrong)
        with pytest.raises(Refused):
            f.set(("defaults",), "cache", False)
        assert f.text == TEXT
    with pytest.raises(Refused, match="comments"):
        f._accept(lambda: "a = 1\n", {"a": 1})
    with pytest.raises(Refused, match="comments"):
        lines = TEXT.replace("# limits", "# other")
        f._accept(lambda: lines, f.data, mainfile.FEWER)
    with pytest.raises(Refused, match="intended|Unicode"):
        f.set(("defaults",), "cache", "\ud800")


def test_invalid_toml():
    for text in ("[", "a = 1\na = 2\n"):
        with pytest.raises(Refused, match="invalid TOML"):
            MainFile(text)


def test_save(tmp_path):
    real, link = tmp_path / "real.toml", tmp_path / "config.toml"
    real.write_text("# c\n[prompt]\ntimeout = 60\n")
    real.chmod(0o640)
    link.symlink_to(real)
    f = MainFile(real.read_text())
    f.set(("prompt",), "timeout", 90)
    assert f.config(link).timeout == 90
    f.save(link)
    assert real.read_text() == "# c\n[prompt]\ntimeout = 90\n"
    assert link.is_symlink() and stat.S_IMODE(real.stat().st_mode) == 0o640
    f.set(("prompt",), "timeout", 100)
    f.save(link)  # again
    real.write_text("# other\n")
    f.set(("prompt",), "timeout", 110)
    with pytest.raises(Changed):
        f.save(link)
    assert real.read_text() == "# other\n"


def test_save_refuses_an_invalid_configuration(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text("[prompt]\ntimeout = 60\n")
    f = MainFile(path.read_text())
    f.set(("prompt",), "timeout", 1)
    with pytest.raises(Refused, match="timeout"):
        f.save(path)
    f.set(("prompt",), "timeout", 60)
    f.set(("defaults",), "nope", 1)
    with pytest.raises(Refused, match="nope"):
        f.save(path)
    assert path.read_text() == "[prompt]\ntimeout = 60\n"


def test_save_the_first_file(tmp_path):
    path = tmp_path / "dir" / "config.toml"
    f = MainFile("")
    f.set(("prompt",), "timeout", 60)
    f.save(path)
    assert path.read_text() == "[prompt]\ntimeout = 60\n"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_to_paste():
    text = mainfile.toml_table(("credential", 0), {"domain": "a"})
    assert text == '[[credential]]\ndomain = "a"\n'
    text = mainfile.toml_table(("store", "a b"), {"x y": {"b c": True}})
    assert text == '[store."a b"]\n"x y" = { "b c" = true }\n'
    assert mainfile.toml_table((), {"wrappers": []}) == "wrappers = []\n"


# Random ----------------------------------------------------------------------

PIECES = [
    "\n# loose {n}\n\n", "\n",
    "# a{n}\n[[credential]]\n# b{n}\ndomain = '{n}'\n",
    "[[credential]]\ndomain = ['{n}', # c{n}\n  'x',\n]  # d{n}\n",
    "[[credential]]\ndomain = '''\n[[credential]]\n# no{n}\\\n'''\n",
    "[[credential]]\ndomain = 'q'\n\n[credential.k]\nurl = 'u{n}' # e{n}\n",
    "# f{n}\n[store.s{n}]\na = {{ b = [1, 2] }}  # g{n}\n\n",
    "[t{n}]\n  c.d = 1\n  # h{n}\n\n  # i{n}\n",
    "[t{n}.u]\nv = [\n  ['w'],  # j{n}\n  ['z']\n]\n",
]  # fmt: skip


def random_file(r):
    text = r.choice(["", "# top\n", "# top\n\nwrappers = ['w']  # k\n"])
    for n in range(r.randrange(9)):
        text += r.choice(PIECES).format(n=n)
    if r.random() < 0.2:
        text = text.rstrip()
    return text.replace("\n", "\r\n") if r.random() < 0.2 else text


def random_change(r, data):
    """A change as (call, the same to the data)."""
    n = len(data.get("credential", []))
    i, j = (r.randrange(n), r.randrange(n)) if n else (0, 0)
    value = r.choice(["v", 5, True, ["a"], {"b": "c"}])
    kind = r.choice(
        ["set", "block", "add"] + n * ["move", "remove", "unset", "sub"]
    )
    if kind == "sub":  # a sub-table of a block
        sub = r.choice(["k", "m"])

        def to_data(d):
            block = d["credential"][i]
            if not isinstance(block.get(sub), dict):
                block[sub] = {}
            block[sub]["x"] = value

        return lambda f: f.set(("credential", i, sub), "x", value), to_data
    if kind == "set":
        table = r.choice(["defaults", *[t for t in data if t[0] == "t"]])
        key = r.choice(["k", "v", "c"])
        return (
            lambda f: f.set((table,), key, value),
            lambda d: d.setdefault(table, {}).__setitem__(key, value),
        )
    if kind == "block" and n:
        key = r.choice(["domain", "k", "user"])
        return (
            lambda f: f.set(("credential", i), key, value),
            lambda d: d["credential"][i].__setitem__(key, value),
        )
    if kind == "unset":
        key = r.choice(["domain", "k"])
        return (
            lambda f: f.unset(("credential", i), key),
            lambda d: d["credential"][i].pop(key, None),
        )
    if kind == "move":
        return (
            lambda f: f.move_block(i, j),
            lambda d: d["credential"].insert(j, d["credential"].pop(i)),
        )
    if kind == "remove":

        def remove(d):
            del d["credential"][i]
            if not d["credential"]:
                del d["credential"]

        return lambda f: f.remove_block(i), remove
    return (
        lambda f: f.add_block({"domain": "n"}, i),
        lambda d: d.setdefault("credential", []).insert(i, {"domain": "n"}),
    )


def test_random_changes():
    r, done, refused = random.Random(1), 0, {}
    for _ in range(1500):
        text = random_file(r)
        f = MainFile(text)
        for _ in range(4):
            before, data = f.text, copy.deepcopy(f.data)
            call, same_to = random_change(r, data)
            try:
                call(f)
            except Refused as e:
                refused.setdefault(str(e), []).append(before)
                assert f.text == before and f.data == tomllib.loads(before)
                continue
            done += 1
            same_to(data)
            assert same(tomllib.loads(f.text), data), before
            loose = [c for c in scan(before)[1] if c.startswith("# loose")]
            assert set(loose) <= set(scan(f.text)[1]), (before, f.text)
    count = sum(map(len, refused.values()))
    assert count < done / 20, {k: (len(v), v[0]) for k, v in refused.items()}


def test_two_programs_at_once_lose_no_change(tmp_path, monkeypatch):
    """The second to write waits for the first, and then sees that the
    file changed."""
    import os
    import threading

    from sesscred.editor import files

    path = tmp_path / "config.toml"
    path.write_text("a = 1\n")
    inside, go = threading.Event(), threading.Event()
    replace, results = os.replace, []

    def slow(src, dst):
        if not inside.is_set():
            inside.set()
            go.wait(10)
        replace(src, dst)

    monkeypatch.setattr(files.os, "replace", slow)

    def change(text):
        try:
            files.write(path, "a = 1\n", text)
            results.append(text)
        except Changed:
            results.append("changed")

    first = threading.Thread(target=change, args=("a = 2\n",))
    second = threading.Thread(target=change, args=("a = 3\n",))
    first.start()
    assert inside.wait(10)
    second.start()
    second.join(0.3)
    assert second.is_alive()  # it waits for the lock
    go.set()
    first.join(10)
    second.join(10)
    assert results == ["a = 2\n", "changed"]
    assert path.read_text() == "a = 2\n"


def test_a_lock_not_had_is_refused(tmp_path, monkeypatch):
    from sesscred.editor import files
    from sesscred.runtime import FileLock

    path = tmp_path / "config.toml"
    path.write_text("[defaults]\n")
    f = MainFile(path.read_text())
    f.set(("defaults",), "cache", "1h")
    write = files.write
    monkeypatch.setattr(
        "sesscred.editor.mainfile.write", lambda *a: write(*a, timeout=0.05)
    )
    with FileLock(tmp_path / ".rules.lock", 1):
        with pytest.raises(Refused, match="timed out"):
            f.save(path)
    assert path.read_text() == "[defaults]\n"
    f.save(path)
    assert "1h" in path.read_text()
