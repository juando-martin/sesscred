# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""What a change says it changes (sesscred.editor.summary)."""

from sesscred.editor.summary import changes

BLOCKS = """\
[[credential]]
domain = "a"

[[credential]]
domain = ["b", "c"]
user = "alice"

[[credential]]
domain = "d"
"""


def test_nothing():
    assert changes(BLOCKS, BLOCKS) == []
    assert changes(BLOCKS, BLOCKS + "\n# a comment\n") == []


def test_a_setting_of_a_table():
    old = "[defaults]\ncache = true\n"
    assert changes(old, '[defaults]\ncache = "8h"\ntrusted = ["t"]\n') == [
        "Defaults: Keep it for true → 8h",
        "Defaults: Always allow these requesters not set → t",
    ]
    assert changes(old, "[defaults]\n") == [
        "Defaults: Keep it for true → not set"
    ]
    assert changes(old, "[defaults]\ntrusted = []\n") == [
        "Defaults: Keep it for true → not set",
        "Defaults: Always allow these requesters not set → none",
    ]


def test_tables_by_their_meaning():
    assert changes("", "[prompt]\ntimeout = 90\n") == [
        "Dialogs: Dialog timeout (seconds) not set → 90"
    ]
    assert changes("[session]\nname = 'x'\n", "") == [
        "Cache: Cache name x → not set"
    ]
    assert changes("", 'scope_limits = ["/usr/bin/wm"]\n') == [
        "General: Stop inspecting at not set → /usr/bin/wm"
    ]
    assert changes("", '[look]\nfont = "Ubuntu 12"\n') == [
        "Look: Font not set → Ubuntu 12"
    ]


def test_named_tables():
    old = '[requester.t]\nchain = ["t"]\n'
    new = '[requester.t]\nchain = ["t", "sudo"]\n[store.p]\ntype = "command"\n'
    assert changes(old, new) == [
        'Requester "t": Processes t → t, sudo',
        'Store "p": added: type command',
    ]
    assert changes(old, "") == ['Requester "t": removed']
    command = """\
[store.pass]
type = "command"
get = ["pass", "show", "{lookup}"]
save = ["pass", "insert", "-m", "{lookup}"]
timeout = 10
"""
    changed = command.replace("timeout = 10", "timeout = 20")
    assert changes(command, changed) == [
        'Store "pass": Command timeout (seconds) 10 → 20'
    ]
    changed = command.replace('"insert"', '"add"')
    assert changes(command, changed) == [
        'Store "pass": Save command pass, insert, -m, {lookup} '
        "→ pass, add, -m, {lookup}"
    ]


def test_a_block_changed():
    new = BLOCKS.replace('user = "alice"', 'user = "bob"\ncache = false')
    assert changes(BLOCKS, new) == [
        "Block #2 (b, c, user bob): User alice → bob",
        "Block #2 (b, c, user bob): Keep it for not set → false",
    ]


def test_a_block_added_removed_moved():
    added = BLOCKS + '\n[[credential]]\ndomain = "e"\n'
    added += 'keepassxc = { url = "https://e", title = "E" }\n'
    assert changes(BLOCKS, added) == [
        "Block #4 (e): added: keepassxc url https://e, title E"
    ]
    removed = BLOCKS.replace('[[credential]]\ndomain = "a"\n\n', "")
    assert changes(BLOCKS, removed) == ["Block #1 (a): removed"]
    a, b, d = BLOCKS.split("\n\n")
    assert changes(BLOCKS, "\n\n".join((b, a, d)) + "\n") == [
        "Block #1 (b, c, user alice): moved from #2"
    ]


def test_a_block_changed_and_moved():
    a, b, d = BLOCKS.split("\n\n")
    new = "\n\n".join((b.replace("alice", "bob"), a, d)) + "\n"
    assert changes(BLOCKS, new) == [
        "Block #1 (b, c, user bob), was #2: User alice → bob"
    ]


def test_long_values_are_cut():
    old = '[defaults]\ntrusted = ["t"]\n'
    new = '[defaults]\ntrusted = ["' + "x" * 1000 + '"]\n'
    (line,) = changes(old, new)
    assert len(line) < 300


def test_file_lines():
    import os

    from sesscred.editor.view import _file_lines

    home = os.path.expanduser("~")
    diff = [f"--- {home}/c.toml", f"+++ {home}/c.toml", "@@ -1 +1 @@", "-a"]
    assert _file_lines(diff) == ["File: ~/c.toml", "Near line 1:", "-a"]
    hunk = ["--- /c", "+++ /c", "@@ -8,7 +9,6 @@", " x"]
    assert _file_lines(hunk)[1:] == ["Near line 9:", " x"]
    new = ["--- (no file)", "+++ /x/r.toml", "+a"]
    assert _file_lines(new) == ["File: /x/r.toml (new file)", "+a"]
    assert _file_lines([]) == []
