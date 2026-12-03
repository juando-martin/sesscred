# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The credential blocks in the editor (DESIGN §8.10)."""

import os
import shutil
import subprocess
import sys
import tempfile
import time

import pytest

from sesscred.define import Changed, Refused
from sesscred.editor import credentials as C
from sesscred.editor import model
from sesscred.editor.mainfile import MainFile
from sesscred.editor.model import Model
from sesscred.recent import Seen, SeenProcess

TEXT = """\
# Mine.
[defaults]
otherwise = "ask"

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

[requester.mount]
chain = ["mount.sh"]
"""

PROC = (SeenProcess("/usr/bin/mount.sh", "", True, True, ()),)


def seen(domain="nas", user="alice"):
    return Seen(time.time(), domain, user, PROC, "words", "allowed")


@pytest.fixture(autouse=True)
def place(isolated_env, monkeypatch):
    monkeypatch.setattr(model, "running", lambda wrappers: [])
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
    assert d.policy["cache"] == "8h" and d.policy["otherwise"] == ""
    assert d.default("otherwise") == "ask ([defaults])"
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
        ("otherwise", "deny", "deny"),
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
    d.policy["otherwise"] = "allow"
    change = d.change()
    assert change.config().blocks[0].settings == {"otherwise": "allow"}
    assert '+otherwise = "allow"' in change.diff()
    assert '-cache = "8h"' in change.diff()
    assert any(
        "when no requester decides, given without asking (was: asks you)" in x
        for x in change.loosened()
    )
    change.save()
    m.reload()
    assert m.cfg.blocks[0].settings == {"otherwise": "allow"}
    assert "# The NAS." in m.text


def test_add_a_block(m):
    d = C.BlockDraft.of(m)
    d.domain, d.policy["otherwise"] = "new.example", "deny"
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
    d.policy["trusted"] = "nobody"
    with pytest.raises(Refused, match="nobody"):
        d.change().config()


def test_loosened(m):
    d = C.BlockDraft.of(m, 0)
    d.policy["trusted"] = "mount"
    d.policy["cache"] = ""  # longer: until logout
    lines = d.change().loosened()
    assert any("mount gets it without asking" in x for x in lines)
    assert any("cached until logout (was: cached for 8h)" in x for x in lines)
    assert any(
        x.startswith("nas (alice) words: given without asking (was: asks you)")
        for x in lines
    )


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


@pytest.mark.skipif(not shutil.which("Xvfb"), reason="Xvfb is missing")
def test_window(m, tmp_path):
    """The page lists the blocks, changes one, moves and removes."""
    code = """
from sesscred.editor import model, view
# A dialog left open would wait forever: fail instead.
def fail(*a, **kw):
    raise AssertionError(f"unexpected dialog: {a}")
view.messagebox.showerror = view.messagebox.showwarning = fail
root = view.Root(className="t")
m = model.Model()
w = view.Window(root, m)
root.update()
p = w.blocks
assert all(button.cget("width") == "" for button in p.buttons.values())
assert [p.tree.item(i, "values")[0] for i in p.tree.get_children()] == [
    "nas  (alice)", "*.example.com, example.com", "nas  (alice)  (never used)"
]
w.pages.select(1)
root.update()
p.tree.selection_set("0")
root.update()
assert p.draft.index == 0 and "disabled" in p.save.state()  # unchanged
assert p.advanced_button.cget("text") == "[+] Advanced"
assert not p.advanced_frame.grid_info()
form = p.right.winfo_children()[0]
cache_widget = next(
    w for w in form.winfo_children()
    if isinstance(w, view.ttk.Combobox)
    and str(w.cget("textvariable")) == str(p.vars["cache"])
)
assert cache_widget.grid_info()["sticky"] == "w"
users = [w for w in form.winfo_children()
         if isinstance(w, view.UserChoice)]
assert len(users) == 1
users[0].mode.set("none")
users[0]._changed()
assert p.vars["user"].get() == '""'
users[0].mode.set("this")
users[0].user.set("alice")
assert p.vars["user"].get() == "alice"
choices = [w for w in form.winfo_children()
           if isinstance(w, view.OrderedChoices)]
assert choices and any(w.variable is p.vars["stores"] for w in choices)
p.tree.selection_set("1")
root.update()
assert p.vars["lookup", "keepassxc", "url"].get() == "https://example.com"
assert p.vars["lookup", "keepassxc", "title"].get() == "Example"
assert ("lookup", "keepassxc", "login") in p.vars
p.tree.selection_set("0")
root.update()
# The form comes back after trying a domain.
p.try_domain.set("nas")
p._try()
p.tree.selection_set("0")
root.update()
assert p.draft is not None and p.draft.index == 0
# Switching pages keeps the other page as it was.
w.pages.select(0)
root.update()
w.pages.select(1)
root.update()
assert p.draft is not None and p.draft.index == 0
p.vars["cache"].set("8h ")
p.update()
assert "disabled" in p.save.state()  # writes nothing
p.vars["cache"].set("8h")
p.update()
p.vars["otherwise"].set("allow")
p.update()
assert "dangerous" in p.info.get("1.0", "end")  # not allowed yet
assert "disabled" in p.save.state()
w.dangerous.set(True)
info = p.info.get("1.0", "end")
loose = "when no requester decides, given without asking (was: asks you)"
assert "It gives more than now" in info and loose in info
assert "Looked for in the domains" in info
assert (
    "Block #1 (nas, user alice): When no requester decides not set → allow"
    in info
)
seen = []
def confirm(summary, notes=(), diff=()):
    seen.append((summary, notes, diff))
    return True
w._confirm = confirm
p._save()
assert m.cfg.blocks[0].settings["otherwise"] == "allow"
assert loose in "\\n".join(seen[-1][1])
assert any(line.startswith("+otherwise") for line in seen[-1][2])
w.dangerous.set(False)
# Leaving a page with changes asks.
p.tree.selection_set("1")
root.update()
p.vars["cache"].set("1h")
view.messagebox.askyesno = lambda *a, **kw: False
w.pages.select(0)
root.update()
assert w.pages.index("current") == 1 and p.dirty()
view.messagebox.askyesno = lambda *a, **kw: True
p._discard()
assert p.draft is None
p.tree.selection_set("2")
root.update()
p._remove()
assert len(m.cfg.blocks) == 2
p.tree.selection_set("1")
root.update()
# Block #1 now sets otherwise: moving it is refused, then allowed.
errors = []
view.messagebox.showerror = lambda *a, **kw: errors.append(a)
p._move(-1)
assert errors and "dangerous" in errors[-1][1]
w.dangerous.set(True)
p._move(-1)
w.dangerous.set(False)
assert m.cfg.blocks[0].lookups
# Switching pages reads a file changed meanwhile.
path = m.path
path.write_text(path.read_text() + '\\n[[credential]]\\ndomain = "late"\\n')
w.pages.select(0)
root.update()
w.pages.select(1)
root.update()
assert "late" in [p.tree.item(i, "values")[0] for i in p.tree.get_children()]
p.try_domain.set("nas")
p.try_user.set("alice")
p._try()
root.update()
texts = [c.cget("text") for c in p.right.winfo_children()]
assert any("Matching block" in t for t in texts), texts
# A wrong value is said, and Save is off.
p.tree.selection_set("0")
root.update()
p.vars["cache"].set("soon")
p.update()
assert "Cannot be saved" in p.info.get("1.0", "end")
assert "disabled" in p.save.state()
p.vars["cache"].set("")
p.vars["domain"].set("na\\u202es")
p.update()
assert "domain has characters that cannot be seen, here ?: na?s" in (
    p.info.get("1.0", "end")
)
# Help: a tooltip, and the help line, for fields and buttons.
from sesscred.editor import help as H
p.tree.selection_set("0")
root.update()
field = next(c for c in p.right.winfo_children()[0].winfo_children()
             if c.winfo_class() == "TEntry")
field.event_generate("<Enter>")
root.after(H.DELAY + 200, root.quit)
root.mainloop()
tip = w.tips.tip
assert tip is not None and tip.winfo_ismapped()
text = tip.winfo_children()[0].cget("text")
assert "Which requests this block is for" in text
assert w.help_line.get().startswith("Which requests")
field.event_generate("<Leave>")
root.update()
assert w.tips.tip is None and w.help_line.get() == H.IDLE
# An update still to come is dropped when the toggle updates the form.
from sesscred.editor import blocks_view
errs = []
root.report_callback_exception = lambda *a: errs.append(a)
p.tree.selection_set("0")
root.update()
p.vars["cache"].set("2h")
w.dangerous.set(True)
w.dangerous.set(False)
p.try_domain.set("nas")
p._try()
root.after(blocks_view.DELAY + 300, root.quit)
root.mainloop()
assert not errs, errs
p.buttons["up"].event_generate("<FocusIn>")
assert "tried earlier" in w.help_line.get()
helped = {str(x) for x in w.tips.texts}
for name, b in p.buttons.items():
    assert str(b) in helped, name
root.destroy()
"""
    display = f":{90 + os.getpid() % 100}"
    server = subprocess.Popen(
        ["Xvfb", display, "-nolisten", "tcp"], stderr=subprocess.DEVNULL
    )
    try:
        time.sleep(2)
        env = dict(os.environ, DISPLAY=display)
        subprocess.run([sys.executable, "-c", code], env=env, check=True)
    finally:
        server.terminate()
        server.wait()


def test_every_setting_has_help():
    from sesscred.config import POLICY
    from sesscred.editor import help as H

    for key in POLICY:
        assert H.policy(key).startswith(POLICY[key].help)
    for keys in (H.BLOCKS, H.REQUESTERS):
        assert all(text.strip() for text in keys.values())
