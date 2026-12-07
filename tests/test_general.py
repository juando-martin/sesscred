# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The General and Cached pages of the editor (DESIGN §8.11)."""

import os
import shutil
import subprocess
import sys
import tempfile
import time

import pytest

from sesscred import schema as S
from sesscred.cache import make_entry
from sesscred.cache.memory import MemoryCache
from sesscred.config import POLICY, PROMPT, SESSION, TOP_SETTINGS
from sesscred.define import Refused
from sesscred.editor import general as G
from sesscred.editor import model
from sesscred.editor.cached import Cached
from sesscred.editor.model import Model
from sesscred.schema import Setting

TEXT = """\
# Mine.
wrappers = ["mywrap"]

[defaults]
otherwise = "ask"  # be careful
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
otherwise = "deny"
"""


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
        (TOP_SETTINGS["requester_dir"], " ~/r ", "~/r"),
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
        (TOP_SETTINGS["wrappers"], ["a,b", " c"]),  # not plain: TOML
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

    schemas = [POLICY, PROMPT, SESSION, TOP_SETTINGS] + [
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
    assert G.options(PROMPT["remember_requests"]) == ("saved", "all", "none")
    assert S.list_of(S.boolean).item is S.boolean


def test_the_dangerous_ones():
    """As decided (PROPOSAL-settings §4)."""
    from sesscred.stores import registry

    marked = {k for k, s in POLICY.items() if s.dangerous}
    assert marked == {"otherwise", "trusted", "blocked"}
    assert {k for k, s in TOP_SETTINGS.items() if s.dangerous} == {
        "wrappers", "scope_limits", "requester_dir"
    }  # fmt: skip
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
    assert titles[:4] == [
        "Programs and files",
        "Defaults for every credential",
        "Dialogs",
        "Cache",
    ]
    assert d.fields[(), "wrappers"] == "mywrap"
    assert d.fields[("defaults",), "otherwise"] == "ask"
    assert d.fields[("prompt",), "timeout"] == "60"
    assert d.fields[("session",), "name"] == ""
    assert d.unchanged()
    assert (
        G.default_words(TOP_SETTINGS["requester_dir"])
        == "requesters.d beside the default file"
    )


def test_change_settings_keeping_comments(m):
    d = G.GeneralDraft.of(m)
    d.fields[("prompt",), "timeout"] = ""
    d.fields[("prompt",), "details"] = "true"
    d.fields[("session",), "name"] = "work"
    d.fields[("defaults",), "otherwise"] = "deny"
    assert not d.unchanged()
    change = d.change()
    cfg = change.config()
    assert (cfg.timeout, cfg.details, cfg.name) == (120, True, "work")
    assert change.loosened() == []
    change.save()
    m.reload()
    assert "# Mine." in m.text and "# be careful" in m.text
    assert 'otherwise = "deny"  # be careful' in m.text
    assert "timeout" not in m.text


def test_loosening_defaults_is_said(m):
    d = G.GeneralDraft.of(m)
    d.fields[("defaults",), "otherwise"] = "allow"
    assert any(
        "when no requester decides, given without asking (was: asks you)" in x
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


def test_the_default_of_requester_dir():
    assert "requesters.d" in G.default_text(TOP_SETTINGS["requester_dir"])


def test_widening_a_trusting_block_is_said(write_config):
    from sesscred.config import load
    from sesscred.editor.credentials import loosened

    text = (
        '[[credential]]\ndomain = "%s"\ntrusted = ["git"]\n'
        '[requester.git]\nchain = ["git"]\n'
    )
    before = load(write_config(text % "github.com", "a.toml"))
    after = load(write_config(text % "*", "b.toml"))
    assert any(
        "git gets it without asking" in x for x in loosened(before, after, [])
    )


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


@pytest.mark.skipif(not shutil.which("Xvfb"), reason="Xvfb is missing")
def test_window(m):
    code = """
from sesscred.cache import make_entry
from sesscred.cache.memory import MemoryCache
from sesscred.editor import model, view
c = MemoryCache()
for d, u in (("nas", "alice"), ("web", "")):
    c.put(make_entry(d, u, "secret", "typed"))
root = view.Root(className="t")
m = model.Model()
opened = []
def opener(backend, name):
    opened.append(name)
    return c
w = view.Window(root, m, None, opener)
root.update()
w.pages.select(2)
root.update()
g = w.general
assert "disabled" in g.save.state()
assert g.folds[("defaults",)][1].cget("text") == "[+] Advanced"
assert not g.folds[("defaults",)][2].grid_info()
inner = g.canvas.winfo_children()[0]
def descendants(parent):
    out = list(parent.winfo_children())
    for child in list(out):
        out += descendants(child)
    return out
widgets = descendants(inner)
assert any(isinstance(x, view.ttk.Spinbox) for x in widgets)
ui = next(
    x for x in widgets
    if isinstance(x, view.OrderedChoices)
    and x.variable is g.vars[("prompt",), "ui"]
)
assert set(ui.options) == {"zenity", "kdialog", "yad", "tty"}
assert ui.chosen == set(ui.options)
assert "tree" in tuple(map(str, ui.tree.cget("show")))
# All its rows are shown: no scroll bar, and the wheel scrolls the page.
assert not ui.bar.winfo_manager()
# Squeezed below its rows, it has one.
ui.tree.configure(height=2)
root.update()
assert ui.bar.winfo_manager()
ui.tree.configure(height=4)
root.update()
assert not ui.bar.winfo_manager()
# A window half as tall as the page, whatever the fonts and screen.
page = g.canvas.bbox("all")
shown = g.canvas.winfo_height()
root.geometry(f"{root.winfo_width()}x"
              f"{root.winfo_height() - shown + (page[3] - page[1]) // 2}")
root.update()
g.canvas.yview_moveto(0)
root.update()
canvas_before = g.canvas.yview()
assert canvas_before[1] < 1, canvas_before
ui.tree.event_generate("<Button-5>")
root.update()
assert g.canvas.yview() != canvas_before
many = view.OrderedChoices(
    root, view.tk.StringVar(value="extra"), [str(i) for i in range(8)]
)
many.pack()
root.update()
assert int(many.tree.cget("height")) == 7
assert many.bar.winfo_manager()
# Longer than shown: the wheel scrolls the list, not the page.
canvas_before = g.canvas.yview()
many.tree.event_generate("<MouseWheel>", delta=-120)
root.update()
assert many.tree.yview()[0] > 0 and g.canvas.yview() == canvas_before
many.destroy()
root.geometry("")
g.canvas.yview_moveto(0)
root.update()
mark = ui.tree.bbox("tty", "#0")
assert mark
ui.tree.event_generate("<Button-1>", x=mark[0] + 2, y=mark[1] + 2)
root.update()
assert "tty" not in ui.chosen
ui.tree.selection_set("tty")
ui.tree.event_generate("<space>")
root.update()
assert "tty" in ui.chosen
ui.tree.selection_set("tty")
ui._toggle()
assert "tty" not in g.vars[("prompt",), "ui"].get()
ui._toggle()
assert g.vars[("prompt",), "ui"].get() == ""
for key in ("stores", "trusted", "blocked", "save"):
    assert any(
        isinstance(x, view.OrderedChoices)
        and x.variable is g.vars[("defaults",), key]
        for x in widgets
    ), key
command_save = g.vars[("store", "mycmd"), "save"]
command_save_widget = next(
    x for x in widgets
    if isinstance(x, view.ttk.Entry)
    and str(x.cget("textvariable")) == str(command_save)
)
assert isinstance(command_save_widget, view.ttk.Entry)
assert not isinstance(command_save_widget, view.OrderedChoices)
assert command_save.get() == '["pass", "insert", "-m", "{lookup}"]'
command_label = next(
    x for x in widgets
    if x.winfo_class() == "TLabel" and x.cget("text") == "Save command (!)"
)
assert command_label
remember = next(
    x for x in widgets
    if isinstance(x, view.ttk.Combobox)
    and str(x.cget("textvariable")) == str(
        g.vars[("prompt",), "remember_requests"]
    )
)
assert tuple(remember["values"]) == ("", "saved", "all", "none")
# The wheel does not change the type of a new store.
types = next(
    x for x in descendants(g.parent) if isinstance(x, view.ttk.Combobox)
    and str(x.cget("textvariable")) == str(g.new_type)
)
for event, kw in (("<Button-5>", {}), ("<MouseWheel>", {"delta": -120})):
    types.event_generate(event, **kw)
    root.update()
    assert g.new_type.get() == "command", g.new_type.get()
timeout = next(
    x for x in widgets
    if isinstance(x, view.ttk.Spinbox)
    and str(x.cget("textvariable")) == str(g.vars[("prompt",), "timeout"])
)
assert timeout.grid_info()["sticky"] == "w"
timeout.event_generate("<Button-5>")
root.update()
assert g.vars[("prompt",), "timeout"].get() == "60"
# Dangerous fields are off until allowed.
otherwise = [x for x in w.guarded if x.winfo_exists()]
assert otherwise and all("disabled" in x.state() for x in otherwise)
w.dangerous.set(True)
assert all("disabled" not in x.state() for x in otherwise)
w.dangerous.set(False)
g.vars[("prompt",), "timeout"].set("90")
g.update()
assert "disabled" not in g.save.state()
assert "Dialogs: Dialog timeout (seconds) 60 → 90" in g.info.get(
    "1.0", "end"
)
def confirm(summary, notes=(), diff=()):
    assert "+timeout = 90" in diff
    return True
w._confirm = confirm
g._save()
assert m.cfg.timeout == 90
# Leaving with changes asks.
g.vars[("prompt",), "timeout"].set("100")
view.messagebox.askyesno = lambda *a, **kw: False
w.pages.select(3)
root.update()
assert w.pages.index("current") == 2
view.messagebox.askyesno = lambda *a, **kw: True
g._discard()
# A dangerous change cannot be saved until allowed.
g.vars[("defaults",), "otherwise"].set("deny")
g.update()
assert "dangerous" in g.info.get("1.0", "end")
assert "disabled" in g.save.state()
w.dangerous.set(True)
assert "disabled" not in g.save.state()
w.dangerous.set(False)
assert "disabled" in g.save.state()
g._discard()
# Nor can a block with a dangerous setting be removed.
errors = []
view.messagebox.showerror = lambda *a, **kw: errors.append(a)
from sesscred.editor import blocks_view
blocks_view.messagebox.showerror = view.messagebox.showerror
assert not w.blocks._allowed([0], "Remove")
assert "otherwise" in errors[-1][1]
w.dangerous.set(True)
assert w.blocks._allowed([0], "Remove")
w.dangerous.set(False)
# An open list scrolls itself, not the form.
class E:
    num, delta = 5, 0
    widget = str(g.canvas.winfo_children()[0]) + ".x.popdown.f.l"
g.canvas.yview_moveto(0)
root.update()
g.wheel(E())
assert g.canvas.yview()[0] == 0
g.new_name.set("pass")
g._add_store()
assert ("pass", "command") in g.draft.added and g.dirty()
g._discard()
# The wheel scrolls the form, and does not change a list's value.
g.canvas.yview_moveto(0)
root.update()
details = [x for x in g.vars if x[1] == "details"][0]
box = next(w_ for w_ in g.canvas.winfo_children()[0].winfo_children()
           if w_.winfo_class() == "TCombobox"
           and str(w_.cget("textvariable")) == str(g.vars[details]))
before = g.vars[details].get()
for _ in range(3):
    box.event_generate("<Button-5>")
root.update()
assert g.vars[details].get() == before
assert g.canvas.yview()[0] > 0
# The Cached page, read when shown, once, with the files as they are now.
c.put(make_entry("late", "u", "secret", "typed"))
m.path.write_text(m.path.read_text() + '\\n[session]\\nname = "other"\\n')
opened.clear()
w.pages.select(3)
root.update()
assert opened == ["other"], opened
p = w.cached
assert [p.tree.item(i, "values")[0] for i in p.tree.get_children()] == [
    "late", "nas", "web"
]
p.tree.selection_set("1")
root.update()
p._forget()
assert c.keys() == [("late", "u"), ("web", "")]
p._forget_all()
assert c.keys() == [] and "Nothing is cached" in p.note["text"]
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


# Old names, the toggle, and the rest of the second review --------------

OLD = """\
[defaults]
confirm = false  # mine
sources = ["pass"]

[source.pass]
type = "command"
get = ["pass", "show", "{lookup}"]

[[credential]]
domain = "nas"
confirm = true
"""


@pytest.fixture
def old(isolated_env, write_config):
    m = Model(str(write_config(OLD)))
    assert m.cfg is not None, m.error
    m.seen = []
    return m


def test_old_names_are_read(old):
    d = G.GeneralDraft.of(old)
    assert d.fields[("defaults",), "otherwise"] == "allow"
    assert d.fields[("defaults",), "stores"] == "pass"
    assert d.fields[("source", "pass"), "get"].startswith('["pass"')
    sections = {s.store: s for s in d.sections() if s.store}
    assert sections["pass"].where == ("source", "pass")
    assert d.has_table(sections["pass"])
    assert d.unchanged()


def test_an_old_name_is_replaced_when_changed(old):
    d = G.GeneralDraft.of(old)
    d.fields[("defaults",), "otherwise"] = "deny"
    d.fields[("source", "pass"), "timeout"] = "30"
    change = d.change()
    cfg = change.config()
    assert cfg.defaults["otherwise"] == "deny"
    text = change.file.text
    assert "confirm" not in text.split("[source")[0]
    assert 'otherwise = "deny"' in text and 'sources = ["pass"]' in text
    assert "[source.pass]" in text and "timeout = 30" in text


def test_old_names_in_a_block(old):
    from sesscred.editor import credentials as C

    d = C.BlockDraft.of(old, 0)
    assert d.policy["otherwise"] == "ask"
    assert "confirm" not in d.stores() and "sources" not in d.stores()
    assert d.table() == {"domain": "nas", "confirm": True}
    d.policy["otherwise"] = "deny"
    assert d.table() == {"domain": "nas", "otherwise": "deny"}
    assert d.change().config().blocks[0].settings == {"otherwise": "deny"}


def test_dangerous_changes(m, old):
    from sesscred.editor import credentials as C

    d = G.GeneralDraft.of(m)
    assert d.dangerous_changes() == []
    d.fields[("defaults",), "otherwise"] = "deny"
    d.fields[("prompt",), "timeout"] = "30"
    assert d.dangerous_changes() == ["[defaults] otherwise"]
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
    b.policy["trusted"] = "x"
    assert b.dangerous_changes() == ["trusted"]
    assert C.dangerous_keys({"confirm": True, "blocked": []}) == [
        "otherwise", "blocked"
    ]  # fmt: skip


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


def test_a_new_seen_error_shows_the_page_anew(m, monkeypatch):
    from types import SimpleNamespace

    from sesscred import recent
    from sesscred.editor import view

    window = SimpleNamespace(model=m)
    before = view.Window._read(window)

    def fail(*a, **kw):
        raise OSError("busy")

    monkeypatch.setattr(recent, "load", fail)
    m.reload()  # the list is kept: only the error tells
    assert view.Window._read(window) != before
