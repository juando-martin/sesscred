"""The GTK3 editor's window, driven without a person (under Xvfb)."""

import os
import shutil
import subprocess
import sys
import time

import pytest

pytest.importorskip("gi")

from helpers import wait_for_display  # noqa: E402
from test_rules_edit import TEXT  # noqa: E402

pytestmark = pytest.mark.skipif(
    not shutil.which("Xvfb"), reason="Xvfb is missing"
)

CODE = r"""
import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk
from helpers import requester, step
from sesscred import recent
from sesscred.editor import gtk_common, gtk_view
from sesscred.editor.model import Model

recent.record("myhost[sudo]", "alice", requester(
    step("/home/alice/bin/backup.sh"), tool="sudo", command=("ls",)),
    "refused")
w = gtk_view.Window(Model())
w.show_all()
def spin():
    while Gtk.events_pending():
        Gtk.main_iteration()
spin()
page = w.rules
assert [r.kind for r in page.rows] == ["rule", "rule", "otherwise"]
# Change the second rule from the form.
page.select(1)
assert page.title.get_text() == "Rule 2"
assert page.tool.get() == "sudo" and page.domain.get_text() == "myhost[sudo]"
page.actions["ask"].set_active(True)
page.apply()
assert w.editor.table(1)["action"] == "ask" and w.save_button.get_sensitive()
# An invalid form is refused and said.
page.program.put("")
page.args.set_text("[1,")
page.apply()
assert w.status.get_text().startswith("Not done: Arguments")
page.args.set_text("")
# Move, duplicate, delete, otherwise.
page.select(1); page.move(-1)
assert w.editor.table(0)["domain"] == "myhost[sudo]"
page.duplicate(); page.delete()
page.select_row(len(page.rows) - 1)
assert page.title.get_text() == "When no rule fits"
page.actions["deny"].set_active(True); page.apply()
assert w.editor.rules.otherwise == "deny"
# Requests: a rule made from the recorded request.
reqs = w.requests
assert len(reqs.store) == 1 and reqs.store[0][4] == "ask (rule 1)"
reqs.tree.get_selection().select_path(Gtk.TreePath(0))
gtk_view.choose_action = lambda *a: "allow"
assert reqs.make_rule() == "allow"
assert "allow" in reqs.store[0][4]
assert w.stack.get_visible_child() is page
# Programs.
progs = w.programs
assert [p[0] for p in progs.programs] == ["nas", "backup.sh"]
progs.new()
progs.entries["name"].set_text("web")
progs.entries["path"].set_text("/usr/bin/web")
progs.apply()
assert w.editor.data["program"]["web"] == {"path": "/usr/bin/web"}
progs.select("nas"); progs.delete()
assert w.status.get_text().startswith("Not done:")
# Test a request.
d = gtk_view.TestDialog(w)
lines = d.run_test()
assert lines[-1].startswith("Permission: allow"), lines
d.destroy()
# Save, with the confirmation answered.
said = []
def confirm(parent, q, lines, diff, warn=()):
    said.append((lines, warn))
    return True
gtk_common.confirm = confirm
assert w.save() and said[0][1]  # it gives without asking
text = w.editor.path.read_text()
assert "# Mine." in text and 'otherwise = "deny"' in text
assert not w.save_button.get_sensitive() and w.status.get_text() == "Saved."
w.destroy()
print("GTK OK")
"""


def run(code, path):
    """Run ``code`` under a new Xvfb, with the configuration ``path``."""
    display = f":{150 + os.getpid() % 100}"
    server = subprocess.Popen(
        ["Xvfb", display, "-nolisten", "tcp"], stderr=subprocess.DEVNULL
    )
    try:
        wait_for_display(display, server)
        env = dict(os.environ, DISPLAY=display, SESSCRED_CONFIG=str(path),
                   PYTHONPATH=os.path.dirname(__file__))  # fmt: skip
        out = subprocess.run([sys.executable, "-c", code], env=env,
                             capture_output=True, text=True,
                             timeout=120)  # fmt: skip
        assert out.returncode == 0, out.stderr[-3000:]
        assert "GTK OK" in out.stdout
    finally:
        server.terminate()
        server.wait()


def test_window(write_config, tmpfs):
    run(CODE, write_config("", rules=TEXT))


CONFIG = """\
# Mine.
[defaults]
stores = ["pass"]

[store.pass]  # the password manager
type = "command"
get = ["pass", "show", "{lookup}"]

# The NAS.
[[credential]]
domain = "nas"
cache = "1h"
"""

PAGES = r"""
import os
import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk
from sesscred.cache import make_entry
from sesscred.cache.memory import MemoryCache
from sesscred.editor import gtk_common, gtk_view
from sesscred.editor.model import Model

answers = {"confirm": True, "ask": True}
gtk_common.confirm = lambda *a, **k: answers["confirm"]
gtk_common.ask = lambda *a, **k: answers["ask"]
errors = []
gtk_common.error = lambda parent, title, text: errors.append(text)
cache = MemoryCache()
for d, u in (("nas", "alice"), ("web", "")):
    cache.put(make_entry(d, u, "secret", "typed"))
w = gtk_view.Window(Model(), None, lambda backend, name: cache)
w.show_all()
path = w.model.path
def text():
    return open(path).read()

# Passwords: the defaults row, then the blocks.
p = w.passwords
w.stack.set_visible_child(p)
assert [r[1] for r in p.store_] == ["Defaults for every password", "nas"]
p.select(0)
assert p.title.get_text() == "Block #1" and p.fields["cache"].get() == "1h"
# Stores not set in the block: [defaults]'s, ticked and greyed.
s = p.fields["stores"]
assert s.inheriting and s.chosen() == ["pass"] and s.get() == ""
if os.environ.get("SHOT"):
    import time
    for _ in range(40):
        while Gtk.events_pending():
            Gtk.main_iteration()
        time.sleep(0.02)
    win = w.get_window()
    pb = gi.repository.Gdk.pixbuf_get_from_window(
        win, 0, 0, win.get_width(), win.get_height())
    pb.savev(os.path.join(os.environ["SHOT"], "inherited.png"), "png", [], [])
assert not s.text_cell.get_property("sensitive")
s.switch.clicked()  # Change…: its own, to edit
assert not s.inheriting and s.get() == "pass"
s.tick("pass", False)
assert s.get() == "[]"
s.switch.clicked()  # Use the default
assert s.inheriting and s.chosen() == ["pass"] and s.get() == ""
p.fields["domain"].set_text("nas, web")
p.update()
assert p.save_button.get_sensitive() and p.dirty()
assert p.save() and "nas" in text() and "web" in text()
assert "# Mine." in text() and "# The NAS." in text()
assert w.status.get_text() == "Saved." and not p.dirty()
# A new block, added last, then moved first.
p.add()
assert p.title.get_text() == "New block (added last)"
p.fields["domain"].set_text("db")
p.fields["user"].this.set_active(True)
p.fields["user"].entry.set_text("alice")
p.update()
assert p.save()
p.select(1)
assert p.move(-1)
assert text().index('"db"') < text().index('"nas"')
# Refused: no domain.
p.select(0)
p.fields["domain"].set_text("")
p.update()
assert not p.save_button.get_sensitive()
assert "give at least one domain" in gtk_common.view_text(p.info)
# Leaving a page with changes asks; no keeps it.
answers["ask"] = False
w.stack.set_visible_child(w.stores)
assert w.stack.get_visible_child() is p and p.dirty()
answers["ask"] = True
p.discard()
assert not p.dirty()
# The defaults.
p.select(-1)
assert p.title.get_text() == "Defaults for every password"
key = (("defaults",), "cache")
p.fields[key].get_child().set_text("8h")
p.update()
assert p.save() and 'cache = "8h"' in text()
# Remove the db block.
p.select(0)
assert p.remove() and '"db"' not in text()
# Try a domain.
p.try_domain.set_text("nas")
assert any("nas" in line for line in p.try_request())

# Stores: dangerous settings need the switch.
s = w.stores
w.stack.set_visible_child(s)
get = s.fields[(("store", "pass"), "get")]
assert not get.get_sensitive()
w.dangerous.set_active(True)
assert get.get_sensitive()
w.dangerous.set_active(False)
# Removing a store still used is refused.
s.remove_store("pass")
s.update()
assert not s.save_button.get_sensitive()
assert "Cannot be saved" in gtk_common.view_text(s.info)
s.keep_store("pass")
s.update()
assert not s.dirty()
s.new_name.set_text("kp")
s.new_type.put("keepassxc")
assert s.add_store() and (("store", "kp"), "type") not in s.fields
assert any(k[0] == ("store", "kp") for k in s.fields)

answers["ask"] = True
s.discard()
# Dialogs.
d = w.dialogs
w.stack.set_visible_child(d)
d.fields[(("prompt",), "timeout")].set_text("30")
d.update()
assert d.save() and "timeout = 30" in text()

# Cached: the session's settings and the entries.
c = w.cached
w.stack.set_visible_child(c)
assert [tuple(r)[:2] for r in c.entries] == [("nas", "alice"), ("web", "")]
c.tree.get_selection().select_all()
assert c.forget() == 2 and c.note.get_text().startswith("Forgot 2.")
assert len(c.entries) == 0
w.destroy()
print("GTK OK")
"""


def test_config_pages(write_config, isolated_env):
    run(PAGES, write_config(CONFIG, rules='otherwise = "ask"\n'))


RECOGNIZE = r"""
import os
import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk
from sesscred import recent
from sesscred.cache.memory import MemoryCache
from sesscred.editor import gtk_common, gtk_view
from sesscred.editor.model import Model
from sesscred.recognize import facts
from sesscred.requester import Requester
from test_recognition_page import CHAIN

recent.record("tdy", "alice", Requester(facts(CHAIN), CHAIN), "allowed")
said = []
def confirm(parent, q, lines, diff, warn=()):
    said.append((lines, warn))
    return True
gtk_common.confirm = confirm
gtk_common.ask = lambda *a, **k: True
errors = []
gtk_common.error = lambda parent, title, text: errors.append(text)
cache = MemoryCache()
w = gtk_view.Window(Model(), None, lambda backend, name: cache)
w.show_all()
def spin():
    import time
    for _ in range(5):
        while Gtk.events_pending():
            Gtk.main_iteration()
        time.sleep(0.05)
spin()
# Requests: the processes of the request; the desktop's shell, turned
# off in config.toml, is a program of the request.
reqs = w.requests
w.stack.set_visible_child(reqs)
reqs.tree.get_selection().select_path(Gtk.TreePath(0))
spin()
assert len(reqs.chain_store) == 5, len(reqs.chain_store)
assert reqs.chain_store[1][0] == "/usr/bin/cinnamon"
assert reqs.chain_store[1][3] == "a program of the request"
assert reqs.chain_store[4][2] == "another user" and reqs.chain_store[4][5]
reqs.chain_tree.get_selection().select_path(Gtk.TreePath(1))
shot = os.environ.get("SHOT")
def save_shot(name):
    if shot:
        spin()
        win = w.get_window()
        pb = gi.repository.Gdk.pixbuf_get_from_window(
            win, 0, 0, win.get_width(), win.get_height())
        pb.savev(os.path.join(shot, name), "png", [], [])
save_shot("requests.png")
# Recognize…: a new entry for it, suggested as the desktop.
assert reqs.recognize_process() == "cinnamon-2"
page = w.recognize
assert w.stack.get_visible_child() is page
assert page.fields["path"].get() == "/usr/bin/cinnamon"
assert page.fields["role"].get() == "origin"
page.update()
info = gtk_common.view_text(page.info)
assert "Recorded requests it changes:" in info, info
assert "deny (rule 1) → allow (rule 2)" in info, info
assert page.save_button.get_sensitive()
save_shot("recognize.png")
assert page.save() and said[-1][1]  # it gives more: said
text = open(w.model.path).read()
assert "[recognize.cinnamon-2]" in text and 'origin = "desktop"' in text
# Saved: the request now starts at the desktop again.
reqs.tree.get_selection().select_path(Gtk.TreePath(0))
spin()
assert reqs.chain_store[1][3] == "where it started (desktop)"
assert reqs.chain_store[1][4] == "yours: cinnamon-2"
# Turning off a shipped entry is dangerous.
page.select("nice")
spin()
assert page.title.get_text().startswith("[recognize.nice], shipped")
assert not page.turn_off() and "dangerous" in errors[-1]
w.dangerous.set_active(True)
assert page.turn_off()
assert "[recognize.nice]\noff = true" in open(w.model.path).read()
page.select("nice")
assert page.remove()
assert "recognize.nice" not in open(w.model.path).read()
w.destroy()
print("GTK OK")
"""


def test_recognize_page(write_config, tmpfs):
    from test_recognition_page import RULES

    run(RECOGNIZE, write_config("[recognize.cinnamon]\noff = true\n",
                                rules=RULES))  # fmt: skip


REMOVE = r"""
import sys
import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk
from sesscred.editor import gtk_view
from sesscred.editor.model import Model

# An exception in a GTK callback is only printed: record it.
raised = []
sys.excepthook = lambda *a: (raised.append(a[1]), sys.__excepthook__(*a))
w = gtk_view.Window(Model())
w.show_all()
def spin():
    while Gtk.events_pending():
        Gtk.main_iteration()
spin()
def click(tree, row):
    # As a click: the cursor moves too, and GTK moves it to a neighbour
    # (selecting it) when its row goes.
    tree.set_cursor(Gtk.TreePath(row), None, False); spin()

# Rules: delete the first rule while it is selected, then the other.
page = w.rules
click(page.tree, 0); page.delete(); spin()
click(page.tree, 0); page.delete(); spin()
assert [r.kind for r in page.rows] == ["otherwise"], page.rows
# Programs: add one, select it, delete it.
progs = w.programs
progs.new()
progs.entries["name"].set_text("web")
progs.entries["path"].set_text("/usr/bin/web")
progs.apply(); spin()
click(progs.tree, [p[0] for p in progs.programs].index("web"))
progs.delete(); spin()
assert "web" not in [p[0] for p in progs.programs]
assert not raised, raised
w.destroy()
print("GTK OK")
"""


def test_removing_the_selected_row(write_config, isolated_env):
    run(REMOVE, write_config("", rules=TEXT))


FORMS = r"""
import os
import sys
import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, Gtk
from sesscred.cache.memory import MemoryCache
from sesscred.editor import gtk_common, gtk_view
from sesscred.editor.model import Model

raised, asked, errors = [], [], []
sys.excepthook = lambda *a: (raised.append(a[1]), sys.__excepthook__(*a))
gtk_common.confirm = lambda *a, **k: True
gtk_common.ask = lambda parent, q: (asked.append(q), False)[1]
gtk_common.error = lambda parent, title, text: errors.append(text)
w = gtk_view.Window(Model(), None, lambda backend, name: MemoryCache())
w.show_all()
def spin():
    while Gtk.events_pending():
        Gtk.main_iteration()
def click(tree, row):
    tree.set_cursor(Gtk.TreePath(row), None, False); spin()
def notes():
    return [w.editor.table(i).get("note") for i in range(2)]
spin()
rules, progs = w.rules, w.programs
""" + "\n"

WHEEL = FORMS + r"""
rules.select(0)
def wheel(combo):
    event = Gdk.Event.new(Gdk.EventType.SCROLL)
    event.window = combo.get_window() or w.get_window()
    event.direction = Gdk.ScrollDirection.UP
    before = combo.get()
    combo.emit("scroll-event", event)
    assert combo.get() == before, (before, combo.get())
assert rules.program.get() == "nas" and rules.tool.get() == "sudo"
for combo in (rules.program, rules.tool, w.stores.new_type):
    wheel(combo)
w.destroy()
print("GTK OK")
"""


def test_the_wheel_changes_no_choice(write_config, isolated_env):
    run(WHEEL, write_config("", rules=TEXT))


KEPT = FORMS + r"""
# Another row, by a click: the form is applied first.
click(rules.tree, 0)
assert not w.save_button.get_sensitive()
rules.note.set_text("one")
assert w.save_button.get_sensitive()
click(rules.tree, 1)
assert notes() == ["one", None] and rules.title.get_text() == "Rule 2"
assert rules.selected() == 1 and rules.note.get_text() == ""
# Not valid: it stays on that row, with what was typed, and says why.
rules.args.set_text("[1,")
click(rules.tree, 0)
assert rules.selected() == 1 and rules.title.get_text() == "Rule 2"
assert rules.args.get_text() == "[1,"
assert w.status.get_text().startswith("Not done: Arguments")
# So do Save, closing, another change and a new rule, from any page.
assert not w.save() and rules.args.get_text() == "[1,"
w.stack.set_visible_child(progs)
assert w._closing() and not asked
assert w.stack.get_visible_child() is rules
assert w.status.get_text().startswith("Not done: Arguments")
rules.new_rule()
assert len(w.editor.data["rule"]) == 2 and rules.args.get_text() == "[1,"
# Reading the configuration again keeps it too.
w.requests.read_again()
assert rules.args.get_text() == "[1," and rules.pending()
# A search that hides its row does not drop it.
rules.search.set_text("nas mount"); rules.refilter()
assert rules.args.get_text() == "[1," and rules.pending()
rules.search.set_text(""); rules.refilter()
assert rules.selected() == 1
# Deleting the rule deletes what was typed.
rules.delete()
assert len(w.editor.data["rule"]) == 1
# Revert forgets it.
rules.select(0)
rules.note.set_text("typed")
w.revert()
assert notes() == [None, None] and not rules.pending()
# Programs, applied by a change on the Rules page.
progs.select("nas")
progs.entries["label"].set_text("The NAS")
rules.select(1)
rules.note.set_text("two")
rules.apply()
assert w.editor.data["program"]["nas"]["label"] == "The NAS"
assert notes() == [None, "two"] and rules.note.get_text() == "two"
# A new one without a name stays; with one, choosing another adds it.
progs.new()
progs.entries["path"].set_text("/usr/bin/web")
click(progs.tree, 0)
assert progs.entries["path"].get_text() == "/usr/bin/web"
assert "needs a name" in w.status.get_text()
progs.entries["name"].set_text("web")
click(progs.tree, 0)
assert w.editor.data["program"]["web"] == {"path": "/usr/bin/web"}
assert progs.entries["name"].get_text() == "nas"
# Save writes what both forms say; closing applies, then asks.
progs.entries["text"].set_text("mounts the NAS")
rules.note.set_text("three")
assert w.save()
text = w.editor.path.read_text()
assert "mounts the NAS" in text and "three" in text
assert not w.save_button.get_sensitive()
rules.note.set_text("four")
assert w._closing() and len(asked) == 1 and notes()[1] == "four"
assert not raised, raised
w.destroy()
print("GTK OK")
"""


def test_forms_not_applied_are_kept(write_config, isolated_env):
    run(KEPT, write_config("", rules=TEXT))


TAKEN = FORMS + r"""
progs.new()
progs.entries["name"].set_text("nas")
progs.entries["path"].set_text("/usr/bin/other")
progs.apply()
assert "already a program nas" in w.status.get_text(), w.status.get_text()
assert w.editor.data["program"]["nas"]["path"] == "/home/alice/bin/nas.sh"
page = w.recognize
w.stack.set_visible_child(page)
for name in ("mine", "nice"):
    page.new()
    page.fields["name"].set_text(name)
    page.fields["path"].set_text("/usr/bin/other")
    page.update()
    assert not page.save_button.get_sensitive()
    assert f"already an entry {name}" in gtk_common.view_text(page.info)
    gtk_common.ask = lambda *a: True
w.destroy()
print("GTK OK")
"""


def test_new_does_not_replace(write_config, isolated_env):
    config = '[recognize.mine]\npath = "/usr/bin/mine"\nrole = "wrapper"\n'
    run(TAKEN, write_config(config, rules=TEXT))


AGAIN = FORMS + r"""
p = w.passwords
w.stack.set_visible_child(p)
p.select(0)
assert p.fields["domain"].get() == "one"
path = w.model.path
new = '[[credential]]\ndomain = "new"\ncache = "5m"\n'
text = open(path).read()
open(path, "w").write(new + text)
w.stack.set_visible_child(w.requests)
w.requests.read_again()
w.stack.set_visible_child(p)
# The form of the old block #1 is gone: it cannot be saved over the new.
assert p.draft is None and not p.save()
assert [r[1] for r in p.store_][1:] == ["new", "one"]
assert open(path).read() == new + text
w.destroy()
print("GTK OK")
"""


def test_read_again_shows_the_configuration_as_it_is(
    write_config, isolated_env
):
    config = '[[credential]]\ndomain = "one"\ncache = "1h"\n'
    run(AGAIN, write_config(config, rules=TEXT))


SHOWN = FORMS + r"""
p = w.passwords
w.stack.set_visible_child(p)
before = open(w.model.path).read()
rows = [(r[1], r[3]) for r in p.store_]
assert rows == [
    ("Defaults for every password", False), ("one", False),
    ("*[backup]  (not approved)", False),
    ("Question: backup: passphrase of (?P<path>/.+):", True),
], rows
def look(index):
    p.select(index); spin()
    texts = [c.get_text() for c in p.area.get_children()]
    if os.environ.get("SHOT"):
        win = w.get_window()
        pb = Gdk.pixbuf_get_from_window(
            win, 0, 0, win.get_width(), win.get_height())
        pb.savev(os.path.join(os.environ["SHOT"], f"shown{-index}.png"),
                 "png", [], [])
    return p.title.get_text(), "\n".join(texts)
said = w.waiting.get_text()
assert w.waiting.get_visible() and "config approve 50-backup.toml" in said
title, text = look(-2)
assert title == "Block #1 of credentials.d/50-backup.toml"
assert "cache = false" in text and "is not approved" in text, text
assert not any(p.buttons[b].get_sensitive() for b in ("remove", "up", "down"))
assert not p.save() and not p.remove() and not p.move(-1)
title, text = look(-3)
assert title.startswith("Question #1 of") and "plain window" in text
# The last block that can be changed does not move below them.
p.select(0); spin()
assert not p.buttons["down"].get_sensitive() and p.draft is not None
assert open(w.model.path).read() == before and not raised and not errors
w.destroy()
print("GTK OK")
"""


def test_credentials_d_is_shown(write_config, isolated_env):
    path = write_config('[[credential]]\ndomain = "one"\n', rules=TEXT)
    directory = path.parent / "credentials.d"
    directory.mkdir(mode=0o700)
    file = directory / "50-backup.toml"
    file.write_text(
        "[[question]]\ntext = 'backup: passphrase of (?P<path>/.+):'\n"
        'domain = "{path}[backup]"\n'
        '[[credential]]\ndomain = "*[backup]"\ncache = false\n'
    )
    file.chmod(0o600)
    run(SHOWN, path)
