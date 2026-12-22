# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The editor's Recognize page, GTK3 (DESIGN §8.8).

``[recognize.NAME]`` in ``config.toml`` and the shipped entries: the
list on the left (yours first, as they are tried), the form of the one
selected on the right, and under it what the change would decide
differently for the recorded requests. It decides nothing:
:mod:`sesscred.editor.recognition` does.
"""

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, Pango  # noqa: E402

from .. import recognize as R  # noqa: E402
from ..values import display  # noqa: E402
from . import gtk_common as common  # noqa: E402
from . import help as H  # noqa: E402
from . import recognition as RG  # noqa: E402
from .files import Refused  # noqa: E402
from .gtk_common import PAD, Combo, Entry, label, scrolled  # noqa: E402
from .gtk_config import ConfigPage, Rows  # noqa: E402
from .texts import why  # noqa: E402

YES_NO = [("", "no"), ("true", "yes")]
#: Help shown when nothing is selected.
EMPTY = (
    "Select an entry to see it or change it, or press New.\n\n"
    "Entries say what a process is: an interpreter running a program, "
    "something to look through, a tool asking for another program, or "
    "where requests start (the desktop, cron...). sesscred ships the "
    "grey ones; yours are tried first. Saving a shipped one keeps your "
    "copy in config.toml in its place; Turn off takes it away.\n\n"
    "On the Requests page, Recognize… starts an entry from a process of "
    "a recorded request."
)


class RecognizePage(ConfigPage):
    """``[recognize.NAME]`` and the shipped entries."""

    SAMPLED = H.RECOGNIZED

    def __init__(self, main):
        super().__init__(main)
        left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=PAD)
        left.set_size_request(370, -1)
        self.pack_start(left, False, False, 0)
        self.reorder_child(left, 0)
        left.pack_start(
            label("What processes are (yours first, then the shipped "
                  "ones, grey)", wrap=True), False, False, 0,
        )  # fmt: skip
        # name, status, says, matches, grey
        self.store_ = Gtk.ListStore(str, str, str, str, bool)
        self.tree = Gtk.TreeView(model=self.store_)
        for i, title in enumerate(("Name", "Status", "Says", "Matches")):
            cell = Gtk.CellRendererText()
            cell.set_property("ellipsize", Pango.EllipsizeMode.END)
            cell.set_property("foreground", "#888888")
            column = Gtk.TreeViewColumn(title, cell, text=i,
                                        foreground_set=4)  # fmt: skip
            column.set_resizable(True)
            column.set_min_width((100, 65, 95, 80)[i])
            column.set_expand(i == 3)
            self.tree.append_column(column)
        self.tree.get_selection().connect("changed", lambda _: self.selected())
        left.pack_start(scrolled(self.tree, 300), True, True, 0)
        row = Gtk.Box(spacing=PAD // 2)
        self.buttons = {}
        for name, text, tip, action in (
            ("new", "New", "A new entry of yours.", self.new),
            ("off", "Turn off…", "Take a shipped entry away "
             "(off = true).", self.turn_off),
            ("remove", "Remove…", "Take your entry out of config.toml; "
             "a shipped entry of that name is used again.", self.remove),
            ("reload", "Reload", "Read the configuration again.",
             self.discard),
        ):  # fmt: skip
            button = Gtk.Button(label=text)
            button.set_tooltip_text(tip)
            button.connect("clicked", lambda _, a=action: a())
            row.pack_start(button, False, False, 0)
            self.buttons[name] = button
        left.pack_start(row, False, False, 0)
        self.rows = []
        self.shown = None  # the NAME whose form is shown
        self.loading = False

    # The list ---------------------------------------------------------------

    def refresh(self):
        self.loading = True
        self.store_.clear()
        self.rows = RG.rows(self.model) if self.model.cfg is not None else []
        for r in self.rows:
            self.store_.append([display(r.name, 64), r.status,
                                display(r.short, 80), display(r.matches, 200),
                                r.status == RG.SHIPPED])  # fmt: skip
        self.loading = False
        self.shown = None
        self.title.set_text("")
        if self.model.error:
            self.clear(
                "The configuration has a problem, so nothing can be "
                "changed until it is fixed (then press Reload)."
            )
        else:
            self.clear(EMPTY)
        self.buttons_state()

    def chosen(self):
        """The :class:`~sesscred.editor.recognition.Row` selected."""
        model, it = self.tree.get_selection().get_selected()
        return None if it is None else self.rows[model.get_path(it)[0]]

    def buttons_state(self):
        row = self.chosen()
        ok = self.model.cfg is not None
        self.buttons["new"].set_sensitive(ok)
        self.buttons["off"].set_sensitive(
            ok and row is not None and row.shipped and row.status != RG.OFF
        )
        self.buttons["remove"].set_sensitive(
            ok and row is not None and row.status != RG.SHIPPED
        )

    def select(self, name):
        for i, r in enumerate(self.rows):
            if r.name == name:
                self.tree.get_selection().select_path(Gtk.TreePath(i))
                return
        self.tree.get_selection().unselect_all()

    def selected(self):
        if self.loading:
            return
        row = self.chosen()
        self.buttons_state()
        if row is None or row.name == self.shown:
            return
        if not self.may_discard():
            self.loading = True
            self.select(self.shown)
            self.loading = False
            return
        self.open(row.name)

    # The form ---------------------------------------------------------------

    def open(self, name, table=None, note=""):
        """Show the form of an entry (yours, or the shipped one), or of a
        new one from ``table``; False if the user kept unsaved changes."""
        if self.draft is not None and self.shown != name:
            if not self.may_discard():
                return False
        draft = RG.EntryDraft.of(self.model, name, table)
        self.shown = name
        self.loading = True
        self.select(name if not draft.new else None)
        self.loading = False
        self.buttons_state()
        if draft.new:
            title = "New entry"
        elif draft.base is None or draft.base.get("off") is True:
            title = f"[recognize.{name}], shipped: saving it replaces it"
        else:
            title = f"[recognize.{name}], yours"
        self.put(draft, self.form(draft, note), display(title, 120))
        return True

    def new(self):
        self.open(None, {"role": R.ORIGIN})

    def form(self, draft, note):
        self.fields = {}
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=PAD)
        if note:
            box.pack_start(label(note, wrap=True), False, False, 0)
        rows = Rows(self)
        box.pack_start(rows.grid, False, False, 0)
        name = Entry(draft.name, "letters, digits, . _ -")
        name.set_sensitive(draft.new)
        rows.add("name", "Name", name, "how config.toml calls it")
        rows.add(
            "path",
            "Path",
            Entry(draft.fields["path"]),
            "patterns, comma-separated; a full path for a program of "
            "the system",
            "* is any text. A pattern without / matches "
            "the name only, and so does a process's own word.",
        )
        rows.add(
            "versions",
            "Versions",
            self._yes_no(draft, "versions"),
            "python matches python3.13",
        )
        rows.add(
            "regex",
            "Regex",
            Entry(draft.fields["regex"]),
            "in place of the path: on the name",
        )
        role = Combo()
        role.fill(list(RG.ROLE_WORDS.items()))
        role.put(draft.fields["role"])
        common.no_wheel(role)
        rows.add("role", "It is", role, "")
        origin = Combo()
        origin.fill([(o, o) for o in R.ORIGINS[:-1]])
        origin.put(draft.fields["origin"])
        common.no_wheel(origin)
        rows.add("origin", "Where", origin, "for where requests start")
        rows.wide(label("For a program run by another (an interpreter):"))
        for key, title, hint in (
            ("program", "Program", '"option -jar", "after run" or first'),
            ("value_options", "Value options", "options taking a value"),
            ("no_program", "No program", "options with nothing to name"),
            ("attached", "Attached", "short options valued as -i.bak"),
            ("flags", "Flags", "long options without a value"),
        ):
            rows.add(key, title, Entry(draft.fields[key]), hint, indent=True)
        rows.add(
            "shell",
            "A shell",
            self._yes_no(draft, "shell"),
            "reads +o as an option",
            indent=True,
        )
        return box

    @staticmethod
    def _yes_no(draft, key):
        combo = Combo()
        combo.fill(YES_NO)
        combo.put(draft.fields[key])
        common.no_wheel(combo)
        return combo

    def store(self):
        d = self.draft
        if d.new:
            d.name = self.fields["name"].get().strip()
        for key in d.fields:
            d.fields[key] = self.fields[key].get()

    # Changes made at once ---------------------------------------------------

    def turn_off(self):
        row = self.chosen()
        if row is None or not row.shipped or not self.may_discard():
            return False
        title = f"Turn off {row.name}"
        try:
            self.main.check_dangerous([f"[recognize.{row.name}] off"])
        except Refused as e:
            common.error(self.main, title, why(e))
            return False
        return self.write(lambda: RG.turning_off(self.model, row.name),
                          title)  # fmt: skip

    def remove(self):
        row = self.chosen()
        if row is None or row.status == RG.SHIPPED or not self.may_discard():
            return False
        return self.write(lambda: RG.removal(self.model, row.name),
                          f"Remove {row.name}")  # fmt: skip
