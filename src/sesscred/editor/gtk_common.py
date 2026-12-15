# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Widgets and dialogs the GTK3 editor's pages share.

Text is always set as plain text, never as markup: what the files and
other programs give may hold anything. The dialogs are called through
this module (``gtk_common.confirm``), so that tests can answer them.
"""

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk, Pango  # noqa: E402

from ..values import display  # noqa: E402
from .texts import file_lines  # noqa: E402

#: Padding between widgets, in pixels.
PAD = 6
#: The colour of what is refused, or gives more than before.
RED = "#b00020"
#: Milliseconds after the last keystroke before a form is checked.
DELAY = 250


def label(text="", xalign=0.0, wrap=False):
    """A label holding plain text."""
    widget = Gtk.Label(xalign=xalign)
    widget.set_text(text)
    if wrap:
        widget.set_line_wrap(True)
        widget.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
    return widget


def bold(text):
    """A label in bold, holding plain text."""
    widget = label(text)
    attrs = Pango.AttrList()
    attrs.insert(Pango.attr_weight_new(Pango.Weight.BOLD))
    widget.set_attributes(attrs)
    return widget


def grey(text, wrap=False):
    """A label for a hint."""
    widget = label(text, wrap=wrap)
    widget.get_style_context().add_class("dim-label")
    return widget


def scrolled(child, height=-1):
    """``child`` in a scrolled window."""
    box = Gtk.ScrolledWindow()
    box.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
    box.set_min_content_height(height)
    box.add(child)
    return box


def text_view(lines=()):
    """A read-only text view of lines."""
    view = Gtk.TextView(editable=False, cursor_visible=False)
    view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
    view.set_left_margin(PAD)
    view.set_right_margin(PAD)
    buf = view.get_buffer()
    buf.create_tag("problem", foreground=RED)
    buf.create_tag("head", weight=Pango.Weight.BOLD, pixels_above_lines=4)
    buf.create_tag("code", family="monospace")
    buf.create_tag("removed", foreground=RED, family="monospace")
    buf.create_tag("added", foreground="#1a7f37", family="monospace")
    show(view, [("", line) for line in lines])
    return view


def show(view, lines):
    """Put (tag, text) lines in a text view made by :func:`text_view`;
    tag "" is plain."""
    buf = view.get_buffer()
    buf.set_text("")
    for tag, text in lines:
        end = buf.get_end_iter()
        text = display(text, 1 << 30) + "\n"
        if tag:
            buf.insert_with_tags_by_name(end, text, tag)
        else:
            buf.insert(end, text)


def view_text(view):
    """The text of a text view (for tests)."""
    buf = view.get_buffer()
    return buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False)


class Later:
    """Run a function once, :data:`DELAY` after the last call of
    ``soon``."""

    def __init__(self, function):
        self.function, self.source = function, None

    def soon(self):
        self.cancel()
        self.source = GLib.timeout_add(DELAY, self._run)

    def _run(self):
        self.source = None
        self.function()
        return False

    def cancel(self):
        if self.source is not None:
            GLib.source_remove(self.source)
            self.source = None


class Combo(Gtk.ComboBoxText):
    """A choice among (value, words) pairs; with ``entry``, any text may
    be typed too."""

    def __init__(self, entry=False):
        super().__init__(has_entry=entry)
        self.values = []

    def fill(self, pairs):
        self.remove_all()
        self.values = [v for v, _ in pairs]
        for value, words in pairs:
            self.append(value or "-", words)

    def get(self):
        if self.get_has_entry():
            text = self.get_child().get_text().strip()
            model = self.get_model()
            for i, value in enumerate(self.values):
                if text == model[i][0]:  # the words of a choice
                    return value
            return text
        i = self.get_active()
        return self.values[i] if i >= 0 else ""

    def put(self, value):
        if value in self.values:
            self.set_active(self.values.index(value))
        elif self.get_has_entry():
            self.set_active(-1)
            self.get_child().set_text(value)
        else:
            self.set_active(-1)

    def on_change(self, callback):
        self.connect("changed", lambda _: callback())


def no_wheel(widget):
    """The mouse wheel must not change a choice as it passes over it."""
    widget.connect("scroll-event", lambda *_: True)


class Checklist(Gtk.Box):
    """Names ticked from a finite list, optionally in order (Up, Down).
    Its value is the text ``a, b`` (``[]`` for none), or the original
    text while the choice is what it was.

    With ``inherited`` (the list used when the setting is not set), an
    unset setting shows those names ticked and greyed; **Change…** makes
    them the setting's own, to edit, and **Use the default** unsets it
    again (value ``""``)."""

    def __init__(self, text, options, ordered=True, selected=None,
                 inherited=None):  # fmt: skip
        super().__init__(spacing=PAD)
        chosen = list(_names(text) if selected is None else selected)
        self.original_text, self.original = text, list(chosen)
        self.ordered, self.callbacks = ordered, []
        self.inherited = None if inherited is None else list(inherited)
        self.inheriting = (self.inherited is not None
                           and not text.strip())  # fmt: skip
        if self.inheriting:
            chosen = list(self.inherited)
        # ticked, name
        self.store = Gtk.ListStore(bool, str)
        for name in dict.fromkeys([*chosen, *options]):
            self.store.append([name in chosen, name])
        self._sort()
        self.tree = Gtk.TreeView(model=self.store, headers_visible=False)
        toggle = Gtk.CellRendererToggle()
        toggle.connect("toggled", self._toggled)
        self.tree.append_column(Gtk.TreeViewColumn("", toggle, active=0))
        text_cell = Gtk.CellRendererText()
        column = Gtk.TreeViewColumn("", text_cell)
        column.set_cell_data_func(text_cell, _shown_name)
        self.tree.append_column(column)
        self.toggle, self.text_cell = toggle, text_cell
        rows = max(1, min(7, len(self.store)))
        box = scrolled(self.tree)
        box.set_min_content_height(rows * 24)
        box.set_max_content_height(7 * 24)
        box.set_propagate_natural_height(True)
        box.set_size_request(220, -1)
        self.pack_start(box, False, False, 0)
        self.buttons = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        for text_, step in (("Up", -1), ("Down", 1)):
            button = Gtk.Button(label=text_)
            button.connect("clicked", lambda _, s=step: self.move(s))
            self.buttons.pack_start(button, False, False, 0)
        self.switch = None
        if self.inherited is not None:
            self.switch = Gtk.Button()
            self.switch.connect("clicked", lambda _: self._switch())
            self.buttons.pack_start(self.switch, False, False, 0)
        if ordered or self.switch is not None:
            self.pack_start(self.buttons, False, False, 0)
        self._show_state()

    def _show_state(self):
        """Grey and lock the names while inherited; the button says
        what it does."""
        for cell in (self.toggle, self.text_cell):
            cell.set_property("sensitive", not self.inheriting)
        self.toggle.set_property("activatable", not self.inheriting)
        for child in self.buttons.get_children():
            if child is not self.switch:
                child.set_sensitive(not self.inheriting)
        if self.switch is not None:
            self.switch.set_label("Change…" if self.inheriting
                                  else "Use the default")  # fmt: skip
            self.switch.set_tooltip_text(
                "Not set here: the default is used. Change… sets it here."
                if self.inheriting else
                "Unset it here, to use the default."
            )  # fmt: skip
        self.tree.queue_draw()

    def _switch(self):
        """From inherited to the setting's own, or back."""
        self.inheriting = not self.inheriting
        if self.inheriting:
            names = [r[1] for r in self.store]
            self.store.clear()
            for name in dict.fromkeys([*self.inherited, *names]):
                self.store.append([name in self.inherited, name])
            self._sort()
        self._show_state()
        self._changed()

    def _sort(self):
        """Ticked names first, in their order."""
        rows = [tuple(r) for r in self.store]
        order = [r for r in rows if r[0]] + [r for r in rows if not r[0]]
        self.store.clear()
        for r in order:
            self.store.append(list(r))

    def chosen(self):
        return [r[1] for r in self.store if r[0]]

    def tick(self, name, on=True):
        """Tick or untick a name, as a click does."""
        for r in self.store:
            if r[1] == name:
                r[0] = on
        self._sort()
        self._changed()

    def _toggled(self, _cell, path):
        row = self.store[path]
        self.tick(row[1], not row[0])

    def move(self, step):
        """Move the selected ticked name up or down among the ticked."""
        model, it = self.tree.get_selection().get_selected()
        if it is None or not model[it][0]:
            return
        name = model[it][1]
        names = self.chosen()
        i = names.index(name)
        if not 0 <= i + step < len(names):
            return
        names[i], names[i + step] = names[i + step], names[i]
        rest = [r[1] for r in self.store if not r[0]]
        self.store.clear()
        for n in names:
            self.store.append([True, n])
        for n in rest:
            self.store.append([False, n])
        self.tree.get_selection().select_path(Gtk.TreePath(i + step))
        self._changed()

    def get(self):
        if self.inheriting:
            return ""  # not set: the default is used
        names = self.chosen()
        if names == self.original and (
            self.original_text.strip() or self.inherited is None
        ):
            return self.original_text
        return ", ".join(names) if names else "[]"

    def on_change(self, callback):
        self.callbacks.append(callback)

    def _changed(self):
        for callback in self.callbacks:
            callback()


def _shown_name(_column, cell, model, it, _data):
    cell.set_property("text", display(model[it][1], 120))


def _names(text):
    text = text.strip()
    if text in ("", "[]", "-"):
        return []
    return [name.strip() for name in text.split(",") if name.strip()]


class UserChoice(Gtk.Box):
    """The three user modes: any, one name, or no user (``""``)."""

    def __init__(self, text):
        super().__init__(spacing=PAD)
        self.any = Gtk.RadioButton.new_with_label(None, "Any user")
        self.this = Gtk.RadioButton.new_with_label_from_widget(
            self.any, "This user"
        )
        self.entry = Gtk.Entry(width_chars=12)
        self.none = Gtk.RadioButton.new_with_label_from_widget(
            self.any, "No user"
        )
        for w in (self.any, self.this, self.entry, self.none):
            self.pack_start(w, False, False, 0)
        if text == "":
            self.any.set_active(True)
        elif text == '""':
            self.none.set_active(True)
        else:
            self.this.set_active(True)
            self.entry.set_text(text)
        self.callbacks = []
        for radio in (self.any, self.this, self.none):
            radio.connect("toggled", lambda _: self._changed())
        self.entry.connect("changed", lambda _: self._changed())
        self._changed()

    def get(self):
        if self.any.get_active():
            return ""
        if self.none.get_active():
            return '""'
        return self.entry.get_text()

    def on_change(self, callback):
        self.callbacks.append(callback)

    def _changed(self):
        self.entry.set_sensitive(self.this.get_active())
        for callback in self.callbacks:
            callback()


class Entry(Gtk.Entry):
    """An entry with the same interface as the other fields."""

    def __init__(self, text="", hint=""):
        super().__init__(placeholder_text=hint)
        self.set_text(text)
        self.set_hexpand(True)

    def get(self):
        return self.get_text()

    def on_change(self, callback):
        self.connect("changed", lambda _: callback())


def choice(text, values, entry=False):
    """A :class:`Combo` of ``values`` with "(not set)" first, showing
    ``text``."""
    combo = Combo(entry=entry)
    combo.fill([("", "(not set)")] + [(v, v) for v in values if v])
    combo.put(text)
    no_wheel(combo)
    return combo


# Dialogs ---------------------------------------------------------------------


def ask(parent, question):
    """A yes/no question whose default is no."""
    dialog = Gtk.MessageDialog(
        transient_for=parent, modal=True,
        message_type=Gtk.MessageType.QUESTION,
        buttons=Gtk.ButtonsType.YES_NO, text=question,
    )  # fmt: skip
    dialog.set_default_response(Gtk.ResponseType.NO)
    answer = dialog.run()
    dialog.destroy()
    return answer == Gtk.ResponseType.YES


def error(parent, title, text):
    """Say why something was not done."""
    dialog = Gtk.MessageDialog(
        transient_for=parent, modal=True,
        message_type=Gtk.MessageType.ERROR,
        buttons=Gtk.ButtonsType.CLOSE, text=title,
    )  # fmt: skip
    dialog.format_secondary_text(text)
    dialog.run()
    dialog.destroy()


def confirm(parent, question, lines, diff, warn=()):
    """Ask before writing: what the change does in words, ``warn`` first
    in red (what it gives that was not given), and the change to the
    file one click away. The default is Cancel."""
    dialog = Gtk.Dialog(title="sesscred", transient_for=parent, modal=True)
    dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
    dialog.add_button("Save", Gtk.ResponseType.OK)
    dialog.set_default_response(Gtk.ResponseType.CANCEL)
    dialog.set_default_size(760, 480)
    box = dialog.get_content_area()
    box.set_spacing(PAD)
    box.pack_start(label(question), False, False, PAD)
    view = text_view()
    out = [("problem", line) for line in warn]
    if warn:
        out.append(("", ""))
    out.append(("head", "What changes"))
    out += [("", line) for line in lines or ["Nothing."]]
    show(view, out)
    box.pack_start(scrolled(view, 160), True, True, 0)
    more = Gtk.Expander(label="Show the file change")
    tagged = [
        ({"-": "removed", "+": "added"}.get(line[:1], "code"), line)
        for line in file_lines(diff)
    ]
    file_view = text_view()
    show(file_view, tagged)
    more.add(scrolled(file_view, 200))
    more.set_sensitive(bool(diff))
    box.pack_start(more, False, False, 0)
    dialog.show_all()
    answer = dialog.run()
    dialog.destroy()
    return answer == Gtk.ResponseType.OK
