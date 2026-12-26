# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The GTK3 editor's pages for ``config.toml`` (DESIGN §8.8, §8.10,
§8.11): Passwords (the ``[[credential]]`` blocks and ``[defaults]``),
Stores, Dialogs (``[prompt]``, ``[look]``) and Cached (``[session]``
and the cache's entries).

They decide nothing: :mod:`sesscred.editor.credentials`,
:mod:`sesscred.editor.general` and :mod:`sesscred.editor.cached` do. A
page changes one thing at a time and writes it at once, after showing
what it changes; leaving a page with changes asks first.
"""

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, Pango  # noqa: E402

from ..config import POLICY  # noqa: E402
from ..values import display  # noqa: E402
from . import credentials as C  # noqa: E402
from . import general as G  # noqa: E402
from . import gtk_common as common  # noqa: E402
from . import help as H  # noqa: E402
from .cached import Cached  # noqa: E402
from .files import Changed, Refused  # noqa: E402
from .gtk_common import (  # noqa: E402
    PAD,
    RED,
    Checklist,
    Entry,
    UserChoice,
    bold,
    choice,
    grey,
    label,
    scrolled,
    show,
    text_view,
)
from .labels import POLICY as POLICY_LABELS  # noqa: E402
from .labels import SECTIONS, setting as setting_label  # noqa: E402
from .mainfile import MainFile  # noqa: E402
from .texts import display_lines, why  # noqa: E402

#: Cache durations offered; any other can be typed.
CACHE = ("true", "false", "1h", "8h", "1d")
#: Settings shown under "Advanced", being rarely changed.
ADVANCED = ("input", "allow_session")


def _red(widget):
    attrs = Pango.AttrList()
    color = Pango.Color()
    color.parse(RED)
    attrs.insert(Pango.attr_foreground_new(color.red, color.green,
                                           color.blue))  # fmt: skip
    widget.set_attributes(attrs)


class Rows:
    """Fields in a grid: a label, the field and a hint on each row."""

    def __init__(self, page):
        self.page = page
        self.grid = Gtk.Grid(column_spacing=PAD, row_spacing=PAD // 2)
        self.row = 0

    def add(self, key, title, widget, hint="", tip="", dangerous=False,
            indent=False):  # fmt: skip
        name = label(title + (f" {H.MARK}" if dangerous else ""))
        if dangerous:
            _red(name)
        if indent:
            name.set_margin_start(PAD * 3)
        hint = grey(display(hint, 160), wrap=True)
        hint.set_max_width_chars(24)
        hint.set_width_chars(min(24, len(hint.get_text())))
        widget.set_hexpand(isinstance(widget, Gtk.Entry))
        self.grid.attach(name, 0, self.row, 1, 1)
        self.grid.attach(widget, 1, self.row, 1, 1)
        self.grid.attach(hint, 2, self.row, 1, 1)
        for w in (name, widget, hint):
            w.set_tooltip_text(tip or None)
        self.row += 1
        self.page.fields[key] = widget
        widget.on_change(self.page.changed)
        if dangerous:
            self.page.main.guard(widget)

    def wide(self, widget):
        """A widget across the three columns."""
        self.grid.attach(widget, 0, self.row, 3, 1)
        self.row += 1


# The page --------------------------------------------------------------------


class ConfigPage(Gtk.Box):
    """A page changing ``config.toml``: a form, what it means, Save."""

    #: What the page is for, said when there is no form.
    EMPTY = ""
    #: How what a change gives more was found, said after it.
    SAMPLED = H.SAMPLED

    def __init__(self, main):
        super().__init__(spacing=PAD)
        self.main = main
        self.set_border_width(PAD)
        self.draft, self.fields, self.original = None, {}, None
        self.later = common.Later(self.update)
        self.right = Gtk.Box(orientation=Gtk.Orientation.VERTICAL,
                             spacing=PAD)  # fmt: skip
        self.pack_start(self.right, True, True, 0)
        self.title = bold("")
        self.right.pack_start(self.title, False, False, 0)
        self.area = Gtk.Box(orientation=Gtk.Orientation.VERTICAL,
                            spacing=PAD)  # fmt: skip
        self.area.set_border_width(PAD)
        area = scrolled(self.area)
        area.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        area.set_propagate_natural_height(True)
        self.right.pack_start(area, True, True, 0)
        self.area_window = area
        self.info = text_view()
        self.info.set_tooltip_text(H.GENERAL["info"])
        box = scrolled(self.info, 110)
        box.set_max_content_height(220)
        self.right.pack_start(box, False, False, 0)
        buttons = Gtk.Box(spacing=PAD)
        self.extra = Gtk.Box(spacing=PAD)
        buttons.pack_start(self.extra, True, True, 0)
        self.save_button = Gtk.Button(label="Save…")
        self.save_button.set_tooltip_text(H.GENERAL["save"])
        self.save_button.connect("clicked", lambda _: self.save())
        self.discard_button = Gtk.Button(label="Discard")
        self.discard_button.set_tooltip_text(H.GENERAL["discard"])
        self.discard_button.connect("clicked", lambda _: self.discard())
        buttons.pack_end(self.save_button, False, False, 0)
        buttons.pack_end(self.discard_button, False, False, 0)
        self.right.pack_start(buttons, False, False, 0)

    @property
    def model(self):
        return self.main.model

    # Showing ---------------------------------------------------------------

    def clear(self, text=""):
        """No form: a text instead."""
        self.later.cancel()
        self.draft, self.fields, self.original = None, {}, None
        for child in self.area.get_children():
            self.area.remove(child)
            child.destroy()
        if text:
            self.area.pack_start(label(text, wrap=True), False, False, 0)
        show(self.info, [])
        self.save_button.set_sensitive(False)
        self.discard_button.set_sensitive(False)
        self.area.show_all()

    def put(self, draft, widget, title):
        """Show a form for a draft; its fields are in ``fields``."""
        fields = self.fields  # filled while the widget was made
        self.clear()
        self.draft, self.fields = draft, fields
        self.title.set_text(title)
        self.area.pack_start(widget, False, False, 0)
        self.area.show_all()
        self.original = self.values()
        self.discard_button.set_sensitive(True)
        self.update()

    def values(self):
        out = {k: w.get() for k, w in self.fields.items()}
        if isinstance(self.draft, G.GeneralDraft):
            out["added"] = list(self.draft.added)
            out["removed"] = list(self.draft.removed)
        return out

    def changed(self):
        if self.draft is None:
            return
        self.save_button.set_sensitive(False)
        self.later.soon()

    def store(self):
        """Put what the fields say in the draft."""
        raise NotImplementedError

    def update(self):
        """Show what the form means; Save only if it can be saved."""
        self.later.cancel()
        if self.draft is None:
            return
        self.store()
        out, problem = [], ""
        for key, text in self.values().items():
            if isinstance(text, str) and display(text, 1 << 30) != text:
                name = key[-1] if isinstance(key, tuple) else key
                out.append(
                    (
                        "problem",
                        f"{name} has characters that cannot "
                        f"be seen, here ?: {display(text, 300)}",
                    )
                )
        try:
            change = self.draft.change()
            change.config()
            self.main.check_dangerous(self.draft.dangerous_changes())
            loose = change.loosened()
            if loose:
                out.append(("head", "It gives more than now"))
                out += [("problem", line) for line in loose]
                out.append(("", self.SAMPLED))
            summary = change.summary()
            if summary:
                out.append(("head", "What changes"))
                out += [("", line) for line in summary]
            else:
                out.append(("", "No change yet."))
        except Refused as e:
            problem = why(e, 4000)
            out.append(("problem", "Cannot be saved: " + problem))
        show(self.info, out)
        off = bool(problem) or self.draft.unchanged()
        self.save_button.set_sensitive(not off)

    def dirty(self):
        """True if the form was changed."""
        return self.draft is not None and self.values() != self.original

    def may_discard(self):
        """True if there is nothing to lose, or the user says so."""
        if not self.dirty():
            return True
        return common.ask(self.main, "Discard the changes on this page?")

    def discard(self):
        if self.may_discard():
            self.main.reload_config()

    def save(self):
        """Show the change and write it if confirmed; True if written."""
        self.update()
        if self.draft is None or not self.save_button.get_sensitive():
            return False
        return self.write(self.draft.change, "Save")

    def write(self, make, title):
        """Show a change, with what it loosens, and write it if
        confirmed; True if written."""
        try:
            change = make()
            change.config()
            loose = change.loosened()
            warn = (
                ("It gives more than now:", *loose, self.SAMPLED)
                if loose
                else ()
            )
            if not common.confirm(
                self.main, "Write this change to the configuration?",
                change.summary(), change.diff(), warn,
            ):  # fmt: skip
                return False
            change.save()
        except (Refused, Changed) as e:
            common.error(self.main, title, why(e))
            return False
        self.main.reload_config("Saved.")
        return True

    def refresh(self):
        """Show the configuration as read."""
        raise NotImplementedError


# Settings from the schemas ---------------------------------------------------


class SettingsForm:
    """The sections of :class:`~sesscred.editor.general.GeneralDraft`
    that a page shows, as a widget."""

    def __init__(self, page, draft, wanted, store_buttons=False):
        self.page, self.draft = page, draft
        self.widget = Gtk.Box(orientation=Gtk.Orientation.VERTICAL,
                              spacing=PAD)  # fmt: skip
        page.fields = {}
        for section in draft.sections():
            if wanted(section):
                self._section(section, store_buttons)

    def _section(self, section, store_buttons):
        head = Gtk.Box(spacing=PAD)
        head.pack_start(bold(display(section.title, 120)), False, False, 0)
        self.widget.pack_start(head, False, False, PAD)
        if section.store and store_buttons:
            gone = section.store in self.draft.removed
            if self.draft.has_table(section) and not gone:
                text = ("Reset to defaults" if section.resets
                        else "Remove this store")  # fmt: skip
                button = Gtk.Button(label=text)
                key = "reset_store" if section.resets else "remove_store"
                button.set_tooltip_text(H.GENERAL[key])
                button.connect("clicked", lambda _, n=section.store:
                               self.page.remove_store(n))  # fmt: skip
                head.pack_start(button, False, False, 0)
            if gone:
                note = label(
                    "(reset to defaults when saved)"
                    if section.resets
                    else "(removed when saved)"
                )
                _red(note)
                head.pack_start(note, False, False, 0)
                button = Gtk.Button(label="Keep it")
                button.set_tooltip_text(H.GENERAL["keep_store"])
                button.connect("clicked", lambda _, n=section.store:
                               self.page.keep_store(n))  # fmt: skip
                head.pack_start(button, False, False, 0)
                return
        detail = SECTIONS.get(section.where)
        if detail:
            self.widget.pack_start(grey(detail[1], wrap=True), False, False,
                                   0)  # fmt: skip
        rows = Rows(self.page)
        self.widget.pack_start(rows.grid, False, False, 0)
        advanced = [k for k in section.schema if k in ADVANCED]
        for key, s in section.schema.items():
            if key not in advanced:
                self._field(rows, section, key, s)
        if advanced:
            more = Gtk.Expander(label="Advanced")
            more.set_expanded(any(
                self.draft.old(section.where, k) is not None for k in advanced
            ))  # fmt: skip
            inner = Rows(self.page)
            for key in advanced:
                self._field(inner, section, key, section.schema[key])
            more.add(inner.grid)
            self.widget.pack_start(more, False, False, 0)

    def _field(self, rows, section, key, setting):
        where = section.where
        text = self.draft.fields.get((where, key), "")
        k = G.kind(setting)
        item = getattr(setting.check, "item", None)
        hint = "Default: " + G.default_words(setting)
        if where == ("defaults",) and key in C.LISTS:
            widget = Checklist(
                text,
                _store_names(self.page.model, key),
                ordered=key == "stores",
                selected=None if text else setting.default,
            )
        elif k == "list" and getattr(item, "kind", "") == "choice":
            widget = Checklist(
                text, item.options, selected=None if text else setting.default
            )
            hint = "of: " + ", ".join(item.options) + "; " + hint
        elif k in ("bool", "choice"):
            widget = choice(text, G.options(setting))
        elif k == "cache":
            widget = choice(text, CACHE, entry=True)
        else:
            widget = Entry(text, "not set")
        tip = f"{key}: " + H.setting(setting)
        rows.add((where, key), setting_label(key, where), widget, hint, tip,
                 setting.dangerous)  # fmt: skip


def _store_names(model, key):
    names = [name for name, _, _ in model.cfg.store_instances()]
    return names + ["*"] if key == "save" else names


class SettingsPage(ConfigPage):
    """Settings of some sections of the file."""

    #: Which sections, by their place.
    WHERE = ()

    def wanted(self, section):
        return section.where in self.WHERE

    def refresh(self, keep=False):
        if self.model.cfg is None:
            self.clear("The configuration has a problem: fix it first.")
            return
        draft = self.draft if keep else G.GeneralDraft.of(self.model)
        original = self.original
        form = SettingsForm(self, draft, self.wanted, store_buttons=True)
        self.put(draft, form.widget, self.TITLE)
        if keep:
            self.original = original
            self.update()

    def store(self):
        for key, widget in self.fields.items():
            self.draft.fields[key] = widget.get()


class StoresPage(SettingsPage):
    """Each store's ``[store.NAME]``, and adding or removing one."""

    TITLE = "Stores: where passwords are looked up and saved"

    def __init__(self, main):
        super().__init__(main)
        self.extra.pack_start(label("New store"), False, False, 0)
        self.new_name = Gtk.Entry(width_chars=14)
        self.new_name.set_tooltip_text(H.GENERAL["new_name"])
        self.extra.pack_start(self.new_name, False, False, 0)
        self.new_type = common.Combo()
        self.new_type.fill([(t, t) for t in G.store_types()])
        self.new_type.put("command")
        self.new_type.set_tooltip_text(H.GENERAL["new_type"])
        self.extra.pack_start(self.new_type, False, False, 0)
        add = Gtk.Button(label="Add")
        add.set_tooltip_text(H.GENERAL["add_store"])
        add.connect("clicked", lambda _: self.add_store())
        self.extra.pack_start(add, False, False, 0)

    def wanted(self, section):
        return bool(section.store)

    def add_store(self):
        if self.draft is None:
            return False
        self.store()
        try:
            self.draft.add_store(self.new_name.get_text().strip(),
                                 self.new_type.get())  # fmt: skip
        except Refused as e:
            common.error(self.main, "New store", why(e))
            return False
        self.new_name.set_text("")
        self.refresh(keep=True)
        return True

    def remove_store(self, name):
        self.store()
        self.draft.remove_store(name)
        self.refresh(keep=True)

    def keep_store(self, name):
        self.store()
        self.draft.keep_store(name)
        self.refresh(keep=True)


class DialogsPage(SettingsPage):
    """``[prompt]`` and ``[look]``."""

    TITLE = "Dialogs: how sesscred asks you"
    WHERE = (("prompt",), ("look",))


# Passwords ----------------------------------------------------------------


class PasswordsPage(ConfigPage):
    """``[defaults]`` and the ``[[credential]]`` blocks: the list on the
    left, the form of the one selected on the right."""

    #: The list's row of ``[defaults]``.
    DEFAULTS = -1
    #: The first row of those only shown
    #: (:func:`sesscred.editor.credentials.shown`); the next ones count
    #: down.
    SHOWN = -2

    def __init__(self, main):
        super().__init__(main)
        left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=PAD)
        left.set_size_request(250, -1)
        self.pack_start(left, False, False, 0)
        self.reorder_child(left, 0)
        left.pack_start(
            label(
                "Passwords (the first block that fits is " "used)", wrap=True
            ),
            False,
            False,
            0,
        )
        # number, title, index, grey
        self.store_ = Gtk.ListStore(str, str, int, bool)
        self.tree = Gtk.TreeView(model=self.store_)
        self.tree.set_tooltip_text(H.BLOCKS["tree"])
        for i, title in enumerate(("#", "Domains (user)")):
            cell = Gtk.CellRendererText()
            cell.set_property("ellipsize", Pango.EllipsizeMode.END)
            cell.set_property("foreground", "#888888")
            column = Gtk.TreeViewColumn(title, cell, text=i,
                                        foreground_set=3)  # fmt: skip
            column.set_expand(i == 1)
            self.tree.append_column(column)
        self.tree.get_selection().connect("changed", lambda _: self.selected())
        left.pack_start(scrolled(self.tree, 200), True, True, 0)
        row = Gtk.Box(spacing=PAD // 2)
        self.buttons = {}
        for name, text, action in (
            ("add", "Add", self.add), ("remove", "Remove…", self.remove),
            ("up", "Up", lambda: self.move(-1)),
            ("down", "Down", lambda: self.move(1)),
            ("reload", "Reload", self.discard),
        ):  # fmt: skip
            button = Gtk.Button(label=text)
            button.set_tooltip_text(H.BLOCKS[name])
            button.connect("clicked", lambda _, a=action: a())
            row.pack_start(button, False, False, 0)
            self.buttons[name] = button
        left.pack_start(row, False, False, 0)
        left.pack_start(label("Try a domain"), False, False, 0)
        row = Gtk.Box(spacing=PAD // 2)
        self.try_domain = Gtk.Entry(placeholder_text="domain", width_chars=10)
        self.try_domain.set_tooltip_text(H.BLOCKS["try_domain"])
        self.try_user = Gtk.Entry(placeholder_text="user", width_chars=8)
        self.try_user.set_tooltip_text(H.BLOCKS["try_user"])
        show_button = Gtk.Button(label="Show")
        show_button.set_tooltip_text(H.BLOCKS["show"])
        show_button.connect("clicked", lambda _: self.try_request())
        self.try_domain.connect("activate", lambda _: self.try_request())
        row.pack_start(self.try_domain, True, True, 0)
        row.pack_start(self.try_user, False, False, 0)
        row.pack_start(show_button, False, False, 0)
        left.pack_start(row, False, False, 0)
        self.shown = None  # the row whose form is shown
        self.loading = False

    # The list ---------------------------------------------------------------

    def refresh(self):
        self.main.show_waiting()
        self.loading = True
        self.store_.clear()
        cfg = self.model.cfg
        if cfg is not None:
            self.store_.append(["", "Defaults for every password",
                                self.DEFAULTS, False])  # fmt: skip
            for b in C.blocks(cfg):
                title = b.title + ("  (never used)" if b.hidden else "")
                self.store_.append([str(b.index + 1), title, b.index,
                                    b.hidden])  # fmt: skip
            for i, s in enumerate(C.shown(cfg)):
                self.store_.append(["", s.title, self.SHOWN - i, s.grey])
        self.loading = False
        self.shown = None
        self.title.set_text("")
        if self.model.error:
            self.clear("The configuration has a problem, so nothing can be "
                       "changed until it is fixed (then press Reload):\n\n"
                       + display_lines(self.model.error))  # fmt: skip
        else:
            self.clear(
                "Select a block to change it, or press Add.\n\nA request "
                "takes its settings from the first block that matches its "
                "domain (and user), else from the defaults. Blocks shown "
                "grey can never be used: an earlier one takes all they "
                "could have."
            )
        self.buttons_state()

    def chosen(self):
        model, it = self.tree.get_selection().get_selected()
        return None if it is None else model[it][2]

    def count(self):
        """How many blocks can be changed."""
        return sum(row[2] >= 0 for row in self.store_)

    def buttons_state(self):
        chosen = self.chosen()
        block = chosen is not None and chosen >= 0
        ok = self.model.cfg is not None
        for name, on in (
            ("add", ok), ("remove", ok and block),
            ("up", ok and block and chosen > 0),
            ("down", ok and block and chosen < self.count() - 1),
        ):  # fmt: skip
            self.buttons[name].set_sensitive(on)

    def select(self, index):
        """Select a row by its index (:data:`DEFAULTS` or a block's)."""
        for i, row in enumerate(self.store_):
            if row[2] == index:
                self.tree.get_selection().select_path(Gtk.TreePath(i))
                return
        self.tree.get_selection().unselect_all()

    def selected(self):
        if self.loading:
            return
        index = self.chosen()
        self.buttons_state()
        if index is None or index == self.shown:
            return
        if not self.may_discard():
            self.loading = True
            if self.shown is None:
                self.tree.get_selection().unselect_all()
            else:
                self.select(self.shown)
            self.loading = False
            return
        self.open(index)

    def open(self, index):
        """Show the form of a block, :data:`DEFAULTS`, or None for a new
        block."""
        self.shown = index
        if index == self.DEFAULTS:
            draft = G.GeneralDraft.of(self.model)
            form = SettingsForm(
                self, draft, lambda s: s.where == ("defaults",)
            )
            self.put(draft, form.widget, "Defaults for every password")
            return
        if index is not None and index <= self.SHOWN:
            item = C.shown(self.model.cfg)[self.SHOWN - index]
            self.clear("\n".join([
                *item.lines, "", "It is only shown here: change it in its "
                "file with a text editor.",
            ]))  # fmt: skip
            self.title.set_text(item.name)
            return
        draft = C.BlockDraft.of(self.model, index)
        widget = self.block_form(draft)
        title = ("New block (added last)" if index is None
                 else f"Block #{index + 1}")  # fmt: skip
        self.put(draft, widget, title)

    def add(self):
        if not self.may_discard():
            return
        self.loading = True
        self.tree.get_selection().unselect_all()
        self.loading = False
        self.open(None)

    def try_request(self):
        if self.model.cfg is None or not self.may_discard():
            return
        self.loading = True
        self.tree.get_selection().unselect_all()
        self.loading = False
        self.shown = None
        self.clear()
        self.title.set_text("Try a domain")
        try:
            lines = C.explained(
                self.model.cfg,
                self.try_domain.get_text(),
                C.try_user(self.try_user.get_text()),
            )
        except Refused as e:
            lines = [str(e)]
        show(self.info, [("", display(line, 300)) for line in lines])
        return lines

    def remove(self):
        index = self.chosen()
        if index is None or index < 0 or not self.may_discard():
            return False
        if not self.allowed([index], f"Remove block #{index + 1}"):
            return False
        return self.write(lambda: C.removal(self.model, index),
                          f"Remove block #{index + 1}")  # fmt: skip

    def move(self, step):
        index = self.chosen()
        if index is None or index < 0 or not self.may_discard():
            return False
        if not 0 <= index + step < self.count():
            return False
        if not self.allowed([index, index + step], f"Move block #{index + 1}"):
            return False
        if self.write(lambda: C.move(self.model, index, index + step),
                      f"Move block #{index + 1}"):  # fmt: skip
            self.select(index + step)
            return True
        return False

    def allowed(self, indexes, title):
        """True if the blocks set no dangerous setting, or that is
        allowed; else it says why."""
        blocks = MainFile(self.model.text).data.get(C.BLOCKS, [])
        names = []
        for i in indexes:
            if 0 <= i < len(blocks):
                names += [f"#{i + 1} {k}" for k in C.dangerous_keys(blocks[i])]
        try:
            self.main.check_dangerous(names)
        except Refused as e:
            common.error(self.main, title, why(e))
            return False
        return True

    # The block's form --------------------------------------------------------

    def block_form(self, draft):
        self.fields = {}
        self.lookup_original = {}
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=PAD)
        rows = Rows(self)
        box.pack_start(rows.grid, False, False, 0)
        rows.add(
            "domain",
            "Domains",
            Entry(draft.domain),
            "comma-separated; * is any text",
            H.BLOCKS["domain"],
        )
        rows.add("user", "User", UserChoice(draft.user), "",
                 H.BLOCKS["user"])  # fmt: skip
        for key in POLICY:
            if key not in ADVANCED:
                self._policy(rows, draft, key)
        more = Gtk.Expander(label="Advanced")
        more.set_expanded(any(draft.policy[k] for k in ADVANCED))
        inner = Rows(self)
        for key in ADVANCED:
            self._policy(inner, draft, key)
        more.add(inner.grid)
        box.pack_start(more, False, False, 0)
        stores = draft.stores()
        if stores:
            box.pack_start(bold("Where to look it up"), False, False, PAD)
            rows = Rows(self)
            box.pack_start(rows.grid, False, False, 0)
        for name in stores:
            keys = draft.lookup_keys(name)
            tip = H.lookup(display(name, 60))
            if not keys:
                rows.add(("lookup", name), display(name, 40),
                         Entry(draft.lookups[name]),
                         'text, or { key = "value" }', tip)  # fmt: skip
                continue
            old = draft.base.get(name)
            values = (
                old
                if isinstance(old, dict)
                else {keys[0]: old} if isinstance(old, str) else {}
            )
            self.lookup_original[name] = dict(values)
            rows.wide(bold(display(name, 40)))
            for key in keys:
                rows.add(("lookup", name, key), key.title(),
                         Entry(str(values.get(key, ""))), "optional",
                         f"{key.title()}: {tip}", indent=True)  # fmt: skip
        return box

    def _policy(self, rows, draft, key):
        text = draft.policy[key]
        if key in C.LISTS:
            cfg = self.model.cfg
            value = (cfg.defaults[key] if key in cfg.defaults
                     else POLICY[key].default)  # fmt: skip
            widget = Checklist(
                text, _store_names(self.model, key), ordered=key == "stores",
                inherited=list(value) if isinstance(value, (list, tuple))
                else None,
            )  # fmt: skip
        elif key == "cache":
            widget = choice(text, CACHE, entry=True)
        elif key in C.CHOICES:
            widget = choice(text, C.CHOICES[key])
        else:
            widget = Entry(text)
        rows.add(key, POLICY_LABELS[key], widget,
                 "Default: " + draft.default(key), H.policy(key),
                 POLICY[key].dangerous)  # fmt: skip

    def store(self):
        d = self.draft
        if isinstance(d, G.GeneralDraft):
            for key, widget in self.fields.items():
                d.fields[key] = widget.get()
            return
        d.domain = self.fields["domain"].get()
        d.user = self.fields["user"].get()
        for key in POLICY:
            d.policy[key] = self.fields[key].get()
        for name in d.lookups:
            raw = self.fields.get(("lookup", name))
            if raw is not None:
                d.lookups[name] = raw.get()
                continue
            values = {
                key: self.fields["lookup", name, key].get()
                for key in d.lookup_keys(name)
            }
            values = {key: value for key, value in values.items() if value}
            if values == self.lookup_original.get(name):
                d.lookups[name] = C.value_text(d.base.get(name, ""))
            elif values:
                d.lookups[name] = C.toml_value(values)
            else:
                d.lookups[name] = ""


# Cached ----------------------------------------------------------------


class CachedPage(SettingsPage):
    """``[session]``, and the cache's entries, to forget them. No
    password is read: only their domains and users."""

    TITLE = "Cache: where passwords are kept for later requests"
    WHERE = (("session",),)

    def __init__(self, main, name=None, opener=None):
        super().__init__(main)
        self.name, self.opener = name, opener
        self.pairs = []
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=PAD)
        self.right.child_set_property(self.area_window, "expand", False)
        self.right.pack_start(Gtk.Separator(), False, False, PAD)
        self.right.pack_start(box, True, True, 0)
        self.entries_title = bold("")
        box.pack_start(self.entries_title, False, False, 0)
        # domain, user, position
        self.entries = Gtk.ListStore(str, str, int)
        self.tree = Gtk.TreeView(model=self.entries)
        self.tree.set_tooltip_text(H.CACHED["tree"])
        self.tree.get_selection().set_mode(Gtk.SelectionMode.MULTIPLE)
        for i, title in enumerate(("Domain", "User")):
            cell = Gtk.CellRendererText()
            cell.set_property("ellipsize", Pango.EllipsizeMode.MIDDLE)
            column = Gtk.TreeViewColumn(title, cell, text=i)
            column.set_expand(True)
            self.tree.append_column(column)
        self.tree.get_selection().connect("changed", lambda _: self.states())
        box.pack_start(scrolled(self.tree, 160), True, True, 0)
        self.note = label(wrap=True)
        box.pack_start(self.note, False, False, 0)
        row = Gtk.Box(spacing=PAD)
        self.cache_buttons = {}
        for key, text, action in (
            ("forget", "Forget…", self.forget),
            ("forget_all", "Forget all…", self.forget_all),
            ("reload", "Reload", self.read_entries),
        ):
            button = Gtk.Button(label=text)
            button.set_tooltip_text(H.CACHED[key])
            button.connect("clicked", lambda _, a=action: a())
            row.pack_start(button, False, False, 0)
            self.cache_buttons[key] = button
        box.pack_start(row, False, False, 0)

    def refresh(self, keep=False):
        super().refresh(keep)
        if not keep:
            self.read_entries()

    def cached(self):
        return Cached(self.model.cfg, self.name, self.opener)

    def read_entries(self):
        """Read the cache's entries again."""
        self.entries.clear()
        self.pairs = []
        if self.model.cfg is None:
            self.entries_title.set_text("Cached passwords")
            self.note.set_text("The configuration has a problem: fix it "
                               "first.")  # fmt: skip
            self.states()
            return
        cached = self.cached()
        self.entries_title.set_text(
            f"Cached passwords, cache {display(cached.name, 64)}: names "
            "only; no password is read here"
        )
        try:
            self.pairs = cached.keys()
        except Refused as e:
            self.note.set_text("The cache cannot be read: " + why(e))
            self.states()
            return
        for i, (domain, user) in enumerate(self.pairs):
            self.entries.append(
                [display(domain, 200), display(user, 100) if user else "", i]
            )
        self.note.set_text(f"{len(self.pairs)} entries." if self.pairs
                           else "Nothing is cached.")  # fmt: skip
        self.states()

    def chosen_pairs(self):
        model, paths = self.tree.get_selection().get_selected_rows()
        return [self.pairs[model[p][2]] for p in paths]

    def states(self):
        self.cache_buttons["forget"].set_sensitive(bool(self.chosen_pairs()))
        self.cache_buttons["forget_all"].set_sensitive(bool(self.pairs))

    def forget(self):
        chosen = self.chosen_pairs()
        if not chosen:
            return None
        names = "\n".join(
            display(d, 100) + (f" ({display(u, 60)})" if u else "")
            for d, u in chosen[:10]
        )
        if len(chosen) > 10:
            names += f"\n… and {len(chosen) - 10} more"
        if not common.ask(self.main, "Forget these cached passwords?\n\n"
                          + names):  # fmt: skip
            return None
        return self.done(lambda c: c.forget(chosen))

    def forget_all(self):
        if not self.pairs or not common.ask(
            self.main,
            f"Forget all {len(self.pairs)} cached passwords of this cache?",
        ):
            return None
        return self.done(lambda c: c.forget_all())

    def done(self, act):
        try:
            count = act(self.cached())
        except Refused as e:
            common.error(self.main, "Forget", why(e))
            return None
        self.read_entries()
        self.note.set_text(f"Forgot {count}. " + self.note.get_text())
        return count
