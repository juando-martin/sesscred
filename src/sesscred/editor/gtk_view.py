# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The GTK3 editor (DESIGN §8.8): one window, a sidebar on the left, one
page at a time.

The Rules, Requests and Programs pages show and change ``rules.toml``
through :class:`~sesscred.editor.rules_edit.RulesEditor`; their changes
are kept until **Save…**. The Passwords, Stores, Dialogs and Cached
pages (:mod:`sesscred.editor.gtk_config`) change ``config.toml``, one
change at a time. Text is always set as plain text, never as markup:
rules, programs and command lines may hold anything.
"""

import time

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, Pango  # noqa: E402

from ..recognize import ORIGINS  # noqa: E402
from ..recent import UNANSWERED  # noqa: E402
from ..values import display  # noqa: E402
from . import gtk_common as common  # noqa: E402
from . import help as H  # noqa: E402
from .files import Changed, Refused  # noqa: E402
from .gtk_common import PAD, Combo, label, scrolled, text_view  # noqa: E402
from .model import Model  # noqa: E402
from .rules_edit import (  # noqa: E402
    PROGRAM_KEYS,
    WORDS,
    Form,
    RulesEditor,
    form_of,
    table_of,
    walk_lines,
)

#: Tools offered in the form; any other can be typed.
TOOLS = ("sudo", "ssh", "git", "su", "doas", "pkexec")
#: What the origins are called in the form.
ORIGIN_WORDS = {
    "terminal": "terminal", "desktop": "desktop", "cron": "cron",
    "service": "service", "ssh": "ssh login", "unknown": "unknown",
}  # fmt: skip
ACTIONS = ("allow", "ask", "deny")


def mono(lines):
    """A read-only, monospaced text view of lines."""
    view = text_view(lines)
    view.set_monospace(True)
    return view


# The window ------------------------------------------------------------------


class Window(Gtk.Window):
    """The editor's window.

    Args:
        model: The :class:`~sesscred.editor.model.Model`.
        name: The cache the Cached page shows (``-n``), or None.
        opener: For the Cached page, as for
            :class:`~sesscred.editor.cached.Cached`.
    """

    def __init__(self, model, name=None, opener=None):
        super().__init__(title="sesscred")
        self.model = model
        self.set_default_size(1040, 720)
        self.connect("delete-event", self._closing)
        settings = Gtk.Settings.get_default()
        #: The desktop's font, for when [look] sets none.
        self.system_font = settings.props.gtk_font_name if settings else None
        self.apply_font()
        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.add(outer)
        #: Why nothing can be changed, or what happened last.
        self.status = label(wrap=True)
        self.status.set_margin_start(PAD)
        self.status.set_margin_end(PAD)
        self.editor = None
        self.guarded = []
        if model.error:
            self.status.set_text(
                f"The configuration has a problem; fix it first: "
                f"{display(model.error, 2000)}"
            )
            outer.pack_start(self.status, True, True, PAD)
            return
        try:
            self.editor = RulesEditor(model)
        except Refused as e:
            self.status.set_text(f"The rules cannot be read: {e}")
            outer.pack_start(self.status, True, True, PAD)
            return
        from .gtk_config import (
            CachedPage,
            DialogsPage,
            PasswordsPage,
            StoresPage,
        )

        body = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        outer.pack_start(body, True, True, 0)
        self.stack = Gtk.Stack()
        sidebar = Gtk.StackSidebar()
        sidebar.set_stack(self.stack)
        body.pack_start(sidebar, False, False, 0)
        body.pack_start(Gtk.Separator(), False, False, 0)
        body.pack_start(self.stack, True, True, 0)
        self.rules = RulesPage(self)
        self.requests = RequestsPage(self)
        self.programs = ProgramsPage(self)
        self.passwords = PasswordsPage(self)
        self.stores = StoresPage(self)
        self.dialogs = DialogsPage(self)
        self.cached = CachedPage(self, name, opener)
        from .gtk_recognize import RecognizePage

        self.recognize = RecognizePage(self)
        #: The pages that change rules.toml, and those of config.toml.
        self.rule_pages = (self.rules, self.requests, self.programs)
        self.config_pages = (self.passwords, self.stores, self.dialogs,
                             self.cached, self.recognize)  # fmt: skip
        for page, name_, title in (
            (self.rules, "rules", "Rules"),
            (self.requests, "requests", "Requests"),
            (self.programs, "programs", "Programs"),
            (self.recognize, "recognize", "Recognize"),
            (self.passwords, "passwords", "Passwords"),
            (self.stores, "stores", "Stores"),
            (self.dialogs, "dialogs", "Dialogs"),
            (self.cached, "cached", "Cached"),
        ):
            self.stack.add_titled(page, name_, title)
        self.shown = self.rules
        self.stack.connect("notify::visible-child", lambda *_: self._moved())
        bar = Gtk.Box(spacing=PAD)
        bar.set_margin_start(PAD)
        bar.set_margin_end(PAD)
        bar.pack_start(self.status, True, True, 0)
        self.revert_button = Gtk.Button(label="Revert")
        self.revert_button.set_tooltip_text(
            "Forget the changes to the rules not saved yet."
        )
        self.revert_button.connect("clicked", lambda _: self.revert())
        self.save_button = Gtk.Button(label="Save…")
        self.save_button.set_tooltip_text(
            "Write the changes to rules.toml, after showing what they do."
        )
        self.save_button.connect("clicked", lambda _: self.save())
        #: Settings marked dangerous can be changed (off at each start).
        self.dangerous = Gtk.CheckButton(label="Allow dangerous changes (!)")
        self.dangerous.set_tooltip_text(H.GENERAL["dangerous"])
        self.dangerous.connect("toggled", lambda _: self._guard_all())
        bar.pack_end(self.save_button, False, False, 0)
        bar.pack_end(self.revert_button, False, False, 0)
        bar.pack_end(self.dangerous, False, False, 0)
        outer.pack_start(Gtk.Separator(), False, False, 0)
        outer.pack_start(bar, False, False, PAD)
        self.refresh()
        for page in self.config_pages:
            page.refresh()
        self.connect("show", lambda _: self._bar())

    # Shared ---------------------------------------------------------------

    def refresh(self, note=""):
        """Show the rules as they are now on every rules page."""
        for page in self.rule_pages:
            page.refresh()
        dirty = self.editor.dirty()
        self.save_button.set_sensitive(dirty)
        self.revert_button.set_sensitive(dirty)
        if not note:
            note = "Changes to the rules not saved." if dirty else ""
        self.status.set_text(note)

    def _bar(self):
        """Show the buttons of the page shown: Save for the rules, the
        dangerous switch for the configuration."""
        rules = self.shown in self.rule_pages
        self.save_button.set_visible(rules)
        self.revert_button.set_visible(rules)
        self.dangerous.set_visible(not rules)

    def _moved(self):
        """Leaving a page of config.toml with changes asks first."""
        now = self.stack.get_visible_child()
        left = self.shown
        if now is left:
            return
        if left in self.config_pages and left.dirty():
            if not left.may_discard():
                self.stack.set_visible_child(left)
                return
            self.shown = now
            self.reload_config()
        self.shown = now
        self._bar()

    def reload_config(self, note=""):
        """Read config.toml and the records again, and show them."""
        self.model.reload()
        self.apply_font()
        for page in self.config_pages:
            page.refresh()
        if self.editor is not None:
            self.refresh(note)

    def apply_font(self):
        """Use [look]'s font, else the desktop's."""
        settings = Gtk.Settings.get_default()
        cfg = self.model.cfg
        font = cfg.font if cfg is not None and cfg.font else self.system_font
        if settings is not None and font:
            settings.props.gtk_font_name = font

    def guard(self, widget):
        """Let a widget be changed only with "Allow dangerous changes"."""
        self.guarded.append(widget)
        widget.set_sensitive(self.dangerous.get_active())

    def _guard_all(self):
        on = self.dangerous.get_active()
        self.guarded = [w for w in self.guarded if w.get_parent() is not None]
        for w in self.guarded:
            w.set_sensitive(on)
        for page in self.config_pages:
            if page.draft is not None:
                page.update()  # whether it can be saved changes

    def check_dangerous(self, names):
        """Refuse a change of dangerous settings unless allowed.

        Raises:
            sesscred.editor.files.Refused: Some, and it is not allowed.
        """
        if names and not self.dangerous.get_active():
            raise Refused(
                "it changes dangerous settings ("
                + ", ".join(display(n, 80) for n in names)
                + '): tick "Allow dangerous changes" first'
            )

    def change(self, make, note=""):
        """Make a change through the editor; say why if it is refused."""
        try:
            result = make()
        except Refused as e:
            self.status.set_text(f"Not done: {display(str(e), 500)}")
            return None
        self.refresh(note)
        return True if result is None else result

    def revert(self):
        try:
            self.editor.revert()
        except Refused as e:
            self.status.set_text(f"Not read: {display(str(e), 500)}")
            return
        self.refresh("Changes forgotten; the rules read again.")

    def save(self):
        """Show what the changes to the rules do, and write them if
        confirmed."""
        lines, gives = self.editor.changes()
        warn = (
            ("Some requests would get a password without asking.",)
            if gives else ()
        )  # fmt: skip
        if not common.confirm(self, "Save these changes to the rules?",
                              lines, self.editor.diff(), warn):  # fmt: skip
            return False
        try:
            self.editor.save()
        except Changed as e:
            self.status.set_text(f"Not saved: {e}. Revert to read it again.")
            return False
        except Refused as e:
            self.status.set_text(f"Not saved: {display(str(e), 500)}")
            return False
        self.reload_config("Saved.")
        return True

    def show_rule(self, index):
        """Show a rule of ``rules.toml`` on the Rules page."""
        self.stack.set_visible_child(self.rules)
        self.rules.select(index)

    def _closing(self, *_):
        if self.editor is None:
            return False
        page = self.shown
        if page in self.config_pages and not page.may_discard():
            return True
        if self.editor.dirty():
            return not common.ask(self, "Close without saving the changes "
                                  "to the rules?")  # fmt: skip
        return False


# Rules ------------------------------------------------------------

#: Columns of the rules' store.
WHERE, WHO, HOW, WHAT, ACTION, KIND, INDEX, ROW = range(8)


class RulesPage(Gtk.Box):
    """The rules in order, a form for the one selected."""

    def __init__(self, window):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=PAD)
        self.main = window
        self.set_border_width(PAD)
        self.rows = []
        self.refreshing = False
        top = Gtk.Box(spacing=PAD)
        self.search = Gtk.SearchEntry(placeholder_text="Search…")
        self.search.connect("search-changed", lambda _: self.refilter())
        top.pack_start(self.search, True, True, 0)
        for text, action in (
            ("New rule", self.new_rule),
            ("Test a request…", self.test),
        ):
            button = Gtk.Button(label=text)
            button.connect("clicked", lambda _, a=action: a())
            top.pack_start(button, False, False, 0)
        self.pack_start(top, False, False, 0)
        # #, who, how, what, action, kind, index, row number in self.rows
        self.store = Gtk.TreeStore(str, str, str, str, str, str, int, int)
        self.filtered = self.store.filter_new()
        self.filtered.set_visible_func(self._visible)
        self.tree = Gtk.TreeView(model=self.filtered)
        for title, col, expand in (
            ("#", WHERE, False),
            ("Who", WHO, True),
            ("How", HOW, True),
            ("Password", WHAT, True),
            ("Action", ACTION, False),
        ):
            cell = Gtk.CellRendererText()
            cell.set_property("ellipsize", Pango.EllipsizeMode.MIDDLE)
            column = Gtk.TreeViewColumn(title, cell, text=col)
            column.set_expand(expand)
            column.set_resizable(True)
            self.tree.append_column(column)
        self.tree.get_selection().connect("changed", lambda _: self.load())
        self.pack_start(scrolled(self.tree, 140), True, True, 0)
        self.pack_start(self._form(), False, False, 0)

    def _form(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=PAD)
        buttons = Gtk.Box(spacing=PAD)
        self.title = label()
        buttons.pack_start(self.title, False, False, 0)
        self.row_buttons = []
        for text, action in reversed((
            ("Move up", lambda: self.move(-1)),
            ("Move down", lambda: self.move(1)),
            ("Duplicate", self.duplicate),
            ("Delete", self.delete),
        )):  # fmt: skip
            button = Gtk.Button(label=text)
            button.connect("clicked", lambda _, a=action: a())
            buttons.pack_end(button, False, False, 0)
            self.row_buttons.append(button)
        box.pack_start(buttons, False, False, 0)
        self.warning = label(wrap=True)
        box.pack_start(self.warning, False, False, 0)
        grid = Gtk.Grid(column_spacing=PAD, row_spacing=PAD)
        self.program = Combo()
        self.args = Gtk.Entry(placeholder_text="any")
        self.under = Combo()
        self.only = Gtk.CheckButton(label="and no other program")
        self.tool = Combo(entry=True)
        self.command = Gtk.Entry(placeholder_text="any")
        self.domain = Gtk.Entry(placeholder_text="any password")
        self.user = Gtk.Entry(placeholder_text="any user")
        self.note = Gtk.Entry()
        self.origins = {}
        origins = Gtk.Box(spacing=PAD)
        for origin in ORIGINS:
            check = Gtk.CheckButton(label=ORIGIN_WORDS[origin])
            self.origins[origin] = check
            origins.pack_start(check, False, False, 0)
        actions = Gtk.Box(spacing=PAD)
        self.actions, group = {}, None
        for action in ACTIONS:
            radio = Gtk.RadioButton.new_with_label_from_widget(
                group, action.capitalize()
            )
            group = group or radio
            self.actions[action] = radio
            actions.pack_start(radio, False, False, 0)
        rows = (
            ("Program", self.program, "Arguments", self.args),
            ("Run by", self.under, "", self.only),
            ("Through", self.tool, "Command", self.command),
            ("Password", self.domain, "User", self.user),
            ("Action", actions, "Note", self.note),
        )
        for y, (a, wa, b, wb) in enumerate(rows):
            grid.attach(label(a), 0, y, 1, 1)
            grid.attach(wa, 1, y, 1, 1)
            grid.attach(label(b), 2, y, 1, 1)
            grid.attach(wb, 3, y, 1, 1)
            wa.set_hexpand(True)
            wb.set_hexpand(True)
        grid.attach(label("Started from"), 0, len(rows), 1, 1)
        grid.attach(origins, 1, len(rows), 3, 1)
        self.fields = [self.program, self.args, self.under, self.only,
                       self.tool, self.command, self.domain, self.user,
                       self.note, *self.origins.values()]  # fmt: skip
        box.pack_start(grid, False, False, 0)
        bottom = Gtk.Box(spacing=PAD)
        self.decides = label()
        bottom.pack_start(self.decides, True, True, 0)
        self.apply_button = Gtk.Button(label="Apply")
        self.apply_button.connect("clicked", lambda _: self.apply())
        bottom.pack_end(self.apply_button, False, False, 0)
        box.pack_start(bottom, False, False, 0)
        return box

    # Showing ---------------------------------------------------------------

    def refresh(self):
        selected = self.selected()
        editor = self.main.editor
        # Clearing moves GTK's cursor to rows of the old list, selecting
        # them: the form ignores that, and the old rows go before the new
        # list replaces them.
        self.refreshing = True
        self.store.clear()
        self.rows = editor.rows()
        names = editor.program_names()
        self.program.fill([("", "any program"),
                           ("none", "no program of yours")]
                          + [(n, n) for n in names])  # fmt: skip
        self.under.fill([("", "anything")] + [(n, n) for n in names])
        self.tool.fill([("", "any way"), ("none", "asking itself")]
                       + [(t, t) for t in TOOLS])  # fmt: skip
        packages = None
        for i, row in enumerate(self.rows):
            who = ("⚠ " if row.warnings else "") + row.who
            values = [
                row.where.removeprefix("rule "),
                who,
                row.how,
                row.what,
                row.action.capitalize(),
                row.kind,
                -1 if row.index is None else row.index,
                i,
            ]
            parent = None
            if row.kind == "package":
                if packages is None:
                    packages = self.store.append(None, [
                        "", "From packages (read-only)", "", "", "",
                        "group", -1, -1,
                    ])  # fmt: skip
                parent = packages
            elif row.kind == "otherwise":
                values[0] = ""
            self.store.append(parent, values)
        self.tree.expand_all()
        self.refreshing = False
        self.select_row(selected)

    def _visible(self, model, it, _data):
        text = self.search.get_text().strip().lower()
        if not text or model[it][KIND] in ("group", "otherwise"):
            return True
        if not 0 <= model[it][ROW] < len(self.rows):
            return True
        row = self.rows[model[it][ROW]]
        hay = " ".join((row.where, row.who, row.how, row.what, row.action,
                        row.note)).lower()  # fmt: skip
        return text in hay

    def refilter(self):
        self.filtered.refilter()
        self.tree.expand_all()

    def selected(self):
        """The selected row (:class:`~sesscred.editor.rules_edit.Row`
        position in ``rows``), or None."""
        model, it = self.tree.get_selection().get_selected()
        if it is None or not 0 <= model[it][ROW] < len(self.rows):
            return None
        return model[it][ROW]

    def select_row(self, position):
        if position is None or position >= len(self.rows):
            self.load()
            return

        def each(model, path, it):
            if model[it][ROW] == position:
                self.tree.get_selection().select_iter(it)
                self.tree.scroll_to_cell(path, None, False, 0, 0)
                return True
            return False

        self.filtered.foreach(each)
        self.load()

    def select(self, index):
        """Select rule ``index`` of ``rules.toml``."""
        for i, row in enumerate(self.rows):
            if row.kind == "rule" and row.index == index:
                self.select_row(i)
                return

    def current(self):
        position = self.selected()
        return None if position is None else self.rows[position]

    def load(self):
        """Fill the form from the selected row."""
        if self.refreshing:
            return
        row = self.current()
        own = row is not None and row.kind == "rule"
        for widget in self.fields:
            widget.set_sensitive(own)
        for button in self.row_buttons:
            button.set_sensitive(own)
        for radio in self.actions.values():
            radio.set_sensitive(
                own or (row is not None and row.kind == "otherwise")
            )
        self.apply_button.set_sensitive(
            row is not None and row.kind in ("rule", "otherwise")
        )
        self.warning.set_text("\n".join(f"⚠ {w}" for w in row.warnings)
                              if row else "")  # fmt: skip
        if row is None:
            self.title.set_text("Select a rule")
            self.decides.set_text("")
            return
        if row.kind == "otherwise":
            self.title.set_text("When no rule fits")
            form = Form(action=row.action)
        elif row.kind == "package":
            approved = row.rule.approved
            self.title.set_text(
                f"{row.where} (read-only"
                + ("" if approved else "; not approved: its allow asks")
                + ")"
            )
            form = Form(action=row.rule.action)
        else:
            self.title.set_text(row.where.capitalize())
            form = form_of(self.main.editor.table(row.index))
        self.program.put(form.program)
        self.args.set_text(form.args)
        self.under.put(form.under)
        self.only.set_active(form.only)
        self.tool.put(form.tool)
        self.command.set_text(form.command)
        self.domain.set_text(form.domain)
        self.user.set_text(form.user)
        self.note.set_text(form.note)
        for origin, check in self.origins.items():
            check.set_active(origin in form.origins)
        self.actions.get(form.action, self.actions["ask"]).set_active(True)
        self.decides.set_text(self._decides(row))

    def _decides(self, row):
        """How many recorded requests the rule decides now."""
        editor = self.main.editor
        n = 0
        for seen in self.main.model.seen:
            ruling = editor.ruling(seen)
            if row.kind == "otherwise":
                n += ruling.rule is None
            elif ruling.rule is row.rule:
                n += 1
        return f"Recent requests it decides: {n}" if n else ""

    def form(self):
        """The form as it is."""
        action = next(a for a, r in self.actions.items() if r.get_active())
        return Form(
            program=self.program.get(), args=self.args.get_text(),
            under=self.under.get(), only=self.only.get_active(),
            tool=self.tool.get(), command=self.command.get_text(),
            origins=tuple(o for o, c in self.origins.items()
                          if c.get_active()),
            domain=self.domain.get_text(), user=self.user.get_text(),
            action=action, note=self.note.get_text(),
        )  # fmt: skip

    # Changing ---------------------------------------------------------------

    def apply(self):
        """Make the selected rule what the form says."""
        row = self.current()
        if row is None:
            return
        editor = self.main.editor
        form = self.form()
        if row.kind == "otherwise":
            self.main.change(lambda: editor.set_otherwise(form.action))
            return
        index = row.index
        self.main.change(lambda: editor.update(
            index, table_of(form, editor.table(index))))  # fmt: skip
        self.select(index)

    def new_rule(self):
        editor = self.main.editor
        index = len(editor.data.get("rule", []))
        if self.main.change(lambda: editor.add({"action": "ask"})):
            self.select(index)

    def move(self, step):
        row = self.current()
        if row is None or row.kind != "rule":
            return
        editor = self.main.editor
        to = row.index + step
        if not 0 <= to < len(editor.data.get("rule", [])):
            return
        if self.main.change(lambda: editor.move(row.index, to)):
            self.select(to)

    def duplicate(self):
        row = self.current()
        if row is not None and row.kind == "rule":
            if self.main.change(lambda: self.main.editor.duplicate(row.index)):
                self.select(row.index + 1)

    def delete(self):
        row = self.current()
        if row is not None and row.kind == "rule":
            self.main.change(lambda: self.main.editor.remove(row.index))

    def test(self):
        TestDialog(self.main).run_and_close()


class TestDialog(Gtk.Dialog):
    """See the walk of the rules, as changed, for a recorded request or a
    password typed (with the processes of a recorded request)."""

    def __init__(self, window):
        super().__init__(title="Test a request", transient_for=window,
                         modal=True)  # fmt: skip
        self.main = window
        self.add_button("Close", Gtk.ResponseType.CLOSE)
        self.set_default_size(820, 520)
        box = self.get_content_area()
        box.set_spacing(PAD)
        grid = Gtk.Grid(column_spacing=PAD, row_spacing=PAD)
        self.seen = window.model.seen
        self.which = Combo()
        self.which.fill([(str(i), display(f"{s.domain} ({s.user or '?'}), "
                                          f"{s.words}", 120))
                         for i, s in enumerate(self.seen)])  # fmt: skip
        self.domain = Gtk.Entry(placeholder_text="as recorded")
        self.user = Gtk.Entry(placeholder_text="as recorded")
        for y, (text, widget) in enumerate(
            (
                ("Request", self.which),
                ("Password", self.domain),
                ("User", self.user),
            )
        ):
            grid.attach(label(text), 0, y, 1, 1)
            grid.attach(widget, 1, y, 1, 1)
            widget.set_hexpand(True)
        box.pack_start(grid, False, False, 0)
        button = Gtk.Button(label="Test")
        button.connect("clicked", lambda _: self.run_test())
        box.pack_start(button, False, False, 0)
        self.result = mono([] if self.seen else [
            "No recorded requests: make one first, or set remember_requests."
        ])  # fmt: skip
        box.pack_start(scrolled(self.result, 280), True, True, 0)
        if self.seen:
            self.which.set_active(0)
        self.show_all()

    def run_test(self):
        """Walk the rules; returns the lines shown."""
        i = self.which.get_active()
        if i < 0:
            return []
        seen = self.seen[i]
        domain = self.domain.get_text().strip() or seen.domain
        user = self.user.get_text().strip() or seen.user
        editor = self.main.editor
        ruling = editor.test(editor.facts(seen), domain, user or None)
        lines = [f"Request: {display(domain, 120)}"
                 f" as {display(user or '(unknown)', 60)},"
                 f" by {display(seen.words, 120)}",
                 "Rules, in order (with the changes not saved):",
                 *walk_lines(editor.rules, ruling)]  # fmt: skip
        self.result.get_buffer().set_text("\n".join(lines))
        return lines

    def run_and_close(self):
        self.run()
        self.destroy()


# Requests ------------------------------------------------------------


class RequestsPage(Gtk.Box):
    """What was asked recently, and what the rules decide for it now."""

    def __init__(self, window):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=PAD)
        self.main = window
        self.set_border_width(PAD)
        self.note = label(wrap=True)
        self.pack_start(self.note, False, False, 0)
        # when, password, who, answer, now, position
        self.store = Gtk.ListStore(str, str, str, str, str, int)
        self.tree = Gtk.TreeView(model=self.store)
        for i, title in enumerate(("When", "Password", "Who", "Answer",
                                   "Now")):  # fmt: skip
            cell = Gtk.CellRendererText()
            cell.set_property("ellipsize", Pango.EllipsizeMode.END)
            column = Gtk.TreeViewColumn(title, cell, text=i)
            column.set_resizable(True)
            column.set_expand(i in (1, 2))
            self.tree.append_column(column)
        self.pack_start(scrolled(self.tree, 300), True, True, 0)
        buttons = Gtk.Box(spacing=PAD)
        for text, action in (
            ("Show its rule", self.show_rule),
            ("Make a rule…", self.make_rule),
            ("Read again", self.read_again),
        ):
            button = Gtk.Button(label=text)
            button.connect("clicked", lambda _, a=action: a())
            buttons.pack_start(button, False, False, 0)
        self.pack_start(buttons, False, False, 0)
        self.tree.get_selection().connect(
            "changed", lambda _: self.show_chain()
        )
        self.pack_start(
            label("Its processes, nearest first: what each is taken for "
                  "(grey: not part of the request)", wrap=True),
            False, False, 0,
        )  # fmt: skip
        # process, arguments, runs as, taken for, by, grey
        self.chain_store = Gtk.ListStore(str, str, str, str, str, bool)
        self.chain_tree = Gtk.TreeView(model=self.chain_store)
        for i, title in enumerate(("Process", "Arguments", "Runs as",
                                   "Taken for", "Said by")):  # fmt: skip
            cell = Gtk.CellRendererText()
            cell.set_property("ellipsize", Pango.EllipsizeMode.MIDDLE)
            cell.set_property("foreground", "#888888")
            column = Gtk.TreeViewColumn(title, cell, text=i,
                                        foreground_set=5)  # fmt: skip
            column.set_resizable(True)
            column.set_min_width((160, 90, 90, 230, 150)[i])
            column.set_expand(i in (0, 1))
            self.chain_tree.append_column(column)
        self.pack_start(scrolled(self.chain_tree, 150), False, False, 0)
        self.chain_note = label(wrap=True)
        self.pack_start(self.chain_note, False, False, 0)
        row = Gtk.Box(spacing=PAD)
        button = Gtk.Button(label="Recognize…")
        button.set_tooltip_text(
            "Say what the selected process is, on the Recognize page: the "
            "entry that decides it now, or a new one to start from."
        )
        button.connect("clicked", lambda _: self.recognize_process())
        row.pack_start(button, False, False, 0)
        self.pack_start(row, False, False, 0)
        self.chain_rows = []

    def refresh(self):
        editor = self.main.editor
        model = self.main.model
        self.store.clear()
        self.show_chain()
        for i, seen in enumerate(model.seen):
            ruling = editor.ruling(seen)
            where = ruling.rule.where() if ruling.rule else "otherwise"
            local = time.localtime(seen.time)
            today = local[:3] == time.localtime()[:3]
            when = time.strftime("%H:%M" if today else "%Y-%m-%d %H:%M",
                                 local)  # fmt: skip
            what = display(seen.domain, 80)
            if seen.user:
                what = f"{display(seen.user, 40)} @ {what}"
            answer = display(seen.answer, 40)
            if seen.saved:
                answer = "saved, " + (answer if seen.answer != UNANSWERED
                                      else "not answered")  # fmt: skip
            self.store.append(
                [
                    when,
                    what,
                    display(seen.words, 160),
                    answer,
                    f"{ruling.decision.value} ({where})",
                    i,
                ]
            )
        if model.seen_error:
            self.note.set_text(f"Requests cannot be read: {model.seen_error}")
        elif not model.seen:
            self.note.set_text(
                "No recorded requests. Requests that show a dialog are "
                'recorded unless remember_requests is "saved" or "none".'
            )
        else:
            self.note.set_text(
                "What the rules, with the changes not saved, decide for "
                "each request now."
            )

    def current(self):
        model, it = self.tree.get_selection().get_selected()
        return None if it is None else self.main.model.seen[model[it][5]]

    def show_chain(self):
        """Show the processes of the request selected."""
        from .recognition import chain

        self.chain_store.clear()
        seen = self.current()
        cfg = self.main.model.cfg
        if seen is None or cfg is None:
            self.chain_rows = []
            self.chain_note.set_text("")
            return
        self.chain_rows, note = chain(seen, cfg.table)
        for r in self.chain_rows:
            self.chain_store.append(
                [r.name, r.args, r.owner, r.taken, r.by, not r.inside]
            )
        self.chain_note.set_text(note)

    def chain_row(self):
        model, it = self.chain_tree.get_selection().get_selected()
        return None if it is None else self.chain_rows[model.get_path(it)[0]]

    def recognize_process(self):
        """Open the Recognize page on the entry for the process selected:
        the one deciding it now, or a new one to start from."""
        from .recognition import suggestion

        row = self.chain_row()
        if row is None:
            self.main.status.set_text("Select a process first.")
            return None
        name, table, note = suggestion(self.main.model, row)
        page = self.main.recognize
        self.main.stack.set_visible_child(page)
        if page.open(name, table, note):
            return name
        return None

    def show_rule(self):
        seen = self.current()
        if seen is None:
            return
        rule = self.main.editor.ruling(seen).rule
        if rule is not None and rule.file is None:
            self.main.show_rule(rule.index - 1)
        else:
            self.main.status.set_text(
                "Decided by a package file's rule" if rule is not None
                else "No rule decides it: Anything else does"
            )  # fmt: skip

    def make_rule(self):
        """Propose the narrowest rule for the request; add it with the
        action chosen."""
        seen = self.current()
        if seen is None:
            return None
        editor = self.main.editor
        try:
            table, program, index = editor.rule_for(seen)
        except Refused as e:
            self.main.status.set_text(f"No rule can be made: {e}")
            return None
        action = choose_action(self.main, table, program, index)
        if action is None:
            return None
        added = self.main.change(lambda: editor.add_rule_for(seen, action))
        if added is not None:
            self.main.show_rule(index)
        return action

    def read_again(self):
        self.main.model.reload()
        self.main.refresh()


def choose_action(window, table, program, index):
    """Show a rule made from a request; return the action chosen, or
    None (the default, Cancel)."""
    dialog = Gtk.Dialog(title="Make a rule", transient_for=window,
                        modal=True)  # fmt: skip
    dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
    for action in ACTIONS:
        dialog.add_button(action.capitalize(), ACTIONS.index(action) + 1)
    dialog.set_default_response(Gtk.ResponseType.CANCEL)
    box = dialog.get_content_area()
    box.set_spacing(PAD)
    lines = [f"Add a rule as rule {index + 1}:"]
    lines += [f"  {k} = {display(str(v), 200)}" for k, v in table.items()]
    if program is not None:
        lines.append(f"and a program, {display(program[0], 60)}: "
                     f"{display(str(program[1]), 200)}")  # fmt: skip
    lines.append("It can be changed on the Rules page before saving.")
    box.pack_start(mono(lines), True, True, PAD)
    dialog.show_all()
    answer = dialog.run()
    dialog.destroy()
    if isinstance(answer, int) and 1 <= answer <= len(ACTIONS):
        return ACTIONS[answer - 1]
    return None


# Programs ------------------------------------------------------------


class ProgramsPage(Gtk.Box):
    """The programs rules name: name, label, path, how dialogs show it."""

    def __init__(self, window):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=PAD)
        self.main = window
        self.set_border_width(PAD)
        # name, label, path or identity, rules naming it
        self.store = Gtk.ListStore(str, str, str, str)
        self.tree = Gtk.TreeView(model=self.store)
        for i, title in enumerate(("Name", "Label", "Path", "Rules")):
            cell = Gtk.CellRendererText()
            cell.set_property("ellipsize", Pango.EllipsizeMode.MIDDLE)
            column = Gtk.TreeViewColumn(title, cell, text=i)
            column.set_resizable(True)
            column.set_expand(i == 2)
            self.tree.append_column(column)
        self.tree.get_selection().connect("changed", lambda _: self.load())
        self.pack_start(scrolled(self.tree, 260), True, True, 0)
        grid = Gtk.Grid(column_spacing=PAD, row_spacing=PAD)
        self.entries = {"name": Gtk.Entry()}
        for key in PROGRAM_KEYS:
            self.entries[key] = Gtk.Entry()
        self.entries["path"].set_placeholder_text("/full/path or ~/bin/x")
        self.entries["name"].set_placeholder_text("the name rules use")
        self.entries["args"].set_placeholder_text("any")
        self.entries["text"].set_placeholder_text(
            "what dialogs say it does; {command} is the tool's command"
        )
        words = {"name": "Name", "label": "Label", "path": "Path",
                 "args": "Arguments", "text": "Dialogs say"}  # fmt: skip
        keys = ["name", "label", "path", "args", "text"]
        for y, key in enumerate(keys):
            grid.attach(label(words[key]), 0, y, 1, 1)
            grid.attach(self.entries[key], 1, y, 1, 1)
            self.entries[key].set_hexpand(True)
        # A recogniser's identity (``name`` in the file) is shown as is
        # but not edited here: it is rare, and comes from plug-ins.
        self.identity = label()
        grid.attach(self.identity, 1, len(keys), 1, 1)
        self.pack_start(grid, False, False, 0)
        buttons = Gtk.Box(spacing=PAD)
        for text, action in (
            ("New", self.new),
            ("Apply", self.apply),
            ("Delete", self.delete),
        ):
            button = Gtk.Button(label=text)
            button.connect("clicked", lambda _, a=action: a())
            buttons.pack_start(button, False, False, 0)
        self.pack_start(buttons, False, False, 0)
        self.programs = []
        self.refreshing = False

    def refresh(self):
        selected = self.current_name()
        self.refreshing = True  # as on the Rules page
        self.store.clear()
        self.programs = self.main.editor.programs()
        for name, table, used in self.programs:
            where = table.get("path", table.get("name", ""))
            self.store.append(
                [
                    display(name, 60),
                    display(table.get("label", ""), 80),
                    display(_shown(where), 200),
                    str(used),
                ]
            )
        self.refreshing = False
        self.select(selected)

    def current_name(self):
        model, it = self.tree.get_selection().get_selected()
        if it is None or model.get_path(it)[0] >= len(self.programs):
            return None
        return self.programs[model.get_path(it)[0]][0]

    def select(self, name):
        for i, (n, _, _) in enumerate(self.programs):
            if n == name:
                self.tree.get_selection().select_path(Gtk.TreePath(i))
                return
        self.load()

    def load(self):
        if self.refreshing:
            return
        name = self.current_name()
        table = dict(self.programs_by_name().get(name, {}))
        self.entries["name"].set_text(name or "")
        self.entries["name"].set_sensitive(name is None)
        for key in ("label", "path", "args", "text"):
            value = table.get(key, "")
            if key == "args" and value == "":
                value = "[]" if key in table else ""  # [] is no arguments
            self.entries[key].set_text(_shown(value))
        ident = table.get("name")
        self.identity.set_text(
            f"Identity given by a recogniser: {display(str(ident), 200)}"
            if ident else ""
        )  # fmt: skip

    def programs_by_name(self):
        return {n: t for n, t, _ in self.programs}

    def new(self):
        self.tree.get_selection().unselect_all()
        self.load()
        self.entries["name"].grab_focus()

    def apply(self):
        name = self.entries["name"].get_text().strip()
        if not name:
            self.main.status.set_text("Not done: a program needs a name")
            return
        old = self.programs_by_name().get(name, {})
        table = {k: v for k, v in old.items() if k not in PROGRAM_KEYS}
        if "name" in old:
            table["name"] = old["name"]
        for key in ("label", "path", "args", "text"):
            text = self.entries[key].get_text().strip()
            if not text:
                continue
            if key == "args" and text.startswith(("[", "{")):
                from .rules_edit import _value

                try:
                    table[key] = _value(text, "Arguments")
                except Refused as e:
                    self.main.status.set_text(f"Not done: {e}")
                    return
            else:
                table[key] = text
        editor = self.main.editor
        if self.main.change(lambda: editor.set_program(name, table)):
            self.select(name)

    def delete(self):
        name = self.current_name()
        if name is not None:
            self.main.change(lambda: self.main.editor.remove_program(name))


def _shown(value):
    """A program's value as text."""
    if isinstance(value, str):
        return value
    from .mainfile import toml_value

    return toml_value(value)


def run(config=None, name=None):
    """Show the editor until it is closed.

    Args:
        config: Configuration file, as for :func:`sesscred.config.load`.
        name: The cache the Cached page shows (``-n``), or None for the
            configured one.

    Raises:
        RuntimeError: There is no display.
    """
    if not Gtk.init_check([])[0]:
        raise RuntimeError("no display for GTK")
    window = Window(Model(config), name)
    window.connect("destroy", Gtk.main_quit)
    window.show_all()
    Gtk.main()
