# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The window of the editor (tkinter; DESIGN §8.8).

It decides nothing: what can be done, and what it would mean, is asked to
:mod:`sesscred.editor.model`. Text from other programs is shown through
:func:`~sesscred.values.display`; Tk does not interpret any markup.
"""

import os
import re
import time
import tkinter as tk
from tkinter import font, messagebox, ttk

from ..define import ANY_ARGS, EXACT, Changed, Refused, no_requests
from ..requester import argument_text
from ..values import display
from . import fonts as look_fonts
from .model import Model, who

#: Milliseconds after the last change before the right side is updated.
DELAY = 250
#: Choices of the arguments of a process.
CHOICES = {EXACT: "exact", ANY_ARGS: "any", "": "pattern"}
#: Characters per line where a change is shown.
WIDTH = 100
#: Most processes shown without scrolling.
ROWS = 5
#: Most rows a checklist shows; with more, it scrolls.
ROWS_SHOWN = 7
#: The events of a mouse wheel.
WHEEL = ("<Button-4>", "<Button-5>", "<MouseWheel>")
#: How an unset ``show`` is shown.
NOT_SET = "(not set)"
#: Choices of the permission; none by default.
PERMISSIONS = {"": "none", "deny": "Deny", "ask": "Ask", "allow": "Allow"}


def _choice_width(values, minimum=6, maximum=24):
    """A Tk width which fits a finite set of choices without dominating."""
    return min(maximum, max(minimum, *(len(str(v)) for v in values)))


def _middle(text, limit=70):
    """Keep both ends of a long path, without changing display safety."""
    text = display(str(text), 1000)
    if len(text) <= limit:
        return text
    end = (limit - 1) // 2
    start = limit - 1 - end
    return text[:start] + "…" + text[-end:]


def _key(choices, text):
    """The key of a choice shown as ``text``."""
    return next(k for k, v in choices.items() if v == text)


class Root(tk.Tk):
    """A root window that other programs cannot control.

    By default, any program on the display can run code in a Tk window
    (``send``), and tkinter runs profile files of the home directory.
    """

    def __init__(self, **kw):
        super().__init__(**kw)
        # Before any event is handled, so nothing can have been run.
        self.tk.call("rename", "send", "")

    def readprofile(self, baseName, className):  # noqa: N803
        """Run no profile files."""


def _names(text):
    text = text.strip()
    return (
        []
        if text in ("", "[]", "-")
        else [name.strip() for name in text.split(",") if name.strip()]
    )


def _all_shown(first, last):
    """Whether a widget's ``yview`` fractions show all its rows."""
    return float(first) <= 0 and float(last) >= 1


class OrderedChoices(ttk.Frame):
    """A finite checklist, with optional ordering controls. It shows at
    most :data:`ROWS_SHOWN` rows, with a scroll bar only while some are
    hidden; while all show, the wheel over it is left to the page (the
    General page scrolls)."""

    def __init__(self, parent, variable, options, ordered=True, selected=None):
        super().__init__(parent)
        self.variable, self.options, self.ordered = (
            variable,
            list(options),
            ordered,
        )
        self.disabled = False
        chosen = list(_names(variable.get()) if selected is None else selected)
        self.original_text = variable.get()
        self.original_choices = list(chosen)
        self.options = list(dict.fromkeys([*chosen, *self.options]))
        self.chosen = set(chosen)
        self.tree = ttk.Treeview(
            self,
            columns=("name",),
            show="tree headings",
            height=max(1, min(ROWS_SHOWN, len(self.options))),
        )
        self.tree.heading("#0", text="Use")
        self.tree.heading("name", text="Name")
        self.tree.column("#0", width=38, stretch=False)
        self.tree.column("name", width=150)
        self.tree.pack(side="left", fill="x", expand=True)
        # Shown only while rows are out of sight (more than fit, or a
        # list squeezed by a short window).
        self.bar = ttk.Scrollbar(
            self, orient="vertical", command=self.tree.yview
        )
        self.tree.configure(yscrollcommand=self._scrolled)
        self.tree.bind("<Button-1>", self._click)
        self.tree.bind("<space>", lambda event: self._toggle())
        for name in ("<Button-4>", "<Button-5>", "<MouseWheel>"):
            self.tree.bind(name, self._wheel)
        buttons = ttk.Frame(self)
        buttons.pack(side="left", padx=(6, 0))
        self.up = ttk.Button(
            buttons, text="Up", width=5, command=lambda: self._move(-1)
        )
        self.down = ttk.Button(
            buttons, text="Down", width=5, command=lambda: self._move(1)
        )
        self.up.pack()
        self.down.pack()
        if not ordered:
            self.up.pack_forget()
            self.down.pack_forget()
        self._draw()

    def _draw(self):
        selected = self.tree.selection()
        selected_name = selected[0] if selected else None
        self.tree.delete(*self.tree.get_children())
        chosen = [name for name in self.options if name in self.chosen]
        unchosen = [name for name in self.options if name not in self.chosen]
        for name in [*chosen, *unchosen]:
            self.tree.insert(
                "",
                "end",
                iid=name,
                text="[x]" if name in self.chosen else "[ ]",
                values=(display(name, 120),),
            )
        if selected_name in self.tree.get_children():
            self.tree.selection_set(selected_name)
        self._buttons()

    def _row(self, event=None):
        if event is None:
            chosen = self.tree.selection()
            return chosen[0] if chosen else None
        row = self.tree.identify_row(event.y)
        if row:
            self.tree.selection_set(row)
        return row

    def _click(self, event):
        row = self._row(event)
        if row and self.tree.identify_column(event.x) == "#0":
            self._toggle()

    def _scrolled(self, first, last):
        self.bar.set(first, last)
        if _all_shown(first, last):
            self.bar.pack_forget()
        elif not self.bar.winfo_manager():
            self.bar.pack(side="left", fill="y", after=self.tree)

    def _wheel(self, event):
        first, last = self.tree.yview()
        if _all_shown(first, last):
            return None  # all shown: left to the page
        delta = getattr(event, "delta", 0)
        if event.num == 4 or delta > 0:
            self.tree.yview_scroll(-3, "units")
        elif event.num == 5 or delta < 0:
            self.tree.yview_scroll(3, "units")
        return "break"

    def _toggle(self, event=None):
        if self.disabled:
            return "break"
        row = self._row(event)
        if not row:
            return
        if row in self.chosen:
            self.chosen.remove(row)
        else:
            self.chosen.add(row)
        self.options.remove(row)
        index = sum(1 for name in self.options if name in self.chosen)
        self.options.insert(index, row)
        self._write()
        self._draw()
        return "break"

    def _move(self, step):
        row = self._row()
        if self.disabled or not row or row not in self.chosen:
            return
        selected = [name for name in self.options if name in self.chosen]
        index = selected.index(row)
        target = index + step
        if not 0 <= target < len(selected):
            return
        selected[index], selected[target] = selected[target], selected[index]
        self.options = [
            *selected,
            *[n for n in self.options if n not in self.chosen],
        ]
        self._write()
        self._draw()
        self.tree.selection_set(row)

    def _write(self):
        selected = [n for n in self.options if n in self.chosen]
        if selected == self.original_choices:
            text = self.original_text
        else:
            text = ", ".join(selected) if selected else "[]"
        self.variable.set(text)

    def _buttons(self):
        selected = self.tree.selection()
        chosen = [name for name in self.options if name in self.chosen]
        index = (
            chosen.index(selected[0])
            if selected and selected[0] in chosen
            else -1
        )
        for button, on in (
            (self.up, index > 0),
            (self.down, 0 <= index < len(chosen) - 1),
        ):
            button.state(
                ["!disabled" if on and not self.disabled else "disabled"]
            )

    def state(self, states=None):
        if states is None:
            return ("disabled",) if self.disabled else ("!disabled",)
        if "disabled" in states:
            self.disabled = True
            self.tree.state(["disabled"])
        elif "!disabled" in states:
            self.disabled = False
            self.tree.state(["!disabled"])
        self._buttons()


class UserChoice(ttk.Frame):
    """The three user modes: any, one name, or no user."""

    def __init__(self, parent, variable):
        super().__init__(parent)
        self.variable = variable
        current = variable.get()
        mode = (
            "any" if current == "" else "none" if current == '""' else "this"
        )
        self.mode = tk.StringVar(value=mode)
        self.user = tk.StringVar(value=current if mode == "this" else "")
        self.any = ttk.Radiobutton(
            self,
            text="Any user",
            value="any",
            variable=self.mode,
            command=self._changed,
        )
        self.this = ttk.Radiobutton(
            self,
            text="This user",
            value="this",
            variable=self.mode,
            command=self._changed,
        )
        self.entry = ttk.Entry(self, textvariable=self.user, width=18)
        self.none = ttk.Radiobutton(
            self,
            text="No user",
            value="none",
            variable=self.mode,
            command=self._changed,
        )
        self.any.grid(row=0, column=0, sticky="w")
        self.this.grid(row=0, column=1, sticky="w", padx=(8, 0))
        self.entry.grid(row=0, column=2, sticky="w", padx=4)
        self.none.grid(row=0, column=3, sticky="w", padx=(8, 0))
        self.user.trace_add("write", self._typed)
        self._changed()

    def _changed(self):
        if self.mode.get() == "any":
            self.variable.set("")
            self.entry.state(["disabled"])
        elif self.mode.get() == "none":
            self.variable.set('""')
            self.entry.state(["disabled"])
        else:
            self.entry.state(["!disabled"])
            self.variable.set(self.user.get())

    def _typed(self, *args):
        if self.mode.get() == "this":
            self.variable.set(self.user.get())

    def state(self, states=None):
        if states is None:
            disabled = "disabled" in self.any.state()
            return ("disabled",) if disabled else ("!disabled",)
        if "disabled" in states:
            for widget in (self.any, self.this, self.none, self.entry):
                widget.state(["disabled"])
        elif "!disabled" in states:
            for widget in (self.any, self.this, self.none):
                widget.state(["!disabled"])
            if self.mode.get() == "this":
                self.entry.state(["!disabled"])


class Window:
    """The editor's window."""

    def __init__(self, root, model, cache_name=None, opener=None):
        """Args:
        root: The window's root.
        model: The :class:`~sesscred.editor.model.Model`.
        cache_name: For the Cached page: a cache name (``-n``), or None.
        opener: For the Cached page, as for
            :class:`~sesscred.editor.cached.Cached`.
        """
        self.root, self.model = root, model
        self.draft = None
        self.pending = None
        self.loading = False
        root.title("sesscred: configuration")
        self.system_fonts = look_fonts.snapshot(root)
        self.look_font_applied = bool(
            model.cfg is not None and model.cfg.font is not None
        )
        look_fonts.apply(
            root, model.cfg.font if model.cfg is not None else None
        )
        style = ttk.Style(root)
        if "clam" in style.theme_names():
            style.theme_use("clam")  # the default looks its age
        style.configure("TButton", padding=(8, 3))
        style.map("TButton", foreground=[("disabled", "#595959")])
        # A field that cannot be changed must look so.
        style.map("TEntry", fieldbackground=[("disabled", "#e4e2de")])
        root.configure(background=style.lookup("TFrame", "background"))
        self.bold = font.nametofont("TkDefaultFont").copy()
        self.bold.configure(weight="bold")
        screen_width = root.winfo_screenwidth()
        screen_height = root.winfo_screenheight()
        width = max(200, min(1180, screen_width - 40))
        height = max(200, min(760, screen_height - 40))
        root.minsize(min(1000, width), min(650, height))
        root.geometry(f"{width}x{height}")
        from .help import Tips

        self.help_line = tk.StringVar()
        bar = ttk.Frame(root)
        bar.pack(side="bottom", fill="x", padx=10, pady=(0, 4))
        #: Settings marked dangerous can be changed (off at each start).
        self.dangerous = tk.BooleanVar(value=False)
        self.guarded = []
        toggle = ttk.Checkbutton(bar, text="Allow dangerous changes (!)",
                                 variable=self.dangerous)  # fmt: skip
        toggle.pack(side="right", anchor="n")
        self.font_button = ttk.Button(
            bar, text="Aa", width=3, command=self._choose_font
        )
        self.font_button.pack(side="right", anchor="n", padx=(0, 8))
        self.dangerous.trace_add("write", lambda *a: self._guard_all())
        line = tk.Label(
            bar, textvariable=self.help_line, anchor="nw", justify="left",
            height=3, background=root["background"], wraplength=700,
        )  # fmt: skip
        line.pack(side="left", fill="x", expand=True)

        def wrap_help(event):
            width = event.width - 4
            if int(line.cget("wraplength")) != width:
                line.configure(wraplength=width)

        line.bind("<Configure>", wrap_help)
        self.tips = Tips(root, self.help_line)
        from .help import GENERAL

        self.tips.add(toggle, GENERAL["dangerous"])
        self.tips.add(
            self.font_button,
            "Choose the font family and size for this window. The choice is "
            "written to [look] font after confirmation. Ctrl+plus and "
            "Ctrl+minus change only the size.",
        )
        self.pages = ttk.Notebook(root)
        self.pages.pack(fill="both", expand=True, padx=4, pady=4)
        page = ttk.Frame(self.pages)
        self.pages.add(page, text="Requesters")
        panes = ttk.PanedWindow(page, orient="horizontal")
        panes.pack(fill="both", expand=True, padx=8, pady=8)
        left, right = ttk.Frame(panes), ttk.Frame(panes)
        panes.add(left, weight=1)
        panes.add(right, weight=4)
        self._lists(left)
        self.right = right
        page = ttk.Frame(self.pages)
        self.pages.add(page, text="Credentials")
        from .blocks_view import BlocksPage

        self.blocks = BlocksPage(page, self)
        from .cached_view import CachedPage
        from .general_view import GeneralPage

        page = ttk.Frame(self.pages)
        self.pages.add(page, text="General")
        self.general = GeneralPage(page, self)
        page = ttk.Frame(self.pages)
        self.pages.add(page, text="Cached")
        self.cached = CachedPage(page, self, cache_name, opener)
        self.shown = 0
        self.pages.bind("<<NotebookTabChanged>>", self._page_changed)
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.bind_all("<Control-plus>", lambda event: self._font_step(1))
        root.bind_all("<Control-equal>", lambda event: self._font_step(1))
        root.bind_all("<Control-minus>", lambda event: self._font_step(-1))
        root.bind_all("<Control-KP_Add>", lambda event: self._font_step(1))
        root.bind_all(
            "<Control-KP_Subtract>", lambda event: self._font_step(-1)
        )
        self.refresh()

    def _choose_font(self):
        """Open Tk's font chooser, saving a confirmed choice."""
        try:
            self.root.tk.call(
                "tk",
                "fontchooser",
                "configure",
                "-parent",
                str(self.root),
                "-font",
                look_fonts.description(look_fonts.current(self.root)),
                "-command",
                self.root.register(self._font_chosen),
            )
            self.root.tk.call("tk", "fontchooser", "show")
        except tk.TclError as e:
            messagebox.showerror(
                "Choose font",
                f"The Tk font chooser is unavailable: {e}",
                parent=self.root,
            )

    def _font_chosen(self, chosen=None):
        # Tk 8.6 passes the selected font to the command; Tk 9 may instead
        # require reading it back from the chooser.
        try:
            if chosen is None:
                chosen = self.root.tk.call(
                    "tk", "fontchooser", "configure", "-font"
                )
            spec = look_fonts.from_tk(self.root, chosen)
            # The chooser gives the family Tk renders, which differs from
            # one written as an alias, in other case or not installed: the
            # same face is no change.
            now = (
                self.model.cfg.font if self.model.cfg is not None else None
            ) or look_fonts.current(self.root)
            if look_fonts.rendered(self.root, spec) == look_fonts.rendered(
                self.root, now
            ):
                return
        except (ValueError, tk.TclError) as e:
            messagebox.showerror("Choose font", str(e), parent=self.root)
            return
        self._write_font(spec)

    def _font_step(self, step):
        # The family as written in [look], not as Tk resolved it.
        spec = self.model.cfg.font if self.model.cfg is not None else None
        self._write_font(look_fonts.resized(self.root, step, spec))
        return "break"

    def _apply_font(self, spec):
        look_fonts.apply(self.root, spec)
        self._update_bold_font()

    def _restore_system_font(self):
        look_fonts.restore(self.root, self.system_fonts)
        self.look_font_applied = False
        self._update_bold_font()

    def _write_font(self, spec):
        """Apply and offer to write one font choice."""
        if self.model.cfg is None:
            messagebox.showerror(
                "Choose font",
                "The configuration has a problem; fix it before saving "
                "a font.",
                parent=self.root,
            )
            return
        # [look]'s font, as written: the one shown may be a substitute.
        now = self.model.cfg.font or look_fonts.current(self.root)
        if now == spec:
            return
        if not self._page(self.shown).may_discard():
            return
        from .credentials import Change

        before = look_fonts.current(self.root)
        was_applied = self.look_font_applied
        self._apply_font(spec)
        self.look_font_applied = True
        try:
            change = Change(
                self.model,
                lambda file: file.set(("look",), "font", spec),
            )
            change.config()
            if not self._confirm(
                change.summary(),
                ("Appearance only: this changes no credential permission.",),
                change.diff(),
            ):
                if was_applied:
                    self._apply_font(before)
                else:
                    self._restore_system_font()
                return
            change.save()
        except (Refused, Changed) as e:
            if was_applied:
                self._apply_font(before)
            else:
                self._restore_system_font()
            messagebox.showerror("Choose font", _why(e), parent=self.root)
            return
        self._reload()

    def _page_changed(self, event=None):
        """Leaving a page with changes asks first: one change at a time."""
        now = self.pages.index("current")
        if now == self.shown:
            return
        left = self._page(self.shown)
        dirty = left.dirty()
        if not left.may_discard():
            self.pages.select(self.shown)
            return
        self.shown = now
        if dirty:  # discarded
            self._reload()
            return
        # Read the files again; the page is shown anew only if they
        # changed, so that what was selected stays.
        before = self._read()
        self.model.reload()
        if self._read() != before:
            self.refresh()
        elif now == 3:
            self.cached.refresh()  # the cache changes by itself

    def _page(self, index):
        """The page object at ``index``, with ``dirty()`` and
        ``may_discard()``."""
        return (self, self.blocks, self.general, self.cached)[index]

    def dirty(self):
        """True if the Requesters page has changes."""
        return self._dirty()

    def may_discard(self):
        """True if the Requesters page has nothing to lose, or the user
        says so."""
        return self._may_discard()

    def guard(self, widget):
        """Let a widget be changed only with "Allow dangerous changes"."""
        self.guarded.append(widget)
        widget.state(["!disabled" if self.dangerous.get() else "disabled"])

    def _guard_all(self):
        on = self.dangerous.get()
        self.guarded = [w for w in self.guarded if w.winfo_exists()]
        for w in self.guarded:
            w.state(["!disabled" if on else "disabled"])
        for page in (self.blocks, self.general):
            if page.draft is not None:
                page.update()  # whether it can be saved changes

    def check_dangerous(self, names):
        """Refuse a change of dangerous settings unless allowed.

        Args:
            names: The dangerous settings it changes.

        Raises:
            sesscred.define.Refused: Some, and it is not allowed.
        """
        if names and not self.dangerous.get():
            raise Refused(
                "it changes dangerous settings ("
                + ", ".join(display(n, 80) for n in names)
                + '): tick "Allow dangerous changes" first'
            )

    def _read(self):
        """What the model read, to see if it changed."""
        m = self.model
        return (m.text, m.error, m.seen, m.seen_error, m.items())

    # The lists --------------------------------------------------------

    def _lists(self, parent):
        ttk.Label(parent, text="Recorded requests").pack(anchor="w")
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)
        self.requests = ttk.Treeview(
            frame,
            columns=("what", "answer", "relation"),
            show="tree headings",
            height=8,
        )
        for column, text, width in (
            ("#0", "When", 110), ("what", "What", 200),
            ("answer", "Answer", 110), ("relation", "Relation", 70),
        ):  # fmt: skip
            self.requests.heading(column, text=text)
            self.requests.column(column, width=width, minwidth=60)
        _scroll(self.requests.master, self.requests)
        self._help(self.requests, "requests")
        row = ttk.Frame(parent)
        row.pack(fill="x", pady=(6, 0))
        self.delete = ttk.Button(row, text="Delete...", command=self._delete)
        self.delete.pack(side="left")
        self.delete_all = ttk.Button(
            row, text="Delete all...", command=lambda: self._delete(True)
        )
        self.delete_all.pack(side="left", padx=6)
        self._help(self.delete, "delete")
        self._help(self.delete_all, "delete_all")
        ttk.Label(parent, text="Requesters").pack(anchor="w", pady=(8, 0))
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)
        self.items = ttk.Treeview(
            frame,
            columns=("name", "where", "relation"),
            show="tree headings",
            height=8,
        )
        for column, text, width in (
            ("#0", "Priority", 70), ("name", "Name", 180),
            ("where", "File", 170), ("relation", "Relation", 70),
        ):  # fmt: skip
            self.items.heading(column, text=text)
            self.items.column(column, width=width, minwidth=60)
        _scroll(self.items.master, self.items)
        self._help(self.items, "items")
        row = ttk.Frame(parent)
        row.pack(fill="x", pady=(6, 0))
        self.remove = ttk.Button(row, text="Remove...", command=self._remove)
        self.remove.pack(side="left")
        self._help(self.remove, "remove")
        reload = ttk.Button(row, text="Reload", command=self._discard)
        reload.pack(side="left", padx=6)
        self._help(reload, "reload")
        self.requests.bind("<<TreeviewSelect>>", self._request_selected)
        self.items.bind("<<TreeviewSelect>>", self._item_selected)
        self.requests.tag_configure(
            "related", background="#dbeafe", foreground="#102a43"
        )
        self.requests.tag_configure(
            "decides", background="#93c5fd", foreground="#102a43"
        )
        self.items.tag_configure(
            "related", background="#dbeafe", foreground="#102a43"
        )
        self.items.tag_configure(
            "decides",
            background="#93c5fd",
            foreground="#102a43",
            font=self.bold,
        )

    def refresh(self):
        """Show the model's lists, and no draft."""
        self.draft = None
        for tree in (self.requests, self.items):
            tree.delete(*tree.get_children())
        for i, s in enumerate(self.model.seen):
            local = time.localtime(s.time)
            today = local[:3] == time.localtime()[:3]
            when = time.strftime("%H:%M" if today else "%m-%d %H:%M", local)
            star = "★ " if s.saved else ""
            what = f"{display(s.domain, 60) or '(no domain)'} {who(s)}"
            self.requests.insert(
                "", "end", iid=str(i), text=star + when,
                values=(what, display(s.answer, 40), ""),
            )  # fmt: skip
        for i, item in enumerate(self.model.items()):
            where = display(item.path.name, 60) if item.path else "(main file)"
            name = item.name + ("  final" if item.final else "")
            self.items.insert(
                "", "end", iid=str(i), text=str(item.priority),
                values=(name, where, ""),
            )  # fmt: skip
        self.remove.state(["disabled"])
        self.delete.state(["disabled"])
        some = bool(self.model.seen)
        self.delete_all.state(["!disabled" if some else "disabled"])
        self._message(idle_message(self.model))
        self.blocks.refresh()
        self.general.refresh()
        self.cached.refresh()

    def _request_selected(self, event=None):
        chosen = self.requests.selection()
        self.delete.state(["!disabled" if chosen else "disabled"])
        if not chosen:
            if not self.items.selection():
                self._clear_relations()
            return
        if len(chosen) != 1:
            self._relate_requests(chosen)
            return  # several: to delete them
        if not self._may_discard():
            self._unselect(self.requests)
            return
        self._unselect(self.items)
        self.remove.state(["disabled"])
        self._show(self.model.from_request(self.model.seen[int(chosen[0])]))
        self._relate_requests(chosen)

    def _item_selected(self, event=None):
        chosen = self.items.selection()
        if not chosen:
            if not self.requests.selection():
                self._clear_relations()
            return
        if not self._may_discard():
            self._unselect(self.items)
            return
        self._unselect(self.requests)
        self._relate_item(chosen[0])
        item = self.model.items()[int(chosen[0])]
        if item.read_only:
            self.remove.state(["disabled"])
            self.draft = None
            self._message(
                f"{item.name} can be seen but not changed here: "
                f"{item.read_only}.\n\nEdit the file:\n"
                + display(str(item.path or self.model.path), 300)
            )
            self._relate_item(chosen[0])
            return
        self.remove.state(["!disabled"])
        try:
            self._show(self.model.from_item(item))
        except Refused as e:
            self.draft = None
            self.remove.state(["disabled"])
            self._message(_why(e))
        self._relate_item(chosen[0])

    def _clear_relations(self):
        self._tags(self.requests, set())
        self._tags(self.items, set())

    @staticmethod
    def _tags(tree, related, decisive=None):
        for row in tree.get_children():
            tags = []
            if row in related:
                tags.append("decides" if row == decisive else "related")
            tree.item(row, tags=tags)
            values = list(tree.item(row, "values"))
            while len(values) < 3:
                values.append("")
            values[-1] = (
                "Decides"
                if row == decisive
                else "Matches" if row in related else ""
            )
            tree.item(row, values=values)

    def _relate_requests(self, chosen):
        self._tags(self.requests, set())
        matching, deciding = set(), set()
        for row in chosen:
            names, winner = self.model.related_requesters(
                self.model.seen[int(row)]
            )
            matching.update(names)
            if len(chosen) == 1 and winner is not None:
                deciding.add(winner)
        items = self.model.items()
        related = {
            str(index)
            for index, item in enumerate(items)
            if item.name in matching
        }
        winner = next(
            (
                str(index)
                for index, item in enumerate(items)
                if item.name in deciding
            ),
            None,
        )
        self._tags(self.items, related, winner)
        count = len(related)
        decision = (
            f"; {display(next(iter(deciding)), 60)} decides"
            if deciding
            else ""
        )
        self.help_line.set(
            f"{count} requester{'s' if count != 1 else ''} match"
            f" the selected request{decision}."
        )

    def _relate_item(self, row):
        self._tags(self.items, set())
        item = self.model.items()[int(row)]
        related = {str(index) for index in self.model.related_requests(item)}
        self._tags(self.requests, related)
        count = len(related)
        self.help_line.set(
            f"{count} recorded request{'s' if count != 1 else ''} match "
            f"{display(item.name, 60)}."
        )

    @staticmethod
    def _unselect(tree):
        """Select nothing in a list (the form may stay)."""
        if tree.selection():
            tree.selection_set(())

    def _delete(self, everything=False):
        """Erase the selected recorded requests, or all."""
        records = list(self.model.seen)
        if not everything:
            chosen = self.requests.selection()
            records = [records[int(i)] for i in chosen]
        if not records:
            return
        count = len(records)
        text = "this recorded request" if count == 1 else (
            f"{'all ' if everything else 'these '}{count} recorded requests"
        )  # fmt: skip
        text = f"Erase {text}?"
        if self._dirty():
            text += "\n\nThe changes to the requester will be lost."
        if not messagebox.askyesno(
            "Delete", text, default="no", parent=self.root
        ):
            return
        try:
            missing = self.model.remove_requests(records)
        except Refused as e:
            messagebox.showerror("Delete", display_lines(str(e)),
                                 parent=self.root)  # fmt: skip
            return
        self.refresh()
        notes = []
        if missing:
            notes.append(
                f"Not found: {missing} of {count}, erased, expired or saved "
                "meanwhile."
            )
        if self.model.seen_error:
            notes.append(
                "The recorded requests cannot be read again, so the list may "
                "be out of date: " + middle(self.model.seen_error, 600)
            )
        elif missing:
            notes.append("The list now shows what is recorded.")
        if notes:
            messagebox.showwarning("Delete", "\n\n".join(notes),
                                   parent=self.root)  # fmt: skip

    def _remove(self):
        chosen = self.items.selection()
        if not chosen:
            return
        item = self.model.items()[int(chosen[0])]
        try:
            changes = self.model.removal(item)
            if item.path is None:
                text = (
                    f"Remove [requester.{display(item.name, 60)}] from "
                    f"{display(str(self.model.path), 200)}?"
                )
            else:
                text = f"Remove {display(str(item.path), 200)}?"
            if changes:
                text += "\n\nThis changes:\n" + "\n".join(changes[:12])
            if not messagebox.askyesno(
                "Remove", text, default="no", icon="warning", parent=self.root
            ):
                return
            self.model.remove_item(item)
        except Refused as e:
            messagebox.showerror("Remove", _why(e), parent=self.root)
            return
        self._reload()

    def _reload(self):
        self.model.reload()
        if self.model.cfg is not None:
            if self.model.cfg.font is None:
                if self.look_font_applied:
                    self._restore_system_font()
            else:
                look_fonts.apply(self.root, self.model.cfg.font)
                self.look_font_applied = True
                self._update_bold_font()
        self.refresh()

    def _update_bold_font(self):
        if hasattr(self, "bold"):
            self.bold.configure(
                family=look_fonts.current(self.root).rsplit(None, 1)[0],
                size=int(look_fonts.current(self.root).rsplit(None, 1)[1]),
            )

    # The form ---------------------------------------------------------

    def _clear(self):
        self._cancel()
        for child in self.right.winfo_children():
            child.destroy()

    def _message(self, text):
        self._clear()
        message(self.right, text)

    def _show(self, draft):
        """Show the form of a draft."""
        self.draft, self.loading = draft, True
        self.original = None
        self._clear()
        form = ttk.Frame(self.right)
        form.pack(fill="x", padx=(12, 0))
        form.columnconfigure(1, weight=1)
        form.columnconfigure(3, weight=1)
        self.vars = {}
        name = self._entry(form, 0, 0, "Name", "name", draft.name)
        self._help(name, "name")
        if draft.file is not None:
            name.state(["disabled"])
        self._help(self._entry(form, 0, 2, "Label", "label", draft.label),
                   "label")  # fmt: skip
        self._processes(form, draft)
        self._permission(form, draft)
        priority = self._spin(
            form, 4, 0, "Priority", "priority", draft.priority, 0, 100
        )
        self._help(priority, "priority")
        self.show = self._combo(
            form, 4, 2, "Show", "show", draft.show or NOT_SET, ()
        )
        self._help(self.show, "show")
        own = self._entry(form, 5, 0, "Text", "text", draft.text)
        self._help(own, "text")
        own.grid(columnspan=2)
        ttk.Label(form, text="instead of Show; {command}: what it runs").grid(
            row=5, column=3, sticky="w", padx=6
        )
        frame = ttk.Frame(self.right)
        frame.pack(fill="both", expand=True, padx=(12, 0), pady=8)
        self.info = tk.Text(frame, height=14, wrap="word", width=70,
                            state="disabled", relief="flat", padx=8, pady=6,
                            font="TkDefaultFont")  # fmt: skip
        _scroll(frame, self.info)
        self._help(self.info, "info")
        self.info.tag_configure("problem", foreground="#b00020")
        self.info.tag_configure("head", font=self.bold, spacing1=6)
        self.info.tag_configure("code", font="TkFixedFont")
        buttons = ttk.Frame(self.right)
        buttons.pack(fill="x", padx=(12, 0))
        self.save = ttk.Button(buttons, text="Save...", command=self._save)
        self.save.pack(side="right")
        self._help(self.save, "save")
        discard = ttk.Button(buttons, text="Discard", command=self._discard)
        discard.pack(side="right", padx=6)
        self._help(discard, "discard")
        self.loading = False
        self.original = self._values()
        self.update()

    def _var(self, key, value):
        var = tk.StringVar(value=value)
        var.trace_add("write", self._changed)
        self.vars[key] = var
        return var

    def _help(self, widget, key):
        """Give a widget, and its label if it has one, the help of a key
        of :data:`sesscred.editor.help.REQUESTERS`."""
        from .help import REQUESTERS

        self.tips.add(widget, REQUESTERS[key])
        label = getattr(widget, "label", None)
        if label is not None:
            self.tips.add(label, REQUESTERS[key])

    def _entry(self, form, row, column, label, key, value, width=None):
        label = ttk.Label(form, text=label)
        label.grid(row=row, column=column, sticky="w", pady=3)
        entry = ttk.Entry(
            form, textvariable=self._var(key, value), width=width
        )
        sticky = "ew" if width is None else "w"
        entry.grid(row=row, column=column + 1, sticky=sticky, padx=6)
        entry.label = label
        return entry

    def _combo(self, form, row, column, label, key, value, values):
        label = ttk.Label(form, text=label)
        label.grid(row=row, column=column, sticky="w", pady=3)
        values = list(values)
        box = ttk.Combobox(
            form, textvariable=self._var(key, value), values=values,
            state="readonly", width=_choice_width([value, *values], 9),
        )  # fmt: skip
        box.grid(row=row, column=column + 1, sticky="w", padx=6)
        no_wheel(box)
        box.label = label
        return box

    def _spin(self, form, row, column, label, key, value, low, high):
        label = ttk.Label(form, text=label)
        label.grid(row=row, column=column, sticky="w", pady=3)
        box = ttk.Spinbox(
            form,
            textvariable=self._var(key, value),
            from_=low,
            to=high,
            width=8,
        )
        box.grid(row=row, column=column + 1, sticky="w", padx=6)
        no_wheel(box)
        box.label = label
        return box

    def _processes(self, form, draft):
        box = ttk.LabelFrame(form, text="Processes, outermost first")
        box.grid(row=1, column=0, columnspan=4, sticky="ew", pady=6)
        self._help(box, "processes")
        box.columnconfigure(1, weight=1)
        if draft.base is not None:
            ttk.Label(
                box, wraplength=560, justify="left",
                text=display(str(draft.base["chain"]), 600)
                + "\n(it can only be changed in the file)",
            ).grid(sticky="w", padx=6, pady=4)  # fmt: skip
            return
        if len(draft.rows) > ROWS:
            box = self._scrolled(box)
        for n, row in enumerate(reversed(draft.rows)):
            i = len(draft.rows) - 1 - n
            p = row.process
            tick = tk.BooleanVar(value=row.ticked)
            tick.trace_add("write", self._changed)
            self.vars["tick", i] = tick
            mark = "✓ path" if p.verified else "by name only"
            words = display(argument_text(p), 90) if p.args else ""
            path = display(p.path, 4096)
            check = ttk.Checkbutton(
                box, variable=tick, text=f"{_middle(path)}  ({mark})"
            )
            check.grid(row=2 * n, column=0, columnspan=2, sticky="w")
            from .help import REQUESTERS

            self.tips.add(check, path + "\n\n" + REQUESTERS["processes"])
            args = self._var(("args", i), CHOICES[EXACT])
            combo = ttk.Combobox(
                box, textvariable=args, values=list(CHOICES.values()),
                state="readonly", width=8,
            )  # fmt: skip
            combo.grid(row=2 * n, column=2, padx=4)
            no_wheel(combo)
            self._help(combo, "args")
            pattern = self._var(("pattern", i), "")
            entry = ttk.Entry(box, textvariable=pattern, width=22)
            entry.grid(row=2 * n, column=3, padx=4)
            self._help(entry, "pattern")
            entry.state(["disabled"])
            self.vars["entry", i] = entry
            if words:
                ttk.Label(box, text="      " + words, foreground="#666").grid(
                    row=2 * n + 1, column=0, columnspan=4, sticky="w"
                )
        if draft.agents():
            label = ttk.Label(box, text="It asks through")
            label.grid(row=99, column=0, sticky="w", padx=6)
            self._help(label, "agent")
            agent = ttk.Combobox(
                box, textvariable=self._var("agent", draft.agent),
                values=draft.agents(), state="readonly", width=10,
            )  # fmt: skip
            agent.grid(row=99, column=1, sticky="w")
            no_wheel(agent)
            self._help(agent, "agent")

    def _scrolled(self, parent):
        """A frame that scrolls, inside ``parent``."""
        canvas = tk.Canvas(parent, height=ROWS * 44, highlightthickness=0,
                           background=self.root["background"])  # fmt: skip
        bar = ttk.Scrollbar(parent, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=bar.set)
        canvas.grid(row=0, column=0, columnspan=3, sticky="nsew")
        bar.grid(row=0, column=3, sticky="ns")
        inner = ttk.Frame(canvas)
        inner.columnconfigure(1, weight=1)
        window = canvas.create_window(0, 0, window=inner, anchor="nw")
        inner.bind("<Configure>", lambda event: canvas.configure(
            scrollregion=canvas.bbox("all")))  # fmt: skip
        canvas.bind("<Configure>", lambda event: canvas.itemconfigure(
            window, width=event.width))  # fmt: skip
        return inner

    def _permission(self, form, draft):
        box = ttk.Frame(form)
        box.grid(row=3, column=0, columnspan=4, sticky="ew", pady=3)
        label = ttk.Label(box, text="Permission")
        label.pack(side="left")
        self._help(label, "permission")
        combo = ttk.Combobox(
            box, width=8, state="readonly",
            values=list(PERMISSIONS.values()),
            textvariable=self._var("permission",
                                   PERMISSIONS[draft.permission]),
        )  # fmt: skip
        combo.pack(side="left", padx=6)
        no_wheel(combo)
        self._help(combo, "permission")
        target = draft.target
        if draft.kept:
            combo.state(["disabled"])
            text = "(several; change them in the file)"
        elif target is None:
            combo.state(["disabled"])
            text = "(no domain)"
        elif isinstance(target, dict):
            text = f"for {display(target['domain'], 60)}"
        else:
            text = f"for {display(target, 60)}"
        ttk.Label(box, text=text).pack(side="left")
        user = isinstance(target, dict) and target.get("user")
        self.this_user = tk.BooleanVar(value=draft.this_user)
        self.this_user.trace_add("write", self._changed)
        if user is not False and isinstance(target, dict):
            only = ttk.Checkbutton(
                box, variable=self.this_user,
                text=f"only user {display(user, 40) or '(empty)'}",
            )  # fmt: skip
            only.pack(side="left", padx=10)
            self._help(only, "this_user")
            if draft.base is not None:
                only.state(["disabled"])
        self.final = tk.BooleanVar(value=draft.final)
        self.final.trace_add("write", self._changed)
        final = ttk.Checkbutton(
            box, variable=self.final, text="final (no priority beats a deny)"
        )
        final.pack(side="left", padx=10)
        self._help(final, "final")

    def _values(self):
        """What the form holds, to tell whether it was changed."""
        out = {
            k: v.get() for k, v in self.vars.items()
            if isinstance(v, tk.Variable)
        }  # fmt: skip
        out["final"] = self.final.get()
        out["this_user"] = self.this_user.get()
        return out

    def _changed(self, *args):
        if self.loading:
            return
        self._cancel()
        self.save.state(["disabled"])
        self.pending = self.root.after(DELAY, self.update)

    def _cancel(self):
        if self.pending is not None:
            self.root.after_cancel(self.pending)
            self.pending = None

    def _store(self):
        """Put the form into the draft."""
        d, v = self.draft, self.vars
        d.name, d.label = v["name"].get(), v["label"].get()
        d.priority = v["priority"].get()
        show = v["show"].get()
        d.show = "" if show == NOT_SET else show
        d.text = v["text"].get()
        d.permission = _key(PERMISSIONS, v["permission"].get())
        d.this_user, d.final = self.this_user.get(), self.final.get()
        if "agent" in v:
            d.agent = v["agent"].get()
        for i, row in enumerate(d.rows):
            row.ticked = v["tick", i].get()
            choice = _key(CHOICES, v["args", i].get())
            entry = v["entry", i]
            entry.state(["!disabled" if choice == "" else "disabled"])
            row.args = choice or v["pattern", i].get()

    def update(self):
        """Update the right side after a change."""
        self._cancel()  # an update still to come would be stale
        self._store()
        draft = self.draft
        self.show["values"] = [s or NOT_SET for s in draft.shows()]
        self.show.configure(
            width=_choice_width([self.show.get(), *self.show["values"]], 9)
        )
        out = []
        problem, meaning = "", []
        try:
            draft.config()
            meaning = self._meaning(draft)  # a file may change meanwhile
        except Refused as e:
            problem = _why(e, 4000)
            out.append(("problem", "Cannot be saved: " + problem))
        for line in draft.matches():
            out.append(("", line))
        for line in draft.notes():
            out.append(("", "Note: " + line))
        out += meaning
        self.info["state"] = "normal"
        self.info.delete("1.0", "end")
        for tag, line in out:
            self.info.insert("end", display(line, 1 << 30) + "\n", tag)
        self.info["state"] = "disabled"
        self.save.state(["disabled" if problem else "!disabled"])

    @staticmethod
    def _meaning(draft):
        out = []
        for line in draft.overrides():
            out.append(("problem", line))
        out.append(("head", "Permissions, before → after"))
        for s, before, after, maybe in draft.rulings():
            line = f"{s.domain} {who(s)}: {before.decision.value}"
            if before != after:
                line += f" → {after.decision.value} ({after.explain()})"
            if maybe:
                line += f"; may also match: {', '.join(maybe)}"
            out.append(("", line))
        dialog = draft.dialog()
        if dialog:
            out.append(("head", "The dialog"))
            out += [("code", line) for line in dialog]
        out.append(("head", display(str(draft.path()), 200)))
        out += [("code", line) for line in draft.toml().splitlines()]
        return out

    def _dirty(self):
        if self.draft is None or self.original is None:
            return False
        return self._values() != self.original

    def _may_discard(self):
        if not self._dirty():
            return True
        return messagebox.askyesno(
            "Discard", "Discard the changes?", default="no", parent=self.root
        )

    def _discard(self):
        """Discard the changes and read everything again."""
        if self._may_discard():
            self._reload()

    def _save(self):
        self._cancel()
        self.update()
        if "disabled" in self.save.state():
            return  # it says why
        draft = self.draft
        try:
            over = draft.overrides()
            if over and not messagebox.askyesno(
                "Allow over a deny",
                "This allows what another requester denies:\n\n"
                + "\n".join(over[:12]),
                default="no", icon="warning", parent=self.root,
            ):  # fmt: skip
                return
            if not self._confirm(draft.summary(), (), draft.diff()):
                return
            path = draft.save()
        except Refused as e:
            messagebox.showerror("Save", _why(e), parent=self.root)
            self.update()
            return
        self._reload()
        if not self.model.error:
            self._message(f"Written: {display(str(path), 300)}")

    def _confirm(self, summary, notes=(), diff=()):
        """Show what a change does and ask; the default is no. The exact
        change to the file is one click away.

        Args:
            summary: What it changes, in words, as lines.
            notes: Lines shown first, in red: what it loosens.
            diff: The lines of the change to the file.
        """
        top = tk.Toplevel(self.root)
        top.title("Write this?")
        top.transient(self.root)
        frame = ttk.Frame(top)
        frame.pack(fill="both", expand=True, padx=10, pady=10)
        lines = [*notes, "", "What changes", *(summary or ["Nothing."])]
        # Every line must be seen, wrapped ones included: a change could
        # hide below the edge.
        height = sum(1 + len(line) // WIDTH for line in lines)
        text = tk.Text(frame, width=WIDTH, height=min(24, height),
                       wrap="word", relief="flat", padx=8, pady=6,
                       font="TkDefaultFont")  # fmt: skip
        _scroll(frame, text)
        text.tag_configure("problem", foreground="#b00020")
        text.tag_configure("head", font=self.bold, spacing1=4)
        text.tag_configure("code", font="TkFixedFont", wrap="char")
        text.tag_configure("removed", foreground="#b00020")
        text.tag_configure("added", foreground="#1a7f37")
        if notes:
            text.insert("end", notes[0] + "\n", ("problem", "head"))
            rest = "".join(note + "\n" for note in notes[1:])
            text.insert("end", rest + "\n", "problem")  # then a blank line
        text.insert("end", "What changes\n", "head")
        text.insert("end", "\n".join(summary or ["Nothing."]) + "\n")
        text["state"] = "disabled"
        answer = tk.BooleanVar(value=False)

        def done(value):
            answer.set(value)
            top.destroy()

        def show_file():
            text["state"] = "normal"
            text.insert("end", "\nThe change to the file\n", "head")
            for line in _file_lines(diff):
                tag = DIFF_TAGS.get(line[:1], ())
                text.insert("end", line + "\n", ("code", *tag))
            text["state"] = "disabled"
            text.configure(height=_room(text, 24))
            _on_screen(top)
            text.see("end")
            file.state(["disabled"])

        row = ttk.Frame(top)
        row.pack(fill="x", padx=10, pady=(0, 10))
        file = ttk.Button(row, text="Show the file change", command=show_file)
        file.pack(side="left")
        if not diff:
            file.state(["disabled"])
        ttk.Button(row, text="Write", command=lambda: done(True)).pack(
            side="right"
        )
        no = ttk.Button(row, text="Cancel", command=lambda: done(False))
        no.pack(side="right", padx=6)
        no.bind("<Return>", lambda event: done(False))
        top.bind("<Escape>", lambda event: done(False))
        no.focus_set()
        top.wait_visibility()
        _fit_lines(text)
        _on_screen(top)
        top.grab_set()
        self.root.wait_window(top)
        return answer.get()

    def close(self):
        """Close the window, asking first if something was changed."""
        if all(self._page(i).may_discard() for i in range(4)):
            self._cancel()
            self.blocks._cancel()
            self.general._cancel()
            self.root.destroy()


def _fit_lines(text, most=24):
    """Make a shown Text widget as tall as its text, laid out (wrapped
    lines, blank ones, the headings' larger font and spacing), up to
    ``most`` lines and to what the screen leaves; it scrolls beyond."""
    text.update_idletasks()  # its width: before, every word wraps
    # To the start of the empty line after the last newline: not it.
    needed = int(text.tk.call(text, "count", "-update", "-ypixels",
                              "1.0", "end - 1 chars"))  # fmt: skip
    line = font.nametofont(text.cget("font")).metrics("linespace")
    lines = max(1, min(_room(text, most), -(-needed // line)))
    if lines != int(text.cget("height")):
        text.configure(height=lines)


def _room(text, most):
    """The lines a Text widget may have, up to ``most``: what the screen
    leaves beside the rest of its window."""
    line = font.nametofont(text.cget("font")).metrics("linespace")
    top = text.winfo_toplevel()
    top.update_idletasks()
    rest = top.winfo_reqheight() - text.winfo_reqheight()
    return max(1, min(most, (text.winfo_screenheight() - rest
                             - SCREEN_MARGIN) // line))  # fmt: skip


#: The pixels a dialog leaves free on the screen, for panels and its title.
SCREEN_MARGIN = 120


def _on_screen(top):
    """Move a shown window up if it grew below the screen's bottom."""
    top.update_idletasks()
    bottom = top.winfo_rooty() + top.winfo_reqheight()
    over = bottom - (top.winfo_screenheight() - SCREEN_MARGIN // 2)
    if over > 0:
        # The frame's position (winfo_x/y), not the inside's: geometry
        # places the frame, title bar included.
        y = max(0, top.winfo_y() - over)
        top.geometry(f"+{top.winfo_x()}+{y}")


#: The tags of the lines of a diff, by their first character.
DIFF_TAGS = {"-": ("removed",), "+": ("added",)}


def _file_lines(diff):
    """The lines of a diff as the save dialog shows them: the file named
    once, without the two header lines."""
    if len(diff) < 2 or not diff[1].startswith("+++ "):
        return list(diff)
    name = diff[1][4:]
    home = os.path.expanduser("~")
    if name.startswith(home + "/"):
        name = "~" + name[len(home) :]
    if diff[0] == "--- (no file)":
        name += " (new file)"
    out = [f"File: {name}"]
    for line in diff[2:]:
        hunk = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
        out.append(f"Near line {hunk.group(1)}:" if hunk else line)
    return out


def message(parent, text):
    """Show a text that wraps to the width it is given."""
    label = ttk.Label(parent, text=text, wraplength=520, justify="left")
    label.pack(anchor="nw", fill="x", padx=12, pady=12)

    def wrap(event):
        width = max(200, event.width - 4)
        if int(label.cget("wraplength")) != width:
            label.configure(wraplength=width)

    label.bind("<Configure>", wrap)
    return label


def no_wheel(widget):
    """The mouse wheel must not change a choice (the Permission, say)
    when it passes over it."""
    for name in WHEEL:
        widget.bind(name, lambda event: "break")


def _scroll(frame, widget):
    """Pack a widget in a frame, with a vertical scroll bar."""
    bar = ttk.Scrollbar(frame, orient="vertical", command=widget.yview)
    widget.configure(yscrollcommand=bar.set)
    bar.pack(side="right", fill="y")
    widget.pack(side="left", fill="both", expand=True)


def idle_message(model):
    """What the Requesters page says when nothing is selected."""
    if model.error:
        return (
            "The configuration has a problem, so nothing can be changed "
            "until it is fixed (then press Reload):\n\n"
            + display_lines(model.error)
        )
    select = "Select a request to define a requester from it."
    if model.seen_error:
        problem = "\n\n" + display_lines(model.seen_error)
        if not model.seen:
            return (
                "The recorded requests cannot be read; fix the problem "
                "below, then press Reload:" + problem
            )
        return (
            "The recorded requests cannot be read again, so the list may "
            "be out of date; fix the problem below, then press Reload:"
            + problem + "\n\n" + select
        )  # fmt: skip
    if not model.seen:
        return no_requests(model.cfg)
    return select


def display_lines(text, limit=600):
    """Sanitise text of several lines, each cut."""
    return "\n".join(display(line, limit) for line in text.split("\n"))


def middle(text, limit=600):
    """Sanitise a line, cutting from its middle if longer than ``limit``,
    so that both its start and its end (often the reason) are seen. The
    result, mark included, is at most ``limit`` characters long unless
    ``limit`` leaves no room for the mark and two characters."""
    text = display(text, 1 << 30)
    widest = len(f" … {len(text)} characters … ")
    if len(text) <= max(limit, widest + 2):
        return text
    half = max((limit - widest) // 2, 1)
    gone = len(text) - 2 * half
    return f"{text[:half]} … {gone} characters … {text[len(text) - half:]}"


def _why(e, limit=600, lines=40):
    """Why something was refused, for display: each line cut in its
    middle at ``limit`` characters, and the lines cut in their middle
    if more than ``lines`` (at least 3), the line that says so
    included."""
    parts = str(e).split("\n")
    lines = max(lines, 3)
    if len(parts) > lines:
        half = (lines - 1) // 2
        gone = len(parts) - 2 * half
        parts = parts[:half] + [f"… {gone} lines …"] + parts[-half:]
    text = "\n".join(middle(line, limit) for line in parts)
    if isinstance(e, Changed):
        text += ". Press Reload to read it again"
    return text


def run(config=None, name=None):
    """Show the editor until it is closed. Without a display, tkinter's
    ``TclError`` is raised.

    Args:
        config: Configuration file, as for :func:`sesscred.config.load`.
        name: The cache shown on the Cached page (``-n``), or None for
            the configured one.
    """
    root = Root(className="sesscred")
    Window(root, Model(config), name)
    root.mainloop()
