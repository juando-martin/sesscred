# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The window of the editor (tkinter; DESIGN §8.8).

It decides nothing: what can be done, and what it would mean, is asked to
:mod:`sesscred.editor.model`. Text from other programs is shown through
:func:`~sesscred.values.display`; Tk does not interpret any markup.
"""

import time
import tkinter as tk
from tkinter import font, messagebox, ttk

from ..define import ANY_ARGS, EXACT, Changed, Refused, no_requests
from ..requester import argument_text
from ..values import display
from .model import Model, who

#: Milliseconds after the last change before the right side is updated.
DELAY = 250
#: Choices of the arguments of a process.
CHOICES = {EXACT: "exact", ANY_ARGS: "any", "": "pattern"}
#: Characters per line where a change is shown.
WIDTH = 100
#: Most processes shown without scrolling.
ROWS = 5
#: How an unset ``show`` is shown.
NOT_SET = "(not set)"
#: Choices of the permission; none by default.
PERMISSIONS = {"": "none", "deny": "Deny", "ask": "Ask", "allow": "Allow"}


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
        style = ttk.Style(root)
        if "clam" in style.theme_names():
            style.theme_use("clam")  # the default looks its age
        # A field that cannot be changed must look so.
        style.map("TEntry", fieldbackground=[("disabled", "#e4e2de")])
        root.configure(background=style.lookup("TFrame", "background"))
        self.bold = font.nametofont("TkDefaultFont").copy()
        self.bold.configure(weight="bold")
        root.minsize(900, 560)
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
        self.dangerous.trace_add("write", lambda *a: self._guard_all())
        line = tk.Label(
            bar, textvariable=self.help_line, anchor="nw", justify="left",
            height=3, background=root["background"], wraplength=700,
        )  # fmt: skip
        line.pack(side="left", fill="x", expand=True)
        line.bind(
            "<Configure>",
            lambda event: line.configure(wraplength=event.width - 4),
        )
        self.tips = Tips(root, self.help_line)
        from .help import GENERAL

        self.tips.add(toggle, GENERAL["dangerous"])
        self.pages = ttk.Notebook(root)
        self.pages.pack(fill="both", expand=True, padx=4, pady=4)
        page = ttk.Frame(self.pages)
        self.pages.add(page, text="Requesters")
        panes = ttk.PanedWindow(page, orient="horizontal")
        panes.pack(fill="both", expand=True, padx=8, pady=8)
        left, right = ttk.Frame(panes), ttk.Frame(panes)
        panes.add(left, weight=1)
        panes.add(right, weight=3)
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
        self.refresh()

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
            frame, columns=("what", "answer"), show="tree headings", height=8
        )
        for column, text, width in (
            ("#0", "When", 110), ("what", "What", 200),
            ("answer", "Answer", 110),
        ):  # fmt: skip
            self.requests.heading(column, text=text)
            self.requests.column(column, width=width, minwidth=60)
        _scroll(self.requests.master, self.requests)
        self._help(self.requests, "requests")
        row = ttk.Frame(parent)
        row.pack(fill="x", pady=(6, 0))
        self.delete = ttk.Button(row, text="Delete…", command=self._delete)
        self.delete.pack(side="left")
        self.delete_all = ttk.Button(
            row, text="Delete all…", command=lambda: self._delete(True)
        )
        self.delete_all.pack(side="left", padx=6)
        self._help(self.delete, "delete")
        self._help(self.delete_all, "delete_all")
        ttk.Label(parent, text="Requesters").pack(anchor="w", pady=(8, 0))
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)
        self.items = ttk.Treeview(
            frame, columns=("name", "where"), show="tree headings", height=8
        )
        for column, text, width in (
            ("#0", "Priority", 70), ("name", "Name", 180),
            ("where", "File", 170),
        ):  # fmt: skip
            self.items.heading(column, text=text)
            self.items.column(column, width=width, minwidth=60)
        _scroll(self.items.master, self.items)
        self._help(self.items, "items")
        row = ttk.Frame(parent)
        row.pack(fill="x", pady=(6, 0))
        self.remove = ttk.Button(row, text="Remove…", command=self._remove)
        self.remove.pack(side="left")
        self._help(self.remove, "remove")
        reload = ttk.Button(row, text="Reload", command=self._discard)
        reload.pack(side="left", padx=6)
        self._help(reload, "reload")
        self.requests.bind("<<TreeviewSelect>>", self._request_selected)
        self.items.bind("<<TreeviewSelect>>", self._item_selected)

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
                values=(what, display(s.answer, 40)),
            )  # fmt: skip
        for i, item in enumerate(self.model.items()):
            where = display(item.path.name, 60) if item.path else "(main file)"
            name = item.name + ("  final" if item.final else "")
            self.items.insert(
                "", "end", iid=str(i), text=str(item.priority),
                values=(name, where),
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
        if len(chosen) != 1:
            return  # several: to delete them
        if not self._may_discard():
            self._unselect(self.requests)
            return
        self._unselect(self.items)
        self.remove.state(["disabled"])
        self._show(self.model.from_request(self.model.seen[int(chosen[0])]))

    def _item_selected(self, event=None):
        chosen = self.items.selection()
        if not chosen:
            return
        if not self._may_discard():
            self._unselect(self.items)
            return
        self._unselect(self.requests)
        item = self.model.items()[int(chosen[0])]
        if item.read_only:
            self.remove.state(["disabled"])
            self.draft = None
            self._message(
                f"{item.name} can be seen but not changed here: "
                f"{item.read_only}.\n\nEdit the file:\n"
                + display(str(item.path or self.model.path), 300)
            )
            return
        self.remove.state(["!disabled"])
        try:
            self._show(self.model.from_item(item))
        except Refused as e:
            self.draft = None
            self.remove.state(["disabled"])
            self._message(_why(e))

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
        self.refresh()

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
        self._help(
            self._entry(form, 4, 0, "Priority", "priority", draft.priority),
            "priority",
        )
        self.show = self._combo(form, 4, 2, "Show", "show",
                                draft.show or NOT_SET, ())  # fmt: skip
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
        self.save = ttk.Button(buttons, text="Save…", command=self._save)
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

    def _entry(self, form, row, column, label, key, value):
        label = ttk.Label(form, text=label)
        label.grid(row=row, column=column, sticky="w", pady=3)
        entry = ttk.Entry(form, textvariable=self._var(key, value))
        entry.grid(row=row, column=column + 1, sticky="ew", padx=6)
        entry.label = label
        return entry

    def _combo(self, form, row, column, label, key, value, values):
        label = ttk.Label(form, text=label)
        label.grid(row=row, column=column, sticky="w", pady=3)
        box = ttk.Combobox(form, textvariable=self._var(key, value),
                           values=list(values), state="readonly")  # fmt: skip
        box.grid(row=row, column=column + 1, sticky="ew", padx=6)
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
            check = ttk.Checkbutton(
                box, variable=tick,
                text=f"{display(p.path, 70)}  ({mark})",
            )  # fmt: skip
            check.grid(row=2 * n, column=0, columnspan=2, sticky="w")
            self._help(check, "processes")
            args = self._var(("args", i), CHOICES[EXACT])
            combo = ttk.Combobox(
                box, textvariable=args, values=list(CHOICES.values()),
                state="readonly", width=8,
            )  # fmt: skip
            combo.grid(row=2 * n, column=2, padx=4)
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
            if not self._confirm(draft.diff()):
                return
            path = draft.save()
        except Refused as e:
            messagebox.showerror("Save", _why(e), parent=self.root)
            self.update()
            return
        self._reload()
        if not self.model.error:
            self._message(f"Written: {display(str(path), 300)}")

    def _confirm(self, diff, notes=()):
        """Show the change and ask; the default is no.

        Args:
            diff: The lines of the change.
            notes: Lines shown first, in red: what it loosens.
        """
        top = tk.Toplevel(self.root)
        top.title("Write this?")
        top.transient(self.root)
        # Every line must be seen, wrapped ones included: a change could
        # hide below the edge.
        height = sum(1 + len(line) // WIDTH for line in (*notes, *diff))
        frame = ttk.Frame(top)
        frame.pack(fill="both", expand=True, padx=10, pady=10)
        text = tk.Text(frame, width=WIDTH, height=min(30, height), wrap="char",
                       font="TkFixedFont")  # fmt: skip
        _scroll(frame, text)
        text.tag_configure("problem", foreground="#b00020")
        if notes:
            text.insert("end", "\n".join(notes) + "\n\n", "problem")
        text.insert("end", "\n".join(diff))
        text["state"] = "disabled"
        answer = tk.BooleanVar(value=False)

        def done(value):
            answer.set(value)
            top.destroy()

        row = ttk.Frame(top)
        row.pack(fill="x", padx=10, pady=(0, 10))
        ttk.Button(row, text="Write", command=lambda: done(True)).pack(
            side="right"
        )
        no = ttk.Button(row, text="Cancel", command=lambda: done(False))
        no.pack(side="right", padx=6)
        no.bind("<Return>", lambda event: done(False))
        top.bind("<Escape>", lambda event: done(False))
        no.focus_set()
        top.wait_visibility()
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


def message(parent, text):
    """Show a text that wraps to the width it is given."""
    label = ttk.Label(parent, text=text, wraplength=520, justify="left")
    label.pack(anchor="nw", fill="x", padx=12, pady=12)
    label.bind("<Configure>", lambda event: label.configure(
        wraplength=max(200, event.width - 4)))  # fmt: skip
    return label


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
