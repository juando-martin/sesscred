# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The General page of the editor's window (DESIGN §8.11).

It decides nothing: :mod:`sesscred.editor.general` does. Text from the
file is shown through :func:`~sesscred.values.display`.
"""

import tkinter as tk
from tkinter import messagebox, ttk

from ..define import Refused
from ..values import display
from . import general as G
from . import help as H
from .labels import GENERAL, SECTIONS, setting as setting_label
from .view import OrderedChoices, _choice_width, _scroll, _why, message

#: Milliseconds after the last change before the meaning is updated.
DELAY = 300
#: The events of a mouse wheel.
WHEEL = ("<Button-4>", "<Button-5>", "<MouseWheel>")
#: Cache durations offered.
CACHE = ("", "true", "false", "1h", "8h", "1d")


class GeneralPage:
    """Every setting that is not a block or a requester."""

    def __init__(self, parent, window):
        """Args:
        parent: The frame of the page.
        window: The :class:`~sesscred.editor.view.Window`.
        """
        self.window, self.root = window, window.root
        self.parent = parent
        self.draft, self.original = None, None
        self.pending, self.loading = None, False
        self.vars = {}
        self.folds = {}

    @property
    def model(self):
        return self.window.model

    def refresh(self):
        """Show the configuration as read; no change."""
        self._cancel()
        for child in self.parent.winfo_children():
            child.destroy()
        self.vars = {}
        self.draft = None
        if self.model.cfg is None:
            message(self.parent, "The configuration has a problem, so "
                    "nothing can be changed until it is fixed (then press "
                    "Reload on another page):\n\n"
                    + display(self.model.error, 2000))  # fmt: skip
            return
        self.draft = G.GeneralDraft.of(self.model)
        self._build()

    def _build(self):
        self.loading = True
        for child in self.parent.winfo_children():
            child.destroy()
        self.vars = {}
        bottom = ttk.Frame(self.parent)
        bottom.pack(side="bottom", fill="x", padx=8, pady=(0, 6))
        self._buttons(bottom)
        frame = ttk.Frame(self.parent)
        frame.pack(side="bottom", fill="x", padx=8)
        self.info = tk.Text(frame, height=6, wrap="word", state="disabled",
                            relief="flat", padx=8, pady=6,
                            font="TkDefaultFont")  # fmt: skip
        _scroll(frame, self.info)
        self.info.tag_configure("problem", foreground="#b00020")
        self.info.tag_configure("head", font=self.window.bold, spacing1=6)
        self.info.tag_configure("code", font="TkFixedFont")
        self.window.tips.add(self.info, H.GENERAL["info"])
        form = self._scrolled(self.parent)
        form.columnconfigure(1, weight=1)
        row = 0
        for section in self.draft.sections():
            row = self._section(form, row, section)
        self.loading = False
        self.original = self._values()
        self.update()

    def _scrolled(self, parent):
        """A frame that scrolls, filling ``parent``."""
        outer = ttk.Frame(parent)
        outer.pack(fill="both", expand=True, padx=8, pady=8)
        canvas = tk.Canvas(outer, highlightthickness=0,
                           background=self.root["background"])  # fmt: skip
        bar = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        inner = ttk.Frame(canvas)
        window = canvas.create_window(0, 0, window=inner, anchor="nw")
        last = {"scroll": None, "width": None}

        def scroll_region(event):
            region = canvas.bbox("all")
            if region is not None and region != last["scroll"]:
                last["scroll"] = region
                canvas.configure(scrollregion=region)

        def fit(event):
            if event.width != last["width"]:
                last["width"] = event.width
                canvas.itemconfigure(window, width=event.width)

        inner.bind("<Configure>", scroll_region)
        canvas.bind("<Configure>", fit)

        inside = str(outer)

        def wheel(event):
            """Scroll the form if the wheel turned over it."""
            where = str(event.widget)
            if where != inside and not where.startswith(inside + "."):
                return
            if ".popdown" in where:
                return  # an open list scrolls itself
            if event.num == 4 or getattr(event, "delta", 0) > 0:
                canvas.yview_scroll(-3, "units")
            else:
                canvas.yview_scroll(3, "units")

        def unbind(event):
            if str(event.widget) == inside:
                for name in WHEEL:
                    canvas.unbind_all(name)

        # Bound for the whole window while the page exists: <Leave> also
        # comes when the pointer enters a child.
        for name in WHEEL:
            canvas.bind_all(name, wheel)
        outer.bind("<Destroy>", unbind)
        self.canvas, self.wheel = canvas, wheel
        return inner

    def _section(self, form, row, section):
        head = ttk.Frame(form)
        head.grid(row=row, column=0, columnspan=3, sticky="ew", pady=(10, 2))
        ttk.Label(head, text=display(section.title, 120),
                  font=self.window.bold).pack(side="left")  # fmt: skip
        if section.store:
            gone = section.store in self.draft.removed
            resets = section.resets
            if self.draft.has_table(section) and not gone:
                b = ttk.Button(
                    head,
                    text=(
                        "Reset to defaults" if resets else "Remove this store"
                    ),
                    command=lambda n=section.store: self._remove(n),
                )
                b.pack(side="left", padx=10)
                key = "reset_store" if resets else "remove_store"
                self.window.tips.add(b, H.GENERAL[key])
            if gone:
                ttk.Label(
                    head,
                    foreground="#b00020",
                    text=(
                        "(reset to defaults when saved)"
                        if resets
                        else "(removed when saved)"
                    ),
                ).pack(side="left", padx=10)
                b = ttk.Button(
                    head,
                    text="Keep it",
                    command=lambda n=section.store: self._keep(n),
                )
                b.pack(side="left")
                self.window.tips.add(b, H.GENERAL["keep_store"])
                return row + 1
        row += 1
        detail = SECTIONS.get(section.where)
        if detail:
            ttk.Label(
                form, text=display(detail[1], 200), foreground="#666",
                wraplength=760, justify="left",
            ).grid(row=row, column=0, columnspan=3, sticky="w",
                   padx=(12, 0), pady=(0, 4))  # fmt: skip
            row += 1
        advanced = {
            "blocked",
            "input",
            "allow_session",
        } & section.schema.keys()
        for key, field_setting in section.schema.items():
            if key not in advanced:
                row = self._field(form, row, section, key, field_setting)
        if advanced:
            button = ttk.Button(
                form,
                text="",
                command=lambda w=section.where: self._toggle_fold(w),
            )
            button.grid(row=row, column=0, columnspan=3, sticky="w",
                        padx=(12, 0), pady=(8, 2))  # fmt: skip
            body = ttk.Frame(form)
            body.columnconfigure(1, weight=1)
            body.grid(row=row + 1, column=0, columnspan=3, sticky="ew")
            open_ = any(
                self.draft.old(section.where, key) is not None
                for key in advanced
            )
            self.folds[section.where] = [open_, button, body]
            advanced_row = 0
            for key in section.schema:
                if key in advanced:
                    advanced_row = self._field(
                        body, advanced_row, section, key, section.schema[key]
                    )
            self._fold(section.where)
            row += 2
        return row

    def _field(self, form, row, section, key, setting):
        where = section.where
        var = tk.StringVar(value=self.draft.fields.get((where, key), ""))
        var.trace_add("write", self._changed)
        self.vars[where, key] = var
        name = setting_label(key, where)
        name += f" {H.MARK}" if setting.dangerous else ""
        label = ttk.Label(form, text=name)
        if setting.dangerous:
            label["foreground"] = H.RED
        label.grid(row=row, column=0, sticky="w", padx=(12, 0), pady=1)
        k = G.kind(setting)
        item = getattr(setting.check, "item", None)
        if where == ("defaults",) and key in (
            "stores",
            "trusted",
            "blocked",
            "save",
        ):
            selected = None if var.get() else setting.default
            widget = OrderedChoices(
                form,
                var,
                self._list_options(key),
                ordered=key == "stores",
                selected=selected,
            )
        elif k == "list" and getattr(item, "kind", "") == "choice":
            selected = None if var.get() else setting.default
            widget = OrderedChoices(form, var, item.options, selected=selected)
        elif k in ("bool", "choice"):
            values = ("", *G.options(setting))
            widget = ttk.Combobox(form, textvariable=var, width=30,
                                  values=values,
                                  state="readonly")  # fmt: skip
        elif k == "cache":
            values = CACHE
            widget = ttk.Combobox(form, textvariable=var, width=30,
                                  values=values)  # fmt: skip
        elif k == "int":
            widget = ttk.Spinbox(
                form,
                textvariable=var,
                from_=getattr(setting.check, "low", 0),
                to=getattr(setting.check, "high", 1000000),
                width=8,
            )
        else:
            widget = ttk.Entry(form, textvariable=var, width=32)
        if isinstance(widget, ttk.Combobox):
            widget.configure(width=_choice_width(values, 8))
        sticky = "ew" if type(widget) is ttk.Entry else "w"
        widget.grid(row=row, column=1, sticky=sticky, padx=6)
        if isinstance(widget, (ttk.Combobox, ttk.Spinbox)):
            # The wheel scrolls the form; it must not change the value.
            for name in WHEEL:
                widget.bind(name, lambda e: (self.wheel(e), "break")[1])
        hint = "Default: " + G.default_words(setting)
        if k == "list" and getattr(item, "kind", "") == "choice":
            hint = "of: " + ", ".join(item.options) + "; " + hint
        hint = ttk.Label(form, text=display(hint, 70), foreground="#666")
        hint.grid(row=row, column=2, sticky="w")
        text = f"{key}: " + H.setting(setting)
        for w in (label, widget, hint):
            self.window.tips.add(w, text)
        if setting.dangerous:
            self.window.guard(widget)
        return row + 1

    def _fold(self, where):
        open_, button, body = self.folds[where]
        button["text"] = "[-] Advanced" if open_ else "[+] Advanced"
        if open_:
            body.grid()
        else:
            body.grid_remove()

    def _toggle_fold(self, where):
        self.folds[where][0] = not self.folds[where][0]
        self._fold(where)

    def _list_options(self, key):
        if key in ("stores", "save"):
            options = [name for name, _, _ in self.model.cfg.store_instances()]
            if key == "save":
                options.append("*")
            return options
        return [definition.name for definition in self.model.cfg.definitions]

    def _buttons(self, bottom):
        ttk.Label(bottom, text="New store").pack(side="left")
        self.new_name = tk.StringVar()
        entry = ttk.Entry(bottom, textvariable=self.new_name, width=14)
        entry.pack(side="left", padx=4)
        self.window.tips.add(entry, H.GENERAL["new_name"])
        self.new_type = tk.StringVar(value="command")
        types = ttk.Combobox(bottom, textvariable=self.new_type, width=12,
                             values=G.store_types(),
                             state="readonly")  # fmt: skip
        types.pack(side="left")
        self.window.tips.add(types, H.GENERAL["new_type"])
        add = ttk.Button(bottom, text="Add", command=self._add_store)
        add.pack(side="left", padx=4)
        self.window.tips.add(add, H.GENERAL["add_store"])
        self.save = ttk.Button(bottom, text="Save...", command=self._save)
        self.save.pack(side="right")
        self.window.tips.add(self.save, H.GENERAL["save"])
        discard = ttk.Button(bottom, text="Discard", command=self._discard)
        discard.pack(side="right", padx=6)
        self.window.tips.add(discard, H.GENERAL["discard"])

    def _values(self):
        out = {k: v.get() for k, v in self.vars.items()}
        if self.draft is not None:
            out["added"] = list(self.draft.added)
            out["removed"] = list(self.draft.removed)
        return out

    def _store(self):
        for key, var in self.vars.items():
            self.draft.fields[key] = var.get()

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

    def update(self):
        """Show what the form means."""
        self._cancel()  # an update still to come would be stale
        if self.draft is None:
            return
        self._store()
        out, problem = [], ""
        try:
            change = self.draft.change()
            change.config()
            self.window.check_dangerous(self.draft.dangerous_changes())
            loose = change.loosened()
            if loose:
                out.append(("head", "It gives more than now"))
                out += [("problem", line) for line in loose]
                out.append(("", H.SAMPLED))
            changed = [
                (s, before, after)
                for s, before, after, _ in change.rulings()
                if before.decision is not after.decision
            ]
            if changed:
                out.append(("head", "Recorded requests whose permission "
                            "changes"))  # fmt: skip
                from .credentials import permission_change

                for s, before, after in changed:
                    out.append(("", permission_change(s, before, after)))
            summary = change.summary()
            if summary:
                out.append(("head", "What changes"))
                out += [("", line) for line in summary]
            else:
                out.append(("", "No change yet."))
        except Refused as e:
            problem = _why(e, 4000)
            out.append(("problem", "Cannot be saved: " + problem))
        self.info["state"] = "normal"
        self.info.delete("1.0", "end")
        for tag, line in out:
            self.info.insert("end", display(line, 1 << 30) + "\n", tag)
        self.info["state"] = "disabled"
        off = problem or self.draft.unchanged()
        self.save.state(["disabled" if off else "!disabled"])

    def _add_store(self):
        self._store()
        try:
            self.draft.add_store(self.new_name.get().strip(),
                                 self.new_type.get())  # fmt: skip
        except Refused as e:
            messagebox.showerror("New store", _why(e), parent=self.root)
            return
        self.new_name.set("")
        self._rebuild()

    def _remove(self, name):
        self._store()
        self.draft.remove_store(name)
        self._rebuild()

    def _keep(self, name):
        self._store()
        self.draft.keep_store(name)
        self._rebuild()

    def _rebuild(self):
        """Show the form again, keeping what was typed and the original
        to compare with."""
        original = self.original
        top = self.canvas.yview()[0]
        self._build()
        self.original = original
        self.canvas.update_idletasks()
        self.canvas.yview_moveto(top)
        self.update()

    def dirty(self):
        """True if the form was changed."""
        return self.draft is not None and self._values() != self.original

    def may_discard(self):
        """True if there is nothing to lose, or the user says so."""
        if not self.dirty():
            return True
        return messagebox.askyesno(
            "Discard", "Discard the changes to the settings?",
            default="no", parent=self.root,
        )  # fmt: skip

    def _discard(self):
        if self.may_discard():
            self.window._reload()

    def _save(self):
        self._cancel()
        self.update()
        if "disabled" in self.save.state():
            return
        try:
            change = self.draft.change()
            change.config()
            self.window.check_dangerous(self.draft.dangerous_changes())
            loose = change.loosened()
            notes = (
                ("It gives more than now:", *loose, H.SAMPLED) if loose else ()
            )
            if not self.window._confirm(
                change.summary(), notes, change.diff()
            ):
                return
            change.save()
        except Refused as e:
            messagebox.showerror("Save", _why(e), parent=self.root)
            return
        self.window._reload()
