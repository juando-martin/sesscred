# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The Credentials page of the editor's window (DESIGN §8.10).

It decides nothing: :mod:`sesscred.editor.credentials` does. Text from the
file is shown through :func:`~sesscred.values.display`.
"""

import tkinter as tk
from tkinter import messagebox, ttk

from ..config import POLICY
from ..define import Refused
from ..values import display
from . import credentials as C
from . import help as H
from .labels import POLICY as POLICY_LABELS
from .mainfile import MainFile
from .view import (
    OrderedChoices,
    UserChoice,
    _choice_width,
    _scroll,
    _why,
    display_lines,
    message,
    no_wheel,
)

#: Milliseconds after the last change before the right side is updated.
DELAY = 250
#: The choices of settings with a few values; "" is not set.
CHOICES = {k: ("", *v) for k, v in C.CHOICES.items()}
CHOICES["cache"] = ("", "true", "false", "1h", "8h", "1d")
#: Said with what a change loosens.
SAMPLED = H.SAMPLED


class BlocksPage:
    """The ``[[credential]]`` blocks: list, form and what a change means."""

    def __init__(self, parent, window):
        """Args:
        parent: The frame of the page.
        window: The :class:`~sesscred.editor.view.Window`.
        """
        self.window, self.root = window, window.root
        self.draft, self.pending, self.loading = None, None, False
        self.original = None
        panes = ttk.PanedWindow(parent, orient="horizontal")
        panes.pack(fill="both", expand=True, padx=8, pady=8)
        left, self.right = ttk.Frame(panes), ttk.Frame(panes)
        panes.add(left, weight=1)
        panes.add(self.right, weight=4)
        self._list(left)

    @property
    def model(self):
        return self.window.model

    # The list ---------------------------------------------------------

    def _list(self, parent):
        ttk.Label(parent, text="Credential blocks (the first that matches "
                  "is used)").pack(anchor="w")  # fmt: skip
        # The rows below go first, so that they stay when space is short.
        tail = ttk.Frame(parent)
        tail.pack(side="bottom", fill="x")
        row = ttk.Frame(tail)
        row.pack(fill="x", pady=(6, 0))
        self.buttons = {}
        for name, text, command in (
            ("add", "Add", self._add), ("remove", "Remove...", self._remove),
            ("up", "Up", lambda: self._move(-1)),
            ("down", "Down", lambda: self._move(1)),
            ("reload", "Reload", self._discard),
        ):  # fmt: skip
            b = ttk.Button(row, text=text, command=command)
            b.pack(side="left", padx=(0, 4))
            self.buttons[name] = b
            self._help(b, name)
        label = ttk.Label(tail, text="Try a domain")
        label.pack(anchor="w", pady=(10, 0))
        self._help(label, "try_domain")
        row = ttk.Frame(tail)
        row.pack(fill="x")
        self.try_domain, self.try_user = tk.StringVar(), tk.StringVar()
        entry = ttk.Entry(row, textvariable=self.try_domain, width=18)
        entry.pack(side="left", fill="x", expand=True)
        self._help(entry, "try_domain")
        ttk.Label(row, text="user").pack(side="left", padx=4)
        entry = ttk.Entry(row, textvariable=self.try_user, width=10)
        entry.pack(side="left")
        self._help(entry, "try_user")
        show = ttk.Button(row, text="Show", command=self._try)
        show.pack(side="left", padx=4)
        self._help(show, "show")
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(
            frame, columns=("what",), show="tree headings", height=14,
            selectmode="browse",
        )  # fmt: skip
        self.tree.heading("#0", text="#")
        self.tree.column("#0", width=50, minwidth=40, stretch=False)
        self.tree.heading("what", text="Domains (user)")
        self.tree.column("what", width=260, minwidth=100)
        self.tree.tag_configure("hidden", foreground="#888")
        _scroll(frame, self.tree)
        self._help(self.tree, "tree")
        self.tree.bind("<<TreeviewSelect>>", self._selected)

    def refresh(self):
        """Show the blocks, and no draft."""
        self.draft = None
        self.tree.delete(*self.tree.get_children())
        cfg = self.model.cfg
        for b in C.blocks(cfg) if cfg is not None else ():
            title = b.title + ("  (never used)" if b.hidden else "")
            self.tree.insert(
                "", "end", iid=str(b.index), text=str(b.index + 1),
                values=(title,), tags=("hidden",) if b.hidden else (),
            )  # fmt: skip
        self._buttons()
        if self.model.error:
            self._message(
                "The configuration has a problem, so nothing can be changed "
                "until it is fixed (then press Reload):\n\n"
                + display_lines(self.model.error)
            )
        else:
            self._message(
                "Select a block to change it, or press Add.\n\nA request "
                "takes its settings from the first block that matches its "
                "domain (and user), else from [defaults]. Blocks shown "
                "grey can never be used: an earlier one takes all they "
                "could have."
            )

    def _buttons(self):
        chosen = self._chosen()
        count = len(self.tree.get_children())
        ok = self.model.cfg is not None
        for name, on in (
            ("add", ok),
            ("remove", ok and chosen is not None),
            ("up", ok and chosen is not None and chosen > 0),
            ("down", ok and chosen is not None and chosen < count - 1),
            ("reload", True),
        ):
            self.buttons[name].state(["!disabled" if on else "disabled"])

    def _chosen(self):
        chosen = self.tree.selection()
        return int(chosen[0]) if chosen else None

    def _selected(self, event=None):
        index = self._chosen()
        self._buttons()
        if index is None or (
            self.draft is not None and self.draft.index == index
        ):
            return
        if not self.may_discard():
            self._select(self.draft.index if self.draft else None)
            return
        self._show(C.BlockDraft.of(self.model, index))

    def _select(self, index):
        self.loading = True
        try:
            if index is None:
                self.tree.selection_set(())
            else:
                self.tree.selection_set(str(index))
        finally:
            self.loading = False

    def _add(self):
        if not self.may_discard():
            return
        self._select(None)
        self._show(C.BlockDraft.of(self.model))

    def _try(self):
        if self.model.cfg is None or not self.may_discard():
            return
        self._select(None)
        self.draft = None  # the form is gone
        try:
            lines = C.explained(
                self.model.cfg,
                self.try_domain.get(),
                C.try_user(self.try_user.get()),
            )
        except Refused as e:
            lines = [str(e)]
        self._message("\n".join(display(line, 300) for line in lines))

    def _remove(self):
        index = self._chosen()
        if index is None or not self.may_discard():
            return
        if not self._allowed([index], f"Remove block #{index + 1}"):
            return
        self._write(
            lambda: C.removal(self.model, index), f"Remove block #{index + 1}"
        )

    def _move(self, step):
        index = self._chosen()
        if index is None or not self.may_discard():
            return
        if not self._allowed(
            [index, index + step], f"Move block #{index + 1}"
        ):
            return
        self._write(
            lambda: C.move(self.model, index, index + step),
            f"Move block #{index + 1}",
        )

    def _allowed(self, indexes, title):
        """True if blocks may be removed or moved: none sets a dangerous
        setting, or that is allowed. Else it says why."""
        blocks = MainFile(self.model.text).data.get(C.BLOCKS, [])
        names = []
        for i in indexes:
            if 0 <= i < len(blocks):
                names += [f"#{i + 1} {k}" for k in C.dangerous_keys(blocks[i])]
        try:
            self.window.check_dangerous(names)
        except Refused as e:
            messagebox.showerror(title, _why(e), parent=self.root)
            return False
        return True

    def _write(self, make, title):
        """Show a change, with what it loosens, and write it if confirmed."""
        try:
            change = make()
            change.config()
            loose = change.loosened()
            if not self.window._confirm(
                change.summary(), _notes(loose), change.diff()
            ):
                return
            change.save()
        except Refused as e:
            messagebox.showerror(title, _why(e), parent=self.root)
            return
        self.window._reload()

    # The form ---------------------------------------------------------

    def _message(self, text):
        self._clear()
        message(self.right, text)

    def _clear(self):
        self._cancel()
        for child in self.right.winfo_children():
            child.destroy()

    def _show(self, draft):
        self.draft, self.loading = draft, True
        self._clear()
        form = ttk.Frame(self.right)
        form.pack(fill="x", padx=(12, 0))
        form.columnconfigure(1, weight=1)
        self.vars = {}
        title = (
            "New block (added last)" if draft.index is None
            else f"Block #{draft.index + 1}"
        )  # fmt: skip
        ttk.Label(form, text=title, font=self.window.bold).grid(
            row=0, column=0, columnspan=3, sticky="w", pady=(0, 6)
        )
        row = 1
        row = self._field(
            form, row, "domain", "Domains", draft.domain,
            "comma-separated; * is any text",
        )  # fmt: skip
        row = self._field(form, row, "user", "User", draft.user, "")
        advanced = ("blocked", "input", "allow_session")
        for key in POLICY:
            if key in advanced:
                continue
            row = self._field(
                form, row, key, POLICY_LABELS[key], draft.policy[key],
                "Default: " + draft.default(key), CHOICES.get(key),
            )  # fmt: skip
        self.advanced_open = any(draft.policy[key] for key in advanced)
        self.advanced_button = ttk.Button(
            form, text="", command=self._toggle_advanced
        )
        self.advanced_button.grid(
            row=row, column=0, columnspan=3, sticky="w", pady=(8, 2)
        )
        self.advanced_frame = ttk.Frame(form)
        self.advanced_frame.columnconfigure(1, weight=1)
        self.advanced_frame.grid(
            row=row + 1, column=0, columnspan=3, sticky="ew"
        )
        advanced_row = 0
        for key in advanced:
            advanced_row = self._field(
                self.advanced_frame,
                advanced_row,
                key,
                POLICY_LABELS[key],
                draft.policy[key],
                "Default: " + draft.default(key),
                CHOICES.get(key),
            )
        self._advanced()
        row += 2
        stores = draft.stores()
        if stores:
            ttk.Label(form, text="Where to look it up", font=self.window.bold
                      ).grid(row=row, column=0, columnspan=3, sticky="w",
                             pady=(8, 2))  # fmt: skip
            row += 1
        for name in stores:
            keys = draft.lookup_keys(name)
            if keys:
                row = self._lookup(form, row, name, keys)
            else:
                row = self._field(
                    form, row, ("lookup", name), name, draft.lookups[name],
                    'text, or { key = "value" }',
                )  # fmt: skip
        buttons = ttk.Frame(self.right)
        buttons.pack(side="bottom", fill="x", padx=(12, 0))
        frame = ttk.Frame(self.right)
        frame.pack(fill="both", expand=True, padx=(12, 0), pady=8)
        self.info = tk.Text(frame, height=4, wrap="word", width=70,
                            state="disabled", relief="flat", padx=8, pady=6,
                            font="TkDefaultFont")  # fmt: skip
        _scroll(frame, self.info)
        self._help(self.info, "info")
        self.info.tag_configure("problem", foreground="#b00020")
        self.info.tag_configure("head", font=self.window.bold, spacing1=6)
        self.info.tag_configure("code", font="TkFixedFont")
        self.save = ttk.Button(buttons, text="Save...", command=self._save)
        self._help(self.save, "save")
        self.save.pack(side="right")
        discard = ttk.Button(buttons, text="Discard", command=self._discard)
        self._help(discard, "discard")
        discard.pack(side="right", padx=6)
        self.loading = False
        self.original = self._values()
        self.update()

    def _field(self, form, row, key, label, value, hint, choices=None):
        var = tk.StringVar(value=value)
        var.trace_add("write", self._changed)
        self.vars[key] = var
        label = ttk.Label(form, text=label)
        label.grid(row=row, column=0, sticky="w", pady=1)
        if key == "user":
            widget = UserChoice(form, var)
        elif key in C.LISTS:
            widget = OrderedChoices(
                form, var, self._list_options(key), ordered=key == "stores"
            )
        elif choices is not None:
            width = _choice_width(choices, 8)
            widget = ttk.Combobox(
                form, textvariable=var, values=choices, width=width
            )
            if key != "cache":
                widget.state(["readonly"])
            no_wheel(widget)
        else:
            widget = ttk.Entry(form, textvariable=var, width=32)
        sticky = "ew" if type(widget) is ttk.Entry else "w"
        widget.grid(row=row, column=1, sticky=sticky, padx=6)
        hint = ttk.Label(form, text=display(hint, 80), foreground="#666")
        hint.grid(row=row, column=2, sticky="w")
        if isinstance(key, tuple):
            text = H.lookup(display(key[1], 60))
        elif key in POLICY:
            text = H.policy(key)
        else:
            text = H.BLOCKS[key]
        for w in (label, widget, hint):
            self.window.tips.add(w, text)
        if key in POLICY and POLICY[key].dangerous:
            label["text"] += f" {H.MARK}"
            label["foreground"] = H.RED
            self.window.guard(widget)
        return row + 1

    def _advanced(self):
        self.advanced_button["text"] = (
            "[-] Advanced" if self.advanced_open else "[+] Advanced"
        )
        if self.advanced_open:
            self.advanced_frame.grid()
        else:
            self.advanced_frame.grid_remove()

    def _toggle_advanced(self):
        self.advanced_open = not self.advanced_open
        self._advanced()

    def _list_options(self, key):
        if key in ("stores", "save"):
            options = [name for name, _, _ in self.model.cfg.store_instances()]
            if key == "save":
                options.append("*")
            return options
        return [definition.name for definition in self.model.cfg.definitions]

    def _lookup(self, form, row, name, keys):
        ttk.Label(form, text=name, font=self.window.bold).grid(
            row=row, column=0, sticky="w", pady=(4, 1)
        )
        old = self.draft.base.get(name)
        values = (
            old
            if isinstance(old, dict)
            else {keys[0]: old} if isinstance(old, str) else {}
        )
        self.lookup_original = getattr(self, "lookup_original", {})
        self.lookup_original[name] = dict(values)
        row += 1
        for key in keys:
            var = tk.StringVar(value=values.get(key, ""))
            var.trace_add("write", self._changed)
            self.vars["lookup", name, key] = var
            label = ttk.Label(form, text=key.title())
            label.grid(row=row, column=0, sticky="w", padx=(12, 0), pady=1)
            entry = ttk.Entry(form, textvariable=var, width=32)
            entry.grid(row=row, column=1, sticky="ew", padx=6)
            hint = ttk.Label(form, foreground="#666", text="optional")
            hint.grid(row=row, column=2, sticky="w")
            text = H.lookup(display(name, 60))
            for widget in (label, entry, hint):
                self.window.tips.add(widget, f"{key.title()}: {text}")
            row += 1
        return row

    def _help(self, widget, key):
        """Give a widget the help of a key of
        :data:`sesscred.editor.help.BLOCKS`."""
        self.window.tips.add(widget, H.BLOCKS[key])

    def _values(self):
        return {k: v.get() for k, v in self.vars.items()}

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
        d = self.draft
        d.domain = self.vars["domain"].get()
        d.user = self.vars["user"].get()
        for key in POLICY:
            d.policy[key] = self.vars[key].get()
        for name in d.lookups:
            raw = self.vars.get(("lookup", name))
            if raw is not None:
                d.lookups[name] = raw.get()
                continue
            values = {
                key: self.vars["lookup", name, key].get()
                for key in d.lookup_keys(name)
            }
            values = {key: value for key, value in values.items() if value}
            if values == self.lookup_original.get(name):
                d.lookups[name] = C.value_text(self.draft.base.get(name, ""))
            elif values:
                d.lookups[name] = C.toml_value(values)
            else:
                d.lookups[name] = ""

    def update(self):
        """Show what the form means."""
        self._cancel()  # an update still to come would be stale
        if self.draft is None:
            return
        self._store()
        out, problem = [], ""
        for key, var in self.vars.items():
            text = var.get()
            if display(text, 1 << 30) != text:
                name = key[1] if isinstance(key, tuple) else key
                shown = display(text, 300)
                out.append(("problem", f"{name} has characters that cannot "
                            f"be seen, here ?: {shown}"))  # fmt: skip
        try:
            change = self.draft.change()
            change.config()
            self.window.check_dangerous(self.draft.dangerous_changes())
            loose = change.loosened()
            if loose:
                out.append(("head", "It gives more than now"))
                out += [("problem", line) for line in loose]
                out.append(("", SAMPLED))
            changed = [
                (s, before, after)
                for s, before, after, _ in change.rulings()
                if before.decision is not after.decision
            ]
            if changed:
                out.append(("head", "Recorded requests whose permission "
                            "changes"))  # fmt: skip
                for s, before, after in changed:
                    out.append(("", C.permission_change(s, before, after)))
            summary = change.summary()
            if summary:
                out.append(("head", "What changes"))
                out += [("", line) for line in summary]
        except Refused as e:
            problem = _why(e, 4000)
            out.append(("problem", "Cannot be saved: " + problem))
        self.info["state"] = "normal"
        self.info.delete("1.0", "end")
        for tag, line in out:
            self.info.insert("end", display(line, 1 << 30) + "\n", tag)
        self.info["state"] = "disabled"
        # Unchanged, there is nothing to write.
        off = problem or self.draft.unchanged()
        self.save.state(["disabled" if off else "!disabled"])

    def dirty(self):
        """True if the form was changed."""
        return self.draft is not None and self._values() != self.original

    def may_discard(self):
        """True if there is nothing to lose, or the user says so."""
        if not self.dirty():
            return True
        return messagebox.askyesno(
            "Discard", "Discard the changes to the block?", default="no",
            parent=self.root,
        )  # fmt: skip

    def _discard(self):
        if self.may_discard():
            self.window._reload()

    def _save(self):
        self._cancel()
        self.update()
        if "disabled" in self.save.state():
            return  # it says why
        self._write(self.draft.change, "Save")
        if self.draft is None:  # written: reloaded
            self._message("Written.")


def _notes(lines):
    """What a change loosens, for the confirmation."""
    if not lines:
        return ()
    return ("It gives more than now:", *lines, SAMPLED)
