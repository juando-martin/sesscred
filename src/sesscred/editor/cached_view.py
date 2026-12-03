# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The Cached page of the editor's window (DESIGN §8.11): the session
cache's entries, by domain and user, to forget them. No password is
read: :mod:`sesscred.editor.cached` lists key names only."""

from tkinter import messagebox, ttk

from ..define import Refused
from ..values import display
from . import help as H
from .cached import Cached
from .view import _scroll, _why


class CachedPage:
    """The cached entries."""

    def __init__(self, parent, window, name=None, opener=None):
        """Args:
        parent: The frame of the page.
        window: The :class:`~sesscred.editor.view.Window`.
        name: The cache name (``-n``), or None for the configured one.
        opener: As for :class:`~sesscred.editor.cached.Cached`.
        """
        self.window, self.root = window, window.root
        self.name, self.opener = name, opener
        self.pairs = []
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True, padx=8, pady=8)
        self.title = ttk.Label(frame, text="")
        self.title.pack(anchor="w")
        row = ttk.Frame(frame)
        row.pack(side="bottom", fill="x", pady=(6, 0))
        self.buttons = {}
        for key, text, command in (
            ("forget", "Forget...", self._forget),
            ("forget_all", "Forget all...", self._forget_all),
            ("reload", "Reload", self.refresh),
        ):
            b = ttk.Button(row, text=text, command=command)
            b.pack(side="left", padx=(0, 6))
            self.window.tips.add(b, H.CACHED[key])
            self.buttons[key] = b
        self.note = ttk.Label(frame, text="", wraplength=700, justify="left")
        self.note.pack(side="bottom", anchor="w", pady=(6, 0))
        box = ttk.Frame(frame)
        box.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(box, columns=("domain", "user"),
                                 show="headings",
                                 selectmode="extended")  # fmt: skip
        self.tree.heading("domain", text="Domain")
        self.tree.heading("user", text="User")
        self.tree.column("domain", width=420)
        self.tree.column("user", width=260)
        _scroll(box, self.tree)
        self.window.tips.add(self.tree, H.CACHED["tree"])
        self.tree.bind("<<TreeviewSelect>>", lambda event: self._states())

    def _cached(self):
        return Cached(self.model.cfg, self.name, self.opener)

    @property
    def model(self):
        return self.window.model

    def refresh(self):
        """Read the cache's entries again."""
        self.tree.delete(*self.tree.get_children())
        self.pairs = []
        if self.model.cfg is None:
            self.title["text"] = "Cached credentials"
            self.note["text"] = (
                "The configuration has a problem: fix it first."
            )
            self._states()
            return
        cached = self._cached()
        self.title["text"] = (
            f"Cached credentials, cache {display(cached.name, 64)}: names "
            "only; no password is read here"
        )
        try:
            self.pairs = cached.keys()
        except Refused as e:
            self.note["text"] = "The cache cannot be read: " + _why(e)
            self._states()
            return
        for i, (domain, user) in enumerate(self.pairs):
            self.tree.insert("", "end", iid=str(i), values=(
                display(domain, 200), display(user, 100) if user else "",
            ))  # fmt: skip
        self.note["text"] = (
            f"{len(self.pairs)} entries." if self.pairs
            else "Nothing is cached."
        )  # fmt: skip
        self._states()

    def _states(self):
        chosen = bool(self.tree.selection())
        self.buttons["forget"].state(["!disabled" if chosen else "disabled"])
        self.buttons["forget_all"].state(
            ["!disabled" if self.pairs else "disabled"]
        )

    def _forget(self):
        chosen = [self.pairs[int(i)] for i in self.tree.selection()]
        if not chosen:
            return
        names = "\n".join(
            display(d, 100) + (f" ({display(u, 60)})" if u else "")
            for d, u in chosen[:10]
        )
        if len(chosen) > 10:
            names += f"\n… and {len(chosen) - 10} more"
        if not messagebox.askyesno(
            "Forget", f"Forget these cached credentials?\n\n{names}",
            default="no", parent=self.root,
        ):  # fmt: skip
            return
        self._done(lambda c: c.forget(chosen))

    def _forget_all(self):
        if not self.pairs or not messagebox.askyesno(
            "Forget all",
            f"Forget all {len(self.pairs)} cached credentials of this cache?",
            default="no", parent=self.root,
        ):  # fmt: skip
            return
        self._done(lambda c: c.forget_all())

    def _done(self, act):
        try:
            count = act(self._cached())
        except Refused as e:
            messagebox.showerror("Forget", _why(e), parent=self.root)
            return
        self.refresh()
        self.note["text"] = f"Forgot {count}. " + self.note["text"]

    def dirty(self):
        """Never: it changes nothing until asked, and then at once."""
        return False

    def may_discard(self):
        return True

    def _cancel(self):
        pass
