# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Help for the editor's window: what each field and button is for.

Each text is shown in a tooltip when the pointer rests on its widget,
and in the help line at the bottom of the window while the pointer is
on it or it has the keyboard focus. The texts of the settings come from
the configuration's own descriptions (:data:`sesscred.config.POLICY`,
:data:`sesscred.config.REQUESTER`), so they say what ``sesscred config
example`` says.
"""

import tkinter as tk

from ..config import POLICY, REQUESTER

#: Milliseconds the pointer must rest before a tooltip shows.
DELAY = 600
#: Width of a tooltip's text, in pixels.
WRAP = 420
#: The help line when nothing is pointed at.
IDLE = "Rest the pointer on a field or button, or move to it with Tab, "
IDLE += "to see what it is for."

_EMPTY = (
    " Empty: not set here; what applies then is shown on the right, "
    "from [defaults] or built in."
)
_NAMES = " Names separated by commas."

#: Extra words for policy settings, after their description.
_POLICY_MORE = {
    "stores": " Store names separated by commas, such as keepassxc, "
    "secretservice.",
    "cache": ' Durations: seconds, or "90s", "30m", "8h", "2d".',
    "otherwise": " Requesters' own permissions, trusted and blocked are "
    "looked at first.",
    "trusted": _NAMES + " A trusted requester gets the credential even "
    "when otherwise is ask.",
    "blocked": _NAMES + " Comes before everything else, trusted " "included.",
    "input": " false: only stores and the cache can give it.",
    "allow_session": "",
    "save": " Store names separated by commas.",
}


def policy(key):
    """The help of a policy setting of a credential block."""
    text = (
        POLICY[key].help
        + _POLICY_MORE.get(key, "")
        + _EMPTY
        + f" File key: {key}."
    )
    return text + (DANGEROUS if POLICY[key].dangerous else "")


def lookup(store):
    """The help of a store's lookup field."""
    return (
        f"Where the store {store} finds this credential, for this block "
        "only. A text (for keepassxc, the URL of the entry; for a "
        "command store, what {lookup} becomes), or a table such as "
        '{ url = "https://nas.example", title = "NAS" }. Empty: the store '
        "searches by the domain in its usual way (see the manual)."
    )


#: Said with what a change loosens.
SAMPLED = (
    "Looked for in the domains of the blocks and of the recorded requests "
    "only: read What changes before writing it."
)
#: How a dangerous setting's label is marked.
MARK = "(!)"
#: Its colour.
RED = "#a00000"
#: Added to the help of a setting marked dangerous.
DANGEROUS = (
    " (!) Dangerous: it can release credentials without asking, or run "
    'programs. Tick "Allow dangerous changes" at the bottom to change it.'
)

_HOW = {
    "bool": " Choose true or false.",
    "int": " A whole number.",
    "list": " Several separated by commas, or as TOML: "
    '["a", "b"]; [] for none.',
    "cache": " true (until logout), false (never), or a duration: "
    'seconds, "90s", "30m", "8h", "2d".',
    "toml": ' Typed as TOML: "text" in quotes, numbers, true or false, '
    "[lists] or { tables }; plain text is taken as text.",
}


def setting(s):
    """The help of a setting of the General page."""
    from .general import kind

    text = s.help + _HOW.get(kind(s), "")
    text += " Empty: not set; what applies then is on the right."
    if s.dangerous:
        text += DANGEROUS
    return text


#: Help of the General page, by key.
GENERAL = {
    "info": "What the change means: why it cannot be saved, what it would "
    "give that is not given now (red), how the permissions of recorded "
    "requests would change, and what changes, setting by setting.",
    "save": "Write the changes to the file, after showing what they change "
    "and asking; the exact change to the file is one click away. The "
    "file's comments are kept.",
    "discard": "Forget the changes on this page and read the "
    "configuration again.",
    "new_name": "The name of a new store: what stores, save and lookups "
    "will call it. Letters, digits, ., _ and -.",
    "new_type": "Its type. command runs a password manager's command "
    "(as pass or op); a second keepassxc can use another socket.",
    "add_store": "Add a [store.NAME] table of that type to the form, to "
    "fill in. Nothing is written until Save.",
    "remove_store": "Remove this [store.NAME] table when saving. Refused if "
    "stores, save or a lookup still use it.",
    "keep_store": "Do not remove this store after all.",
    "reset_store": "Remove this [store.NAME] table when saving: the store "
    "stays, with its default settings.",
    "dangerous": "Let the settings marked (!) be changed: they can release "
    "credentials without asking (otherwise, trusted, blocked), change who "
    "a request is taken to be from (wrappers, scope_limits, "
    "requester_dir), run programs (command stores) or decide who gets "
    "or keeps secrets (a KeePassXC socket, the cache backend). Off each "
    "time the window opens. Without it, a change of those cannot be "
    "saved, nor a block or store holding one removed or moved. What a "
    "block covers (its domains, user, lookups) is not guarded, so read "
    "every change, which is always shown before it is written.",
}

#: Help of the Cached page, by key.
CACHED = {
    "tree": "The credentials in the session cache, by domain and user. "
    "Only their names are read here, never a password. Select one or "
    "more (Ctrl and Shift) to forget them.",
    "forget": "Forget the selected credentials: the next request asks a "
    "store or you again.",
    "forget_all": "Forget every credential of this cache (as sesscred "
    "forget --all).",
    "reload": "Read the cache's entries again.",
}

#: Help of the Credentials page, by key.
BLOCKS = {
    "tree": "The [[credential]] blocks, in the order they are tried. A "
    "request takes its settings from the first block whose domain, and "
    "user if it has one, match; else from [defaults]. Grey: an earlier "
    "block takes every request this one could have, so it is never "
    "used. Select one to change it.",
    "add": "Write a new block. It is added last, so earlier blocks that "
    "match the same domains still come first: move it up if needed.",
    "remove": "Remove the selected block, after showing what changes.",
    "up": "Move the selected block before the one above it: it is then "
    "tried earlier.",
    "down": "Move the selected block after the one below it: it is then "
    "tried later.",
    "reload": "Read the configuration again, as after editing it outside "
    "this window. Unsaved changes are lost (it asks first).",
    "try_domain": "A domain, as a program would ask for it, such as nas or "
    "myhost[sudo]. Show then says which block and settings it gets.",
    "try_user": 'The user name asked for. Empty: none named. "" (two '
    "quotes): an empty one.",
    "show": "Show which block a request for this domain and user would "
    "use, and every setting it would get, with where each comes from "
    "(as sesscred config explain).",
    "domain": "Which requests this block is for: the domain a program "
    "asks a credential for, such as nas, *.example.com or myhost[sudo]. "
    "Several separated by commas. * matches any text; everything else is "
    "literal.",
    "user": "Only requests for this user name. Empty: any user (one the "
    'block names is used when the request names none). "" (two quotes): '
    "only requests naming no user, as for a password alone.",
    "info": "What the change means: why it cannot be saved, what it would "
    "give that is not given now (red), how the permissions of recorded "
    "requests would change, and what changes, setting by setting.",
    "save": "Write the change to the file, after showing what it changes "
    "and asking; the exact change to the file is one click away. The "
    "file's comments are kept.",
    "discard": "Forget the changes in this form and read the "
    "configuration again.",
}

#: Help of the Requesters page, by key.
REQUESTERS = {
    "requests": "Requests sesscred recorded: those saved from a dialog "
    "(More… > Save request) or with sesscred requester mark, and with "
    'remember_requests = "all" the last ones that showed a dialog. '
    "Select one to define a requester from it. Matching requesters are "
    "marked in the Relation column; the one that decides is stronger.",
    "items": "The requester definitions: which programs they match, by "
    "priority. Select one to change it. Those in requester files with "
    "comments, or with several requesters, can only be read here. "
    "Matching recorded requests are marked in the Relation column.",
    "delete": "Erase the selected recorded request.",
    "delete_all": "Erase every recorded request.",
    "remove": "Remove the selected requester, after showing how the "
    "permissions of recorded requests change. It is refused if the "
    "configuration names it (trusted, blocked).",
    "reload": "Read the configuration and the recorded requests again. "
    "Unsaved changes are lost (it asks first).",
    "name": "The requester's name: [requester.NAME] in the file, and "
    "what trusted and blocked refer to. Letters, digits, ., _ and -.",
    "label": REQUESTER["label"].help + " Empty: its name.",
    "priority": REQUESTER["priority"].help + " Usually 50.",
    "show": REQUESTER["show"].help,
    "text": REQUESTER["text"].help,
    "processes": "The programs that ran the request, outermost first; "
    "the last one asked sesscred. Ticked ones must be there for the "
    'requester to match; unticked ones become "...": any programs, or '
    "none.",
    "args": "How the arguments of the program must be: exact (the same "
    "as recorded), any, or a pattern you type (* is any text; matched "
    "against the arguments joined by spaces).",
    "pattern": "The arguments, as a pattern: * matches any text, such as "
    "--mount *.",
    "agent": "This request was marked from a script (sesscred requester "
    "mark), so the program that asks for the password is not in it. "
    "Choose it (sudo, ssh...) to add it at the end. Empty: none.",
    "permission": "What this requester gets for the request's domain: "
    "Allow (given without asking), Ask (a dialog asks you), Deny "
    "(refused). none: it decides nothing there, and others, or "
    "otherwise, decide. None is the default: a record proves nothing, "
    "since any program of yours can write one.",
    "this_user": "Only for this user name of the domain; unticked: for "
    "any user.",
    "final": REQUESTER["final"].help + " Use it for a deny that must "
    "always hold.",
    "info": "What the requester means: which recorded requests and "
    "running programs it matches, how their permissions would change, "
    "the dialog as it would be, and the file.",
    "save": "Write the requester, after showing the change and asking.",
    "discard": "Forget the changes in this form and read everything " "again.",
}


class Tips:
    """Tooltips, and a help line that says the same."""

    def __init__(self, root, line):
        """Args:
        root: The window.
        line: A ``tk.StringVar`` shown at the bottom of the window.
        """
        self.root, self.line = root, line
        self.texts = {}
        self.tip = None
        self.pending = None
        line.set(IDLE)

    def add(self, widget, text):
        """Give a widget its help."""
        self.texts[str(widget)] = text
        widget.bind("<Enter>", lambda event: self._enter(widget), add="+")
        widget.bind("<Leave>", lambda event: self._leave(), add="+")
        widget.bind("<ButtonPress>", lambda event: self._hide(), add="+")
        widget.bind("<KeyPress>", lambda event: self._hide(), add="+")
        widget.bind("<FocusIn>", lambda event: self.line.set(text), add="+")
        widget.bind("<Destroy>", lambda event: self._gone(widget), add="+")

    def _enter(self, widget):
        self.line.set(self.texts.get(str(widget), IDLE))
        self._hide()
        self.pending = self.root.after(DELAY, lambda: self._show(widget))

    def _leave(self):
        self._hide()
        try:
            focus = self.root.focus_get()
        except KeyError:  # in a combobox's list, which tkinter cannot name
            focus = None
        self.line.set(self.texts.get(str(focus), IDLE) if focus else IDLE)

    def _gone(self, widget):
        self.texts.pop(str(widget), None)
        self._hide()

    def _show(self, widget):
        self.pending = None
        text = self.texts.get(str(widget))
        if text is None or not widget.winfo_exists():
            return
        tip = tk.Toplevel(self.root)
        tip.wm_overrideredirect(True)
        tk.Label(
            tip, text=text, justify="left", wraplength=WRAP,
            background="#ffffe0", foreground="#000", relief="solid",
            borderwidth=1, padx=6, pady=4,
        ).pack()  # fmt: skip
        tip.update_idletasks()
        x = widget.winfo_pointerx() + 14
        y = widget.winfo_pointery() + 18
        width, height = tip.winfo_reqwidth(), tip.winfo_reqheight()
        x = max(0, min(x, widget.winfo_screenwidth() - width - 4))
        if y + height > widget.winfo_screenheight():
            y = widget.winfo_pointery() - height - 8
        tip.wm_geometry(f"+{x}+{max(0, y)}")
        self.tip = tip

    def _hide(self):
        if self.pending is not None:
            self.root.after_cancel(self.pending)
            self.pending = None
        if self.tip is not None:
            self.tip.destroy()
            self.tip = None
