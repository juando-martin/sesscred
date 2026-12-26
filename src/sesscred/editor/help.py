# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Help for the editor's window: what each field and button is for.

Each text is shown in a tooltip when the pointer rests on its widget.
The texts of the settings come from
the configuration's own descriptions (:data:`sesscred.config.POLICY`),
so they say what ``sesscred config example`` says.
"""

from ..config import POLICY

_EMPTY = (
    " Empty: not set here; what applies then is shown on the right, "
    "from [defaults] or built in."
)

#: Extra words for policy settings, after their description.
_POLICY_MORE = {
    "stores": " Store names separated by commas, such as keepassxc, "
    "secretservice.",
    "cache": ' Durations: seconds, or "90s", "30m", "8h", "2d".',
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
#: The same, for a change of what processes are.
RECOGNIZED = (
    "Found among the recorded requests only: others started the same way "
    "change too. Read What changes before writing it."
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
    """The help of a setting shown from its schema."""
    from .general import kind

    text = s.help + _HOW.get(kind(s), "")
    text += " Empty: not set; what applies then is on the right."
    if s.dangerous:
        text += DANGEROUS
    return text


#: Help of the settings pages (Stores, Dialogs, Cached), by key.
GENERAL = {
    "info": "What the change means: why it cannot be saved, what it would "
    "give that is not given now (red), and what changes, setting by setting.",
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
    "dangerous": "Let the settings marked (!) be changed: they can run "
    "programs (command stores) or decide who gets or keeps secrets (a "
    "KeePassXC socket, the cache backend). Off each "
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

#: Help of the Passwords page, by key.
BLOCKS = {
    "tree": "The [[credential]] blocks, in the order they are tried. A "
    "request takes its settings from the first block whose domain, and "
    "user if it has one, match; else from [defaults]. Grey: an earlier "
    "block takes every request this one could have, so it is never "
    "used. Select one to change it. After them, those of credentials.d "
    "and the [[question]] tables, which are only shown here.",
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
    "give that is not given now (red), and what changes, setting by setting.",
    "save": "Write the change to the file, after showing what it changes "
    "and asking; the exact change to the file is one click away. The "
    "file's comments are kept.",
    "discard": "Forget the changes in this form and read the "
    "configuration again.",
}
