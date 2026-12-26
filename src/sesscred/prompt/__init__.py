# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Dialogs: interface, request and selection (DESIGN §12.9).

A *prompter* asks the user something: a credential to type, a yes/no
confirmation, free text for an askpass prompt. Implementations:
:class:`~sesscred.prompt.gtk.GtkPrompter` (sesscred's own),
:class:`~sesscred.prompt.gui.ZenityPrompter`,
:class:`~sesscred.prompt.gui.KdialogPrompter`,
:class:`~sesscred.prompt.gui.YadPrompter` and
:class:`~sesscred.prompt.tty.TtyPrompter`. :func:`select` picks the
first usable one in the configured order.

Every prompter fails closed: an error, a closed window, Ctrl-C or a
timeout means "cancelled" or "no", never "yes".
"""

import abc
import dataclasses
import os
import re
import shutil
import socket
import textwrap
from dataclasses import dataclass, field
from typing import Optional

from ..values import _has_control, display, secret_word

#: Most lines of a message shown (ssh's host-key question has several).
MESSAGE_LINES = 20
#: Characters per line in the dialogs that do not wrap.
WIDTH = 90
#: Most leading spaces kept in their lines.
MAX_INDENT = 8
#: Times a form is shown again when a value is missing or invalid.
FORM_TRIES = 3
#: Longest value accepted in a form field, in characters.
FIELD_MAX = 1000


class CannotShow(Exception):
    """A dialog could not be opened, so nothing was asked: the next way
    in ``prompt.ui`` may be tried. Never raised once it was shown."""


@dataclass(frozen=True)
class Request:
    """What a dialog shows.

    All text may come from untrusted processes; prompters display it
    through :meth:`lines` or :meth:`text`, which sanitise it, and escape
    it for their tool's markup.
    """

    #: Window title.
    title: str
    #: Main line, e.g. ``"Password of alice for myhost[sudo]"``.
    message: str
    #: The domain concerned, if any.
    domain: Optional[str] = None
    #: The fixed user, whose password only is asked; None asks the user too.
    user: Optional[str] = None
    #: Further lines, such as who is asking.
    details: tuple = ()
    #: Seconds before the dialog gives up (counts as cancelled).
    timeout: int = 120
    #: Label of the button that says yes (questions, forms).
    accept: str = "Allow"
    #: Label of the button that says no (the default).
    reject: str = "Deny"
    #: In typing dialogs, let the user choose whether the requester is
    #: allowed once or for this session (:attr:`Answer.session`). A
    #: dialog that cannot means once.
    offer_session: bool = False
    #: The extra button of :meth:`Prompter.choose` grants nothing (a
    #: "Cancel"): a dialog may put it where Escape lands.
    extra_safe: bool = False
    #: Show the details at once, for a prompter with
    #: :attr:`Prompter.has_details_button` (``prompt.details``).
    open_details: bool = False
    #: In typing dialogs, offer "Use a stored entry…"
    #: (:attr:`Answer.stored`), for a prompter with
    #: :attr:`Prompter.has_stored`.
    offer_stored: bool = False
    #: What is typed, ``"password"`` or ``"passphrase"``, when
    #: :attr:`domain` is cut; None decides it from :attr:`domain`.
    word: Optional[str] = None

    @property
    def secret(self):
        """The label of the typed secret's field, ``Password``, or
        ``Passphrase`` for an ssh key."""
        return (self.word or secret_word(self.domain)).capitalize()

    def lines(self):
        """Return the message and details as sanitised display lines.

        The message may have several lines (askpass prompts such as
        ssh's host-key question); each is sanitised and cut on its own,
        and at most :data:`MESSAGE_LINES` are shown.
        """
        message = self.message.replace("\r\n", "\n").split("\n")
        out = [display(line, 600) for line in message[:MESSAGE_LINES]]
        if len(message) > MESSAGE_LINES:
            out.append("…")
        out.extend(display(d, 1600) for d in self.details)
        return out

    def text(self):
        """Return :meth:`lines` joined with newlines, the long ones
        wrapped: zenity's and yad's forms do not wrap, and would hide the
        end of a line outside the screen."""
        out = []
        for line in self.lines():
            body = line.lstrip()
            indent = line[: min(len(line) - len(body), MAX_INDENT)]
            out += textwrap.wrap(
                indent + body, WIDTH, subsequent_indent=indent + "    ",
                drop_whitespace=True, break_on_hyphens=False,
            ) or [""]  # fmt: skip
        return "\n".join(out)


@dataclass(frozen=True)
class Answer:
    """A credential typed by the user. The password is not in repr()."""

    #: The user (the fixed one, or what was typed, stripped).
    user: str
    #: The password, exactly as typed.
    password: str = field(repr=False)
    #: The user chose "this session" (:attr:`Request.offer_session`).
    session: bool = False
    #: The user chose to point to an entry already in a store instead
    #: (:attr:`Request.offer_stored`); then nothing was typed.
    stored: bool = False


#: Answers of :meth:`Prompter.choose`: the accept button, the extra
#: button, no (the default, also for anything unclear), and the second
#: extra button, which grants nothing.
YES, EXTRA, NO, MORE = "yes", "extra", "no", "more"
#: Also an answer of :meth:`Prompter.choose`: none was given (the
#: dialog timed out or failed, or Ctrl-C in a terminal). A no for
#: callers that need not tell it apart.
ABORT = "abort"
#: Also an answer of :meth:`Prompter.choose`: the ``always`` button.
ALWAYS = "always"

#: The kinds of a :class:`Field`, in order: free text; a value picked
#: from ``choices`` (or typed, where the dialog allows); text shown but
#: not editable.
TEXT, CHOICE, INFO = "text", "choice", "info"


@dataclass(frozen=True)
class Field:
    """One field of a form (:meth:`Prompter.ask_form`).

    Labels, defaults and choices are sanitised before they are shown.
    """

    #: Key of the value in the returned ``dict``.
    key: str
    #: What the dialog shows next to the field.
    label: str
    #: The suggested value; an empty answer keeps it.
    default: str = ""
    #: :data:`TEXT`, :data:`CHOICE` or :data:`INFO`.
    kind: str = TEXT
    #: Values offered for a :data:`CHOICE`.
    choices: tuple = ()
    #: The form is shown again while this field is empty.
    required: bool = False
    #: For a :data:`CHOICE`: only one of ``choices`` is accepted (yad
    #: lets the user type anything in a combo box).
    strict: bool = False


def finish_form(fields, raw):
    """Check the raw answers of a form.

    Surrounding whitespace is removed; an empty answer takes the field's
    default.

    Args:
        fields: The editable :class:`Field` objects, in order.
        raw: Their answers, as strings.

    Returns:
        tuple: ``(values, problem)``: a dict and None, or None and a
        message to show when asking again.
    """
    values = {}
    for f, value in zip(fields, raw):
        value = value.strip() or f.default
        if _has_control(value) or len(value) > FIELD_MAX:
            return None, f"{f.label}: not a valid value"
        if f.required and not value:
            return None, f"{f.label} is required"
        if f.strict and value and value not in f.choices:
            return None, f"{f.label}: choose one of " + ", ".join(f.choices)
        values[f.key] = value
    return values, None


def as_argument(value, limit=300):
    """Return a default or choice sanitised for a dialog tool's command
    line, or ``""`` if the tool could take it for an option (it starts
    with ``-``); an empty answer still keeps the real default."""
    value = display(value, limit)
    return "" if value.startswith("-") else value


class Prompter(abc.ABC):
    """A way to ask the user. Every method fails closed.

    Attributes:
        name (str): Name in ``prompt.ui``.
    """

    name = ""
    #: True if :meth:`choose` can show the ``more`` button; otherwise
    #: confirmations show everything at once.
    has_more = False
    #: True if :meth:`choose` can show the ``always`` button.
    has_always = False
    #: True if :meth:`choose` takes ``remember=True``: in a
    #: confirmation, the extra answer ("for this session") and
    #: ``always`` are then a choice beside the yes and no buttons, and
    #: an :data:`ALWAYS` answer says in :attr:`always_action` which of
    #: them was pressed.
    has_remember = False
    #: ``"allow"`` or ``"deny"``: what the last :data:`ALWAYS` answer
    #: chose, for a prompter with :attr:`has_remember`; else None.
    always_action = None
    #: True if every dialog keeps
    #: :attr:`~sesscred.prompt.Request.details` behind a
    #: Details button, in the same window: the message then carries the
    #: short notes that must be seen.
    has_details_button = False
    #: True if :meth:`ask_credentials` can offer "Use a stored entry…"
    #: and :meth:`ask_lookup` and :meth:`ask_pick` show dialogs.
    has_stored = False

    @classmethod
    @abc.abstractmethod
    def usable(cls) -> bool:
        """Return True if this dialog can be shown here and now.

        Must be cheap and show nothing: checks such as "is there a
        display" and "is the program installed".
        """

    @abc.abstractmethod
    def ask_credentials(self, req) -> Optional[Answer]:
        """Ask the user to type a credential.

        Args:
            req: The :class:`Request`; ``req.user`` set means only the
                password is asked.

        Returns:
            Answer or None: None if cancelled, closed or timed out.
        """

    @abc.abstractmethod
    def confirm(self, req) -> bool:
        """Ask a yes/no question whose default answer is "no".

        Args:
            req: The :class:`Request`.

        Returns:
            bool: True only for an explicit "yes".
        """

    def choose(self, req, extra=None, more=None):
        """Ask a question with an optional third answer between no and
        yes (an "Allow for this session", say). No is the default:
        closing the dialog, a timeout or any error answer no.

        A prompter with :attr:`has_always` also takes ``always=LABEL``,
        the label of one more button, answered :data:`ALWAYS`; it is
        only passed to those.

        Args:
            req: The :class:`Request`; ``accept`` and ``reject`` label
                the yes and no buttons.
            extra: The third button's label, or None for a plain yes/no.
            more: The label of a further button, or None. A dialog with
                no room for it leaves it out.

        Returns:
            str: :data:`YES`, :data:`EXTRA`, :data:`MORE`, :data:`NO`,
            (:data:`ALWAYS`) or :data:`ABORT` when no answer was given
            (where the dialog can tell). The default implementation asks
            yes or no.
        """
        return YES if self.confirm(req) else NO

    @abc.abstractmethod
    def ask_text(self, req, secret=True) -> Optional[str]:
        """Ask for free text (askpass prompts sesscred does not know).

        Args:
            req: The :class:`Request`.
            secret: Hide what is typed.

        Returns:
            str or None: The text, or None if cancelled.
        """

    def ask_form(self, req, fields):
        """Show a form; return its values, or None if cancelled.

        :data:`INFO` fields are shown with the message. A form with a
        missing required value or an invalid one is shown again, with
        the problem, up to :data:`FORM_TRIES` times.

        Args:
            req: The :class:`Request`; ``accept`` and ``reject`` label
                the buttons.
            fields: :class:`Field` objects.

        Returns:
            dict or None: Field key to value (info fields give their
            default), or None if cancelled, closed or timed out.
        """
        editable = [f for f in fields if f.kind != INFO]
        info = tuple(
            f"{display(f.label, 60)}: {display(f.default, 200)}"
            for f in fields
            if f.kind == INFO
        )
        req = dataclasses.replace(req, details=info + tuple(req.details))
        shown = req
        for _ in range(FORM_TRIES):
            raw = self.show_form(shown, editable)
            if raw is None or len(raw) != len(editable):
                return None
            values, problem = finish_form(editable, raw)
            if problem is None:
                values.update(
                    {f.key: f.default for f in fields if f.kind == INFO}
                )
                return values
            shown = dataclasses.replace(
                req, message=f"{req.message}\n\n{problem}"
            )
        return None

    def ask_lookup(self, req, stores, store, text, problem=None):
        """Ask which store, and how to find the entry in it.

        Args:
            req: The :class:`Request`.
            stores: ``(name, hint)`` pairs: each store offered, and what
                to type for it ("the entry's URL, as KeePassXC shows
                it").
            store: The store chosen first.
            text: The text shown first.
            problem: Why it is asked again (nothing found), or None.

        Returns:
            tuple or None: ``(store, text)``, or None to go back. The
            default shows nothing.
        """
        return None

    def ask_pick(self, req, entries, blocks, affects=None):
        """Ask which of the entries found to use, and whether to
        remember it.

        Args:
            req: The :class:`Request`.
            entries: What each entry is, in words (no secret).
            blocks: For each entry, the ``[[credential]]`` block that
                would remember it; or None if it cannot be remembered.
            affects: For each entry, what else its block would change
                (``""`` for nothing), or None: Remember starts unticked
                for one that changes more.

        Returns:
            tuple or None: ``(index, remember)``, or None to go back.
            The default shows nothing.
        """
        return None

    def show_form(self, req, fields):
        """Show the editable fields of a form once (for
        :meth:`ask_form`).

        Returns:
            list or None: One raw answer per field, or None if
            cancelled. The default shows nothing and cancels.
        """
        return None

    def notify(self, req):
        """Show a message that needs no answer (askpass notifications).

        May block until the user closes it or the process is
        terminated. The default shows nothing.

        Args:
            req: The :class:`Request`.
        """


#: Seconds to wait for a display on another host (``ssh -X`` uses this
#: one).
DISPLAY_WAIT = 2
#: ``$DISPLAY`` as ``[unix][HOST]:N[.SCREEN]``.
_X11 = re.compile(
    r"(?:unix/?)?(?P<host>[^:/]*):(?P<n>[0-9]{1,4})(?:\.[0-9]+)?"
)


def _connects(family, address):
    """True if something listens at a socket address."""
    try:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(DISPLAY_WAIT)
            s.connect(address)
    except (OSError, ValueError):  # ValueError: a path with NUL
        return False
    return True


def _x11_answers(display):
    """True if there is a server at ``$DISPLAY``, or its form is not
    known (then the dialog tool finds out)."""
    m = _X11.fullmatch(display)
    if m is None:
        return True
    if not m["host"]:
        path = f"/tmp/.X11-unix/X{int(m['n'])}"
        for address in (path, "\0" + path):
            if _connects(socket.AF_UNIX, address):
                return True
    try:
        with socket.create_connection(
            (m["host"] or "localhost", 6000 + int(m["n"])), DISPLAY_WAIT
        ):
            return True
    except (OSError, ValueError):  # ValueError: not a host name
        return False


def _wayland_answers(name):
    """True if there is a compositor at ``$WAYLAND_DISPLAY``."""
    path = os.path.join(os.environ.get("XDG_RUNTIME_DIR") or "/", name)
    return _connects(socket.AF_UNIX, path)


def has_display():
    """True if ``$DISPLAY`` or ``$WAYLAND_DISPLAY`` names a display that
    answers: the variable outlives its server in an old tmux session,
    or after an ``ssh -X`` was cut."""
    wayland = os.environ.get("WAYLAND_DISPLAY")
    x11 = os.environ.get("DISPLAY")
    return bool(
        (wayland and _wayland_answers(wayland)) or (x11 and _x11_answers(x11))
    )


def have_program(name):
    """True if ``name`` is an executable on ``$PATH``."""
    return shutil.which(name) is not None


def prompter_classes():
    """Return the prompter classes by their ``prompt.ui`` name."""
    from .gtk import GtkPrompter
    from .gui import KdialogPrompter, YadPrompter, ZenityPrompter
    from .tty import TtyPrompter

    return {
        "gtk": GtkPrompter,
        "zenity": ZenityPrompter,
        "kdialog": KdialogPrompter,
        "yad": YadPrompter,
        "tty": TtyPrompter,
    }


def select(order, after=None):
    """Return the first usable prompter.

    Args:
        order: Prompter names (``prompt.ui``) in order of preference.
        after: Only those after this one, which could not be shown.

    Returns:
        Prompter or None: An instance, or None if none is usable (no
        display and no terminal); callers must then fail closed.
    """
    classes = prompter_classes()
    order = list(order)
    if after is not None:
        order = order[order.index(after) + 1 :] if after in order else []
    for name in order:
        cls = classes.get(name)
        if cls is not None and cls.usable():
            return cls()
    return None
