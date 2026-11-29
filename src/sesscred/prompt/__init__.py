# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Dialogs: interface, request and selection (DESIGN §12.9).

A *prompter* asks the user something: a credential to type, a yes/no
confirmation, free text for an askpass prompt. Implementations:
:class:`~sesscred.prompt.gui.ZenityPrompter`,
:class:`~sesscred.prompt.gui.KdialogPrompter`,
:class:`~sesscred.prompt.gui.YadPrompter` and
:class:`~sesscred.prompt.tty.TtyPrompter`. :func:`select` picks the
first usable one in the configured order.

Every prompter fails closed: an error, a closed window, Ctrl-C or a
timeout means "cancelled" or "no", never "yes".
"""

import abc
import os
import shutil
from dataclasses import dataclass, field
from typing import Optional

from ..values import display

#: Most lines of a message shown (ssh's host-key question has several).
MESSAGE_LINES = 20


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

    def lines(self):
        """Return the message and details as sanitised display lines.

        The message may have several lines (askpass prompts such as
        ssh's host-key question); each is sanitised and cut on its own,
        and at most :data:`MESSAGE_LINES` are shown.
        """
        message = self.message.replace("\r\n", "\n").split("\n")
        out = [display(line, 300) for line in message[:MESSAGE_LINES]]
        if len(message) > MESSAGE_LINES:
            out.append("…")
        out.extend(display(d, 300) for d in self.details)
        return out

    def text(self):
        """Return :meth:`lines` joined with newlines."""
        return "\n".join(self.lines())


@dataclass(frozen=True)
class Answer:
    """A credential typed by the user. The password is not in repr()."""

    #: The user (the fixed one, or what was typed, stripped).
    user: str
    #: The password, exactly as typed.
    password: str = field(repr=False)


class Prompter(abc.ABC):
    """A way to ask the user. Every method fails closed.

    Attributes:
        name (str): Name in ``prompt.ui``.
    """

    name = ""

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

    @abc.abstractmethod
    def ask_text(self, req, secret=True) -> Optional[str]:
        """Ask for free text (askpass prompts sesscred does not know).

        Args:
            req: The :class:`Request`.
            secret: Hide what is typed.

        Returns:
            str or None: The text, or None if cancelled.
        """

    def notify(self, req):
        """Show a message that needs no answer (askpass notifications).

        May block until the user closes it or the process is
        terminated. The default shows nothing.

        Args:
            req: The :class:`Request`.
        """


def has_display():
    """True if ``$DISPLAY`` or ``$WAYLAND_DISPLAY`` is set."""
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def have_program(name):
    """True if ``name`` is an executable on ``$PATH``."""
    return shutil.which(name) is not None


def prompter_classes():
    """Return the prompter classes by their ``prompt.ui`` name."""
    from .gui import KdialogPrompter, YadPrompter, ZenityPrompter
    from .tty import TtyPrompter

    return {
        "zenity": ZenityPrompter,
        "kdialog": KdialogPrompter,
        "yad": YadPrompter,
        "tty": TtyPrompter,
    }


def select(order):
    """Return the first usable prompter.

    Args:
        order: Prompter names (``prompt.ui``) in order of preference.

    Returns:
        Prompter or None: An instance, or None if none is usable (no
        display and no terminal); callers must then fail closed.
    """
    classes = prompter_classes()
    for name in order:
        cls = classes.get(name)
        if cls is not None and cls.usable():
            return cls()
    return None
