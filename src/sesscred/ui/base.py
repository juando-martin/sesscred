# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""What sesscred asks, and the interface a user interface implements.

A :class:`Question` describes what is asked and what may be answered; a
:class:`UI` shows it however it can. Text in a question is already
sanitised and cut, so a UI needs to know nothing about hostile text; it
must still escape it for its own markup.

Who asks (:class:`Subject`) is made of separate fields, not one line, so
that every UI shows all of them: the name, its marks (such as "name not
verified"), the user, the domain, what it is doing and who started it.
"""

import abc
from dataclasses import dataclass, field
from typing import Callable, Optional

#: Answers of a :class:`Confirm`: refuse, allow this once, allow this
#: requester for the rest of the session.
DENY, ONCE, SESSION = "deny", "once", "session"
#: Seconds the confirmation stays after Save request, even past its
#: deadline; also the shortest timeout that offers More… at all.
AFTER_SAVE = 15
#: Seconds an answer may come after the question's timeout (plus
#: :data:`AFTER_SAVE` once the request was saved): a confirmation may be
#: three dialogs (short, whole, after saving), each killed
#: :data:`sesscred.prompt.gui.GRACE` seconds after its timeout, and
#: tools start slowly.
LATE = 30


@dataclass(frozen=True)
class Subject:
    """Who asks, and for what (built by
    :func:`sesscred.wording.subject`; shown by
    :func:`sesscred.wording.lines`).

    All fields are sanitised and cut.
    """

    #: The name of who asks (a program's label, or a description).
    who: str
    #: The user, cut; None when the dialog asks for one, ``""`` for
    #: none.
    user: Optional[str]
    #: The domain, cut.
    domain: str
    #: Notes on :attr:`who`, e.g. ``("name not verified",)``.
    marks: tuple = ()
    #: What it is doing, as (introduction, text), for example
    #: ``("running: ", "/usr/bin/rsync -a")``; None if not shown.
    doing: Optional[tuple] = None
    #: A definition's own text, which replaces :attr:`doing`.
    own_text: Optional[str] = None
    #: Who started the program, e.g. ``"a command typed in a terminal"``; None
    #: if nobody outside it.
    started_by: Optional[str] = None
    #: What is typed, ``"password"`` or ``"passphrase"`` (decided from
    #: the whole domain, which :attr:`domain` may have cut).
    secret: str = "password"
    #: The question of the program that asks, when the user's
    #: configuration says which password it means; else None.
    question: Optional[str] = None
    #: What the user must know before answering, such as a file not
    #: approved that makes this be asked; else None.
    notice: Optional[str] = None


@dataclass(frozen=True)
class Details:
    """What a dialog shows beyond its subject (the "More…" of today's
    confirmations). Every field is sanitised."""

    #: Lines shown first, e.g. that the request was saved.
    notes: tuple = ()
    #: Where the credential comes from, e.g. ``"the session cache"``.
    origin: Optional[str] = None
    #: The permission, e.g. ``"ask"``, and why.
    permission: Optional[str] = None
    reason: str = ""
    #: The lines about the processes asking, where they started and
    #: the terminal (:meth:`sesscred.requester.Requester.describe`).
    processes: tuple = ()


@dataclass(frozen=True)
class Question:
    """Something to ask. A UI that does not know a kind of question
    answers None, which refuses."""

    #: Window title.
    title: str
    #: Seconds before the question gives up (refused).
    timeout: int
    #: Who asks and for what, or None.
    subject: Optional[Subject] = None
    #: Further information, or None.
    details: Optional[Details] = None


@dataclass(frozen=True)
class Confirm(Question):
    """May the requester have a credential? Answered :data:`DENY`,
    :data:`ONCE` or (if offered) :data:`SESSION`. Needs a
    :attr:`~Question.subject`."""

    #: :data:`SESSION` may be answered.
    sessions: bool = False
    #: The Save request button's action, or None if not offered. The UI
    #: calls it at most once, while the question is shown; it returns
    #: what to tell the user.
    save: Optional[Callable[[], str]] = field(default=None, compare=False)
    #: The "Always…" button's action, or None if not offered. It
    #: returns a :class:`sesscred.always.Proposal` (the rule, shown
    #: before it is added) or raises
    #: :class:`~sesscred.errors.SesscredError` saying why there is none.
    always: Optional[Callable[[], object]] = field(default=None, compare=False)

    def __post_init__(self):
        _need_subject(self)


@dataclass(frozen=True)
class Type(Question):
    """Type a credential. Answered with a
    :class:`sesscred.prompt.Answer`, or None. Needs a
    :attr:`~Question.subject`."""

    #: The user whose password (or key passphrase) is asked; None asks
    #: for a user too.
    user: Optional[str] = None
    #: The answer may say "for this session".
    sessions: bool = False
    #: The previous credential was wrong; the UI says so ("The last
    #: password was refused.").
    retry: bool = False
    #: Offer "Use a stored entry…" where the UI can. The answer then
    #: has :attr:`~sesscred.prompt.Answer.stored` set, and no password.
    stored: bool = False

    def __post_init__(self):
        _need_subject(self)


def _need_subject(question):
    """Who asks must be shown: refuse to build the question without."""
    if not isinstance(question.subject, Subject):
        raise TypeError(f"{type(question).__name__} needs a Subject")


@dataclass(frozen=True)
class Form(Question):
    """Fill a form. Answered with a dict of field key to value, or
    None."""

    #: The text above the fields.
    message: str = ""
    #: The :class:`sesscred.prompt.Field` objects.
    fields: tuple = ()
    #: Button labels.
    accept: str = "OK"
    reject: str = "Cancel"


#: The answer to a :class:`YesNo` that is its ``extra`` button.
EXTRA = "extra"


@dataclass(frozen=True)
class YesNo(Question):
    """A question whose default is no (update a stored password?, an
    ssh host key). Answered True or False, or :data:`EXTRA` for the
    :attr:`extra` button. With an :attr:`extra` button, None when no
    answer was given (a timeout, a dialog that failed where its exit
    status tells, Ctrl-C), else
    False."""

    message: str = ""
    accept: str = "Allow"
    reject: str = "Deny"
    #: A third button's label, between no and yes; None for none.
    extra: Optional[str] = None
    #: True if the extra button grants nothing (a "Cancel"), so a
    #: dialog may put it where Escape and closing the window land.
    extra_safe: bool = False


@dataclass(frozen=True)
class Text(Question):
    """Free text (an askpass prompt sesscred does not know). Answered
    with a string, or None."""

    message: str = ""
    #: Hide what is typed.
    secret: bool = True


@dataclass(frozen=True)
class Lookup(Question):
    """Which store, and what finds the entry in it ("Use a stored
    entry", DESIGN §7.1b). Answered with ``(store, text)``, or None to
    go back."""

    message: str = ""
    #: ``(name, hint)`` of each store offered.
    stores: tuple = ()
    #: The store chosen first.
    store: str = ""
    #: The text shown first.
    text: str = ""
    #: Why it is asked again, or None.
    problem: Optional[str] = None


@dataclass(frozen=True)
class Pick(Question):
    """Which entry found to use, and whether to remember it. Answered
    with ``(index, remember)``, or None to go back."""

    message: str = ""
    #: The entries, in words.
    entries: tuple = ()
    #: For each entry, the block that remembers it; None if it cannot
    #: be remembered.
    blocks: Optional[tuple] = None
    #: For each entry, what else the block would change, ``""`` for
    #: nothing; Remember is then not ticked at first.
    affects: Optional[tuple] = None


@dataclass(frozen=True)
class Notice(Question):
    """A message that needs no answer. Answered None."""

    message: str = ""


class UI(abc.ABC):
    """A user interface: shows a :class:`Question` and returns what the
    user answered.

    Callers go through :func:`sesscred.ui.ask() <sesscred.ui.ask>`,
    which checks the answer whatever the UI returns.
    """

    #: Name in ``prompt.ui``.
    name = ""

    def unusable(self):
        """Return ``""`` if this UI can be shown here and now, else why
        not. Must be cheap and show nothing."""
        return ""

    def seconds(self, question):
        """Return the most seconds :meth:`ask` may take for
        ``question``; a later answer is refused. The default: its
        timeout, plus :data:`AFTER_SAVE` if Save request is offered,
        plus :data:`LATE`. A UI that shows several dialogs in turn, each
        with the whole timeout, says so here."""
        seconds = question.timeout + LATE
        if isinstance(question, Confirm) and question.save is not None:
            seconds += AFTER_SAVE
        return seconds

    @abc.abstractmethod
    def ask(self, question):
        """Ask ``question``; return the answer, or None (refused,
        cancelled, closed, timed out, or a question it does not know).
        """
