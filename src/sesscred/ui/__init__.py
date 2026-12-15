# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""User interfaces: what sesscred asks, and how.

sesscred describes what it asks as a :class:`~sesscred.ui.base.Question`
and a :class:`~sesscred.ui.base.UI` shows it. :func:`.ask` is the only
way questions are asked: it checks the answer, whatever the UI returns,
so a UI cannot release more than the user said. A refusal is None (for a
:class:`~sesscred.ui.base.YesNo`, False); never "yes" by default.

Today's UI is :class:`~sesscred.ui.lines.LineUI`, made of the dialog
tools (zenity, yad, kdialog, the terminal). Another toolkit is another
:class:`~sesscred.ui.base.UI`.
"""

import dataclasses
import logging
import time

from .. import prompt as prompts
from ..prompt import Answer, finish_form
from ..values import _has_control
from .base import (
    AFTER_SAVE, DENY, LATE, ONCE, SESSION, UI, Confirm, Details, Form,
    EXTRA, Lookup, Notice, Pick, Question, Subject, Text, Type, YesNo,
)  # fmt: skip
from .lines import LineUI

__all__ = [
    "DENY", "ONCE", "SESSION", "UI", "Confirm", "Details", "Form",
    "Lookup", "Notice", "Pick", "Question", "Subject", "Text", "Type",
    "YesNo", "LineUI",
    "ask", "select", "wrap",
]  # fmt: skip

log = logging.getLogger("sesscred")

#: Longest free text accepted (:class:`~sesscred.ui.base.Text`).
TEXT_MAX = 4096


def select(order, details=False):
    """Return the UI to use, or None if none is usable (no display and
    no terminal); callers must then fail closed.

    Args:
        order: ``prompt.ui``: names in order of preference.
        details: ``prompt.details``.
    """
    return wrap(prompts.select(order), order, details)


def wrap(prompter, order=(), details=False):
    """Return a :class:`~sesscred.prompt.Prompter` as a UI (None stays
    None)."""
    return None if prompter is None else LineUI(prompter, order, details)


def ask(ui, question):
    """Ask ``question`` through ``ui`` and return the checked answer.

    Whatever the UI returns: the answer must be of the question's kind;
    :data:`~sesscred.ui.base.SESSION` only if offered; form values pass
    :func:`~sesscred.prompt.finish_form` unchanged; text has an allowed
    length and no line breaks or NUL; and it comes within
    :meth:`UI.seconds <sesscred.ui.base.UI.seconds>`.
    Save request is called at most once. An exception is a refusal,
    logged by its type only (its text could hold a secret).

    Returns:
        The answer, or None (False for a
        :class:`~sesscred.ui.base.YesNo`) if refused or invalid.
    """
    # A YesNo with a third button tells "no answer" (None) from the
    # reject button: it may be a choice too, such as "Try again".
    plain = isinstance(question, YesNo) and not question.extra
    refused = False if plain else None
    if ui is None:
        return refused
    if isinstance(question, Confirm) and question.save is not None:
        question = _save_once(question)
    start = time.monotonic()
    try:
        limit = ui.seconds(question)
        answer = ui.ask(question)
    except Exception as e:  # a broken UI must not stop us, or say yes
        log.warning("%s dialog failed: %s", ui.name, type(e).__name__)
        return refused
    if time.monotonic() - start > limit:
        log.warning("%s dialog answered too late: refused", ui.name)
        return refused
    if answer is None:
        return refused
    if (
        isinstance(question, Type)
        and isinstance(answer, Answer)
        and answer.session is True
        and not question.sessions
    ):
        # As before 0.10: what was not offered is ignored, not refused.
        log.debug('%s dialog: "for this session" not offered: once', ui.name)
        answer = dataclasses.replace(answer, session=False)
    problem = _check(question, answer)
    if problem:
        log.warning("%s dialog: %s: refused", ui.name, problem)
        return refused
    return answer


def _save_once(question):
    """The question with a Save request that runs only once."""
    save, done = question.save, []

    def once():
        if done:
            return ""
        done.append(True)
        return save()

    return dataclasses.replace(question, save=once)


def _check(question, answer):
    """Return why ``answer`` (not None) is not valid for ``question``,
    or ``""``."""
    if isinstance(question, Confirm):
        if type(answer) is not str or answer not in (DENY, ONCE, SESSION):
            return "not an answer to a confirmation"
        if answer == SESSION and not question.sessions:
            return '"for this session" was not offered'
        return ""
    if isinstance(question, Type):
        if not isinstance(answer, Answer):
            return "not a typed credential"
        if not isinstance(answer.user, str):
            return "the user is not text"
        if not isinstance(answer.password, str):
            return "the password is not text"
        if question.user is not None and answer.user != question.user:
            return "not the user asked for"
        if type(answer.session) is not bool:
            return '"for this session" is not yes or no'
        if answer.session and not question.sessions:
            return '"for this session" was not offered'
        if type(answer.stored) is not bool:
            return '"use a stored entry" is not yes or no'
        if answer.stored and (not question.stored or answer.password):
            return '"use a stored entry" was not offered'
        return ""
    if isinstance(question, Lookup):
        names = [name for name, _ in question.stores]
        if (
            not isinstance(answer, tuple)
            or len(answer) != 2
            or answer[0] not in names
            or type(answer[1]) is not str
        ):
            return "not a store and an entry"
        if len(answer[1]) > TEXT_MAX or _has_control(answer[1]):
            return "the entry is too long or has control characters"
        return ""
    if isinstance(question, Pick):
        if (
            not isinstance(answer, tuple)
            or len(answer) != 2
            or type(answer[0]) is not int
            or not 0 <= answer[0] < len(question.entries)
            or type(answer[1]) is not bool
        ):
            return "not one of the entries"
        if answer[1] and question.blocks is None:
            return "remembering it was not offered"
        return ""
    if isinstance(question, Form):
        return _check_form(question.fields, answer)
    if isinstance(question, YesNo):
        if type(answer) is bool:
            return ""
        if question.extra and type(answer) is str and answer == EXTRA:
            return ""
        return "not yes or no"
    if isinstance(question, Text):
        if type(answer) is not str:
            return "not text"
        if len(answer) > TEXT_MAX:
            return "the text is too long"
        if any(ch in answer for ch in "\n\r\0"):
            return "the text has a line break or NUL"
        return ""
    if isinstance(question, Notice):
        return "a notice has no answer"
    return "a question sesscred does not know"


def _check_form(fields, values):
    """Why a form's values are not what its fields allow, or ``""``."""
    from ..prompt import INFO

    if not isinstance(values, dict):
        return "form values are not a mapping"
    if set(values) != {f.key for f in fields}:
        return "form values are not those of its fields"
    if not all(type(v) is str for v in values.values()):
        return "a form value is not text"
    for f in fields:
        if f.kind == INFO and values[f.key] != f.default:
            return f"{f.key}: a fixed value was changed"
    editable = [f for f in fields if f.kind != INFO]
    checked, problem = finish_form(editable, [values[f.key] for f in editable])
    if problem is not None:
        return problem
    if any(checked[f.key] != values[f.key] for f in editable):
        return "a form value was not finished"
    return ""
