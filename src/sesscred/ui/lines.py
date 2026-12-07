# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The UI of dialog tools that show lines of text and buttons: zenity,
yad, kdialog and the terminal (:class:`~sesscred.prompt.Prompter`).

Such a tool can only say which button was pressed, so a confirmation is
a short dialog whose "More…" shows a second, whole one; Save request
shows it again with a note. Their shared deadline is the question's
timeout (DESIGN §7.2).
"""

import dataclasses
import logging
import time

from .. import prompt as prompts
from ..prompt import EXTRA, FORM_TRIES, INFO, MORE, YES, Request
from ..prompt.gui import GRACE
from ..wording import lines
from .base import AFTER_SAVE, DENY, ONCE, SESSION, UI, Confirm, Form
from .base import EXTRA, Notice, Text, Type, YesNo

log = logging.getLogger("sesscred")

SESSION_LABEL = "Allow for this session"
#: The button of the short confirmation that shows the whole of it.
MORE_LABEL = "More…"
#: The button of the whole confirmation that saves the request.
SAVE_LABEL = "Save request"
#: Fewest seconds worth showing the whole confirmation after the short
#: one; with less left, it is refused.
MIN_DIALOG = 5


class LineUI(UI):
    """A :class:`~sesscred.ui.base.UI` made of a
    :class:`~sesscred.prompt.Prompter`.

    Args:
        prompter: The prompter.
        order: ``prompt.ui``: with zenity first, forms use yad if it is
            listed and usable, since it can pre-fill fields.
        details: ``prompt.details``: confirmations and typing dialogs
            show everything at once. Without it a typing dialog shows,
            besides its subject, only its notes (a store's password
            refused earlier) and, on a retry, that the last password was
            refused.
    """

    def __init__(self, prompter, order=(), details=False):
        self.prompter = prompter
        self.name = prompter.name
        self.order = tuple(order)
        self.details = details

    def seconds(self, question):
        """A typed credential may be two dialogs (kdialog: the user,
        then the password), and a form is shown again up to
        :data:`~sesscred.prompt.FORM_TRIES` times, each try one dialog
        per field with kdialog; each has the whole timeout."""
        dialogs = 1
        if isinstance(question, Type):
            dialogs = 2
        elif isinstance(question, Form):
            fields = sum(f.kind != INFO for f in question.fields)
            dialogs = FORM_TRIES * max(1, fields)
        # The first dialog is in UI.seconds; each further one adds its
        # timeout and the grace before it is killed.
        further = (dialogs - 1) * (question.timeout + GRACE)
        return further + super().seconds(question)

    def ask(self, question):
        if isinstance(question, Confirm):
            return self._confirm(question)
        if isinstance(question, Type):
            req = self._request(
                question,
                self.details,
                user=question.user,
                domain=question.subject.domain,
                word=question.subject.secret,
                offer_session=question.sessions,
            )
            if not self.details and question.details is not None:
                # Why it is asked, without who asks: as compact as ever.
                req = dataclasses.replace(
                    req, details=tuple(question.details.notes)
                )
            if question.retry:  # shown even without the details
                req = dataclasses.replace(req, details=(
                    f"The last {question.subject.secret} was refused.",
                    *req.details,
                ))  # fmt: skip
            return self.prompter.ask_credentials(req)
        if isinstance(question, Form):
            req = self._request(question, True, message=question.message,
                                accept=question.accept,
                                reject=question.reject)  # fmt: skip
            return self._form_prompter().ask_form(req, list(question.fields))
        if isinstance(question, YesNo):
            req = self._request(question, True, message=question.message,
                                accept=question.accept,
                                reject=question.reject)  # fmt: skip
            if question.extra:
                req = dataclasses.replace(req, extra_safe=question.extra_safe)
                answer = self.prompter.choose(req, question.extra)
                if answer == prompts.EXTRA:
                    return EXTRA
                if answer == prompts.ABORT:
                    return None  # no answer: not the default button
                return answer == prompts.YES
            return self.prompter.confirm(req)
        if isinstance(question, Text):
            req = self._request(question, True, message=question.message)
            return self.prompter.ask_text(req, secret=question.secret)
        if isinstance(question, Notice):
            req = self._request(question, True, message=question.message)
            self.prompter.notify(req)
        return None

    def _request(self, question, full, notes=(), *, message=None, **kw):
        """The :class:`~sesscred.prompt.Request` of a question: its
        subject's lines (or ``message``), and if ``full`` the details."""
        if message is None:
            message = "\n".join(lines(question.subject))
        details = ()
        if full and question.details is not None:
            details = self._details(question.details, notes)
        return Request(
            title=question.title,
            message=message,
            details=details,
            timeout=question.timeout,
            **kw,
        )

    @staticmethod
    def _details(details, notes=()):
        """The detail lines: notes, where it comes from, the permission
        and why, then who asks."""
        out = [*notes, *details.notes]
        if details.origin is not None:
            out.append(f"From: {details.origin}")
        if details.permission is not None:
            out.append(f"Permission: {details.permission} ({details.reason})")
        if details.overridden:
            out.append("It overrides: " + ", ".join(details.overridden))
        return tuple(out) + tuple(details.processes)

    def _form_prompter(self):
        """The prompter for forms: yad, which can pre-fill fields, when
        zenity was chosen and yad is listed and usable."""
        if self.prompter.name == "zenity" and "yad" in self.order:
            yad = prompts.prompter_classes()["yad"]
            if yad.usable():
                return yad()
        return self.prompter

    def _confirm(self, q):
        """A short dialog whose More… shows the whole of it, with Save
        request; all within the question's timeout."""
        prompter = self.prompter
        extra = SESSION_LABEL if q.sessions else None
        deadline = time.monotonic() + q.timeout
        full = (
            self.details
            or not prompter.has_more
            or q.timeout < AFTER_SAVE  # no time for two
        )
        save = q.save
        answer = MORE
        if not full:
            req = self._request(q, False)
            answer = prompter.choose(req, extra, MORE_LABEL)
        notes, first = (), full
        while answer == MORE:
            left = deadline - time.monotonic()
            if notes:  # saved just now: ask again, whatever it takes
                left = max(left, AFTER_SAVE)
            if not first and left < MIN_DIALOG:
                log.warning("no time left to show more: refused")
                return DENY
            req = self._request(q, True, notes)
            req = dataclasses.replace(req, timeout=max(1, round(left)))
            first = False
            answer = prompter.choose(
                req, extra, SAVE_LABEL if save is not None else None
            )
            if answer == MORE and save is None:
                return DENY
            if answer == MORE:
                notes = (save(),)
                save = None
        if answer == YES:
            return ONCE
        if answer == EXTRA and q.sessions:
            return SESSION
        return DENY
