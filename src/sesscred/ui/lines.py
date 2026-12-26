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
from ..errors import SesscredError
from ..prompt import ALWAYS, EXTRA, FORM_TRIES, INFO, MORE, YES
from ..prompt import CannotShow, Request
from ..values import display
from ..prompt.gui import GRACE
from ..wording import lines
from .base import AFTER_SAVE, DENY, ONCE, SESSION, UI, Confirm, Form
from .base import EXTRA, Lookup, Notice, Pick, Text, Type, YesNo

log = logging.getLogger("sesscred")

SESSION_LABEL = "Allow for this session"
#: The button of the short confirmation that shows the whole of it.
MORE_LABEL = "More…"
#: The button of the whole confirmation that saves the request.
SAVE_LABEL = "Save request"
#: The button that proposes a rule, and the buttons of that proposal.
ALWAYS_LABEL = "Always…"
ALWAYS_ALLOW = "Always allow"
ALWAYS_DENY = "Always deny"
#: The default of the proposal, which goes back to the confirmation.
BACK = "Cancel"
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
        """Ask through the prompter; if it cannot be shown, through the
        next usable one of ``prompt.ui``, from then on."""
        while True:
            try:
                return self._ask(question)
            except CannotShow as e:
                failed = self.prompter.name
                following = prompts.select(self.order, after=failed)
                if following is None:
                    log.warning("%s: %s; no other dialog is usable: refused",
                                failed, e)  # fmt: skip
                    return None
                log.warning("%s: %s; asking with %s", failed, e,
                            following.name)  # fmt: skip
                self.prompter, self.name = following, following.name

    def _ask(self, question):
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
                offer_stored=question.stored and self.prompter.has_stored,
            )
            refused = f"The last {question.subject.secret} was refused."
            if self.prompter.has_details_button:
                # Who asks and why always shown; the rest behind Details.
                req = self._request(
                    question, True, (refused,) if question.retry else (),
                    user=question.user, domain=question.subject.domain,
                    word=question.subject.secret,
                    offer_session=question.sessions,
                    offer_stored=question.stored
                    and self.prompter.has_stored,
                )  # fmt: skip
                return self.prompter.ask_credentials(req)
            if not self.details and question.details is not None:
                # Why it is asked, without who asks: as compact as ever.
                req = dataclasses.replace(
                    req, details=tuple(question.details.notes)
                )
            if question.retry:  # shown even without the details
                req = dataclasses.replace(req, details=(refused, *req.details))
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
        if isinstance(question, Lookup):
            req = self._request(question, False, message=question.message)
            return self.prompter.ask_lookup(
                req, list(question.stores), question.store, question.text,
                question.problem,
            )  # fmt: skip
        if isinstance(question, Pick):
            req = self._request(question, False, message=question.message)
            return self.prompter.ask_pick(
                req, list(question.entries),
                None if question.blocks is None else list(question.blocks),
                None if question.affects is None else list(question.affects),
            )  # fmt: skip
        if isinstance(question, Notice):
            req = self._request(question, True, message=question.message)
            self.prompter.notify(req)
        return None

    def _request(self, question, full, notes=(), *, message=None, **kw):
        """The :class:`~sesscred.prompt.Request` of a question: its
        subject's lines (or ``message``), and if ``full`` the details."""
        if message is None:
            message = "\n".join(lines(question.subject))
        if self.prompter.has_details_button:
            # The notes are short and must be seen: with the message. The
            # rest is behind the dialog's Details button.
            shown = [*notes]
            if question.details is not None:
                shown += question.details.notes
            if shown:
                message = "\n".join([message, *shown]) if message else (
                    "\n".join(shown))  # fmt: skip
            details = ()
            if question.details is not None:
                details = self._details(question.details, notes_too=False)
            return Request(
                title=question.title, message=message, details=details,
                timeout=question.timeout, open_details=self.details, **kw,
            )  # fmt: skip
        details = tuple(notes)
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
    def _details(details, notes=(), *, notes_too=True):
        """The detail lines: notes, where it comes from, the permission
        and why, then who asks."""
        out = [*notes, *details.notes] if notes_too else []
        if details.origin is not None:
            out.append(f"From: {details.origin}")
        if details.permission is not None:
            out.append(f"Permission: {details.permission} ({details.reason})")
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
        request, and Always… that proposes a rule; all within the
        question's timeout."""
        prompter = self.prompter
        extra = SESSION_LABEL if q.sessions else None
        always = q.always if prompter.has_always else None
        deadline = time.monotonic() + q.timeout
        full = (
            self.details
            or not prompter.has_more
            or q.timeout < AFTER_SAVE  # no time for two
        )
        save = q.save
        notes, first = (), True
        while True:
            left = deadline - time.monotonic()
            if notes:  # saved just now: ask again, whatever it takes
                left = max(left, AFTER_SAVE)
            if not first and left < MIN_DIALOG:
                log.warning("no time left to show more: refused")
                return DENY
            req = self._request(q, full, notes)
            if not first:
                req = dataclasses.replace(req, timeout=max(1, round(left)))
            first = False
            more = MORE_LABEL if not full else (
                SAVE_LABEL if save is not None else None
            )  # fmt: skip
            kw = {"always": ALWAYS_LABEL} if always is not None else {}
            if prompter.has_remember:
                kw["remember"] = True
            answer = prompter.choose(req, extra, more, **kw)
            if answer == MORE and not full:
                full = True
                continue
            if answer == MORE:
                if save is None:
                    return DENY
                notes = (save(),)
                save = None
                continue
            if answer == ALWAYS and always is not None:
                result, note = self._always(q, always, deadline)
                if result is not None:
                    return result
                full = True
                if note:
                    notes = (note,)
                continue
            break
        if answer == YES:
            return ONCE
        if answer == EXTRA and q.sessions:
            return SESSION
        return DENY

    def _always(self, q, always, deadline):
        """Show the rule "Always…" proposes; add it on a click. Returns
        (the answer, None) once added, or (None, a note) to ask the
        confirmation again: its default, Cancel, as for Enter, Escape
        and a timeout, adds nothing."""
        try:
            proposal = always()
        except SesscredError as e:
            return None, f"No rule can be made: {display(str(e), 200)}"
        except Exception as e:  # shown in the dialog, which goes on
            log.warning("no rule proposed: %s", type(e).__name__)
            return None, f"No rule can be made: {type(e).__name__}"
        left = deadline - time.monotonic()
        if left < MIN_DIALOG:
            return None, ""
        chosen = self.prompter.always_action
        if chosen in ("allow", "deny"):
            # The action was chosen with the rest: confirm the rule.
            req = Request(
                title=q.title, message="\n".join(proposal.lines),
                timeout=max(1, round(left)),
                accept=ALWAYS_ALLOW if chosen == "allow" else ALWAYS_DENY,
                reject=BACK,
            )  # fmt: skip
            if self.prompter.choose(req) != YES:
                return None, ""
            action = chosen
        else:
            req = Request(
                title=q.title, message="\n".join(proposal.lines),
                timeout=max(1, round(left)), accept=ALWAYS_ALLOW,
                reject=BACK,
            )  # fmt: skip
            answer = self.prompter.choose(req, ALWAYS_DENY)
            if answer == YES:
                action = "allow"
            elif answer == EXTRA:
                action = "deny"
            else:
                return None, ""
        try:
            message = proposal.add(action)
        except SesscredError as e:
            return None, f"Not added: {display(str(e), 200)}"
        except Exception as e:  # shown in the dialog, which goes on
            log.warning("rule not added: %s", type(e).__name__)
            return None, f"Not added: {type(e).__name__}"
        log.info("%s", display(message, 300))
        return (ONCE if action == "allow" else DENY), None
