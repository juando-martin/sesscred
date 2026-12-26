# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The UI layer: questions, the checks of every answer, and the UI made
of dialog tools (PROPOSAL-ui §4)."""

import dataclasses
import logging

import pytest
from test_wording import OUTER, SCRIPT, program, proc, ruled, sudo

from sesscred import prompt as prompts
from sesscred import ui, wording
from helpers import allowing
from sesscred.prompt import ABORT, EXTRA, INFO, MORE, NO, YES, Answer, Field
from sesscred.prompt import Prompter
from sesscred.recognize import facts
from sesscred.requester import Requester
from sesscred.ui import (
    DENY, ONCE, SESSION, UI, Confirm, Details, Form, LineUI, Notice,
    Subject, Text, Type, YesNo,
)  # fmt: skip

# Subject: the same text as before ------------------------------------------


def requester(rules, *chain):
    return ruled(rules, chain)


def parse(text):
    return allowing(text, 'otherwise = "ask"\n')


SHELL = proc("bash", kind="interpreter")
TERM = proc("xterm --title x", tty=0)
CASES = {
    "nothing known": ("",),
    "a script": ("", SCRIPT),
    "started by another": ("", SCRIPT, OUTER),
    "through sudo": ("", sudo("mount /mnt/nas"), SCRIPT, OUTER),
    "a program": (program("m", "mount-nas.sh"), SCRIPT, OUTER),
    "its own text": (
        program("m", "mount-nas.sh", 'text = "Mount: {command}"'),
        SCRIPT, OUTER,
    ),
    "its label": (
        program("m", "mount-nas.sh", 'label = "Mount"'), SCRIPT, OUTER
    ),
    "a long argument": ("", proc("/usr/bin/rsync " + "x" * 400)),
    "control characters": ("", proc("/usr/bin/evil \x1b[2J‮")),
}  # fmt: skip


@pytest.mark.parametrize("case", CASES)
@pytest.mark.parametrize(
    "user,wants",
    [
        ("alice", "the password of alice for nas"),
        ("", "the password for nas"),
        (None, "a user and password for nas"),
    ],
)
def test_subject_lines_are_the_short_dialog(case, user, wants):
    text, *chain = CASES[case]
    r, ruling = requester(text, *chain)
    shown = wording.lines(wording.subject(r, user, "nas", ruling))
    assert shown == wording.short(r, wants, ruling)


def test_a_shell_in_a_terminal():
    r = Requester(facts((SHELL, TERM)), (SHELL, TERM))
    s = wording.subject(r, "alice", "nas")
    assert wording.lines(s) == wording.short(
        r, "the password of alice for nas"
    )
    assert s.who == "a command typed in a terminal" and s.doing is None


def test_subject_fields_are_separate_and_cut():
    r, ruling = requester(program("m", "mount-nas.sh"), SCRIPT, OUTER)
    s = wording.subject(r, "a" * 100, "d" * 200, ruling)
    assert s.who == "m" and s.marks == ()
    assert s.doing == ("with arguments: ", "--all")
    assert s.started_by.startswith("the script")
    assert s.user.startswith("a" * 60 + "…") and len(s.user) < 100
    assert s.domain.startswith("d" * 120 + "…")
    s = wording.subject(r, "\x1b[2Jalice", "nas‮", ruling)
    assert s.user == "?[2Jalice" and s.domain == "nas?"


def test_a_long_key_path_still_asks_a_passphrase():
    r = Requester(facts((SHELL, TERM)), (SHELL, TERM))
    key = "/home/u/" + "deep/" * 30 + "id_ed25519[ssh]"
    s = wording.subject(r, None, key)
    assert not s.domain.endswith("[ssh]") and s.secret == "passphrase"
    assert wording.wants(s).startswith("the passphrase of the ssh key /home")
    assert wording.subject(r, "alice", "nas").secret == "password"


def test_a_name_not_verified_is_a_mark_of_its_own():
    script = proc("/tmp/x/mount-nas.sh", exe=None)  # unreadable
    assert not script.name_verified
    r, ruling = requester(program("m", "mount-nas.sh"), script)
    s = wording.subject(r, "alice", "nas", ruling)
    assert s.who == "m" and s.marks == (wording.NOT_VERIFIED,)
    assert wording.lines(s)[0].startswith("m (name not verified) wants")


# ask(): whatever the UI returns ---------------------------------------------


class Fixed(UI):
    """A UI that answers what it is told, and records the questions."""

    name = "fixed"

    def __init__(self, *answers, fail=None):
        self.answers = list(answers)
        self.asked = []
        self.fail = fail

    def ask(self, question):
        self.asked.append(question)
        if self.fail:
            raise self.fail
        answer = self.answers.pop(0)
        return answer(question) if callable(answer) else answer


SUBJECT = Subject("a script", "alice", "nas")
Q = dict(title="t", timeout=60, subject=SUBJECT)


def confirm(**kw):
    return Confirm(**{**Q, **kw})


@pytest.mark.parametrize(
    "answer,sessions,expected",
    [
        (ONCE, False, ONCE),
        (DENY, False, DENY),
        (SESSION, True, SESSION),
        (SESSION, False, None),  # not offered
        ("yes", False, None),
        (True, False, None),
        (1, False, None),
        (["once"], False, None),
        (None, True, None),
    ],
)
def test_confirmation_answers(answer, sessions, expected):
    assert ui.ask(Fixed(answer), confirm(sessions=sessions)) == expected


def test_no_ui_refuses():
    assert ui.ask(None, confirm()) is None
    assert ui.ask(None, YesNo(**Q)) is False


def test_an_exception_refuses_and_its_text_is_not_logged(caplog):
    caplog.set_level(logging.DEBUG, "sesscred")
    broken = Fixed(fail=RuntimeError("password hunter2"))
    assert ui.ask(broken, confirm()) is None
    assert ui.ask(broken, YesNo(**Q)) is False
    assert "RuntimeError" in caplog.text and "hunter2" not in caplog.text


def test_a_late_answer_refuses(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(ui.time, "monotonic", lambda: now[0])

    def slow(seconds):
        def answer(question):
            now[0] += seconds
            return ONCE

        return answer

    assert ui.ask(Fixed(slow(60 + ui.LATE)), confirm()) == ONCE
    assert ui.ask(Fixed(slow(61 + ui.LATE)), confirm()) is None
    # Save request gives it more time.
    saving = confirm(save=lambda: "saved")
    limit = 60 + ui.LATE + ui.AFTER_SAVE
    assert ui.ask(Fixed(slow(limit)), saving) == ONCE
    assert ui.ask(Fixed(slow(limit + 1)), saving) is None


def test_save_request_runs_once():
    calls = []

    def save():
        calls.append(1)
        return "saved"

    def twice(question):
        assert question.save() == "saved"
        assert question.save() == ""
        return DENY

    assert ui.ask(Fixed(twice), confirm(save=save)) == DENY
    assert calls == [1]


def typed(**kw):
    return Type(**{**Q, **kw})


@pytest.mark.parametrize(
    "question,answer,expected",
    [
        (typed(), Answer("bob", "pw"), Answer("bob", "pw")),
        (typed(user="alice"), Answer("alice", "pw"), Answer("alice", "pw")),
        (typed(user="alice"), Answer("bob", "pw"), None),
        (typed(), Answer(None, "pw"), None),
        (typed(), Answer("bob", b"pw"), None),
        (typed(), ("bob", "pw"), None),
        (typed(sessions=True), Answer("bob", "pw", True),
         Answer("bob", "pw", True)),
        (typed(sessions=True), Answer("bob", "pw", "yes"), None),
        # Not offered: ignored, as before.
        (typed(), Answer("bob", "pw", True), Answer("bob", "pw", False)),
    ],
)  # fmt: skip
def test_typed_answers(question, answer, expected):
    got = ui.ask(Fixed(answer), question)
    assert got == expected
    if expected is not None:
        assert got.session is expected.session


@pytest.mark.parametrize(
    "answer,expected",
    [(True, True), (False, False), (None, False), ("yes", False),
     (1, False)],
)  # fmt: skip
def test_yes_no_answers(answer, expected):
    assert ui.ask(Fixed(answer), YesNo(**Q)) is expected


@pytest.mark.parametrize(
    "answer,ok",
    [
        ("hunter2", True),
        ("x" * ui.TEXT_MAX, True),
        ("x" * (ui.TEXT_MAX + 1), False),
        ("a\nb", False),
        ("a\rb", False),
        ("a\0b", False),
        (b"pw", False),
    ],
)
def test_text_answers(answer, ok):
    got = ui.ask(Fixed(answer), Text(**Q))
    assert got == (answer if ok else None)


def test_a_notice_has_no_answer():
    assert ui.ask(Fixed(None), Notice(**Q)) is None
    assert ui.ask(Fixed("yes"), Notice(**Q)) is None


FIELDS = (
    Field("to", "Save to", "a", kind="choice", choices=("a", "b"),
          required=True, strict=True),
    Field("label", "Label", "x"),
    Field("where", "Where", "fixed", kind=INFO),
)  # fmt: skip


@pytest.mark.parametrize(
    "answer,ok",
    [
        ({"to": "b", "label": "y", "where": "fixed"}, True),
        ({"to": "c", "label": "y", "where": "fixed"}, False),  # not a choice
        ({"to": "b", "label": "y"}, False),  # a field missing
        ({"to": "b", "label": "y", "where": "fixed", "x": "1"}, False),
        ({"to": "b", "label": "y", "where": "other"}, False),  # info changed
        ({"to": "b", "label": " y ", "where": "fixed"}, False),  # unfinished
        (
            {"to": "b", "label": "", "where": "fixed"},
            False,
        ),  # default not used
        ({"to": "b", "label": "\x1b", "where": "fixed"}, False),
        ({"to": "b", "label": 1, "where": "fixed"}, False),
        ([("to", "b")], False),
    ],
)
def test_form_answers(answer, ok):
    question = Form(**Q, fields=FIELDS)
    assert ui.ask(Fixed(answer), question) == (answer if ok else None)


def test_a_question_the_ui_does_not_know_is_refused():
    class Other(ui.base.Question):
        pass

    assert ui.ask(Fixed("anything"), Other(**Q)) is None


# LineUI: today's dialog tools ---------------------------------------------


class Tool(Prompter):
    """A dialog tool that answers in turn, and records the requests."""

    name = "tool"
    has_more = True

    def __init__(self, *answers):
        self.answers = list(answers)
        self.asked = []

    @classmethod
    def usable(cls):
        return True

    def _next(self, kind, req, *more):
        self.asked.append((kind, req, *more))
        return self.answers.pop(0) if self.answers else None

    def ask_credentials(self, req):
        return self._next("credentials", req)

    def confirm(self, req):
        return self._next("confirm", req) is True

    def choose(self, req, extra=None, more=None):
        return self._next("choose", req, extra, more) or NO

    def ask_text(self, req, secret=True):
        return self._next("text", req, secret)

    def ask_form(self, req, fields):
        return self._next("form", req, fields)

    def notify(self, req):
        self._next("notify", req)


DETAILS = Details(
    origin="the session cache",
    permission="ask",
    reason="no rule covers it",
    processes=("~/bin/mount-nas.sh  (pid 7)",),
)


@pytest.mark.parametrize(
    "button,sessions,expected",
    [(YES, False, ONCE), (EXTRA, True, SESSION), (EXTRA, False, DENY),
     (NO, True, DENY), ("garbage", True, DENY)],
)  # fmt: skip
def test_line_confirmation_answers(button, sessions, expected):
    tool = Tool(button)
    q = confirm(details=DETAILS, sessions=sessions)
    assert LineUI(tool).ask(q) == expected
    kind, req, extra, more = tool.asked[0]
    assert kind == "choose" and more == "More…" and req.details == ()
    assert extra == ("Allow for this session" if sessions else None)
    assert req.message == "\n".join(wording.lines(SUBJECT))


def test_line_confirmation_more_and_save():
    tool = Tool(MORE, MORE, YES)
    saved = []
    q = confirm(details=DETAILS, save=lambda: saved.append(1) or "Saved.")
    assert LineUI(tool).ask(q) == ONCE and saved == [1]
    (_, short, _, _), (_, whole, _, save), (_, again, _, last) = tool.asked
    assert save == "Save request" and last is None  # only once
    assert whole.details == (
        "From: the session cache",
        "Permission: ask (no rule covers it)",
        "~/bin/mount-nas.sh  (pid 7)",
    )
    assert again.details == ("Saved.", *whole.details)


def test_line_confirmation_more_without_save_refuses():
    tool = Tool(MORE, MORE)
    assert LineUI(tool).ask(confirm(details=DETAILS)) == DENY
    assert tool.asked[1][3] is None


def test_line_confirmation_shows_all_at_once_when_configured():
    tool = Tool(YES)
    assert LineUI(tool, details=True).ask(confirm(details=DETAILS)) == ONCE
    assert tool.asked[0][1].details[0] == "From: the session cache"
    tool = Tool(YES)
    LineUI(tool).ask(confirm(details=DETAILS, timeout=10))  # no time for two
    assert tool.asked[0][1].details


def test_line_typing_shows_processes_only_when_configured():
    asking = Subject("a script", None, "nas")
    question = typed(subject=asking, details=DETAILS, sessions=True)
    whole = LineUI._details(DETAILS)
    assert whole[-1] == DETAILS.processes[0]
    for details, shown in ((False, ()), (True, whole)):
        tool = Tool(Answer("bob", "pw"))
        assert LineUI(tool, details=details).ask(question).user == "bob"
        req = tool.asked[0][1]
        assert req.details == shown and req.user is None
        assert req.offer_session and req.domain == "nas"
        assert req.message.endswith("a user and password for nas")


def test_line_typing_shows_its_notes_without_the_processes():
    noted = dataclasses.replace(DETAILS, notes=("It was refused earlier.",))
    question = typed(subject=Subject("a script", None, "nas"), details=noted)
    for details, shown in ((False, ("It was refused earlier.",)),
                           (True, LineUI._details(noted))):  # fmt: skip
        tool = Tool(Answer("bob", "pw"))
        assert LineUI(tool, details=details).ask(question).user == "bob"
        assert tool.asked[0][1].details == shown


def test_line_forms_use_yad_when_zenity_was_chosen(monkeypatch):
    from sesscred import prompt

    class Zenity(Tool):
        name = "zenity"

    class Yad(Tool):
        def __init__(self):
            super().__init__({"to": "a"})
            yads.append(self)

    yads = []
    monkeypatch.setattr(prompt, "prompter_classes", lambda: {"yad": Yad})
    question = Form(**Q, message="Save?", fields=FIELDS[:1],
                    accept="Next", reject="Don't save")  # fmt: skip
    zenity = Zenity()
    assert LineUI(zenity, ["zenity", "yad"]).ask(question) == {"to": "a"}
    assert not zenity.asked and len(yads) == 1
    req = yads[0].asked[0][1]
    assert (req.message, req.accept, req.reject) == (
        "Save?",
        "Next",
        "Don't save",
    )
    zenity = Zenity({"to": "a"})
    assert LineUI(zenity, ["zenity"]).ask(question) == {"to": "a"}
    assert zenity.asked


def test_line_other_questions():
    tool = Tool(True, "text", None)
    line = LineUI(tool)
    notes = Details(notes=("It replaces the stored one.",), processes=("p",))
    assert line.ask(YesNo(**Q, message="Update?", details=notes,
                          accept="Update", reject="Keep")) is True  # fmt: skip
    assert line.ask(Text(**Q, message="Passphrase:", secret=False)) == "text"
    assert line.ask(Notice(**Q, message="Touch the key")) is None
    (_, yes), (_, text, secret), (_, notice) = tool.asked
    assert yes.details == ("It replaces the stored one.", "p")
    assert (yes.accept, yes.reject) == ("Update", "Keep")
    assert text.message == "Passphrase:" and secret is False
    assert notice.message == "Touch the key"


def test_line_extra_is_safe_only_when_the_question_says_so():
    from sesscred.prompt import EXTRA as TOOL_EXTRA

    tool = Tool(TOOL_EXTRA, TOOL_EXTRA)
    line = LineUI(tool)
    line.ask(YesNo(**Q, message="m", extra="Allow always"))
    line.ask(YesNo(**Q, message="m", extra="Cancel", extra_safe=True))
    (_, plain, _, _), (_, safe, _, _) = tool.asked
    assert plain.extra_safe is False  # kdialog leaves it out
    assert safe.extra_safe is True  # may go where Escape lands


def test_wrap_and_select(monkeypatch):
    from sesscred import prompt

    assert ui.wrap(None) is None
    line = ui.wrap(Tool(), ["tool"], True)
    assert line.name == "tool" and line.details and line.order == ("tool",)
    monkeypatch.setattr(prompt, "select", lambda order, after=None: None)
    assert ui.select(["zenity"]) is None


# Review of phase 1 -----------------------------------------------------------


def clock(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(ui.time, "monotonic", lambda: now[0])
    return now


class Slow(Tool):
    """A dialog tool whose every dialog takes ``seconds``."""

    name = "kdialog"

    def __init__(self, now, seconds, *answers):
        super().__init__(*answers)
        self.now, self.seconds = now, seconds

    def _next(self, kind, req, *more):
        self.now[0] += self.seconds
        return super()._next(kind, req, *more)


def test_two_dialogs_of_a_typed_credential_are_not_late(monkeypatch):
    # kdialog asks the user, then the password: each has the timeout.
    now = clock(monkeypatch)
    asking = Subject("a script", None, "nas")
    question = typed(subject=asking)
    tool = Slow(now, 0, Answer("bob", "pw"))
    tool.ask_credentials = lambda req: (
        now.__setitem__(0, now[0] + 2 * 59) or Answer("bob", "pw")
    )
    assert ui.ask(LineUI(tool), question) == Answer("bob", "pw")
    # Other UIs show one dialog: the same time is too late.
    late = Fixed(lambda q: now.__setitem__(0, now[0] + 2 * 59)
                 or Answer("bob", "pw"))  # fmt: skip
    assert ui.ask(late, question) is None


def test_each_dialog_counts_once():
    from sesscred.prompt.gui import GRACE
    from sesscred.ui.base import LATE

    tool = Slow(None, 0)
    # Two dialogs: the timeout each, the grace of the second, and LATE.
    assert LineUI(tool).seconds(Type(**Q)) == 2 * 60 + GRACE + LATE
    assert LineUI(tool).seconds(YesNo(**Q)) == 60 + LATE


def test_a_form_shown_again_is_not_late(monkeypatch):
    now = clock(monkeypatch)
    question = Form(**Q, fields=FIELDS)  # two editable fields
    # Three tries of two dialogs each (kdialog), each nearly the timeout.
    tool = Slow(now, 6 * 59, {"to": "b", "label": "y", "where": "fixed"})
    assert ui.ask(LineUI(tool), question)["to"] == "b"
    assert LineUI(tool).seconds(question) >= 6 * 60
    # But not for ever.
    tool = Slow(now, 10 * 60, {"to": "b", "label": "y", "where": "fixed"})
    assert ui.ask(LineUI(tool), question) is None


def test_a_failing_save_request_is_said_and_the_dialog_goes_on(monkeypatch):
    from sesscred import engine as engine_module
    from sesscred import recent
    from sesscred.cache.memory import MemoryCache

    def broken(*args, **kw):
        raise PermissionError("/run/user/1000/secret-path")

    monkeypatch.setattr(recent, "save", broken)
    e = engine_module.Engine(
        parse(""), cache=MemoryCache(), prompter=Tool(),
        requester=Requester(facts(())),
    )  # fmt: skip
    assert e._save_request("nas", "alice") == (
        None, "Not saved: PermissionError"
    )  # fmt: skip


def test_who_asks_is_required_where_it_is_shown():
    with pytest.raises(TypeError, match="Subject"):
        Confirm(title="t", timeout=60)
    with pytest.raises(TypeError, match="Subject"):
        Type(title="t", timeout=60, user="alice")
    assert YesNo(title="t", timeout=60).subject is None  # not shown there


def test_engine_takes_a_ui_or_a_prompter_not_both():
    from sesscred.engine import Engine

    with pytest.raises(ValueError, match="not both"):
        Engine(parse(""), prompter=Tool(), ui=Fixed())
    e = Engine(parse(""), ui=Fixed())
    assert e.prompter is None and isinstance(e.ui, Fixed)
    tool = Tool()
    e = Engine(parse(""), prompter=tool)
    assert e.ui.prompter is tool and e.prompter is tool


# Always… -------------------------------------------------------------------


class Always(Tool):
    has_always = True

    def choose(self, req, extra=None, more=None, always=None):
        return self._next("choose", req, extra, more, always) or NO


class Proposed:
    def __init__(self, fail=None):
        self.lines = ("Add a rule to rules.toml, at the end:", "  the rule")
        self.added, self.fail = [], fail

    def add(self, action):
        if self.fail:
            raise self.fail
        self.added.append(action)
        return f"Rule added: always {action}"


@pytest.mark.parametrize(
    "second,expected,added",
    [(YES, ONCE, ["allow"]), (EXTRA, DENY, ["deny"])],
)
def test_always_adds_a_rule_on_a_click(second, expected, added):
    from sesscred.prompt import ALWAYS

    proposal = Proposed()
    tool = Always(ALWAYS, second)
    q = confirm(always=lambda: proposal)
    assert LineUI(tool).ask(q) == expected and proposal.added == added
    (_, first, _, _, label), (_, rule, extra, _, _) = tool.asked
    assert label == "Always…"
    assert rule.message == "\n".join(proposal.lines)
    assert (rule.accept, rule.reject, extra) == (
        "Always allow", "Cancel", "Always deny",
    )  # fmt: skip


@pytest.mark.parametrize("second", [NO, ABORT, MORE])
def test_always_adds_nothing_by_default(second):
    """Cancel (Enter, Escape, a timeout) goes back to the question."""
    from sesscred.prompt import ALWAYS

    proposal = Proposed()
    tool = Always(ALWAYS, second, YES)
    assert LineUI(tool).ask(confirm(always=lambda: proposal)) == ONCE
    assert proposal.added == [] and len(tool.asked) == 3
    assert tool.asked[2][3] == "Save request" or tool.asked[2][3] is None


def test_what_stops_a_rule_is_said():
    from sesscred.errors import SesscredError
    from sesscred.prompt import ALWAYS

    def fails():
        raise SesscredError("the name of x is not verified")

    tool = Always(ALWAYS, NO)
    assert LineUI(tool).ask(confirm(always=fails, details=DETAILS)) == DENY
    assert tool.asked[1][1].details[0] == (
        "No rule can be made: the name of x is not verified"
    )
    proposal = Proposed(SesscredError("rules.toml changed meanwhile"))
    tool = Always(ALWAYS, YES, NO)
    assert LineUI(tool).ask(confirm(always=lambda: proposal)) == DENY
    assert tool.asked[2][1].details[0] == (
        "Not added: rules.toml changed meanwhile"
    )


def test_always_only_where_it_fits():
    tool = Tool(YES)  # a prompter without the button
    assert LineUI(tool).ask(confirm(always=lambda: 1 / 0)) == ONCE
    tool = Always(YES)
    assert LineUI(tool).ask(confirm()) == ONCE
    assert tool.asked[0][4] is None


class Remember(Always):
    """A prompter whose confirmation has a Remember choice (gtk)."""

    has_remember = True

    def choose(self, req, extra=None, more=None, always=None,
               remember=False):  # fmt: skip
        answer = self._next("choose", req, extra, more, always, remember)
        if isinstance(answer, tuple):  # (ALWAYS, the action chosen)
            answer, self.always_action = answer
        return answer or NO


@pytest.mark.parametrize("action,expected", [("allow", ONCE), ("deny", DENY)])
def test_remember_always_confirms_the_action_chosen(action, expected):
    from sesscred.prompt import ALWAYS

    proposal = Proposed()
    tool = Remember((ALWAYS, action), YES)
    q = confirm(always=lambda: proposal, sessions=True)
    assert LineUI(tool).ask(q) == expected and proposal.added == [action]
    (_, _, extra, _, label, remember), (_, rule, extra2, *_) = tool.asked
    assert remember is True and label == "Always…"
    assert extra == "Allow for this session"
    assert extra2 is None  # only Add the rule, or Cancel
    assert rule.accept == f"Always {action}" and rule.reject == "Cancel"


def test_remember_always_cancelled_asks_again():
    from sesscred.prompt import ALWAYS

    proposal = Proposed()
    tool = Remember((ALWAYS, "allow"), NO, NO)
    assert LineUI(tool).ask(confirm(always=lambda: proposal)) == DENY
    assert proposal.added == [] and len(tool.asked) == 3


class Gtkish(Tool):
    """A tool that keeps the details behind a Details button."""

    name = "gtkish"
    has_more = False
    has_details_button = True


def test_a_details_button_keeps_who_asks_and_the_notes_in_view():
    noted = dataclasses.replace(DETAILS, notes=("KeePassXC is locked.",))
    tool = Gtkish(YES)
    assert LineUI(tool).ask(confirm(details=noted)) == ONCE
    _, req, _, _ = tool.asked[0]
    # Who asks and the note: always shown. The rest: behind the button,
    # closed unless prompt.details is set.
    assert req.message.startswith(wording.lines(SUBJECT)[0])
    assert req.message.endswith("KeePassXC is locked.")
    assert "KeePassXC is locked." not in req.details
    assert "From: the session cache" in req.details
    assert req.details[-1] == "~/bin/mount-nas.sh  (pid 7)"
    assert not req.open_details
    tool = Gtkish(YES)
    LineUI(tool, details=True).ask(confirm(details=noted))
    assert tool.asked[0][1].open_details


def test_a_refused_password_is_said_outside_the_details():
    tool = Gtkish(Answer("alice", "pw"))
    q = Type(**Q, details=DETAILS, user="alice", retry=True)
    LineUI(tool).ask(q)
    _, req = tool.asked[0]
    assert req.message.endswith("The last password was refused.")
    assert "From: the session cache" in req.details


# A dialog that cannot be opened ---------


class Dead(Tool):
    """Its display is gone."""

    name = "gtk"

    def choose(self, req, extra=None, more=None):
        raise prompts.CannotShow("the display cannot be opened")

    def ask_credentials(self, req):
        raise prompts.CannotShow("the display cannot be opened")


def falling_back(monkeypatch, *answers):
    """A UI whose first dialog cannot be opened, and the next one."""
    after = type("After", (Tool,), {"name": "tty"})
    made = after(*answers)
    monkeypatch.setattr(
        prompts, "prompter_classes",
        lambda: {"gtk": Dead, "tty": type("T", (), {
            "usable": staticmethod(lambda: True),
            "__new__": lambda cls: made})},
    )  # fmt: skip
    return LineUI(Dead(), ("gtk", "tty")), made


def test_the_next_dialog_is_tried_when_one_cannot_be_opened(
    monkeypatch, caplog
):
    line, tty = falling_back(monkeypatch, YES, Answer("alice", "pw"))
    assert ui.ask(line, confirm()) == ONCE
    assert "asking with tty" in caplog.text
    assert line.name == "tty"  # from now on
    assert ui.ask(line, typed(user="alice")) == Answer("alice", "pw")
    assert [a[0] for a in tty.asked] == ["choose", "credentials"]


def test_no_other_dialog_refuses_and_says_why(monkeypatch, caplog):
    assert ui.ask(LineUI(Dead(), ("tty", "gtk")), confirm()) is None
    assert "no other dialog is usable" in caplog.text
    # Given by hand, in no list: nothing to go on with.
    assert ui.ask(LineUI(Dead()), typed(user="alice")) is None


def test_select_after(monkeypatch):
    monkeypatch.setattr(prompts, "prompter_classes",
                        lambda: {"a": Tool, "b": Dead})  # fmt: skip
    assert isinstance(prompts.select(["a", "b"], after="a"), Dead)
    assert prompts.select(["a", "b"], after="b") is None
