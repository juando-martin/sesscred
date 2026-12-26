# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""``[[question]]``: which password an askpass prompt means (DESIGN §13.4).

A question is a regular expression that the whole prompt must match, and
templates that make the domain, and maybe the user, from its named
groups. It only says *which* password is meant: any program can print a
prompt, so the rules, the cache and the stores apply as for any request.

What a group captured comes from that program, so :func:`fill` refuses
values that could name another credential than the one meant, and
:func:`match` runs the expressions in a child process with a time limit,
since a careless one can take practically for ever.
"""

import json
import os
import re
import resource
import select
import signal
import time
import unicodedata
import warnings
from dataclasses import dataclass, field
from typing import Optional

from . import schema as S
from .errors import UsageError
from .schema import Setting, check_table
from .values import _UNSAFE, check_domain, check_user, display

#: Longest prompt compared with the questions, in characters.
MAX_PROMPT = 4096
#: Longest regular expression, in characters.
MAX_TEXT = 1000
#: Seconds that comparing a prompt with all the questions may take.
MATCH_TIMEOUT = 2
#: The endings of the domains that sesscred makes itself, for askpass and
#: git. A question's domain cannot have them.
RESERVED = ("sudo", "ssh", "http")

#: The parts of a template: ``{{``, ``}}``, ``{name}``, other text.
_PART = re.compile(r"(\{\{|\}\})|\{([^\W\d]\w*)\}|([^{}]+)")
#: What the domain must end with.
_ENDING = re.compile(r"\[([A-Za-z0-9._-]+)\]\Z")


class NoAnswer(ValueError):
    """The questions cannot say which password is meant; the text says
    why, and is safe to show."""


def _regex(value):
    """Check function: a regular expression."""
    value = S.nonempty_string(value)
    if len(value) > MAX_TEXT:
        raise ValueError(f"longer than {MAX_TEXT} characters")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return re.compile(value)
    except (re.error, OverflowError, RecursionError) as e:
        raise ValueError(f"not a valid regular expression: {e}") from None


def _template(value):
    """Check function: a template, as a tuple of ``(literal, group)``,
    one of them None in each."""
    value = S.nonempty_string(value)
    out, at = [], 0
    while at < len(value):
        m = _PART.match(value, at)
        if m is None:
            raise ValueError(
                "expected {group}; write {{ or }} for a brace itself"
            )
        brace, group, text = m.groups()
        text = brace[0] if brace else text
        if text and out and out[-1][0] is not None:
            out[-1] = (out[-1][0] + text, None)
        else:
            out.append((text, group))
        at = m.end()
    for text, _ in out:
        if text and _unsafe(text):
            raise ValueError(_unsafe(text))
    return tuple(out)


def _domain(value):
    """Check function: the template of a domain, whose ending is its
    own."""
    parts = _template(value)
    m = _ENDING.search(parts[-1][0] or "")
    if m is None:
        raise ValueError(
            "must end with a word of your own in brackets, such as "
            '"{path}[backup]": what a prompt says could otherwise name '
            "any password"
        )
    if m[1].lower() in RESERVED:
        raise ValueError(
            f'"[{m[1]}]" is for the passwords of sudo, ssh and git; '
            "choose another word"
        )
    return parts


for _check in (_regex, _template, _domain):
    _check.kind = "text"


#: Settings of a ``[[question]]``.
QUESTION = {
    "text": Setting(
        _regex,
        None,
        "Regular expression that the whole prompt must match, with named"
        " groups: (?P<path>/.+).",
        required=True,
    ),
    "domain": Setting(
        _domain,
        None,
        "The domain of the password; {path} is what the group captured."
        " It ends with a word of your own in brackets.",
        required=True,
    ),
    "user": Setting(
        _template,
        None,
        "The user, a text or from a group; by default your login name.",
    ),
}


@dataclass(frozen=True)
class Question:
    """One checked ``[[question]]``."""

    #: Position in its file, counting from 1.
    index: int
    #: The compiled expression.
    regex: re.Pattern
    #: The templates, as tuples of (literal text, group name), one of
    #: them None in each.
    domain: tuple
    user: Optional[tuple]
    #: The file of ``credentials.d`` (``credentials.d/NAME``), or None.
    file: Optional[str] = None
    #: Whether that file is approved, or it is the configuration file.
    #: If not, the question matches nothing.
    approved: bool = True
    #: The table as written.
    raw: dict = field(default_factory=dict, compare=False)

    def describe(self):
        """A short name, for messages."""
        where = f" of {display(self.file, 120)}" if self.file else ""
        return f"[[question]] #{self.index}{where}"


def check_question(table, index, where, problems, file=None):
    """Check a ``[[question]]`` table.

    Args:
        table: The table, as TOML gives it.
        index: Its position in the file, from 1.
        where: Its place, for the messages.
        problems: List of messages, extended.
        file: As :attr:`Question.file`.

    Returns:
        Question or None: None if it has a problem.
    """
    before = len(problems)
    values = check_table(table, QUESTION, where, problems)
    if len(problems) > before:
        return None
    known = values["text"].groupindex
    for key in ("domain", "user"):
        for _, group in values[key] or ():
            if group is not None and group not in known:
                problems.append(
                    f'{where}.{key}: text has no group "{group}"; write '
                    f"(?P<{group}>...) in it"
                )
    if len(problems) > before:
        return None
    return Question(index, values["text"], values["domain"], values["user"],
                    file, raw=table)  # fmt: skip


def _unsafe(text):
    """Why a part of a domain or user is refused, or ""."""
    if "*" in text:
        return 'contains "*", which stands for any text in the configuration'
    if any(unicodedata.category(ch) in _UNSAFE for ch in text):
        return "contains a line break, or a character that cannot be seen"
    return ""


def _filled(template, groups, what):
    """A template with its groups put in."""
    out = ""
    for text, group in template:
        if group is not None:
            text = groups.get(group)
            if not text:
                raise NoAnswer(f'the group "{group}" captured nothing')
            why = _unsafe(text)
            if why:
                raise NoAnswer(f'what the group "{group}" captured {why}')
        out += text
    if out != out.strip():
        raise NoAnswer(f"the {what} starts or ends with a space")
    return out


def fill(question, groups):
    """The password meant by a question that matched.

    Args:
        question: The :class:`Question`.
        groups: What its groups captured, by name.

    Returns:
        tuple: ``(domain, user)``; the user is None if the question does
        not say it.

    Raises:
        NoAnswer: A value could name another credential than the one
            meant, or none.
    """
    domain = _filled(question.domain, groups, "domain")
    user = None
    if question.user is not None:
        user = _filled(question.user, groups, "user")
    try:
        return check_domain(domain), check_user(user)
    except UsageError as e:
        raise NoAnswer(str(e)) from None


def _first(questions, prompt):
    """The first match, as ``[position, groups]``, or None."""
    for i, q in enumerate(questions):
        m = q.regex.fullmatch(prompt)
        if m:
            return [i, m.groupdict()]
    return None


def match(questions, prompt, timeout=MATCH_TIMEOUT):
    """Find the first question that a prompt matches.

    The expressions run in a child process, killed after ``timeout``: a
    thread could not be stopped, and would hold the interpreter.

    Args:
        questions: The :class:`Question` objects, in order.
        prompt: The prompt, stripped.

    Returns:
        tuple or None: The question, and what its groups captured.

    Raises:
        NoAnswer: The prompt is too long, or it took too long.
    """
    if not questions:
        return None
    if len(prompt) > MAX_PROMPT:
        raise NoAnswer(f"the question is longer than {MAX_PROMPT} characters")
    try:
        found = _in_child(lambda: _first(questions, prompt), timeout)
    except TimeoutError:
        raise NoAnswer(
            f"comparing it with your [[question]] tables took more than "
            f"{timeout} seconds"
        ) from None
    except (OSError, ValueError) as e:
        raise NoAnswer(
            f"it could not be compared with your [[question]] tables "
            f"({type(e).__name__})"
        ) from None
    if found is None:
        return None
    return questions[found[0]], found[1]


def _in_child(work, timeout):
    """Return what ``work`` returns (JSON values), run in a child.

    Raises:
        TimeoutError: It took too long; the child was killed.
        ValueError: It failed.
        OSError: There can be no child.
    """
    r, w = os.pipe()
    try:
        pid = os.fork()
    except OSError:
        os.close(r)
        os.close(w)
        raise
    if pid == 0:
        try:
            # Should this process be killed, the child ends by itself.
            seconds = int(timeout) + 1
            resource.setrlimit(resource.RLIMIT_CPU, (seconds, seconds))
            os.close(r)
            data = json.dumps(work()).encode("ascii")
            while data:
                data = data[os.write(w, data) :]
            os._exit(0)
        finally:
            os._exit(1)
    os.close(w)
    data, ended = b"", False
    deadline = time.monotonic() + timeout
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([r], [], [], left)[0]:
                raise TimeoutError
            piece = os.read(r, 65536)
            if not piece:
                ended = True
                break
            data += piece
    finally:
        os.close(r)
        if not ended:
            os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    return json.loads(data)
