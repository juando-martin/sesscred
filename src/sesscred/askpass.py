# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""``sesscred-askpass``: the SUDO_ASKPASS / SSH_ASKPASS helper (DESIGN §13).

``sudo -A`` and ``ssh`` run the helper with the prompt text as its only
argument and read the answer from its standard output. The helper works
out what is asked (:func:`classify`):

- sudo's password prompt, in any language → domain ``HOST[sudo]``;
- ssh's ``user@host's password:`` → ``host[ssh]``;
- the key passphrase prompts of ssh and ssh-add → ``/path/to/key[ssh]``;
- yes/no questions (host keys, agent confirmation) → a yes/no dialog;
- a question of the user's ``[[question]]`` tables → the domain they say
  (:mod:`sesscred.questions`);
- anything else (including sudo's further PAM questions, such as a
  one-time code) → a plain text dialog, never cached.

Passwords go through the normal query flow, with the requester chain
starting at sudo or ssh. When sudo or ssh runs the helper again for a
credential it already gave that process, the previous answer was
wrong, so the query is a retry (:func:`answered`, :func:`remember`).

When standard output is a terminal (the helper run by hand: sudo and
ssh always read it through a pipe), secrets are printed masked.

``--help`` (``-h``) and ``--version`` (``-V``) count only as the whole
and only argument; any other text is a question, also one that begins
with ``-``. ``$SESSCRED_CONFIG`` selects the configuration and
``SESSCRED_VERBOSE=1`` explains on stderr.
"""

import json
import logging
import os
import pwd
import re
import socket
import sys
import time
from dataclasses import dataclass
from typing import Optional

log = logging.getLogger("sesscred")

#: Pattern of ssh's password prompt, ``user@host's password:``. Like
#: ssh, the host is what follows the last ``@`` (logins may contain one).
SSH_PASSWORD = re.compile(r"(?P<user>\S+)@(?P<host>[^@'\s]+)'s password:\s*")
#: Pattern of ssh's keyboard-interactive prompt, ``(user@host) Password:``.
SSH_KBD = re.compile(
    r"\((?P<user>[^\s()]+)@(?P<host>[^@)\s]+)\)\s*password:\s*",
    re.IGNORECASE,
)
#: Pattern of the key passphrase prompts of ssh and ssh-add, including
#: ssh-add's prompt after a wrong passphrase. A path given without
#: quotes is absolute, or relative without spaces.
SSH_KEY = re.compile(
    r"(?:Enter passphrase|(?P<bad>Bad passphrase, try again)) for "
    r"(?:key '(?P<quoted>.+)'|(?P<plain>/.+?|[^\s/']\S*))"
    r"(?: \(will confirm each use\))?:\s*"
)
#: Prompts for a user name, whose answer is shown while typed (git asks
#: ``Username for 'https://host':`` through SSH_ASKPASS).
USERNAME = re.compile(r"(user\s*name|login)\b", re.IGNORECASE)
#: Seconds in which the same question of a ``[[question]]``, asked again
#: by the same process, means that the last answer was wrong. sudo and
#: ssh have no such limit: they ask again for no other reason.
ASKED_AGAIN = 600
#: Seconds to wait for the lock of the state files (held only to read and
#: write a small file).
STATE_WAIT = 5
#: Shown instead of a secret when standard output is a terminal.
MASK = "********"
#: Pattern of ssh's yes/no questions, for versions without SSH_ASKPASS_PROMPT.
SSH_YES_NO = re.compile(r"\(yes/no(/\[fingerprint\])?\)\?\s*$")


@dataclass(frozen=True)
class Kind:
    """What a prompt asks for."""

    #: ``"password"``, ``"confirm"``, ``"notify"`` or ``"text"``.
    action: str
    #: Domain of a password, else None.
    domain: Optional[str] = None
    #: User of a password, else None.
    user: Optional[str] = None
    #: True if the prompt itself says the previous answer was wrong
    #: (ssh-add's "Bad passphrase, try again").
    retry: bool = False
    #: The :class:`~sesscred.questions.Question` that said so, or None.
    question: Optional[object] = None


def login_name():
    """The invoking user's login name (the UID if it has none)."""
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return str(os.getuid())


def short_hostname():
    """The host name without its domain part."""
    return socket.gethostname().split(".")[0]


def sudo_user(prompt):
    """Find the account a sudo prompt asks about, in any language.

    The last word before the final colon is taken if it is an existing
    account (``[sudo] password for alice:``, ``[sudo] contraseña para
    alice:``); otherwise the invoking user, whose password sudo asks for
    by default.

    Args:
        prompt: The prompt text.

    Returns:
        str: The user name.
    """
    words = prompt.strip().rstrip(":").split()
    if words:
        candidate = words[-1].strip(":")
        try:
            pwd.getpwnam(candidate)
            return candidate
        except KeyError:
            pass
    return login_name()


def is_sudo(parent):
    """True if the parent process is sudo, or ``sudoedit``, its other
    name.

    Judged from its command name and ``argv[0]``, since sudo's
    executable cannot be read (it runs as root).

    Args:
        parent: The parent :class:`~sesscred.process.Process`, or None.
    """
    if parent is None:
        return False
    names = {parent.comm, os.path.basename(parent.path)}
    if parent.argv:
        names.add(os.path.basename(parent.argv[0]))
    return not names.isdisjoint(("sudo", "sudoedit"))


def classify(prompt, parent, env):
    """Decide what a prompt asks for (DESIGN §13.1).

    ``SSH_ASKPASS_PROMPT`` (set by OpenSSH 8.4 and later) decides first:
    ``confirm`` is a yes/no question, ``none`` a notification. Then a
    sudo parent means sudo's password, whatever the prompt's language;
    so does a prompt starting with ``[sudo]`` when the parent cannot be
    read (``/proc`` mounted with ``hidepid``). :func:`run` then tells
    the password from further PAM questions. Then ssh's prompts are
    recognised by their (untranslated) text; relative key paths are
    made absolute with the parent's working directory.

    Args:
        prompt: The prompt text.
        parent: The helper's parent process, or None.
        env: The environment mapping.

    Returns:
        Kind: The action, and the domain and user of a password.
    """
    mode = env.get("SSH_ASKPASS_PROMPT", "")
    if mode == "confirm":
        return Kind("confirm")
    if mode == "none":
        return Kind("notify")
    text = prompt.strip()
    if is_sudo(parent) or (parent is None and text.startswith("[sudo]")):
        return Kind("password", f"{short_hostname()}[sudo]", sudo_user(prompt))
    for regex in (SSH_PASSWORD, SSH_KBD):
        m = regex.fullmatch(text)
        if m:
            return Kind("password", f"{m['host']}[ssh]", m["user"])
    m = SSH_KEY.fullmatch(text)
    if m:
        path = m["quoted"] or m["plain"]
        cwd = parent.cwd if parent is not None else None
        if not os.path.isabs(path) and cwd:
            path = os.path.normpath(os.path.join(cwd, path))
        return Kind(
            "password", f"{path}[ssh]", login_name(), retry=bool(m["bad"])
        )
    if SSH_YES_NO.search(text):
        return Kind("confirm")
    return Kind("text")


def configured(prompt, questions):
    """Decide what a prompt asks for by the ``[[question]]`` tables, for
    one that :func:`classify` does not know.

    Args:
        prompt: The prompt text.
        questions: The :class:`~sesscred.questions.Question` objects,
            in order. With none, no child process is started.

    Returns:
        Kind: A password, or ``Kind("text")`` if none matches.

    Raises:
        sesscred.questions.NoAnswer: They cannot say which password is
            meant, or the one that matches is in a file not approved: the
            user must know why it does not work, so it is not passed over.
    """
    from .config import how_to_approve
    from .questions import NoAnswer, fill, match

    found = match(questions, prompt.strip())
    if found is None:
        return Kind("text")
    question, groups = found
    if not question.approved:
        raise NoAnswer(
            f"{question.describe()} matches, but that file is not approved. "
            + how_to_approve(question.file)
        )
    try:
        domain, user = fill(question, groups)
    except NoAnswer as e:
        raise NoAnswer(f"{question.describe()} matches, but {e}") from None
    if user is None:
        user = login_name()
    return Kind("password", domain, user, question=question)


# Retry detection --------------------------------------------------------


def _state_path(runtime, parent):
    """The retry-state file of a parent process (PID and start time)."""
    return runtime / f"askpass-{parent.pid}-{parent.start}.json"


def cleanup(runtime, alive):
    """Remove the retry-state files of processes that no longer exist.

    Args:
        runtime: The runtime directory.
        alive: Function ``(pid, start) -> bool``, normally
            :func:`sesscred.process.is_alive`.
    """
    for path in runtime.glob("askpass-*-*.json"):
        try:
            _, pid, start = path.stem.split("-")
            if not alive(int(pid), int(start)):
                path.unlink()
        except (ValueError, OSError):
            continue


def answered(runtime, parent, within=None):
    """Return what the helper already answered for ``parent``.

    sudo and ssh run the helper again, from the same process, after a
    wrong password. The state file holds only domains, users and prompt
    texts, never passwords, and is keyed by PID and start time so a
    reused PID is not mistaken for the same process.

    Args:
        runtime: The runtime directory.
        parent: The parent :class:`~sesscred.process.Process`.
        within: Only what was answered in the last so many seconds.

    Returns:
        list: ``(domain, user, prompt)`` tuples, oldest first; empty if
        there is no state file or it cannot be read.

    Raises:
        sesscred.errors.SessionError: The state file is not private.
    """
    from .runtime import read_private

    try:
        raw = read_private(_state_path(runtime, parent))
        records = json.loads(raw) if raw else []
    except (ValueError, OSError):
        return []
    if not isinstance(records, list):
        return []
    return [tuple(r[:3]) for r in _records(records, within)]


def _records(records, within=None):
    """The valid ones of the records read from a state file: domain,
    user, prompt and the time (none in files of 0.12)."""
    now = time.time()
    return [
        r
        for r in records
        if isinstance(r, list)
        and len(r) in (3, 4)
        and all(isinstance(x, str) for x in r[:3])
        and all(isinstance(x, (int, float)) for x in r[3:])
        and (within is None or (len(r) == 4 and now - r[3] <= within))
    ]


def remember(runtime, parent, domain, user, prompt):
    """Record that ``parent`` was given a password for (domain, user).

    Every answer is recorded, also to the same prompt: their number is
    the attempt, which tells an accepted password from sudo giving up
    (DESIGN §7a.3). Only answered prompts are: a refused or cancelled query
    makes ssh ask again, which must not count as a wrong password.

    Args:
        runtime: The runtime directory.
        parent: The parent :class:`~sesscred.process.Process`.
        domain: The domain asked for.
        user: The user asked for.
        prompt: The prompt text, stripped.

    Returns:
        list: The record, for :func:`unremember`.

    Raises:
        sesscred.errors.SessionError: The state file is not private, or
            its lock cannot be had.
        OSError: The state file cannot be written.
    """
    record = [domain, user, prompt, time.time()]
    _change(runtime, parent, lambda records: [*records, record])
    return record


def unremember(runtime, parent, record):
    """Take back a record of :func:`remember`: the password could not be
    printed. Raises as it does."""

    def without(records):
        if record in records:
            records.remove(record)
        return records

    _change(runtime, parent, without)


def _change(runtime, parent, change):
    """Change the records of a parent process, under a lock: two helpers
    may answer it at the same time."""
    from .runtime import FileLock, read_private, write_private

    path = _state_path(runtime, parent)
    with FileLock(runtime / "askpass.lock", STATE_WAIT, "askpass lock"):
        try:
            raw = read_private(path)
            records = json.loads(raw) if raw else []
        except (ValueError, OSError):
            records = []
        records = _records(records) if isinstance(records, list) else []
        write_private(path, json.dumps(change(records)).encode())


def is_sudo_password(prompt, earlier):
    """Tell sudo's password prompt from further PAM questions.

    sudo replaces PAM's password prompt with its own, which starts with
    ``[sudo]`` unless configured otherwise. Other PAM questions (a
    one-time code, say) come through unchanged, after the password.

    Args:
        prompt: The prompt text, stripped.
        earlier: :func:`answered` for the sudo process.

    Returns:
        bool: True for a ``[sudo]`` prompt, the first prompt, or the
        same text as an answered password prompt (a retry).
    """
    if prompt.startswith("[sudo]"):
        return True
    asked = [p for domain, _, p in earlier if domain.endswith("[sudo]")]
    return not asked or prompt in asked


# Entry point ------------------------------------------------------------


def run(prompt, *, config=None, name=None):
    """Answer one askpass prompt.

    Prints the answer and a newline on standard output (secrets are
    masked when it is a terminal). Errors are logged; they never escape.

    Args:
        prompt: The prompt text given by sudo or ssh.
        config: Configuration file instead of the default.
        name: Cache name instead of ``session.name``.

    Returns:
        int: 0 with an answer (including "yes"); 1 without one, for a
        refused yes/no question (``no`` is printed too) or on error.
    """
    from .config import load
    from .engine import TITLE, Asker, Engine
    from .errors import SesscredError
    from .process import is_alive, process_chain
    from .questions import NoAnswer
    from .runtime import runtime_dir
    from .ui import Notice, Text, YesNo
    from .values import has_line_break

    try:
        cfg = load(config)
        raw = process_chain(os.getppid())
        parent = raw[0] if raw else None
        kind = classify(prompt, parent, os.environ)
        text = prompt.strip()
        notes = ()
        if kind.action == "text" and not is_sudo(parent):
            try:
                kind = configured(prompt, cfg.questions)
            except NoAnswer as e:
                notes = (f"No stored password is used: {e}",)
                log.warning("%s", notes[0])
        # sudo and ssh read the answer through a pipe: a terminal means
        # the helper was run by hand, which is never a retry.
        by_hand = sys.stdout.isatty()
        runtime = None
        earlier = []
        if kind.action == "password" and parent is not None and not by_hand:
            runtime = runtime_dir()
            cleanup(runtime, is_alive)
            earlier = answered(runtime, parent)
            if is_sudo(parent) and not is_sudo_password(text, earlier):
                kind = Kind("text")  # another PAM question: never cached
        asker = None
        if runtime is not None:
            # sudo and ssh ask again after a wrong password: a pending
            # save waits for them (DESIGN §7a).
            attempt = 1 + sum(
                (d, u) == (kind.domain, kind.user) for d, u, _ in earlier
            )
            if kind.question is None:
                asker = Asker(parent.pid, parent.start, True, attempt)
            else:
                # Its program may end after a wrong password as after a
                # right one: that proves nothing.
                asker = Asker(parent.pid, parent.start, unproved=True)
        engine = Engine(
            cfg,
            name=name,
            start_pid=os.getppid(),
            asker=asker,
            record_handouts=asker is not None,
            question=text if kind.question is not None else None,
        )
        log.debug("askpass: %s %s", kind.action, kind.domain or "")

        if kind.action in ("confirm", "notify", "text"):
            if engine.ui is None:
                log.warning("no dialog available")
                return 1
            ask = dict(
                title=TITLE,
                timeout=cfg.timeout,
                details=engine._details(notes=notes),
                message=text or "Input requested",
            )
            if kind.action == "confirm":
                if engine.ask(YesNo(**ask)) is True:
                    sys.stdout.write("yes\n")
                    return 0
                sys.stdout.write("no\n")
                return 1  # ssh treats empty output as "yes": fail closed
            if kind.action == "notify":
                engine.ask(Notice(**ask))
                return 0
            secret = not USERNAME.match(text)
            answer = engine.ask(Text(secret=secret, **ask))
            if answer is None:
                return 1
            shown = MASK if by_hand and secret else answer
            sys.stdout.write(shown + "\n")
            return 0

        if kind.question is None:
            retry = kind.retry or any(
                (d, u) == (kind.domain, kind.user) for d, u, _ in earlier
            )
        else:
            # Two questions may well mean one password.
            retry = runtime is not None and (
                (kind.domain, kind.user, text)
                in answered(runtime, parent, ASKED_AGAIN)
            )
        if retry:
            log.debug("askpass: the previous answer was wrong: retry")
        result = engine.get(kind.domain, kind.user, retry=retry)
        if not result.ok:
            log.warning("%s", result.message)
            return 1
        password = result.credential.password
        if has_line_break(password):
            # They would take its first line for the password.
            log.error("the password for %s has a line break: not given",
                      kind.domain)  # fmt: skip
            return 1
        # Recorded first: the program may ask again as soon as it reads
        # the answer.
        record = None
        if runtime is not None:
            try:
                record = remember(runtime, parent, kind.domain, kind.user,
                                  text)  # fmt: skip
            except (SesscredError, OSError) as e:
                log.warning("cannot record the answer: %s", e)
        try:
            sys.stdout.write((MASK if by_hand else password) + "\n")
            sys.stdout.flush()
        except BaseException:  # terminated, too
            if record is not None:
                unremember(runtime, parent, record)
            raise
        return 0
    except (SesscredError, OSError) as e:
        log.error("%s", e)
        return 1


#: What ``--help`` prints.
USAGE = """\
usage: sesscred-askpass PROMPT
       sesscred-askpass --help | --version

Answers one question of sudo, ssh or another program that uses an askpass
helper: sudo and ssh run it with the question, and read the answer from its
standard output. To use it:

  export SUDO_ASKPASS="$(command -v sesscred-askpass)"     # for sudo -A
  export SSH_ASKPASS="$(command -v sesscred-askpass)"
  export SSH_ASKPASS_REQUIRE=prefer

$SESSCRED_CONFIG names another configuration file; SESSCRED_VERBOSE=1
explains on stderr what happens. Exit status: 0 answered, 1 no answer.
"""


def main(argv=None):
    """Entry point of ``sesscred-askpass PROMPT``; return the exit status.

    Hardens the process like the command does (no core dumps, dialog
    children killed when terminated).

    Args:
        argv: Arguments without the program name; default
            ``sys.argv[1:]``.
    """
    from .cli import env_flag, print_information, setup_logging
    from .hardening import Terminated, harden

    argv = sys.argv[1:] if argv is None else argv
    if print_information(argv, "sesscred-askpass", USAGE):
        return 0
    harden()
    setup_logging(env_flag(os.environ.get("SESSCRED_VERBOSE")))
    prompt = argv[0] if argv else ""
    try:
        return run(prompt)
    except (Terminated, KeyboardInterrupt):
        return 1


if __name__ == "__main__":
    sys.exit(main())
