# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Terminal dialog, ``tty``.

Talks to ``/dev/tty``, the controlling terminal, never to standard input
or output, which carry the command's data (``$(sesscred get ...)``).
Passwords are read with echo off. Pending input is discarded before a
yes/no question, so keystrokes typed earlier cannot answer it. Every
read gives up at the request's timeout.
"""

import os
import select
import termios
import time

from . import ABORT, ALWAYS, CHOICE, EXTRA, MORE, NO, YES, Answer, Prompter
from ..values import display

#: The controlling terminal device.
TTY = "/dev/tty"


def extra_key(label):
    """The key of a third answer: ``s`` for "… this session", else the
    label's first letter (``t`` for "Try again") when free, else ``s``.
    """
    first = label.strip()[:1].lower()
    if "session" in label.lower() or not first.isalpha() or first in "ymn":
        return "s"
    return first


class Cancelled(Exception):
    """The user cancelled, input ended, or the timeout passed."""


#: What ends a dialog as cancelled: the user, the timeout, or a terminal
#: that went away (termios.error is not an OSError).
_FAILED = (Cancelled, KeyboardInterrupt, OSError, termios.error)


class _Terminal:
    """An open ``/dev/tty`` with a deadline for all reads."""

    def __init__(self, timeout):
        self.fd = os.open(TTY, os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
        self.deadline = time.monotonic() + timeout

    def close(self):
        """Close the terminal."""
        os.close(self.fd)

    def write(self, text):
        """Write text, turning newlines into CR LF for raw-ish modes."""
        data = text.replace("\n", "\r\n").encode("utf-8", "replace")
        while data:
            n = os.write(self.fd, data)
            data = data[n:]

    def say(self, text):
        """Write a closing message; a terminal that went away (hung up)
        is ignored."""
        try:
            self.write(text)
        except OSError:
            pass

    def flush_input(self):
        """Discard input typed but not yet read."""
        try:
            termios.tcflush(self.fd, termios.TCIFLUSH)
        except termios.error:
            pass

    def readline(self, echo):
        """Read one line, with or without echo.

        The terminal settings are restored afterwards, even on error.

        Raises:
            Cancelled: End of input or the deadline passed.
        """
        old = None
        try:
            old = termios.tcgetattr(self.fd)
        except termios.error:
            pass
        if old is not None and not echo:
            new = list(old)
            new[3] &= ~(termios.ECHO | termios.ECHONL)
            new[3] |= termios.ICANON | termios.ISIG
            termios.tcsetattr(self.fd, termios.TCSAFLUSH, new)
        buf = b""
        try:
            while not buf.endswith(b"\n"):
                left = self.deadline - time.monotonic()
                if left <= 0:
                    raise Cancelled
                ready, _, _ = select.select([self.fd], [], [], left)
                if not ready:
                    raise Cancelled
                chunk = os.read(self.fd, 1024)
                if not chunk:  # end of input (Ctrl-D on an empty line)
                    raise Cancelled
                buf += chunk
        finally:
            if old is not None and not echo:
                try:
                    termios.tcsetattr(self.fd, termios.TCSAFLUSH, old)
                except termios.error:
                    pass  # hung up: nothing left to restore
                self.say("\n")
        return buf[:-1].decode("utf-8", "replace").rstrip("\r")


def _open(req):
    """Open the terminal for a request; None if there is none."""
    try:
        return _Terminal(req.timeout)
    except OSError:
        return None


class TtyPrompter(Prompter):
    """Dialogs on the controlling terminal.

    Ctrl-C, end of input (Ctrl-D) or the timeout cancel; for yes/no
    questions only ``y`` or ``yes`` answer "yes".
    """

    name = "tty"
    has_more = True
    has_always = True

    @classmethod
    def usable(cls):
        """True if ``/dev/tty`` can be opened (there is a controlling
        terminal)."""
        try:
            fd = os.open(TTY, os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
        except OSError:
            return False
        os.close(fd)
        return True

    def _header(self, term, req):
        """Write the title and the request's lines."""
        term.write("\n" + "\n".join([f"[{req.title}]"] + req.lines()) + "\n")

    def ask_credentials(self, req):
        """Ask ``User:`` (unless fixed) and ``Password:`` (no echo;
        ``Passphrase:`` for an ssh key);
        then, if offered, whether to allow it for this session."""
        term = _open(req)
        if term is None:
            return None
        try:
            self._header(term, req)
            user = req.user
            if user is None:
                term.write("User: ")
                user = term.readline(echo=True).strip()
            term.write(f"{req.secret}: ")
            password = term.readline(echo=False)
            session = False
            if req.offer_session:
                term.flush_input()  # a pasted line must not answer
                term.write("Allow this requester for the session? [y/N] ")
                try:
                    reply = term.readline(echo=True).strip().lower()
                except Cancelled:  # unanswered: once; Ctrl-C cancels
                    term.say("\n")
                    reply = ""
                session = reply in ("y", "yes")
            return Answer(user, password, session)
        except _FAILED:
            term.say("\nCancelled.\n")
            return None
        finally:
            term.close()

    def confirm(self, req):
        """Ask ``Allow? [y/N]`` after discarding pending input."""
        return self.choose(req) == YES

    def choose(self, req, extra=None, more=None, always=None):
        """Ask ``Allow? [y/N]``, with a key for the extra answer
        (:func:`extra_key`), ``m`` for ``more`` and ``a`` for
        ``always``; the default is named when it is not Deny
        (``[y/c/N=Try again]``). Pending input is discarded first. No
        terminal is no answer."""
        term = _open(req)
        if term is None:  # the terminal went away: no answer
            return ABORT
        try:
            self._header(term, req)
            term.flush_input()  # earlier keystrokes must not answer
            accept = display(req.accept, 40)
            keys = "y"
            extra_letter = extra_key(extra) if extra else None
            choices = ((extra_letter, extra), ("m", more), ("a", always))
            for key, label in choices:
                if label:
                    term.write(f"({key}: {display(label, 60)})\n")
                    keys += "/" + key
            reject = display(req.reject, 40)
            default = "N" if reject == "Deny" else f"N={reject}"
            term.write(f"{accept}? [{keys}/{default}] ")
            answer = term.readline(echo=True).strip().lower()
            if answer in ("y", "yes"):
                return YES
            if extra and answer == extra_letter:
                return EXTRA
            if more and answer == "m":
                return MORE
            if always and answer == "a":
                return ALWAYS
            return NO
        except _FAILED:
            term.say("\nNo answer.\n")
            return ABORT
        finally:
            term.close()

    def show_form(self, req, fields):
        """One line per field, the suggestion in brackets (Enter keeps
        it), the choices listed above."""
        term = _open(req)
        if term is None:
            return None
        try:
            self._header(term, req)
            term.write(
                "(Enter keeps the value in brackets; Ctrl-C cancels.)\n"
            )
            out = []
            for f in fields:
                if f.kind == CHOICE and f.choices:
                    names = ", ".join(display(c, 60) for c in f.choices)
                    term.write(f"  {display(f.label, 60)} choices: {names}\n")
                default = display(f.default, 200)
                hint = f" [{default}]" if default else ""
                term.write(f"{display(f.label, 60)}{hint}: ")
                out.append(term.readline(echo=True))
            return out
        except _FAILED:
            term.say("\nCancelled.\n")
            return None
        finally:
            term.close()

    def ask_text(self, req, secret=True):
        """Ask for one line, hidden when ``secret``."""
        term = _open(req)
        if term is None:
            return None
        try:
            self._header(term, req)
            term.write("> ")
            return term.readline(echo=not secret)
        except _FAILED:
            term.say("\nCancelled.\n")
            return None
        finally:
            term.close()

    def notify(self, req):
        """Write the message and return at once."""
        term = _open(req)
        if term is None:
            return
        try:
            self._header(term, req)
        finally:
            term.close()
