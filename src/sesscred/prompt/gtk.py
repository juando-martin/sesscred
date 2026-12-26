# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""sesscred's own GTK3 dialogs (DESIGN §7.1a, §12.9), as a
:class:`~sesscred.prompt.Prompter`.

Each dialog is :mod:`sesscred.prompt.gtkdialog` run as a child process
of the same Python, with the same packages but not the current
directory on its path (``-P``): the request goes as JSON on its
standard input, the answer comes back on its standard output, and it is
killed a few seconds after its timeout, like the other dialog tools.
Anything unclear is no answer.
"""

import glob
import importlib.util
import json
import logging
import os
import subprocess
import sys

from ..values import display
from . import (
    ABORT,
    ALWAYS,
    EXTRA,
    MESSAGE_LINES,
    MORE,
    NO,
    YES,
    Answer,
    CannotShow,
    Prompter,
    has_display,
)
from .gtkdialog import NO_DISPLAY
from .gui import GRACE, Focus, tool_environment

log = logging.getLogger("sesscred")

#: Where GObject introspection data is looked for, besides
#: ``$GI_TYPELIB_PATH``.
TYPELIB_DIRS = (
    "/usr/lib/girepository-1.0",
    "/usr/lib/*/girepository-1.0",
    "/usr/lib64/girepository-1.0",
    "/usr/local/lib/girepository-1.0",
    "/usr/local/lib/*/girepository-1.0",
)
#: The program run, given the directory that holds the package.
BOOT = (
    "import sys; sys.path.insert(0, sys.argv[1]); "
    "from sesscred.prompt.gtkdialog import main; sys.exit(main())"
)


def have_gtk():
    """True if PyGObject and GTK3's introspection data are installed,
    and the dialog can be run with them (cheap: nothing is loaded)."""
    exe = sys.executable
    # Inside another program, sys.executable may not be a Python at all.
    if not exe or not os.path.basename(exe).startswith("python"):
        return False
    if importlib.util.find_spec("gi") is None:
        return False
    dirs = list(TYPELIB_DIRS)
    dirs += [d for d in os.environ.get("GI_TYPELIB_PATH", "").split(":") if d]
    return any(glob.glob(os.path.join(d, "Gtk-3.0.typelib")) for d in dirs)


def _request(req):
    """The request as the dialog takes it, every text sanitised."""
    message = req.message.replace("\r\n", "\n").split("\n")
    lines = [display(line, 600) for line in message[:MESSAGE_LINES]]
    if len(message) > MESSAGE_LINES:
        lines.append("…")
    return {
        "title": display(req.title, 120),
        "message": lines,
        "details": [display(d, 1600) for d in req.details],
        "timeout": int(req.timeout),
        "accept": display(req.accept, 60),
        "reject": display(req.reject, 60),
        "user": None if req.user is None else display(req.user, 200),
        "secret": req.secret,
        "offer_session": bool(req.offer_session),
        "offer_stored": bool(req.offer_stored),
        "open_details": bool(req.open_details),
    }


class GtkPrompter(Prompter):
    """Dialogs of sesscred's own, in GTK3."""

    name = "gtk"
    has_always = True
    has_stored = True
    has_details_button = True
    #: :meth:`choose` shows "for this session" and "always…" as a
    #: Remember choice, given ``remember=True``.
    has_remember = True

    def __init__(self):
        #: The action chosen with "always…" (``"allow"`` or ``"deny"``)
        #: by the last :meth:`choose` that answered :data:`ALWAYS`.
        self.always_action = None

    @classmethod
    def usable(cls):
        """True if there is a display and GTK3 can be loaded."""
        return has_display() and have_gtk()

    def run(self, request, timeout):
        """Show a dialog; return its answer, or ``"abort"`` if there
        is none (it failed, was killed, or said something unclear).

        Raises:
            CannotShow: The display could not be opened.
        """
        package = os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))))  # fmt: skip
        try:
            proc = subprocess.Popen(
                [sys.executable, "-P", "-c", BOOT, package],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, encoding="utf-8",
                errors="replace", env=tool_environment(),
            )  # fmt: skip
        except OSError:
            return ABORT
        focus = Focus(proc.pid)
        with proc:
            try:
                out, _ = proc.communicate(
                    json.dumps(request), timeout=timeout + GRACE
                )
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                return ABORT
            except BaseException:  # SIGTERM, Ctrl-C: no dialog left
                proc.kill()
                raise
            finally:
                focus.stop()
        if proc.returncode == NO_DISPLAY:
            raise CannotShow("the display cannot be opened")
        if proc.returncode != 0:
            log.debug("gtk dialog: exit status %s", proc.returncode)
            return ABORT
        try:
            return json.loads(out)["answer"]
        except (ValueError, KeyError, TypeError):
            return ABORT

    def choose(self, req, extra=None, more=None, always=None,
               remember=False):  # fmt: skip
        """A question, Deny focused; with ``remember``, a Remember
        choice of no, the extra answer and ``always``."""
        self.always_action = None
        answer = self.run({
            "kind": "choose", "req": _request(req),
            "extra": extra and display(extra, 60),
            "more": more and display(more, 60),
            "always": always and display(always, 60),
            "remember": bool(remember), "extra_safe": req.extra_safe,
        }, req.timeout)  # fmt: skip
        if answer == "yes":
            return YES
        if answer == "extra" and extra:
            return EXTRA
        if answer == "more" and more:
            return MORE
        if answer in ("always-allow", "always-deny") and always:
            self.always_action = answer[len("always-") :]
            return ALWAYS
        if answer == "no":
            return NO
        return ABORT

    def confirm(self, req):
        """A question with Allow and Deny, Deny focused."""
        return self.choose(req) == YES

    def ask_credentials(self, req):
        """User (unless fixed), password, and the session choice if
        offered."""
        answer = self.run({"kind": "credentials", "req": _request(req)},
                          req.timeout)  # fmt: skip
        if not isinstance(answer, dict):
            return None
        if answer.get("stored") is True and req.offer_stored:
            user = req.user if req.user is not None else ""
            return Answer(user, "", answer.get("session") is True,
                          stored=True)  # fmt: skip
        user, password = answer.get("user"), answer.get("password")
        if req.user is not None:
            user = req.user
        if not isinstance(user, str) or not isinstance(password, str):
            return None
        return Answer(user.strip(), password,
                      answer.get("session") is True)  # fmt: skip

    def ask_lookup(self, req, stores, store, text, problem=None):
        """The store (a choice) and the text to find the entry by."""
        names = [display(n, 60) for n, _ in stores]
        answer = self.run({
            "kind": "lookup", "req": _request(req),
            "stores": [{"name": display(n, 60), "hint": display(h, 300)}
                       for n, h in stores],
            "store": display(store, 60), "text": display(text, 1000),
            "problem": None if problem is None else display(problem, 600),
        }, req.timeout)  # fmt: skip
        if not isinstance(answer, dict):
            return None
        name, typed = answer.get("store"), answer.get("text")
        if name not in names or not isinstance(typed, str):
            return None
        return stores[names.index(name)][0], typed.strip()

    def ask_pick(self, req, entries, blocks, affects=None):
        """One of the entries, and Remember: ticked at first unless its
        block would change other requests too."""
        answer = self.run({
            "kind": "pick", "req": _request(req),
            "entries": [display(e, 200) for e in entries],
            "blocks": None if blocks is None else [
                [display(line, 300) for line in b.splitlines()[:40]]
                for b in blocks],
            "affects": None if affects is None else [
                display(a, 600) for a in affects],
        }, req.timeout)  # fmt: skip
        if not isinstance(answer, dict):
            return None
        index, remember = answer.get("index"), answer.get("remember")
        if type(index) is not int or not 0 <= index < len(entries):
            return None
        return index, remember is True and blocks is not None

    def ask_text(self, req, secret=True):
        """Free text, hidden if ``secret``."""
        answer = self.run(
            {"kind": "text", "req": _request(req), "secret": bool(secret)},
            req.timeout,
        )
        return answer if isinstance(answer, str) else None

    def show_form(self, req, fields):
        """The editable fields once; their raw values, or None."""
        answer = self.run({
            "kind": "form", "req": _request(req),
            "fields": [{
                "label": display(f.label, 60), "kind": f.kind,
                "default": display(f.default, 300),
                "choices": [display(c, 300) for c in f.choices],
            } for f in fields],
        }, req.timeout)  # fmt: skip
        if not isinstance(answer, list) or not all(
            isinstance(v, str) for v in answer
        ):
            return None
        return answer

    def notify(self, req):
        """A message, until closed or its timeout."""
        self.run({"kind": "notify", "req": _request(req)}, req.timeout)
