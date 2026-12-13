# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Graphical dialogs through zenity, kdialog or yad (DESIGN §12.9).

Each dialog runs the tool as a child process and waits for it. Safety
rules:

- Text reaching a dialog is sanitised (:meth:`Request.lines
  <sesscred.prompt.Request.lines>`) and escaped for the tool: zenity and
  yad interpret Pango markup and backslash escapes in ``--text``
  (:func:`pango`); kdialog shows ``<qt>`` text as HTML (:func:`qt`).
- Passwords travel only on the tool's standard output, never in its
  arguments, which other processes can read.
- Yes/no questions default to "no"; any exit status but 0, a timeout,
  or failing to start the tool means "no" or "cancelled".
- The tools run without the variables that change their answers:
  zenity maps exit statuses from ``ZENITY_*`` and ``DIALOG_*`` (so
  ``DIALOG_TIMEOUT=0`` would make a timeout "yes"), and yad adds
  ``YAD_OPTIONS`` to its arguments (``--escape-ok``).
- The tool's own timeout is backed by killing it a few seconds later.
- Focus: window managers may open a dialog started from a terminal or a
  background process without keyboard focus (focus-stealing
  prevention). On X11 with ``xdotool`` installed, the dialog's window is
  found by its process and activated (:class:`Focus`); this sends no
  secret anywhere and changes nothing when it fails.
"""

import html
import logging
import os
import subprocess
import threading

from ..values import display
from . import (
    ABORT,
    ALWAYS,
    CHOICE,
    EXTRA,
    MORE,
    NO,
    YES,
    Answer,
    Prompter,
    as_argument,
    have_program,
    has_display,
)

log = logging.getLogger("sesscred")

#: Exit statuses of zenity and yad when their ``--timeout`` passed.
ZENITY_TIMEOUT, YAD_TIMEOUT = 5, 70


def _no_answer(status, timeout=None):
    """True if a dialog's exit status is no answer: not run or killed
    (None), its own timeout passed, killed by a signal, or an error
    (-1, 255)."""
    return status is None or status == timeout or status < 0 or status == 255


#: Form field separator, a control character users cannot type.
SEP = "\x1f"
#: Separator of a yad combo's items, another control character.
ITEM_SEP = "\x1e"
#: Seconds allowed beyond the dialog's own timeout before killing it.
GRACE = 5
#: Prefixes of environment variables removed for the tools.
UNSAFE_PREFIXES = ("ZENITY_", "DIALOG_")
#: Environment variables removed for the tools.
UNSAFE_VARIABLES = {"YAD_OPTIONS"}
#: Most lines shown in large text by yad.
YAD_LARGE_LINES = 20
#: Seconds allowed to activate a dialog window once it is found.
FOCUS_WAIT = 5


#: Choices of a typing dialog that may allow the requester for the
#: session, the default first; anything unclear means the first.
ONCE, THIS_SESSION = "Once", "This session"


def _answer(req, parts):
    """Build the :class:`Answer` of a typing form from its values: the
    user unless fixed, the password, and the choice if offered."""
    parts = list(parts)
    session = req.offer_session and parts.pop().strip() == THIS_SESSION
    user = req.user if req.user is not None else parts.pop(0).strip()
    return Answer(user, parts[0], session)


def tool_environment(environ=None):
    """Return the environment for a dialog tool: ``environ`` (default
    ``os.environ``) without the variables that change its answers, and
    with UTF-8 text: in another locale zenity refuses labels such as
    "More…", which would look like an answer."""
    environ = os.environ if environ is None else environ
    out = {
        k: v
        for k, v in environ.items()
        if k not in UNSAFE_VARIABLES and not k.startswith(UNSAFE_PREFIXES)
    }
    names = ("LC_ALL", "LC_CTYPE", "LANG")
    used = next((n for n in names if out.get(n)), "LC_CTYPE")
    charset = out.get(used, "").partition(".")[2].partition("@")[0]
    if charset.lower().replace("-", "") != "utf8":
        # LC_ALL must give way if set; else only the text's encoding.
        out["LC_ALL" if used == "LC_ALL" else "LC_CTYPE"] = "C.UTF-8"
    return out


def pango(text):
    """Escape text for zenity/yad ``--text``: backslashes, then Pango
    markup (``&``, ``<``, ``>``)."""
    text = text.replace("\\", "\\\\")
    return html.escape(text, quote=False)


#: The label of kdialog's third button when it only says no. Escape and
#: closing the window press it.
CANCEL = "Cancel"


def qt(text):
    """Wrap text as kdialog rich text: HTML-escaped, newlines as
    ``<br>``, inside ``<qt>`` so it is never guessed to be plain."""
    return (
        "<qt>"
        + html.escape(text, quote=False).replace("\n", "<br>")
        + ("</qt>")
    )


def can_focus():
    """True if dialog windows can be activated: an X11 display (not
    Wayland, where clients cannot activate windows) and ``xdotool``."""
    return (
        bool(os.environ.get("DISPLAY"))
        and not os.environ.get("WAYLAND_DISPLAY")
        and have_program("xdotool")
    )


class Focus:
    """Activate the window of a dialog process once it appears.

    ``xdotool search --sync --onlyvisible --pid PID`` waits for the
    window; ``xdotool windowactivate`` then asks the window manager to
    give it the keyboard focus. :meth:`stop` ends the search if the
    dialog closed first.

    Args:
        pid: The dialog's process ID.
    """

    def __init__(self, pid):
        self.proc = None
        if not can_focus():
            return
        try:
            self.proc = subprocess.Popen(
                ["xdotool", "search", "--sync", "--onlyvisible", "--pid",
                 str(pid)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, text=True, env=tool_environment(),
            )  # fmt: skip
        except OSError:
            return
        threading.Thread(target=self._activate, daemon=True).start()

    def _activate(self):
        try:
            found = self.proc.stdout.readline().split()
            if found:
                subprocess.run(
                    ["xdotool", "windowactivate", found[0]],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, timeout=FOCUS_WAIT,
                    env=tool_environment(),
                )  # fmt: skip
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        finally:
            self.stop()

    def stop(self):
        """End the window search, if it is still running."""
        proc = self.proc
        if proc is None:
            return
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(FOCUS_WAIT)
        except subprocess.TimeoutExpired:
            pass


class _Tool(Prompter):
    """Common code of the GUI prompters.

    Attributes:
        program (str): The tool's executable name.
    """

    program = ""

    @classmethod
    def usable(cls):
        """True if there is a display and the tool is installed."""
        return has_display() and have_program(cls.program)

    def run(self, args, req):
        """Run the tool and wait for it.

        Args:
            args: Arguments after the program name.
            req: The request (for its timeout).

        Returns:
            tuple: ``(exit status, stdout)``, or ``(None, "")`` if the
            tool could not start or was killed after the timeout.
        """
        try:
            proc = subprocess.Popen(
                [
                    self.program,
                    *(a.encode("utf-8", "surrogateescape") for a in args),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                encoding="utf-8",
                errors="replace",
                env=tool_environment(),
            )
        except OSError:
            return None, ""
        focus = Focus(proc.pid)
        with proc:
            try:
                out, _ = proc.communicate(timeout=req.timeout + GRACE)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                return None, ""
            except BaseException:  # SIGTERM, Ctrl-C: no dialog left
                proc.kill()
                raise
            finally:
                focus.stop()
        return proc.returncode, out

    def _form(self, args, req, nfields):
        """Run a form; return its ``nfields`` values, or None if it was
        cancelled or the output is malformed.

        zenity separates the values; yad also ends the last one with a
        separator, which is dropped only when there is one value too
        many (so zenity's empty last value is kept).
        """
        status, out = self.run(args, req)
        if status != 0:
            return None
        parts = out.rstrip("\n").split(SEP)
        if len(parts) == nfields + 1 and parts[-1] == "":
            parts.pop()
        if len(parts) != nfields:
            return None
        return parts


class ZenityPrompter(_Tool):
    """Dialogs with zenity (GTK): ``--forms``, ``--question``
    (``--default-cancel``), ``--entry`` and ``--info``."""

    name = program = "zenity"
    has_more = True
    has_always = True

    def _base(self, req):
        """Arguments common to every zenity dialog."""
        return [f"--title={req.title}", f"--timeout={req.timeout}"]

    def ask_credentials(self, req):
        """A form with a User entry (unless fixed), a password field
        and, if offered, a combo box: once or this session."""
        args = ["--forms", *self._base(req), f"--text={pango(req.text())}",
                f"--separator={SEP}"]  # fmt: skip
        if req.user is None:
            args.append("--add-entry=User")
        args.append(f"--add-password={req.secret}")
        if req.offer_session:
            args += ["--add-combo=Allow",
                     f"--combo-values={ONCE}|{THIS_SESSION}"]  # fmt: skip
        fields = 1 + (req.user is None) + req.offer_session
        parts = self._form(args, req, fields)
        return None if parts is None else _answer(req, parts)

    def confirm(self, req):
        """A question with Allow/Deny buttons, Deny focused."""
        return self.choose(req) == YES

    def choose(self, req, extra=None, more=None, always=None):
        """A question, Deny focused; the extra buttons print their
        labels (and exit 1, like Deny, which prints nothing)."""
        # Its own width would be a few words per line.
        args = ["--question", *self._base(req), f"--text={pango(req.text())}",
                "--width=720",
                "--default-cancel", f"--ok-label={req.accept}",
                f"--cancel-label={req.reject}"]  # fmt: skip
        for label in filter(None, (extra, more, always)):
            args.append(f"--extra-button={label}")
        status, out = self.run(args, req)
        if status == 0:
            return YES
        if extra and status == 1 and out.strip() == extra:
            return EXTRA
        if more and status == 1 and out.strip() == more:
            return MORE
        if always and status == 1 and out.strip() == always:
            return ALWAYS
        if _no_answer(status, ZENITY_TIMEOUT):
            return ABORT
        return NO

    def show_form(self, req, fields):
        """``--forms``. zenity cannot pre-fill entries, so each label
        shows its suggestion, kept by an empty answer; a choice is a
        combo box (not editable) with the suggestion first."""
        args = ["--forms", *self._base(req), f"--text={pango(req.text())}",
                f"--separator={SEP}", f"--ok-label={req.accept}",
                f"--cancel-label={req.reject}"]  # fmt: skip
        for f in fields:
            label = display(f.label, 60)
            items = [as_argument(c, 100) for c in f.choices]
            items = [c for c in items if c and "|" not in c]
            if f.kind == CHOICE and items:
                default = as_argument(f.default, 100)
                if default and "|" not in default:
                    items = [default] + [c for c in items if c != default]
                args += [f"--add-combo={label}",
                         "--combo-values=" + "|".join(items)]  # fmt: skip
                continue
            shown = as_argument(f.default, 100)
            if shown:
                label += f" (empty keeps {shown})"
            args.append(f"--add-entry={label}")
        return self._form(args, req, len(fields))

    def ask_text(self, req, secret=True):
        """An entry dialog, hidden when ``secret``."""
        args = ["--entry", *self._base(req), f"--text={pango(req.text())}"]
        if secret:
            args.append("--hide-text")
        status, out = self.run(args, req)
        return out.rstrip("\n") if status == 0 else None

    def notify(self, req):
        """An information dialog; returns when closed."""
        self.run(["--info", *self._base(req), f"--text={pango(req.text())}"],
                 req)  # fmt: skip


class YadPrompter(_Tool):
    """Dialogs with yad (GTK): forms with a hidden ``:H`` field, and
    Allow/Deny buttons."""

    name = program = "yad"
    has_more = True
    has_always = True

    def _base(self, req):
        """Arguments common to every yad dialog."""
        return [f"--title={req.title}", f"--timeout={req.timeout}",
                "--center", "--on-top", "--borders=16",
                # With long text a window that is not "fixed" is several
                # times too tall, its buttons off the screen.
                "--fixed", f"--width={self._width(req)}"]  # fmt: skip

    def _width(self, req):
        """A window width, in pixels, for the longest line; a line that
        needs more is wrapped."""
        longest = max(map(len, req.text().split("\n")))
        return max(400, min(9 * longest + 80, 840))

    def _text(self, req):
        """The ``--text`` argument, larger than yad's small default
        unless there is much. The text is escaped, so it cannot end the
        markup around it."""
        text = pango(req.text())
        if text.count("\n") < YAD_LARGE_LINES:
            text = f'<span size="large">{text}</span>'
        return f"--text={text}\n"  # some space above what follows

    def ask_credentials(self, req):
        """A form with a User field (unless fixed), a hidden one and,
        if offered, a combo box: once or this session."""
        args = [
            "--form",
            *self._base(req),
            self._text(req),
            f"--separator={SEP}",
            "--button=Cancel:1",
            "--button=OK:0",
        ]
        fields = 1 + (req.user is None) + req.offer_session
        if req.user is None:
            args.append("--field=User")
        args.append(f"--field={req.secret}:H")
        if req.offer_session:
            args += [f"--item-separator={ITEM_SEP}", "--field=Allow:CB"]
            args += [""] * (fields - 1)
            args.append(f"^{ONCE}{ITEM_SEP}{THIS_SESSION}")
        parts = self._form(args, req, fields)
        return None if parts is None else _answer(req, parts)

    def confirm(self, req):
        """A question with Deny/Allow buttons."""
        return self.choose(req) == YES

    def choose(self, req, extra=None, more=None, always=None):
        """Buttons Deny (1), the extra ones (2, 3, 4) and Allow (0);
        Escape and closing give other codes, which mean Deny."""
        args = [*self._base(req), "--image=dialog-question",
                self._text(req),
                f"--button={_button(req.reject)}:1"]  # fmt: skip
        if extra:
            args.append(f"--button={_button(extra)}:2")
        if more:
            args.append(f"--button={_button(more)}:3")
        if always:
            args.append(f"--button={_button(always)}:4")
        args.append(f"--button={_button(req.accept)}:0")
        status, _ = self.run(args, req)
        if status == 0:
            return YES
        if extra and status == 2:
            return EXTRA
        if more and status == 3:
            return MORE
        if always and status == 4:
            return ALWAYS
        if _no_answer(status, YAD_TIMEOUT):
            return ABORT
        return NO

    def show_form(self, req, fields):
        """``--form`` with pre-filled text fields and editable combo
        boxes (``CBE``); the values follow as extra arguments."""
        args = ["--form", *self._base(req), self._text(req),
                f"--separator={SEP}", f"--item-separator={ITEM_SEP}",
                f"--button={_button(req.reject)}:1",
                f"--button={_button(req.accept)}:0"]  # fmt: skip
        values = []
        for f in fields:
            label = display(f.label, 60).replace(":", " ")
            default = as_argument(f.default)
            if f.kind == CHOICE:
                items = [as_argument(c, 100) for c in f.choices]
                items = [c for c in items if c and c != default]
                if default:
                    items.insert(0, "^" + default)
                args.append(f"--field={label}:CBE")
                values.append(ITEM_SEP.join(items))
            else:
                args.append(f"--field={label}")
                values.append(default)
        return self._form(args + values, req, len(fields))

    def ask_text(self, req, secret=True):
        """A one-field form, hidden when ``secret``."""
        args = ["--form", *self._base(req), self._text(req),
                f"--separator={SEP}", "--button=Cancel:1", "--button=OK:0",
                "--field=:H" if secret else "--field="]  # fmt: skip
        parts = self._form(args, req, 1)
        return parts[0] if parts is not None else None

    def notify(self, req):
        """A message with an OK button; returns when closed."""
        self.run([*self._base(req), self._text(req),
                  "--button=OK:0"], req)  # fmt: skip


def _button(label):
    """A yad button label: no ``:`` (it separates the exit code)."""
    return display(label, 40).replace(":", " ")


def _shown(out):
    """True if kdialog's output (``--print-winid``) says a dialog was
    shown."""
    return any(line.startswith("winId:") for line in out.splitlines())


class KdialogPrompter(_Tool):
    """Dialogs with kdialog (KDE). It has no forms, so a user and a
    password are asked in two dialogs."""

    name = program = "kdialog"

    def _base(self, req):
        """Arguments common to every kdialog dialog."""
        return ["--title", req.title]

    def ask_credentials(self, req):
        """An input box for the user (unless fixed), then a password box."""
        text = req.text()
        user = req.user
        if user is None:
            status, out = self.run(
                [*self._base(req), "--inputbox", qt(text + "\n\nUser:")], req
            )
            if status != 0:
                return None
            user = out.rstrip("\n").strip()
        status, out = self.run(
            [*self._base(req), "--password",
             qt(text + "\n\n" + self._label(req, user))],
            req,
        )  # fmt: skip
        if status != 0:
            return None
        return Answer(user, out.rstrip("\n"))

    @staticmethod
    def _label(req, user):
        """The password box's label; a key's passphrase has no user."""
        if req.secret == "Passphrase":
            return "Passphrase:"
        return f"Password for {display(user, 60)}:"

    def confirm(self, req):
        """A warning question with Allow/Deny buttons."""
        return self.choose(req) == YES

    def choose(self, req, extra=None, more=None):
        """``--warningyesnocancel``, always. kdialog sets no default
        button, so Enter presses the first in the desktop's order: "yes"
        (KDE, Windows) or "cancel" (GNOME's), never "no" between them.
        Deny is "yes" (0) and Allow "no" (1). Escape and closing the window
        give 2, "cancel", in kdialog's own message box (20.12 and later)
        and in KMessageBox's, used before; "no" there would be Allow.
        So the third button is always shown, as "Cancel" (a no), or as
        ``extra`` when it grants nothing
        (:attr:`~sesscred.prompt.Request.extra_safe`, the store
        question's Cancel). Any other extra is left out (an "Allow for
        this session" means once), and there is no room for ``more``.
        Without a timeout of its own, kdialog is killed when it passes:
        no answer.

        As Allow is exit 1, which a failing program may also give (Qt
        does for an option it does not know), it counts only if the
        dialog was shown: ``--print-winid`` prints ``winId: N`` when
        it appears, before any click."""
        if extra and not req.extra_safe:
            extra = None
        args = [*self._base(req), "--print-winid",
                "--warningyesnocancel", qt(req.text()),
                "--yes-label", req.reject, "--no-label", req.accept,
                "--cancel-label", extra or CANCEL]  # fmt: skip
        status, out = self.run(args, req)
        if _no_answer(status):  # killed after the timeout, or failed
            return ABORT
        if status == 1:
            if not _shown(out):
                log.warning("kdialog exited 1 without showing a dialog:"
                            " not taken as Allow")  # fmt: skip
                return ABORT
            return YES
        if extra and status == 2:
            return EXTRA
        return NO

    def show_form(self, req, fields):
        """kdialog has no forms: one ``--inputbox`` (pre-filled) or
        ``--combobox`` per field; cancelling any cancels the form."""
        out = []
        for f in fields:
            text = qt(req.text() + f"\n\n{display(f.label, 60)}:")
            default = as_argument(f.default)
            items = [as_argument(c, 100) for c in f.choices]
            items = [c for c in items if c]
            if f.kind == CHOICE and items:
                if default and default not in items:
                    items.insert(0, default)
                args = [*self._base(req), "--combobox", text, *items]
                if default:
                    args += ["--default", default]
            else:
                args = [*self._base(req), "--inputbox", text, default]
            status, answer = self.run(args, req)
            if status != 0:
                return None
            out.append(answer.rstrip("\n"))
        return out

    def ask_text(self, req, secret=True):
        """A password box when ``secret``, else an input box."""
        kind = "--password" if secret else "--inputbox"
        status, out = self.run([*self._base(req), kind, qt(req.text())], req)
        return out.rstrip("\n") if status == 0 else None

    def notify(self, req):
        """A message box; returns when closed."""
        self.run([*self._base(req), "--msgbox", qt(req.text())], req)
