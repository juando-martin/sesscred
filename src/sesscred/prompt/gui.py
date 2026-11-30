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
import os
import subprocess
import threading

from ..values import display
from . import CHOICE, Answer, Prompter, as_argument, have_program, has_display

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
#: Seconds allowed to activate a dialog window once it is found.
FOCUS_WAIT = 5


def tool_environment(environ=None):
    """Return the environment for a dialog tool: ``environ`` (default
    ``os.environ``) without the variables that change its answers."""
    environ = os.environ if environ is None else environ
    return {
        k: v
        for k, v in environ.items()
        if k not in UNSAFE_VARIABLES and not k.startswith(UNSAFE_PREFIXES)
    }


def pango(text):
    """Escape text for zenity/yad ``--text``: backslashes, then Pango
    markup (``&``, ``<``, ``>``)."""
    text = text.replace("\\", "\\\\")
    return html.escape(text, quote=False)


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
                [self.program, *args],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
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

    def _base(self, req):
        """Arguments common to every zenity dialog."""
        return [f"--title={req.title}", f"--timeout={req.timeout}"]

    def ask_credentials(self, req):
        """A form with a User entry (unless fixed) and a password field."""
        args = ["--forms", *self._base(req), f"--text={pango(req.text())}",
                f"--separator={SEP}"]  # fmt: skip
        if req.user is None:
            args.append("--add-entry=User")
        args.append("--add-password=Password")
        parts = self._form(args, req, 1 if req.user is not None else 2)
        if parts is None:
            return None
        if req.user is not None:
            return Answer(req.user, parts[0])
        return Answer(parts[0].strip(), parts[1])

    def confirm(self, req):
        """A question with Allow/Deny buttons, Deny focused."""
        status, _ = self.run(
            ["--question", *self._base(req), f"--text={pango(req.text())}",
             "--default-cancel", f"--ok-label={req.accept}",
             f"--cancel-label={req.reject}"],
            req,
        )  # fmt: skip
        return status == 0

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

    def _base(self, req):
        """Arguments common to every yad dialog."""
        return [f"--title={req.title}", f"--timeout={req.timeout}",
                "--center", "--on-top"]  # fmt: skip

    def ask_credentials(self, req):
        """A form with a User field (unless fixed) and a hidden one."""
        args = [
            "--form",
            *self._base(req),
            f"--text={pango(req.text())}",
            f"--separator={SEP}",
            "--button=Cancel:1",
            "--button=OK:0",
        ]
        if req.user is None:
            args.append("--field=User")
        args.append("--field=Password:H")
        parts = self._form(args, req, 1 if req.user is not None else 2)
        if parts is None:
            return None
        if req.user is not None:
            return Answer(req.user, parts[0])
        return Answer(parts[0].strip(), parts[1])

    def confirm(self, req):
        """A question with Deny/Allow buttons."""
        status, _ = self.run(
            [*self._base(req), "--image=dialog-question",
             f"--text={pango(req.text())}",
             f"--button={_button(req.reject)}:1",
             f"--button={_button(req.accept)}:0"],
            req,
        )  # fmt: skip
        return status == 0

    def show_form(self, req, fields):
        """``--form`` with pre-filled text fields and editable combo
        boxes (``CBE``); the values follow as extra arguments."""
        args = ["--form", *self._base(req), f"--text={pango(req.text())}",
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
        args = ["--form", *self._base(req), f"--text={pango(req.text())}",
                f"--separator={SEP}", "--button=Cancel:1", "--button=OK:0",
                "--field=:H" if secret else "--field="]  # fmt: skip
        parts = self._form(args, req, 1)
        return parts[0] if parts is not None else None

    def notify(self, req):
        """A message with an OK button; returns when closed."""
        self.run([*self._base(req), f"--text={pango(req.text())}",
                  "--button=OK:0"], req)  # fmt: skip


def _button(label):
    """A yad button label: no ``:`` (it separates the exit code)."""
    return display(label, 40).replace(":", " ")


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
             qt(text + f"\n\nPassword for {display(user, 60)}:")],
            req,
        )  # fmt: skip
        if status != 0:
            return None
        return Answer(user, out.rstrip("\n"))

    def confirm(self, req):
        """A warning question with Allow/Deny buttons."""
        status, _ = self.run(
            [*self._base(req), "--warningyesno", qt(req.text()),
             "--yes-label", req.accept, "--no-label", req.reject],
            req,
        )  # fmt: skip
        return status == 0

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
