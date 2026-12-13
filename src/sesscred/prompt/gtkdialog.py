# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""sesscred's own GTK3 dialogs, run as a child process (DESIGN §7.1a).

``python -P -m sesscred.prompt.gtkdialog`` reads one request as JSON on
its standard input, shows it, and writes the answer as JSON on its
standard output; :class:`~sesscred.prompt.gtk.GtkPrompter` runs it. GTK
is loaded only here, never in sesscred's own process, which may be
inside another program (the keyring backend).

Safety rules, as for the other dialogs:

- Text is set as plain text, never as Pango markup; it was sanitised by
  the caller (:meth:`sesscred.prompt.Request.lines`).
- The default button is the one that grants nothing; Enter, Escape,
  closing the window and the timeout grant nothing.
- A typed password leaves only on standard output.
"""

import json
import sys

#: Answers written for :func:`choose`, besides yes, no, extra, more.
ABORT = "abort"
#: Width of a dialog's text, in characters.
CHARS = 72
#: Most pixels the details take before they scroll.
DETAILS_HEIGHT = 220


def main():
    request = json.loads(sys.stdin.read())
    import gi

    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk

    if not Gtk.init_check(sys.argv)[0]:
        return 3
    kind = request.get("kind")
    shown = {
        "choose": choose, "credentials": credentials, "text": text,
        "form": form, "notify": notify,
    }.get(kind)  # fmt: skip
    if shown is None:
        return 2
    answer = shown(Gtk, request)
    sys.stdout.write(json.dumps({"answer": answer}))
    sys.stdout.flush()
    return 0


# Parts ---------------------------------------------------------------------


def _label(Gtk, text, bold=False, dim=False):  # noqa: N803
    label = Gtk.Label(xalign=0.0)
    label.set_text(text)
    label.set_line_wrap(True)
    label.set_max_width_chars(CHARS)
    label.set_selectable(False)
    if bold:
        label.get_style_context().add_class("title")
        from gi.repository import Pango

        attrs = Pango.AttrList()
        attrs.insert(Pango.attr_weight_new(Pango.Weight.BOLD))
        label.set_attributes(attrs)
    if dim:
        label.get_style_context().add_class("dim-label")
    return label


def _dialog(Gtk, req):  # noqa: N803
    """A window with the request's text, its timeout, and a box for
    the rest; returns (dialog, box, state)."""
    dialog = Gtk.Dialog(title=req.get("title") or "sesscred", modal=True)
    dialog.set_keep_above(True)
    dialog.set_position(Gtk.WindowPosition.CENTER)
    dialog.set_resizable(True)
    box = dialog.get_content_area()
    box.set_spacing(6)
    box.set_border_width(12)
    message = req.get("message", [])
    for i, line in enumerate(message):
        box.pack_start(_label(Gtk, line, bold=i == 0), False, False, 0)
    details = req.get("details", [])
    if details:
        view = Gtk.TextView(editable=False, cursor_visible=False)
        view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        view.get_buffer().set_text("\n".join(details))
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_max_content_height(DETAILS_HEIGHT)
        lines = sum(1 + len(d) // CHARS for d in details)
        scroll.set_min_content_height(min(DETAILS_HEIGHT, 20 * lines + 8))
        scroll.set_propagate_natural_height(True)
        scroll.add(view)
        scroll.set_size_request(CHARS * 7, -1)
        box.pack_start(scroll, True, True, 0)
    state = {"answer": ABORT}
    _timeout(Gtk, dialog, req.get("timeout", 120), box)
    return dialog, box, state


def _timeout(Gtk, dialog, seconds, box):  # noqa: N803
    """Close the dialog after ``seconds``, saying how long is left."""
    from gi.repository import GLib

    left = {"s": int(seconds)}
    note = _label(Gtk, "", dim=True)
    box.pack_end(note, False, False, 0)

    def tick():
        left["s"] -= 1
        if left["s"] <= 0:
            dialog.response(Gtk.ResponseType.DELETE_EVENT)
            return False
        if left["s"] <= 30:
            note.set_text(f"Closes in {left['s']} s, refused.")
        return True

    GLib.timeout_add_seconds(1, tick)


def _run(Gtk, dialog, default):  # noqa: N803
    """Show the dialog with ``default`` focused; return its response."""
    dialog.set_default_response(default)
    widget = dialog.get_widget_for_response(default)
    dialog.show_all()
    if widget is not None:
        widget.grab_focus()
    dialog.present()
    return dialog.run()


# The dialogs ---------------------------------------------------------------

#: Responses of the buttons (positive numbers are ours).
ALLOW, DENY, MORE, EXTRA = 1, 2, 3, 4


def choose(Gtk, request):  # noqa: N803
    """A question. For a confirmation (``remember``), the extra choice
    ("for this session") and ``always`` are a Remember choice above Deny
    and Allow; otherwise the extra is a button."""
    req = request["req"]
    dialog, box, _ = _dialog(Gtk, req)
    extra, more = request.get("extra"), request.get("more")
    always, remember = request.get("always"), request.get("remember")
    radios = {}
    if remember and (extra or always):
        row = Gtk.Box(spacing=12)
        row.pack_start(_label(Gtk, "Remember:"), False, False, 0)
        first = Gtk.RadioButton.new_with_label(None, "no")
        radios["no"] = first
        row.pack_start(first, False, False, 0)
        for key, text in (("extra", extra), ("always", always)):
            if text:
                radio = Gtk.RadioButton.new_with_label_from_widget(first, text)
                radios[key] = radio
                row.pack_start(radio, False, False, 0)
        box.pack_start(row, False, False, 6)
    if more:
        dialog.add_button(more, MORE)
    if extra and not radios:
        dialog.add_button(extra, EXTRA)
    dialog.add_button(req.get("reject") or "Deny", DENY)
    dialog.add_button(req.get("accept") or "Allow", ALLOW)
    if extra and not radios and request.get("extra_safe"):
        default = EXTRA
    else:
        default = DENY
    response = _run(Gtk, dialog, default)
    chosen = next((k for k, r in radios.items() if r.get_active()), "no")
    dialog.destroy()
    if response == MORE:
        return "more"
    if response == EXTRA:
        return "extra"
    if response == ALLOW:
        if chosen == "always":
            return "always-allow"
        return "extra" if chosen == "extra" else "yes"
    if response == DENY:
        return "always-deny" if chosen == "always" else "no"
    return ABORT


def credentials(Gtk, request):  # noqa: N803
    """User (unless fixed), password, and once or this session."""
    req = request["req"]
    dialog, box, _ = _dialog(Gtk, req)
    grid = Gtk.Grid(column_spacing=8, row_spacing=6)
    row = 0
    user = None
    if req.get("user") is None:
        user = Gtk.Entry(activates_default=True)
        grid.attach(_label(Gtk, "User"), 0, row, 1, 1)
        grid.attach(user, 1, row, 1, 1)
        row += 1
    password = Gtk.Entry(visibility=False, activates_default=True)
    password.set_input_purpose(Gtk.InputPurpose.PASSWORD)
    password.set_hexpand(True)
    grid.attach(_label(Gtk, req.get("secret") or "Password"), 0, row, 1, 1)
    grid.attach(password, 1, row, 1, 1)
    row += 1
    session = None
    if req.get("offer_session"):
        session = Gtk.CheckButton(label="Allow it for this session")
        grid.attach(session, 1, row, 1, 1)
    box.pack_start(grid, False, False, 6)
    dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
    dialog.add_button("OK", Gtk.ResponseType.OK)
    dialog.set_default_response(Gtk.ResponseType.OK)
    dialog.show_all()
    (user or password).grab_focus()
    dialog.present()
    response = dialog.run()
    out = None
    if response == Gtk.ResponseType.OK:
        out = {
            "user": user.get_text() if user is not None else req.get("user"),
            "password": password.get_text(),
            "session": bool(session is not None and session.get_active()),
        }
    dialog.destroy()
    return out


def text(Gtk, request):  # noqa: N803
    """Free text, hidden if ``secret``."""
    req = request["req"]
    dialog, box, _ = _dialog(Gtk, req)
    entry = Gtk.Entry(visibility=not request.get("secret", True),
                      activates_default=True)  # fmt: skip
    box.pack_start(entry, False, False, 6)
    dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
    dialog.add_button("OK", Gtk.ResponseType.OK)
    dialog.set_default_response(Gtk.ResponseType.OK)
    dialog.show_all()
    entry.grab_focus()
    dialog.present()
    response = dialog.run()
    out = entry.get_text() if response == Gtk.ResponseType.OK else None
    dialog.destroy()
    return out


def form(Gtk, request):  # noqa: N803
    """Fields: text entries, or choices (typed too unless strict)."""
    req = request["req"]
    dialog, box, _ = _dialog(Gtk, req)
    grid = Gtk.Grid(column_spacing=8, row_spacing=6)
    widgets = []
    for row, f in enumerate(request.get("fields", [])):
        grid.attach(_label(Gtk, f.get("label", "")), 0, row, 1, 1)
        if f.get("kind") == "choice":
            combo = Gtk.ComboBoxText.new_with_entry()
            for c in f.get("choices", []):
                combo.append_text(c)
            combo.get_child().set_text(f.get("default", ""))
            combo.get_child().set_activates_default(True)
            widget, read = combo, (lambda c=combo: c.get_child().get_text())
        else:
            entry = Gtk.Entry(activates_default=True)
            entry.set_text(f.get("default", ""))
            widget, read = entry, entry.get_text
        widget.set_hexpand(True)
        grid.attach(widget, 1, row, 1, 1)
        widgets.append(read)
    box.pack_start(grid, False, False, 6)
    dialog.add_button(req.get("reject") or "Cancel", Gtk.ResponseType.CANCEL)
    dialog.add_button(req.get("accept") or "OK", Gtk.ResponseType.OK)
    dialog.set_default_response(Gtk.ResponseType.OK)
    response = _run(Gtk, dialog, Gtk.ResponseType.OK)
    out = [read() for read in widgets]
    dialog.destroy()
    return out if response == Gtk.ResponseType.OK else None


def notify(Gtk, request):  # noqa: N803
    """A message, until closed or its timeout."""
    dialog, _, _ = _dialog(Gtk, request["req"])
    dialog.add_button("Close", Gtk.ResponseType.CLOSE)
    _run(Gtk, dialog, Gtk.ResponseType.CLOSE)
    dialog.destroy()
    return None


if __name__ == "__main__":
    sys.exit(main())
