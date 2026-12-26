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
import warnings

#: Answers written for :func:`choose`, besides yes, no, extra, more.
ABORT = "abort"
#: The exit status when the display cannot be opened (nothing was shown).
NO_DISPLAY = 3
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
        return NO_DISPLAY
    kind = request.get("kind")
    shown = {
        "choose": choose, "credentials": credentials, "text": text,
        "form": form, "notify": notify, "lookup": lookup, "pick": pick,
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
    state = {"answer": ABORT}
    _timeout(Gtk, dialog, req.get("timeout", 120), box)
    details = req.get("details", [])
    if details:
        _details(Gtk, dialog, box, details, bool(req.get("open_details")))
    return dialog, box, state


def _details(Gtk, dialog, box, details, shown):  # noqa: N803
    """The details in a box under the dialog's content, shown and hidden
    by a Details button at the left of the buttons (``shown``: open at
    first). The message above them is always shown."""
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
    revealer = Gtk.Revealer(transition_type=Gtk.RevealerTransitionType.NONE)
    revealer.add(scroll)
    # Packed from the end after the timeout's note: just above it, under
    # whatever the dialog adds.
    box.pack_end(revealer, True, True, 0)
    button = Gtk.ToggleButton(label="Details")
    with warnings.catch_warnings():
        # Deprecated, but the only way to a button beside the others
        # that does not close the dialog.
        warnings.simplefilter("ignore", DeprecationWarning)
        area = dialog.get_action_area()
    area.pack_start(button, False, False, 0)
    area.set_child_secondary(button, True)

    def flip(b):
        revealer.set_reveal_child(b.get_active())
        if not b.get_active():
            dialog.resize(1, 1)  # back to its size without them

    button.connect("toggled", flip)
    button.set_active(shown)
    revealer.set_reveal_child(shown)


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
#: The response of "Use a stored entry…" in :func:`credentials`.
STORED = 5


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
    # Pasted with its line's end, which the dots would not show.
    password.set_property("truncate-multiline", True)
    password.set_hexpand(True)
    grid.attach(_label(Gtk, req.get("secret") or "Password"), 0, row, 1, 1)
    grid.attach(password, 1, row, 1, 1)
    row += 1
    session = None
    if req.get("offer_session"):
        session = Gtk.CheckButton(label="Allow it for this session")
        grid.attach(session, 1, row, 1, 1)
    box.pack_start(grid, False, False, 6)
    if req.get("offer_stored"):
        dialog.add_button("Use a stored entry…", STORED)
    dialog.add_button("Cancel", Gtk.ResponseType.CANCEL)
    dialog.add_button("OK", Gtk.ResponseType.OK)
    dialog.set_default_response(Gtk.ResponseType.OK)
    dialog.show_all()
    (user or password).grab_focus()
    dialog.present()
    response = dialog.run()
    out = None
    if response == STORED and req.get("offer_stored"):
        out = {
            "stored": True,
            "session": bool(session is not None and session.get_active()),
        }
    elif response == Gtk.ResponseType.OK:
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
                      activates_default=True,
                      truncate_multiline=True)  # fmt: skip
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


def lookup(Gtk, request):  # noqa: N803
    """Which store, and what finds the entry in it; the hint below
    follows the store chosen. Back goes back to the password dialog."""
    req = request["req"]
    dialog, box, _ = _dialog(Gtk, req)
    stores = request.get("stores", [])
    if request.get("problem"):
        box.pack_start(_label(Gtk, request["problem"], bold=True), False,
                       False, 0)  # fmt: skip
    grid = Gtk.Grid(column_spacing=8, row_spacing=6)
    combo = Gtk.ComboBoxText()
    for s in stores:
        combo.append_text(s.get("name", ""))
    names = [s.get("name", "") for s in stores]
    first = request.get("store")
    combo.set_active(names.index(first) if first in names else 0)
    grid.attach(_label(Gtk, "Store"), 0, 0, 1, 1)
    grid.attach(combo, 1, 0, 1, 1)
    entry = Gtk.Entry(activates_default=True)
    entry.set_text(request.get("text") or "")
    entry.set_hexpand(True)
    grid.attach(_label(Gtk, "Entry"), 0, 1, 1, 1)
    grid.attach(entry, 1, 1, 1, 1)
    hint = _label(Gtk, "", dim=True)
    grid.attach(hint, 1, 2, 1, 1)

    def changed(*_):
        i = combo.get_active()
        hint.set_text(stores[i].get("hint", "") if 0 <= i < len(stores)
                      else "")  # fmt: skip

    combo.connect("changed", changed)
    changed()
    box.pack_start(grid, False, False, 6)
    dialog.add_button("Back", Gtk.ResponseType.CANCEL)
    dialog.add_button("Find", Gtk.ResponseType.OK)
    dialog.set_default_response(Gtk.ResponseType.OK)
    dialog.show_all()
    entry.grab_focus()
    dialog.present()
    response = dialog.run()
    out = None
    if response == Gtk.ResponseType.OK:
        out = {"store": combo.get_active_text() or "",
               "text": entry.get_text()}  # fmt: skip
    dialog.destroy()
    return out


def pick(Gtk, request):  # noqa: N803
    """The entries found, one chosen; Remember (on), showing the block
    it writes for the entry chosen. Back goes back to the store."""
    req = request["req"]
    dialog, box, _ = _dialog(Gtk, req)
    entries = request.get("entries", [])
    blocks = request.get("blocks")
    buttons, group = [], None
    for text in entries:
        b = Gtk.RadioButton.new_with_label_from_widget(group, text)
        group = group or b
        buttons.append(b)
        box.pack_start(b, False, False, 0)
    affects = request.get("affects") or []
    remember = view = None
    if blocks is not None:
        remember = Gtk.CheckButton(
            label="Remember it for this domain, in config.toml:"
        )
        remember.set_active(True)
        box.pack_start(remember, False, False, 6)
        view = Gtk.TextView(editable=False, cursor_visible=False,
                            monospace=True)  # fmt: skip
        box.pack_start(view, False, False, 0)
        note = _label(Gtk, "")
        box.pack_start(note, False, False, 0)
        # The default follows the entry chosen until the user ticks or
        # unticks Remember; then it is theirs.
        state = {"touched": False, "setting": False}

        def chosen(*_):
            i = next((k for k, b in enumerate(buttons) if b.get_active()), 0)
            lines = blocks[i] if i < len(blocks) else []
            view.get_buffer().set_text("\n".join(lines))
            more = affects[i] if i < len(affects) else ""
            note.set_text(f"It would also change {more}." if more else "")
            if not state["touched"]:
                state["setting"] = True
                remember.set_active(not more)
                state["setting"] = False

        def ticked(r):
            view.set_sensitive(r.get_active())
            if not state["setting"]:
                state["touched"] = True

        for b in buttons:
            b.connect("toggled", chosen)
        remember.connect("toggled", ticked)
        chosen()
    dialog.add_button("Back", Gtk.ResponseType.CANCEL)
    dialog.add_button("Use it", Gtk.ResponseType.OK)
    response = _run(Gtk, dialog, Gtk.ResponseType.OK)
    out = None
    if response == Gtk.ResponseType.OK and buttons:
        index = next(k for k, b in enumerate(buttons) if b.get_active())
        kept = bool(remember and remember.get_active())
        out = {"index": index, "remember": kept}
    dialog.destroy()
    return out


def notify(Gtk, request):  # noqa: N803
    """A message, until closed or its timeout."""
    dialog, _, _ = _dialog(Gtk, request["req"])
    dialog.add_button("Close", Gtk.ResponseType.CLOSE)
    _run(Gtk, dialog, Gtk.ResponseType.CLOSE)
    dialog.destroy()
    return None


if __name__ == "__main__":
    sys.exit(main())
