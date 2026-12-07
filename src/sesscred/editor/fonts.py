# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Tk named fonts used by the editor and, later, its Tk dialogs."""

from tkinter import font

NAMED = (
    "TkDefaultFont",
    "TkTextFont",
    "TkHeadingFont",
    "TkMenuFont",
    "TkTooltipFont",
)
FIXED = "TkFixedFont"


def split(spec):
    """Return ``(family, size)`` of a checked ``Family 12`` spec."""
    if spec is None:
        return None
    family, size = spec.rsplit(None, 1)
    return family, int(size)


def from_tk(root, spec):
    """Normalize a Tk font description (a Tcl list, as a string, a tuple
    or a Tcl object) to a ``Family 12`` spec."""
    try:
        parts = root.tk.splitlist(spec)
    except Exception:  # TclError, or not a Tcl value at all
        parts = ()
    if len(parts) >= 2:
        try:
            size = int(parts[1])
        except (TypeError, ValueError):
            pass
        else:
            return f"{parts[0]} {abs(size)}"
    raise ValueError(f"not a Tk font description: {spec!r}")


def family(root, requested):
    """A family Tk can render without its bitmap ``fixed`` fallback."""
    names = {
        str(name).casefold()
        for name in root.tk.splitlist(root.tk.call("font", "families"))
    }
    if requested.casefold() in names:
        return requested
    # Tk 9 on X11 can know FreeType fonts through fontconfig's database
    # but still route a named font to the X "fixed" family. Helvetica maps
    # to a scalable Xft family (Nimbus Sans on common distributions).
    return "Helvetica"


def apply(root, spec):
    """Apply a checked font spec to Tk's named fonts."""
    if spec is None:
        return
    requested, size = split(spec)
    resolved = family(root, requested)
    for name in NAMED:
        try:
            font.nametofont(name).configure(family=resolved, size=size)
        except KeyError:
            continue
    font.nametofont(FIXED).configure(size=size)


def snapshot(root):
    """The desktop family/size settings to restore when [look] is unset."""
    names = (*NAMED, FIXED)
    return {
        name: {
            key: font.nametofont(name).configure()[key]
            for key in ("family", "size")
        }
        for name in names
    }


def restore(root, saved):
    """Restore a :func:`snapshot` of Tk's named fonts."""
    for name, values in saved.items():
        font.nametofont(name).configure(
            family=values["family"], size=values["size"]
        )


def current(root):
    """The configured default font as a ``Family 12`` specification.

    The family is the one configured, not the one Tk resolved it to
    (``Helvetica`` may render as ``Nimbus Sans``, or Tk 9's ``fixed``),
    so that writing it back changes nothing but what was asked; unless
    :func:`family` would not keep it (an alias such as ``sans-serif``,
    the desktop's default): then the family shown."""
    named = font.nametofont("TkDefaultFont")
    current = named.actual()
    name = str(named.configure()["family"])
    if not name or family(root, name) != name:
        name = current["family"]
    size = int(current["size"])
    if size < 0:
        scale = float(root.tk.call("tk", "scaling"))
        size = round(-size / scale)
    return f"{name} {size}"


def rendered(root, spec):
    """The ``(family, size)`` Tk draws a ``Family 12`` spec with, as
    :func:`apply` would set it."""
    requested, size = split(spec)
    actual = font.Font(
        root=root, family=family(root, requested), size=size
    ).actual()
    return actual["family"], actual["size"]


def description(spec):
    """A ``Family 12`` spec as a Tk font description: a list, since a
    family may have spaces."""
    return split(spec)


def resized(root, step, spec=None):
    """``spec`` (default: the current font) with a point-size step,
    bounded as configuration."""
    family, size = split(spec or current(root))
    return f"{family} {min(24, max(8, size + step))}"
