# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Text the editor shows, made safe and short, without a toolkit."""

import os
import re

from ..values import display
from .files import Changed


def display_lines(text, limit=600):
    """Sanitise text of several lines, each cut."""
    return "\n".join(display(line, limit) for line in text.split("\n"))


def middle(text, limit=600):
    """Sanitise a line, cutting from its middle if longer than ``limit``,
    so that both its start and its end (often the reason) are seen. The
    result, mark included, is at most ``limit`` characters long unless
    ``limit`` leaves no room for the mark and two characters."""
    text = display(text, 1 << 30)
    widest = len(f" … {len(text)} characters … ")
    if len(text) <= max(limit, widest + 2):
        return text
    half = max((limit - widest) // 2, 1)
    gone = len(text) - 2 * half
    return f"{text[:half]} … {gone} characters … {text[len(text) - half:]}"


def why(e, limit=600, lines=40):
    """Why something was refused, for display: each line cut in its
    middle at ``limit`` characters, and the lines cut in their middle
    if more than ``lines`` (at least 3), the line that says so
    included."""
    parts = str(e).split("\n")
    lines = max(lines, 3)
    if len(parts) > lines:
        half = (lines - 1) // 2
        gone = len(parts) - 2 * half
        parts = parts[:half] + [f"… {gone} lines …"] + parts[-half:]
    text = "\n".join(middle(line, limit) for line in parts)
    if isinstance(e, Changed):
        text += ". Press Reload to read it again"
    return text


def file_lines(diff):
    """The lines of a diff as the save dialog shows them: the file named
    once, without the two header lines."""
    if len(diff) < 2 or not diff[1].startswith("+++ "):
        return list(diff)
    name = diff[1][4:]
    home = os.path.expanduser("~")
    if name.startswith(home + "/"):
        name = "~" + name[len(home) :]
    if diff[0] == "--- (no file)":
        name += " (new file)"
    out = [f"File: {name}"]
    for line in diff[2:]:
        hunk = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
        out.append(f"Near line {hunk.group(1)}:" if hunk else line)
    return out
