# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Writing the configuration file safely, for the editor."""

import os
import re
import stat
import tempfile
from pathlib import Path

from ..errors import SesscredError
from ..runtime import FileLock


class Refused(SesscredError):
    """The edit cannot be made; nothing was written."""

    exit_status = 3


class Changed(Refused):
    """A file is not what was read any more."""


#: A TOML string of one line.
_STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"|' r"'[^'\n]*'")


def has_comments(text):
    """True if TOML text has a comment, or may have: with a string of
    several lines, any ``#`` counts."""
    if '"""' in text or "'''" in text:
        return "#" in text
    return "#" in _STRING.sub("", text)


def check_unchanged(path, text):
    """Check that a file is still what was read.

    Args:
        path: The file.
        text: What was read, ``""`` if there was none.

    Raises:
        Changed: It changed.
    """
    try:
        now = Path(path).read_bytes().decode("utf-8")
    except FileNotFoundError:
        now = ""
    except (OSError, UnicodeDecodeError):
        now = None
    if now != text:
        raise Changed(f"{path} changed meanwhile")


def inline(tomlkit, value):
    """A tomlkit value; tables inside it are inline."""
    if isinstance(value, dict):
        out = tomlkit.inline_table()
        out.update({k: inline(tomlkit, v) for k, v in value.items()})
        return out
    if isinstance(value, list):
        out = tomlkit.array()
        for v in value:
            out.append(inline(tomlkit, v))
        return out
    return value


def write(path, old_text, new_text, timeout=10):
    """Replace the configuration file, if it is still ``old_text``.

    Keeps its mode; follows a symlink to the real file. The file is
    compared and replaced under the lock of the rules file beside it, so
    that two programs changing it at once cannot lose a change.

    Raises:
        Changed: The file changed meanwhile.
        sesscred.errors.SessionError: The lock cannot be had.
        OSError: It cannot be written.
    """
    base = Path(path).parent
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    with FileLock(base / ".rules.lock", timeout, "configuration's lock"):
        _replace(path, old_text, new_text)


def _replace(path, old_text, new_text):
    """:func:`write`, with the lock held."""
    path = Path(os.path.realpath(path))
    mode = 0o600
    try:
        current = path.read_bytes().decode("utf-8")
        mode = stat.S_IMODE(path.stat().st_mode)
    except FileNotFoundError:
        current = ""
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if current != old_text:
        raise Changed(f"{path} changed meanwhile; nothing written")
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(new_text.encode("utf-8"))
            os.fchmod(f.fileno(), mode)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
