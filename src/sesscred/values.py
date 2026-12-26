# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Small value types and checks shared by the other modules.

- Validation of domains and users (DESIGN §11.1).
- :class:`Pattern`, the single-wildcard patterns used for domains and
  requester definitions (DESIGN §8.4, §10.3).
- Durations such as ``"8h"`` (DESIGN §10.3).
- :func:`display`, which makes untrusted text safe to show in a
  terminal or a dialog (DESIGN §12.9).

Everything here is pure: no I/O, no global state.
"""

import os
import re
import unicodedata

from .errors import UsageError


def secret_word(domain):
    """What is typed for ``domain``: ``"passphrase"`` for an ssh key's
    (``/path/to/key[ssh]``), else ``"password"``."""
    if domain and domain.startswith("/") and domain.endswith("[ssh]"):
        return "passphrase"
    return "password"


#: Maximum length of a domain or user, in UTF-8 bytes.
MAX_FIELD_BYTES = 255


#: Unicode categories of control characters and line breaks (Cc, and
#: the line and paragraph separators U+2028 and U+2029).
_CONTROL = ("Cc", "Zl", "Zp")
#: Categories :func:`display` replaces: control characters, line
#: breaks, format characters (bidirectional overrides) and lone
#: surrogates (undecodable bytes in command lines).
_UNSAFE = _CONTROL + ("Cf", "Cs")


def _has_control(text):
    """True if ``text`` contains a control character or a line break
    (categories Cc, Zl, Zp)."""
    return any(unicodedata.category(ch) in _CONTROL for ch in text)


def has_line_break(text):
    """True if ``text``, a password, has a character that ends a line for
    the programs that read one (LF, CR), or NUL: they would take a part
    of it for the whole."""
    return any(ch in text for ch in "\n\r\0")


def _as_text(value, what):
    """Return ``value`` as ``str``, decoding UTF-8 ``bytes``.

    Raises:
        sesscred.errors.UsageError: Not text, or invalid UTF-8.
    """
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            raise UsageError(f"{what} is not valid UTF-8") from None
    if not isinstance(value, str):
        raise UsageError(f"{what} must be a string")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:  # lone surrogates, e.g. from sys.argv
        raise UsageError(f"{what} is not valid UTF-8") from None
    return value


def check_domain(value):
    """Validate and normalise a requested domain.

    Surrounding whitespace is removed; nothing else is changed (no case
    folding), since domains are opaque names compared exactly.

    Args:
        value: The domain, as ``str`` or UTF-8 ``bytes``.

    Returns:
        str: The stripped domain.

    Raises:
        sesscred.errors.UsageError: Empty, longer than
            :data:`MAX_FIELD_BYTES`, not text, or containing control
            characters.
    """
    text = _as_text(value, "domain").strip()
    if not text:
        raise UsageError("domain is empty")
    if len(text.encode("utf-8")) > MAX_FIELD_BYTES:
        raise UsageError(f"domain is longer than {MAX_FIELD_BYTES} bytes")
    if _has_control(text):
        raise UsageError("domain contains control characters")
    return text


def check_user(value):
    """Validate a user name.

    Unlike domains, users are not stripped, and may be empty (for
    password-only secrets).

    Args:
        value: The user as ``str`` or UTF-8 ``bytes``, or ``None`` for
            "no user given".

    Returns:
        str or None: The user, or ``None`` unchanged.

    Raises:
        sesscred.errors.UsageError: Longer than :data:`MAX_FIELD_BYTES`,
            not text, or containing control characters.
    """
    if value is None:
        return None
    text = _as_text(value, "user")
    if len(text.encode("utf-8")) > MAX_FIELD_BYTES:
        raise UsageError(f"user is longer than {MAX_FIELD_BYTES} bytes")
    if _has_control(text):
        raise UsageError("user contains control characters")
    return text


class Pattern:
    """A text pattern where ``*`` matches any run of characters.

    Every other character is literal, including ``?``, ``[`` and ``]``,
    so ``myhost[sudo]`` matches only itself (a shell glob would read
    ``[sudo]`` as a character class). Matching is case-sensitive and
    covers the whole value.

    Args:
        text: The pattern.
        versions: True to let a version number (digits and dots) follow
            what ``text`` matches: ``python`` then matches
            ``python3.13``.

    Raises:
        ValueError: ``text`` is not a string, is empty, or contains
            control characters.

    Attributes:
        text (str): The pattern as written.
        versions (bool): As given.
    """

    __slots__ = ("text", "versions", "_regex")

    def __init__(self, text, versions=False):
        if not isinstance(text, str):
            raise ValueError("a pattern must be a string")
        if not text:
            raise ValueError("a pattern must not be empty")
        if _has_control(text):
            raise ValueError("a pattern must not contain control characters")
        self.text = text
        self.versions = bool(versions)
        parts = (re.escape(p) for p in text.split("*"))
        suffix = "[0-9.]*" if self.versions else ""
        self._regex = re.compile(".*".join(parts) + suffix, re.DOTALL)

    def match(self, value):
        """Return True if the whole of ``value`` matches.

        Args:
            value: Text to test; ``None`` never matches.
        """
        return value is not None and bool(self._regex.fullmatch(value))

    @property
    def is_path(self):
        """True if the pattern contains ``/`` and so matches full paths."""
        return "/" in self.text

    def match_path(self, path, verified=True):
        """Match a process path (DESIGN §8.4).

        A pattern containing ``/`` is matched against the full path;
        other patterns against its basename, so ``"sudo"`` matches
        ``/usr/bin/sudo``.

        Args:
            path: The process's path (script, executable or argv[0]).
            verified: False when the path came from the process's own
                command line rather than ``/proc/PID/exe``; such paths
                only match basename patterns.

        Returns:
            bool: Whether the path matches.
        """
        if path is None:
            return False
        if self.is_path:
            return verified and self.match(path)
        return self.match(os.path.basename(path))

    def __eq__(self, other):
        return (
            isinstance(other, Pattern)
            and other.text == self.text
            and other.versions == self.versions
        )

    def __hash__(self):
        return hash((self.text, self.versions))

    def __repr__(self):
        if self.versions:
            return f"Pattern({self.text!r}, versions=True)"
        return f"Pattern({self.text!r})"

    def __str__(self):
        return self.text


_DURATION = re.compile(r"(\d+)\s*([smhd])")
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
#: Longest accepted duration in seconds (the kernel's key timeout limit).
MAX_DURATION = 2**32 - 1


def parse_duration(value):
    """Parse a duration from the configuration.

    Args:
        value: Whole seconds as an ``int``, or text made of a number and
            a unit: ``"90s"``, ``"30m"``, ``"8h"``, ``"2d"``.

    Returns:
        int: The duration in seconds, 1 to :data:`MAX_DURATION`.

    Raises:
        ValueError: Not a duration, or out of range. The message is
            meant for the user.
    """
    if isinstance(value, bool):
        raise ValueError('expected a duration such as 3600 or "8h"')
    if isinstance(value, int):
        seconds = value
    elif isinstance(value, str):
        m = _DURATION.fullmatch(value.strip())
        if not m:
            raise ValueError(
                f"invalid duration {value!r}: use seconds or a number with "
                's, m, h or d, e.g. "8h"'
            )
        seconds = int(m.group(1)) * _UNITS[m.group(2)]
    else:
        raise ValueError('expected a duration such as 3600 or "8h"')
    if seconds < 1:
        raise ValueError("a duration must be at least 1 second")
    if seconds > MAX_DURATION:
        raise ValueError(f"a duration must be at most {MAX_DURATION} seconds")
    return seconds


def format_duration(seconds):
    """Return the most compact text for a duration: ``8h``, ``90s``.

    Args:
        seconds: A positive number of seconds.

    Returns:
        str: The duration with the largest unit that divides it exactly,
        in the syntax :func:`parse_duration` accepts.
    """
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds % size == 0:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def display(text, limit=200):
    """Make untrusted text safe to show in a terminal or dialog.

    Control and format characters (escape sequences, bidirectional
    overrides), line and paragraph separators and lone surrogates
    become ``?`` so a domain or a process name cannot alter what the
    user sees, or stop a dialog tool from starting. Markup escaping
    for a particular dialog tool is done separately
    (:mod:`sesscred.prompt.gui`).

    Args:
        text: Text, UTF-8 ``bytes`` (decoded with replacement), or
            ``None`` (shown as nothing).
        limit: Maximum length in characters; longer text is cut and
            ends with an ellipsis.

    Returns:
        str: The safe text.
    """
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    out = "".join(
        "?" if unicodedata.category(ch) in _UNSAFE else ch for ch in text
    )
    if len(out) > limit:
        out = out[: limit - 1] + "…"
    return out


def whole(text):
    """Make untrusted text safe to show without hiding any of it: nothing
    is cut, and what :func:`display` replaces is written as ``\\uXXXX``.

    Args:
        text: The text.

    Returns:
        str: The safe text.
    """
    return "".join(
        ch if unicodedata.category(ch) not in _UNSAFE
        else f"\\u{ord(ch):04x}" if ord(ch) < 0x10000
        else f"\\U{ord(ch):08x}"
        for ch in text
    )  # fmt: skip


def cut(text, limit=100):
    """Make untrusted text safe to show, and cut it saying how much is
    missing.

    Args:
        text: The text.
        limit: Characters kept.

    Returns:
        str: The text as :func:`display` makes it, with
        ``… N more characters`` after ``limit`` ones.
    """
    text = display(text, 1 << 30)
    if len(text) <= limit:
        return text
    return f"{text[:limit]}… {len(text) - limit} more characters"
