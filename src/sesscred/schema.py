# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Declarative settings schema shared by the configuration and stores.

A *schema* is a mapping from a key to a :class:`Setting`. The
configuration (:mod:`sesscred.config`) describes every table with one,
and password-store plug-ins describe their ``[store.NAME]`` table the
same way (:attr:`sesscred.stores.Store.SETTINGS`), so that
``sesscred config check`` validates plug-in settings too.

A *check function* takes the value read from TOML and returns it
normalised (for example a tuple instead of a list), or raises
:class:`ValueError` with a message for the user. The functions below
build the common ones.
"""

import difflib
from dataclasses import dataclass
from typing import Any, Callable

from .values import Pattern, parse_duration


@dataclass(frozen=True)
class Setting:
    """One key of a schema.

    Attributes:
        check: Check function for the value (see the module docstring).
        default: Value used when the key is absent. It is not checked,
            so it must already be in normalised form.
        help: One-line description, shown by documentation and the
            configuration editor.
        required: True if the key must be present.
        dangerous: True if changing it can release credentials to
            others or run programs: the editor lets it be changed only
            after "Allow dangerous changes" is ticked.

    A check function may say what it accepts, for the editor's form:
    ``kind`` is ``"bool"``, ``"text"``, ``"int"``, ``"choice"`` (with
    ``options``), ``"list"`` (of names, ``item`` its check) or
    ``"cache"``; without one, the value is typed as TOML.
    """

    check: Callable[[Any], Any]
    default: Any = None
    help: str = ""
    required: bool = False
    dangerous: bool = False


def suggestion(name, choices):
    """Suggest the closest valid name for a misspelt one.

    Args:
        name: The name the user wrote.
        choices: Valid names.

    Returns:
        str: ``' (did you mean "x"?)'``, or ``''`` if nothing is close.
    """
    close = difflib.get_close_matches(name, list(choices), n=1, cutoff=0.6)
    return f' (did you mean "{close[0]}"?)' if close else ""


def check_table(table, schema, where, problems, defaults=True):
    """Validate a TOML table against a schema, collecting all problems.

    Unknown keys, failed checks and missing required keys are all
    reported; validation never stops at the first problem.

    Args:
        table: The value read from TOML (normally a ``dict``).
        schema: Mapping of key to :class:`Setting`.
        where: Location used as message prefix, e.g. ``"[prompt]"``.
        problems: List that problem messages are appended to.
        defaults: Fill in the defaults of absent keys. With False, only
            the keys present are returned (used where values are merged
            from several levels, as for policy settings).

    Returns:
        dict: The normalised values of the keys that passed their check
        (and defaults, if requested).
    """
    out = {}
    if not isinstance(table, dict):
        problems.append(f"{where}: must be a table")
        return out
    for key, value in table.items():
        setting = schema.get(key)
        if setting is None:
            problems.append(
                f'{where}: unknown key "{key}"' + suggestion(key, schema)
            )
            continue
        try:
            out[key] = setting.check(value)
        except ValueError as e:
            problems.append(f"{where}.{key}: {e}")
    for key, setting in schema.items():
        if key in table:
            continue
        if setting.required:
            problems.append(f'{where}: missing required key "{key}"')
        elif defaults:
            out[key] = setting.default
    return out


# Check functions --------------------------------------------------------


def boolean(value):
    """Check function: ``true`` or ``false`` (not 0/1, not "yes")."""
    if not isinstance(value, bool):
        raise ValueError("expected true or false")
    return value


boolean.kind = "bool"


def string(value):
    """Check function: any string, including an empty one."""
    if not isinstance(value, str):
        raise ValueError("expected a string")
    return value


string.kind = "text"


def nonempty_string(value):
    """Check function: a string that is not empty or only whitespace."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("expected a non-empty string")
    return value


nonempty_string.kind = "text"


def integer(low, high):
    """Build a check function for an integer in ``low..high``.

    Booleans are rejected even though Python treats them as integers.

    Args:
        low: Smallest accepted value.
        high: Largest accepted value.

    Returns:
        A check function.
    """

    def check(value):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("expected an integer")
        if not low <= value <= high:
            raise ValueError(f"must be between {low} and {high}")
        return value

    check.kind = "int"
    check.low, check.high = low, high
    return check


def choice(*options):
    """Build a check function accepting only the given values.

    Args:
        *options: The accepted values.

    Returns:
        A check function whose error lists the options and suggests the
        closest one.
    """

    def check(value):
        if value not in options:
            raise ValueError(
                "expected one of "
                + ", ".join(f'"{o}"' for o in options)
                + suggestion(str(value), options)
            )
        return value

    check.kind, check.options = "choice", options
    return check


def list_of(item_check, allow_single=False):
    """Build a check function for a list whose items pass ``item_check``.

    Args:
        item_check: Check function applied to each item.
        allow_single: Also accept a single string, as a one-item list
            (``domain = "x"`` as well as ``domain = ["x", "y"]``).

    Returns:
        A check function returning a tuple of normalised items. Its
        error messages name the failing item, counting from 1.
    """

    def check(value):
        if allow_single and isinstance(value, str):
            value = [value]
        if not isinstance(value, list):
            raise ValueError("expected a list")
        out = []
        for i, item in enumerate(value):
            try:
                out.append(item_check(item))
            except ValueError as e:
                raise ValueError(f"item {i + 1}: {e}") from None
        return tuple(out)

    check.kind, check.item = "list", item_check
    return check


def pattern(value):
    """Check function: a :class:`~sesscred.values.Pattern`."""
    if not isinstance(value, str):
        raise ValueError("expected a pattern string")
    return Pattern(value)


pattern.kind = "text"


def cache_value(value):
    """Check function for the ``cache`` policy setting.

    Args:
        value: ``true``, ``false``, or a duration (see
            :func:`sesscred.values.parse_duration`).

    Returns:
        True (until the session ends), False (never cache), or a number
        of seconds.
    """
    if isinstance(value, bool):
        return value
    return parse_duration(value)


cache_value.kind = "cache"
