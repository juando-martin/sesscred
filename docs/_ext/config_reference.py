# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Render the configuration reference from sesscred's settings schema.

The tables come from :mod:`sesscred.config` (and the KeePassXC store's
``SETTINGS``), the same schema ``sesscred config check`` uses, so the
reference cannot drift from the checker. Nothing is loaded: no
configuration file, no session, no store.
"""

from docutils import nodes
from docutils.parsers.rst import Directive, directives
from sphinx import addnodes


def _default(value):
    """Format a schema default in TOML syntax."""
    if value is True:
        return "true"
    if value is False:
        return "false"
    if value is None:
        return "(none)"
    if isinstance(value, tuple):
        return "[" + ", ".join(_default(v) for v in value) + "]"
    if isinstance(value, str):
        return f'"{value}"'
    return str(value)


def _table(rows, header):
    """Build a docutils table from rows of strings."""
    table = nodes.table()
    group = nodes.tgroup(cols=len(header))
    table += group
    for _ in header:
        group += nodes.colspec(colwidth=1)
    head = nodes.thead()
    group += head
    body = nodes.tbody()
    group += body
    for target, cells in ((head, [header]), (body, rows)):
        for cells_row in cells:
            row = nodes.row()
            for i, text in enumerate(cells_row):
                entry = nodes.entry()
                if i < 2:
                    entry += nodes.paragraph("", "", nodes.literal(text, text))
                else:
                    entry += nodes.paragraph(text=text)
                row += entry
            target += row
    return table


def _definitions(rows):
    """The same rows as a list, for the man page: a table does not fit
    a terminal."""
    result = nodes.definition_list()
    for key, default, text in rows:
        note = default if default == "required" else f"default: {default}"
        term = nodes.term("", "", nodes.literal(key, key))
        term += nodes.Text(f" ({note})")
        result += nodes.definition_list_item(
            "", term, nodes.definition("", nodes.paragraph(text=text))
        )
    return result


def _schemas():
    """Return the documented schemas by directive argument."""
    from sesscred import config
    from sesscred.stores.command import CommandStore
    from sesscred.stores.keepassxc import KeePassXCStore
    from sesscred.stores.secretservice import SecretServiceStore

    return {
        "policy": config.POLICY,
        "session": config.SESSION,
        "prompt": config.PROMPT,
        "keepassxc": KeePassXCStore.SETTINGS,
        "secretservice": SecretServiceStore.SETTINGS,
        "command": CommandStore.SETTINGS,
        "look": config.LOOK,
    }


class ConfigReference(Directive):
    """``.. sesscred-config:: SCHEMA``: a key/default/meaning table, or
    a list in the man page."""

    required_arguments = 1
    option_spec = {"class": directives.class_option}

    def run(self):
        """Render one schema."""
        name = self.arguments[0]
        schemas = _schemas()
        if name not in schemas:
            raise self.error(
                f"unknown schema {name!r}; one of {sorted(schemas)}"
            )
        rows = []
        for key, setting in schemas[name].items():
            default = (
                "required" if setting.required else _default(setting.default)
            )
            rows.append([key, default, setting.help])
        table = _table(rows, ["Key", "Default", "Meaning"])
        return [
            addnodes.only("", table, expr="not man"),
            addnodes.only("", _definitions(rows), expr="man"),
        ]


class ConfigExample(Directive):
    """``.. sesscred-config-example::``: the ``config example`` text."""

    def run(self):
        """Render the example as a TOML literal block."""
        from sesscred.config import EXAMPLE

        return [nodes.literal_block(text=EXAMPLE, language="toml")]


def setup(app):
    """Register the configuration reference directives."""
    app.add_directive("sesscred-config", ConfigReference)
    app.add_directive("sesscred-config-example", ConfigExample)
    return {"version": "1", "parallel_read_safe": True}
