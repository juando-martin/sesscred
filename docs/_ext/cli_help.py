# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Render argparse help without running commands or loading configuration.

Uses argparse's private ``_actions`` and ``_SubParsersAction``; the
documentation tests check the generated help so a change in argparse is
noticed.
"""

import argparse

from docutils import nodes
from docutils.parsers.rst import Directive


def parser_help(parser, command="sesscred"):
    """Yield ``(command, help text)`` for the parser and every
    subcommand, recursively."""
    yield command, parser.format_help()
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, child in action.choices.items():
                yield from parser_help(child, f"{command} {name}")


class CommandHelp(Directive):
    """Insert the command reference from the argparse definitions."""

    def run(self):
        """Create one section per command, without executing the CLI."""
        from sesscred.cli import build_parser

        result = []
        for command, help_text in parser_help(build_parser()):
            section = nodes.section(ids=[command.replace(" ", "-")])
            section += nodes.title(text=command)
            section += nodes.literal_block(text=help_text, language="text")
            result.append(section)
        return result


def setup(app):
    """Register the read-only command reference directive."""
    app.add_directive("sesscred-help", CommandHelp)
    return {"version": "1", "parallel_read_safe": True}
