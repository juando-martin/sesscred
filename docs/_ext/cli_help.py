# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Render the command reference from the argparse definitions, without
running commands or loading configuration.

Uses argparse's private ``_actions``, ``_action_groups`` and
``_SubParsersAction``; the documentation tests check the result, so a
change in argparse is noticed.
"""

import argparse

from docutils import nodes
from docutils.parsers.rst import Directive

#: The title of the group of options that every command has.
GLOBAL = "global options"


def commands(parser, name="sesscred", summary=""):
    """Yield ``(name, summary, parser)`` for the parser and every
    subcommand, recursively."""
    yield name, summary, parser
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            helps = {a.dest: a.help for a in action._choices_actions}
            for child, sub in action.choices.items():
                yield from commands(
                    sub, f"{name} {child}", helps.get(child) or ""
                )


def global_options(parser):
    """The options that every command has."""
    return [
        action
        for group in parser._action_groups
        if group.title == GLOBAL
        for action in group._group_actions
    ]


def own_arguments(parser):
    """The arguments of this command only, without ``--help``."""
    common = global_options(parser)
    return [a for a in parser._actions if a not in common and a.dest != "help"]


def usage(parser, name):
    """The command line, without the options that every command has."""
    actions = own_arguments(parser)
    rest = [a for a in actions if a.nargs == argparse.REMAINDER]
    formatter = parser._get_formatter()
    formatter.add_usage(None, [a for a in actions if a not in rest], [], "")
    line = " ".join(formatter.format_help().split())
    assert line.startswith(name), line
    return " ".join([line, *(f"[{a.metavar}]" for a in rest)])


def term(action):
    """How an argument is written, such as ``-c FILE, --config FILE``."""
    value = action.metavar or "|".join(map(str, action.choices or ()))
    if not action.option_strings:
        return value or action.dest
    value = "" if action.nargs == 0 else f" {value or action.dest.upper()}"
    return ", ".join(option + value for option in action.option_strings)


def arguments(actions):
    """A definition list of arguments and their help."""
    result = nodes.definition_list()
    for action in actions:
        name = term(action)
        text = action.help or ""
        text = text[:1].upper() + text[1:] + "." * (not text.endswith("."))
        result += nodes.definition_list_item(
            "",
            nodes.term("", "", nodes.literal(text=name)),
            nodes.definition("", nodes.paragraph(text=text)),
        )
    return result


class GlobalOptions(Directive):
    """``.. sesscred-options::``: the options of every command."""

    def run(self):
        """List them, and those of ``sesscred`` alone."""
        from sesscred.cli import build_parser

        parser = build_parser()
        own = [a for a in parser._actions if a.dest in ("help", "version")]
        return [arguments([*global_options(parser), *own])]


class CommandHelp(Directive):
    """``.. sesscred-help::``: one section per command."""

    def run(self):
        """Create the sections, without executing the CLI."""
        from sesscred.cli import build_parser

        result = []
        for name, summary, parser in commands(build_parser()):
            if name == "sesscred":
                continue
            section = nodes.section(ids=[name.replace(" ", "-")])
            section += nodes.title(text=name)
            line = nodes.literal(text=usage(parser, name))
            section += nodes.paragraph("", "", line)
            text = parser.description or summary
            text = text[:1].upper() + text[1:] + "." * (text[-1:] != ".")
            section += nodes.paragraph(text=text)
            own = [
                a
                for a in own_arguments(parser)
                if a.help and not isinstance(a, argparse._SubParsersAction)
            ]
            if own:
                section += arguments(own)
            result.append(section)
        return result


def setup(app):
    """Register the read-only command reference directives."""
    app.add_directive("sesscred-help", CommandHelp)
    app.add_directive("sesscred-options", GlobalOptions)
    return {"version": "2", "parallel_read_safe": True}
