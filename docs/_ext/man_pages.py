# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Man pages from the manual: small corrections to Sphinx's writer.

A page is a page of the manual (``man_pages`` in ``conf.py``). Its text
before the first heading becomes the section DESCRIPTION, headings with
literal names (TOML's) keep their case, and the date and the copyright
are left out, so that the same sources always give the same pages.
"""

from docutils import nodes
from sphinx.writers.manpage import ManualPageTranslator


class Translator(ManualPageTranslator):
    """The writer of ``tools/man.py``."""

    def header(self):
        """The header, without a date; no hyphens or stretched spaces,
        which would change what is copied from a page."""
        self._docinfo["date"] = ""
        self._docinfo["version"] = f"sesscred {self.config.version}"
        self._docinfo["manual_group"] = "sesscred"
        return super().header() + ".nh\n.ds AD l\n.ad l\n"

    def depart_document(self, node):
        """No section with the copyright at the end."""
        self._docinfo["copyright"] = ""
        super().depart_document(node)

    def visit_title(self, node):
        """Add DESCRIPTION; keep the case of literal names."""
        if isinstance(node.parent, nodes.section):
            if self.section_level == 0:
                following = node.next_node(descend=False, siblings=True)
                if not isinstance(following, nodes.section):
                    self.body.append(".SH DESCRIPTION\n")
                raise nodes.SkipNode
            if self.section_level == 1 and node.next_node(nodes.literal):
                title = self.deunicode(node.astext()).replace('"', "\\(dq")
                self.body.append(f".SH {title}\n")
                raise nodes.SkipNode
        return super().visit_title(node)


def setup(app):
    """Use the writer for the man builder."""
    app.set_translator("man", Translator)
    return {"version": "1", "parallel_read_safe": True}
