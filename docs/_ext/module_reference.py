# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Discover remaining modules for internal reference generation.

Modules named in an ``.. automodule::`` line of any top-level page are
skipped; every other module of ``src/sesscred`` is documented. Package
``__init__`` modules found this way get their docstring only, so
re-exported names are not documented twice; packages that define
objects of their own are documented explicitly on another page.
"""

from pathlib import Path
import re

from docutils import nodes
from docutils.statemachine import StringList
from sphinx.util.docutils import SphinxDirective


class RemainingModules(SphinxDirective):
    """Render the modules not documented on another page."""

    def run(self):
        """Expand source module names into autodoc directives."""
        source = Path(self.env.srcdir)
        package = source.parent / "src" / "sesscred"
        documented = set()
        for page in source.glob("*.rst"):
            self.env.note_dependency(str(page))
            documented.update(
                re.findall(
                    r"^\.\. automodule:: ([\w.]+)",
                    page.read_text(),
                    re.MULTILINE,
                )
            )
        lines = []
        for path in sorted(package.rglob("*.py")):
            if path.name == "__main__.py":
                continue
            parts = path.relative_to(package.parent).with_suffix("").parts
            if parts[-1] == "__init__":
                parts = parts[:-1]
            module = ".".join(parts)
            if module not in documented:
                lines.append(f".. automodule:: {module}")
                if path.name != "__init__.py":
                    lines.append("   :members:")
                lines.append("")
        container = nodes.container()
        self.state.nested_parse(
            StringList(lines, source=str(source / "modules.rst")),
            self.content_offset,
            container,
        )
        return container.children


def setup(app):
    """Register automatic internal module reference discovery."""
    app.add_directive("sesscred-modules", RemainingModules)
    return {"version": "1", "parallel_read_safe": True}
