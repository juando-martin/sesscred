# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Offline Sphinx configuration; imports never touch a session or a cache.

The version is read from ``src/sesscred/__init__.py`` without importing
the package, since ``pyproject.toml`` declares it dynamic.
"""

import ast
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "docs" / "_ext"))


def _version():
    """Return ``__version__`` from the package source."""
    tree = ast.parse((ROOT / "src" / "sesscred" / "__init__.py").read_text())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            getattr(target, "id", None) == "__version__"
            for target in node.targets
        ):
            return ast.literal_eval(node.value)
    raise RuntimeError("__version__ not found")


project = "sesscred"
author = "Juan D. Martin"
copyright = "2026, Juan D. Martin"
release = _version()
version = release
extensions = [
    "sphinx.ext.autodoc",
    "sphinx.ext.napoleon",
    "sphinx.ext.viewcode",
    "cli_help",
    "config_reference",
    "man_pages",
    "module_reference",
]
html_theme = "classic"
html_static_path = ["_static"]
html_css_files = ["layout.css"]
exclude_patterns = ["_build"]
#: The pages that are also man pages; tools/man.py writes them to man/.
man_pages = [
    ("cli", "sesscred", "credentials on demand, asked once per session",
     [], 1),
    ("sesscred-askpass", "sesscred-askpass",
     "answer the password questions of sudo, ssh and others", [], 1),
    ("git-credential-sesscred", "git-credential-sesscred",
     "git credential helper that asks sesscred", [], 1),
    ("configuration", "sesscred", "configuration files of sesscred", [], 5),
]  # fmt: skip
autodoc_member_order = "bysource"
autodoc_typehints = "none"
# sesscred.pykeyring builds on python-keyring, which the docs extra does
# not install: mock it then (only then, since a mocked import would stay
# in the process); its names are not linked either way.
try:
    import keyring  # noqa: F401
except ImportError:
    autodoc_mock_imports = ["keyring"]
# The GTK editor needs PyGObject, which the docs extra does not install.
try:
    import gi

    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk  # noqa: F401
except (ImportError, ValueError):
    autodoc_mock_imports = [*globals().get("autodoc_mock_imports", []), "gi"]
nitpick_ignore_regex = [
    (r"py:.*", r"keyring\..*"),
    (r"py:.*", r"(Gtk|Pango|gi)\..*"),
]
napoleon_google_docstring = True
napoleon_numpy_docstring = False
