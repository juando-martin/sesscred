Documentation and development
=============================

Install sesscred with its optional tools in a dedicated virtual
environment, never in the one you use day to day::

   python3 -m venv /path/to/private-venv
   /path/to/private-venv/bin/python -m pip install -e '.[keepassxc,docs,dev]'

Build the HTML documentation, or build and preview it locally::

   /path/to/private-venv/bin/python tools/docs.py build
   /path/to/private-venv/bin/python tools/docs.py serve --port 8000

The preview binds only to ``127.0.0.1``; stop it with Ctrl-C. It does
not rebuild after edits: run it again. ``--output PATH`` selects another
build directory; the default is the ignored ``docs/_build/html``. Builds
are fresh, nitpicky, and treat warnings as errors. They need no network
once the dependencies are installed, and never load a configuration
file, open a keyring, show a dialog or contact KeePassXC. Keep it so:
do not add autodoc extensions or directives that create engines,
caches, stores or dialogs, or that run examples.

Man pages
---------

The pages in ``man/`` are made from this manual: :doc:`cli`,
:doc:`sesscred-askpass`, :doc:`git-credential-sesscred` and
:doc:`configuration`. They are in git, so that installing them does not need
Sphinx. After changing one of these chapters, a command, an option, a
setting or the version, write them again; a test fails until then::

   /path/to/private-venv/bin/python tools/man.py
   man --warnings -l man/sesscred.5

Authoring
---------

Use PEP 257 docstrings with Google-style ``Args``, ``Returns``,
``Raises`` and ``Attributes`` sections where they add information;
Napoleon renders them. Document module responsibilities, contracts,
side effects (dialogs, KeePassXC, keyring, files), failure behaviour
and safety constraints. Trivial private helpers need one line, test
functions none. Name exceptions in ``Raises`` by their full path
(``sesscred.errors.ConfigError``) so the nitpicky build resolves them,
and document module constants and dataclass fields with ``#:``
comments. An autodoc entry is not a promise of stability: the
:doc:`api` page decides that.

Every source file starts with the SPDX license identifier and the
copyright line. Keep code at 79 columns, docstrings and comments at 72,
and prefer parenthesised continuation to backslashes.

Checks
------

::

   python -m black --check src tests tools docs
   python -m pycodestyle src tests tools docs
   python -m pytest

pycodestyle ignores only E203 and W503, which black's formatting
requires. The test suite:

* never touches your real cache: the test process joins a private,
  anonymous session keyring first, and every test gets private
  ``XDG_*`` directories;
* tests the kernel keyring backend for real, KeePassXC against a fake
  server using real NaCl encryption, and the command end to end through
  a pseudo-terminal;
* drives the GTK3 editor and sesscred's own dialogs under Xvfb, and
  skips those tests without Xvfb or PyGObject;
* skips the documentation build when Sphinx is not installed, and the
  tests of ``tools/convert-rules.py`` without the ``v0.10.0`` tag.

With ``--no-skips`` a skipped test fails. CI uses it, so that a missing
program cannot hide tests: a test that needs a new one needs it
installed in ``.github/workflows/ci.yml`` too.

Run it under both the oldest supported Python (3.11) and a current one.

Manual tests
------------

Some behaviour needs a real desktop session and cannot run in CI:
graphical dialogs (sesscred's own, zenity, kdialog, yad) and the
editor on a real desktop, the first KeePassXC
association and its unlock dialog, ``sudo -A`` with a wrong password
first, ssh password and passphrase prompts, and helpers such as
password typers. Test them in your own session before a release, with
synthetic credentials where possible.

Releasing
---------

Releases are published from GitHub to PyPI by
``.github/workflows/release.yml`` with PyPI Trusted Publishing (no API
token), from the GitHub environment ``pypi``. CI runs on every branch
push and pull request; Read the Docs rebuilds the manual on pushes to
``main`` and on new tags.

1. Set ``__version__`` in ``src/sesscred/__init__.py`` (``pyproject.toml``
   reads it), run ``tools/man.py`` and finish the ``CHANGES.md`` entry.
2. Run the checks above, and the manual tests.
3. Merge to ``main`` as one commit, push it and wait for CI.
4. ``git tag -a vX.Y.Z -m "sesscred X.Y.Z"`` and push the tag. The
   workflow runs the tests again, builds the sdist and wheel, runs
   ``twine check --strict``, checks that the tag is the package's
   version, and uploads.
5. Check the PyPI page (wheel and sdist) and a fresh
   ``pip install --no-cache-dir sesscred==X.Y.Z``.

PyPI never accepts a version twice, even after it is deleted: a fix is a
new version. To build locally, run ``python -P -m build``: ``-P`` keeps a
``build/`` folder in the current directory from hiding the ``build``
module.

Consistency
-----------

Keep the README, the design document, this manual and the docstrings
consistent. The design document records decisions; the manual explains
use. Generate API reference from docstrings, command help from argparse
and the configuration reference from the schema; do not duplicate them
in prose. Do not commit generated HTML; the man pages
are the only generated files in git.
