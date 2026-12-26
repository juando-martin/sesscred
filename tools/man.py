#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Write the man pages in man/ from the manual in docs/.

Run this script with the interpreter containing the ``docs`` extra. The
pages are in git, so that installing them does not need Sphinx; a test
fails when they say something else than the manual.
"""

import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def build(output: Path) -> list:
    """Write the pages to ``output``, treating warnings as errors;
    return their paths."""
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as scratch:
        pages = Path(scratch) / "man"
        subprocess.run(
            [
                sys.executable, "-m", "sphinx", "-E", "-a", "-q", "-W",
                "--keep-going", "-b", "man",
                "-d", str(Path(scratch) / "doctrees"),
                str(ROOT / "docs"), str(pages),
            ],
            cwd=ROOT,
            check=True,
        )  # fmt: skip
        return [
            Path(shutil.copyfile(page, output / page.name))
            for page in sorted(pages.glob("*.[0-9]"))
        ]


def main(argv=None) -> int:
    """Write the pages and list them."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "man")
    args = parser.parse_args(argv)
    try:
        for page in build(args.output.resolve()):
            print(page)
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: man pages not written: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
