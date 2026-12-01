# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Requester files: ``requesters.d/*.toml`` (DESIGN §10.6).

Files holding only ``[requester.NAME]`` tables, read besides the main
configuration file. They decide who gets which credential, so they are
checked like that file, and a bad one is an error: skipping it could
lose a ``deny``.
"""

import errno
import os
import stat
import tomllib

from .values import display

#: Name of the directory beside the default configuration file.
DIRECTORY = "requesters.d"
#: Most files read.
MAX_FILES = 256
#: Largest file, in bytes.
MAX_SIZE = 64 * 1024


def broken_link(path):
    """Return the broken link on the way to a path that does not exist.

    Args:
        path: An absolute path.

    Returns:
        str or None: The symbolic link leading nowhere: the path itself
        or a directory above it.
    """
    part = "/"
    for name in os.path.abspath(path).split("/"):
        part = os.path.join(part, name)
        if os.path.islink(part) and not os.path.exists(part):
            return part
    return None


def problem(st, path, kind="file"):
    """Return why a file or directory cannot be trusted.

    Args:
        st: Its ``os.stat_result``.
        path: Its path, for the message.
        kind: ``"file"`` or ``"directory"``.

    Returns:
        str or None: The problem, or None when it is of that kind, the
        user's, and not writable by group or others.
    """
    if kind == "file" and not stat.S_ISREG(st.st_mode):
        return "not a regular file"
    if kind == "directory" and not stat.S_ISDIR(st.st_mode):
        return "not a directory"
    if st.st_uid != os.getuid():
        return "not owned by you; sesscred refuses to use it"
    if st.st_mode & 0o022:
        return (
            "writable by group or others; fix it with: chmod go-w "
            + display(str(path), 300)
        )
    return None


def read(directory, problems):
    """Read the requester files of a directory.

    Every ``*.toml`` file whose name does not start with ``.`` is read,
    in order of name (the order has no meaning).

    Args:
        directory: The directory (a path).
        problems: List of problem messages, extended.

    Returns:
        dict: File path to its ``requester`` tables (a dict of name to
        what TOML gave), for the files that could be read; a bad file
        or directory adds a problem.
    """
    out = {}
    where = display(str(directory), 300)
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
    except (OSError, ValueError) as e:  # ValueError: not encodable
        why = getattr(e, "strerror", None) or "invalid path"
        problems.append(f"{where}: cannot read: {why}")
        return out
    try:
        bad = problem(os.fstat(fd), directory, "directory")
        if bad:
            problems.append(f"{where}: {bad}")
            return out
        names = sorted(
            n
            for n in os.listdir(fd)
            if n.endswith(".toml") and not n.startswith(".")
        )
        if len(names) > MAX_FILES:
            problems.append(f"{where}: more than {MAX_FILES} files")
            return out
        for name in names:
            path = os.path.join(directory, name)
            try:
                out[path] = _tables(_read_file(name, fd, path))
            except ValueError as e:
                problems.append(f"{display(path, 300)}: {e}")
    except OSError as e:
        problems.append(f"{where}: cannot read: {e.strerror}")
    finally:
        os.close(fd)
    return out


def _read_file(name, dir_fd, path):
    """Return the text of a file, checked on the open file.

    Raises:
        ValueError: It cannot be used, and why.
    """
    try:
        # Not blocking: opening a FIFO would wait for a writer.
        fd = os.open(
            name, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dir_fd
        )
        try:
            bad = problem(os.fstat(fd), path)
            if bad:
                raise ValueError(bad)
            with open(fd, "rb", closefd=False) as f:
                data = f.read(MAX_SIZE + 1)
        finally:
            os.close(fd)
    except OSError as e:
        hint = " (a broken link?)" if e.errno == errno.ENOENT else ""
        raise ValueError(f"cannot read: {e.strerror}{hint}") from None
    if len(data) > MAX_SIZE:
        raise ValueError(f"larger than {MAX_SIZE // 1024} KiB")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("not valid UTF-8") from None


def _tables(text):
    """Return the ``requester`` tables of a file's text.

    Raises:
        ValueError: Invalid TOML, or anything besides them.
    """
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise ValueError(f"invalid TOML: {e}") from None
    except RecursionError:
        raise ValueError("invalid TOML: nested too deeply") from None
    for key in data:
        if key != "requester":
            raise ValueError(
                f'"{display(key, 60)}" does not belong here: only '
                "[requester.NAME] tables do"
            )
    tables = data.get("requester", {})
    if not isinstance(tables, dict):
        raise ValueError("requester: must be tables [requester.NAME]")
    return tables


def merge(main, main_path, files, problems):
    """Merge the requester tables of every file.

    Args:
        main: Those of the main configuration file (a dict).
        main_path: Its path, or None.
        files: What :func:`read` returned.
        problems: List of problem messages, extended for a name defined
            twice, whose first definition is then kept.

    Returns:
        tuple: (name to table, name to path), the latter only for the
        names that come from ``files``.
    """
    tables, origin = dict(main), {}
    for path, found in files.items():
        for name, table in found.items():
            if name in tables:
                first = origin.get(name, main_path)
                problems.append(
                    f"[requester.{display(name, 64)}] is defined both in "
                    f"{display(str(first), 300)} and in {display(path, 300)}"
                )
            else:
                tables[name], origin[name] = table, path
    return tables, origin
