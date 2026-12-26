# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The rules file and the package files (DESIGN §7b.3, §7b.6, §10.6).

- ``rules.toml``, beside the configuration file: the user's programs and
  rules, ``otherwise``, and the package files approved. Written by the
  dialogs, the editor and ``sesscred rule approve``, always whole.
- ``credentials.d/*.toml`` is read by :mod:`sesscred.config` with the same
  checks and approval.
- ``rules.d/*.toml``, beside it: one file per package, holding only its
  ``[program.NAME]`` and ``[[rule]]`` tables, read in order of name.

They decide who gets which credential, so they are checked like the
configuration file (yours, not writable by others), and a bad one is an
error: leaving it out could lose a deny.
"""

import errno
import hashlib
import json
import logging
import os
import re
import stat
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .errors import SesscredError
from .rules import (
    ACTIONS,
    PROGRAM_KEYS,
    RULE_KEYS,
    check_names,
    check_program,
    check_rule,
    new_id,
)
from .values import display

log = logging.getLogger("sesscred")

#: The user's rules file and the package directory, beside the
#: configuration file.
RULES_FILE = "rules.toml"
DIRECTORY = "rules.d"
#: Most package files read.
MAX_FILES = 256
#: Largest file, in bytes.
MAX_SIZE = 256 * 1024
#: Top-level keys of the rules file.
#: The format of the rules file.
VERSION = 2
TOP_KEYS = ("version", "otherwise", "approved", "program", "rule")


class Stale(SesscredError):
    """The rules file changed since it was read: the change is not
    written."""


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


def _read_file(name, dir_fd, path):
    """Return the bytes of a file, checked on the open file.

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
    return data


def parse_toml(data):
    """Parse a file's bytes as TOML.

    Raises:
        ValueError: Not UTF-8, or invalid TOML.
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("not valid UTF-8") from None
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise ValueError(f"invalid TOML: {e}") from None
    except RecursionError:
        raise ValueError("invalid TOML: nested too deeply") from None


def digest(data):
    """The SHA-256 of a file's bytes, as approval records it."""
    return hashlib.sha256(data).hexdigest()


@dataclass
class PackageFile:
    """One file of ``rules.d``."""

    #: Its path.
    path: Path
    #: Its SHA-256.
    digest: str
    #: True if the rules file approves exactly these bytes.
    approved: bool
    #: Its programs, by name.
    programs: dict = field(default_factory=dict)
    #: Its rules, in order.
    rules: tuple = ()


@dataclass
class RuleSet:
    """Every program and rule, in the order they are tried."""

    #: The rules file (it need not exist), or None.
    path: Optional[Path] = None
    #: The package directory (it need not exist), or None.
    directory: Optional[Path] = None
    #: What decides when no rule fits, ``"ask"``, ``"allow"`` or
    #: ``"deny"``.
    otherwise: str = "ask"
    #: File (None for the rules file) to program name to
    #: :class:`~sesscred.rules.Program`.
    programs: dict = field(default_factory=lambda: {None: {}})
    #: All the rules in order, the rules file's, then each package
    #: file's.
    rules: tuple = ()
    #: The package files (:class:`PackageFile`), in order.
    packages: tuple = ()
    #: File name (``credentials.d/NAME`` for one of that directory) to
    #: the SHA-256 approved.
    approved: dict = field(default_factory=dict)
    #: The SHA-256 of the rules file as read, or None if it did not exist.
    digest: Optional[str] = None
    #: After :func:`change`: the copy of the file as it was, if its
    #: comments could not be kept; else None.
    backup: Optional[Path] = None

    @property
    def own_rules(self):
        """The rules of the rules file."""
        return tuple(r for r in self.rules if r.file is None)

    def unapproved(self):
        """The package files not approved (new or changed)."""
        return tuple(p for p in self.packages if not p.approved)


def _check_main(data, problems, kinds):
    """Check the rules file's data; return (otherwise, approved,
    programs, rules)."""
    from .schema import suggestion

    for key in data:
        if key not in TOP_KEYS:
            problems.append(
                f'unknown key "{display(key, 60)}"' + suggestion(key, TOP_KEYS)
            )
    version = data.get("version", VERSION)
    if version != VERSION or isinstance(version, bool):
        problems.append(f"version: only version = {VERSION} exists")
    otherwise = data.get("otherwise", "ask")
    if otherwise not in ACTIONS:
        problems.append('otherwise: expected "ask", "allow" or "deny"')
        otherwise = "ask"
    approved = data.get("approved", {})
    if not isinstance(approved, dict) or not all(
        isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v)
        for v in approved.values()
    ):
        problems.append(
            "approved: expected a table of file names and their SHA-256"
        )
        approved = {}
    programs, rules = _check_tables(data, None, problems, kinds)
    return otherwise, approved, programs, rules


def _check_tables(data, file, problems, kinds):
    """Check the ``program`` and ``rule`` tables of a file."""
    where = "" if file is None else f"{display(file.name, 80)}: "
    tables = data.get("program", {})
    programs = {}
    if not isinstance(tables, dict):
        problems.append(f"{where}program: must be tables [program.NAME]")
        tables = {}
    for name, table in tables.items():
        try:
            programs[name] = check_program(name, table, file)
        except ValueError as e:
            problems.append(f"{where}[program.{display(name, 64)}]: {e}")
    items = data.get("rule", [])
    if isinstance(items, dict):
        problems.append(
            f"{where}rule: write [[rule]] (double brackets): it is a list"
        )
        items = []
    elif not isinstance(items, list):
        problems.append(f"{where}rule: must be [[rule]] tables")
        items = []
    rules, ids = [], set()
    for index, table in enumerate(items, 1):
        try:
            rule = check_rule(table, kinds, file, index)
        except ValueError as e:
            problems.append(f"{where}rule {index}: {e}")
            continue
        if rule.id is not None:
            if rule.id in ids:
                problems.append(
                    f"{where}rule {index}: id {rule.id} is used twice"
                )
            ids.add(rule.id)
        rules.append(rule)
    return programs, rules


def read_dir(directory, problems):
    """Read the ``*.toml`` files of ``rules.d`` or ``credentials.d``.

    Args:
        directory: Its path; it need not exist.
        problems: List of messages, extended.

    Returns:
        list: ``(path, bytes)`` of each file, in order of name.
    """
    out = []
    where = display(str(directory), 300)
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        link = broken_link(directory)
        if link is not None:  # not "no directory": a deny would be lost
            problems.append(
                f"{where}: {display(str(link), 300)} is a broken link"
            )
        return out
    except (OSError, ValueError) as e:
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
            path = Path(directory) / name
            try:
                out.append((path, _read_file(name, fd, path)))
            except ValueError as e:
                problems.append(f"{display(str(path), 300)}: {e}")
    except OSError as e:
        problems.append(f"{where}: cannot read: {e.strerror}")
    finally:
        os.close(fd)
    return out


def read_main(path):
    """Read the rules file.

    Returns:
        bytes or None: Its bytes, or None if it does not exist.

    Raises:
        ValueError: It cannot be used.
    """
    try:
        st = os.stat(path)
    except FileNotFoundError:
        link = broken_link(path)
        if link is not None:  # not "no file": its rules would be lost
            raise ValueError(f"{link} is a broken link") from None
        return None
    except OSError as e:
        raise ValueError(f"cannot read: {e.strerror}") from None
    bad = problem(st, path)
    if bad:
        raise ValueError(bad)
    fd = os.open(os.path.dirname(path) or ".", os.O_RDONLY | os.O_CLOEXEC)
    try:
        return _read_file(os.path.basename(path), fd, path)
    finally:
        os.close(fd)


def load(base, problems, kinds=None, main_data=None):
    """Read the rules file and the package files beside ``base``.

    Args:
        base: The directory (a path), or None: no files, no rules.
        problems: List of messages, extended.
        kinds: Kind name to class; default
            :data:`sesscred.rules.KINDS`.
        main_data: The rules file's bytes to take instead of reading it
            (``b""`` for none); for checking a change before writing.

    Returns:
        RuleSet: What was read; with problems, only part of it.
    """
    out = RuleSet()
    if base is None:
        return out
    out.path = Path(base) / RULES_FILE
    out.directory = Path(base) / DIRECTORY
    where = display(str(out.path), 300)
    data = main_data
    if data is None:
        try:
            data = read_main(out.path)
        except ValueError as e:
            problems.append(f"{where}: {e}")
            return out
    rules = []
    if data is not None and (main_data is None or data):
        # What was read, an empty file too: writers compare it with
        # what they read (change, always.propose).
        out.digest = digest(data)
    if data:
        before = []
        try:
            parsed = parse_toml(data)
        except ValueError as e:
            problems.append(f"{where}: {e}")
            parsed = {}
        otherwise, approved, programs, own = _check_main(parsed, before, kinds)
        check_names(own, programs, before)
        problems.extend(f"{where}: {p}" for p in before)
        out.otherwise, out.approved = otherwise, approved
        out.programs[None] = programs
        rules.extend(own)
    packages = []
    for path, raw in read_dir(out.directory, problems):
        found = []
        try:
            parsed = parse_toml(raw)
        except ValueError as e:
            problems.append(f"{display(str(path), 300)}: {e}")
            continue
        for key in parsed:
            if key not in ("program", "rule"):
                found.append(
                    f'{display(path.name, 80)}: "{display(key, 60)}" does '
                    "not belong here: only [program.NAME] and [[rule]] do"
                )
        sha = digest(raw)
        ok = out.approved.get(path.name) == sha
        programs, own = _check_tables(parsed, path, found, kinds)
        own = [_approve(r, ok) for r in own]
        check_names(own, programs, found, local=set(programs))
        problems.extend(found)
        packages.append(PackageFile(path, sha, ok, programs, tuple(own)))
        out.programs[path] = programs
        rules.extend(own)
    out.rules = tuple(rules)
    out.packages = tuple(packages)
    return out


def from_text(text, kinds=None):
    """The rules of a rules file's text alone, without package files.

    Raises:
        sesscred.errors.ConfigError: It is not valid.
    """
    from .errors import ConfigError

    problems = []
    out = RuleSet()
    try:
        parsed = parse_toml(text.encode("utf-8"))
    except ValueError as e:
        raise ConfigError([str(e)]) from None
    otherwise, approved, programs, rules = _check_main(parsed, problems, kinds)
    check_names(rules, programs, problems)
    if problems:
        raise ConfigError(problems)
    out.otherwise, out.approved = otherwise, approved
    out.programs[None] = programs
    out.rules = tuple(rules)
    return out


def _approve(rule, ok):
    """A package rule with its file's approval."""
    from dataclasses import replace

    return replace(rule, approved=ok)


# Writing ------------------------------------------------------------------

_BARE = re.compile(r"[A-Za-z0-9_-]+")


def _key(key):
    return key if _BARE.fullmatch(key) else _string(key)


def _string(text):
    # JSON strings are TOML basic strings, but for "\/", which JSON
    # writers never use here, and code points above U+FFFF, which
    # ensure_ascii=False keeps as they are.
    # DEL is not escaped by JSON, and TOML forbids it as it is.
    return json.dumps(text, ensure_ascii=False).replace("\x7f", "\\u007f")


def toml_value(value):
    """A value as TOML text (strings, booleans, integers, lists and
    inline tables)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(toml_value(v) for v in value) + "]"
    if isinstance(value, dict):
        if not value:
            return "{}"
        inner = ", ".join(
            f"{_key(k)} = {toml_value(v)}" for k, v in value.items()
        )
        return "{ " + inner + " }"
    raise TypeError(f"cannot write {type(value).__name__}")


def dump(data):
    """The rules file's text for its data (a dict as ``tomllib`` gives
    it). Rules without an ``id`` get one."""
    lines = [f"version = {VERSION}"]
    for key in ("otherwise",):
        if key in data:
            lines.append(f"{key} = {toml_value(data[key])}")
    approved = data.get("approved")
    if approved:
        lines += ["", "[approved]"]
        lines += [f"{_key(k)} = {toml_value(v)}" for k, v in approved.items()]
    for name, table in data.get("program", {}).items():
        lines += ["", f"[program.{_key(name)}]"]
        order = [k for k in PROGRAM_KEYS if k in table]
        order += [k for k in table if k not in order]
        lines += [f"{_key(k)} = {toml_value(table[k])}" for k in order]
    for table in data.get("rule", []):
        table = dict(table)
        table.setdefault("id", new_id())
        lines += ["", "[[rule]]"]
        order = [k for k in RULE_KEYS if k in table]
        order += [k for k in table if k not in order]
        lines += [f"{_key(k)} = {toml_value(table[k])}" for k in order]
    return "\n".join(lines).lstrip("\n") + "\n"


def change(base, edit, expected=None, kinds=None, timeout=10,
           edit_text=None):  # fmt: skip
    """Change the rules file, safely.

    Under a lock, the file is read again; if it is not what the caller
    read (``expected``), nothing is written (:class:`Stale`). Otherwise
    ``edit`` changes its data, the result is checked with the package
    files, and the file is replaced in one step.

    Args:
        base: The directory of the rules file.
        edit: A function taking the data (a dict) and returning the new
            data; it may change it in place.
        expected: The SHA-256 the caller read (None: no file); or
            ``False`` not to check.
        kinds: As for :func:`load`.
        timeout: Seconds to wait for the lock.
        edit_text: A function making the same change to the file's text,
            keeping its comments (:class:`sesscred.editor.mainfile.RulesFile`),
            or None. Its result is written only if it parses to exactly
            what ``edit`` gives; otherwise, or if it fails, the file is
            written anew (:func:`dump`), without its comments. If it had
            any, the old file is kept as ``rules.toml.bak`` first.

    Returns:
        RuleSet: The rules as written; its ``backup`` says where the old
        file is, if its comments were lost.

    Raises:
        Stale: The file changed meanwhile.
        sesscred.errors.ConfigError: The result is not valid.
        sesscred.errors.SesscredError: It cannot be written.
    """
    from .errors import ConfigError
    from .runtime import FileLock

    base = Path(base)
    path = base / RULES_FILE
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    with FileLock(base / ".rules.lock", timeout, "rules file locked"):
        try:
            data = read_main(path)
        except ValueError as e:
            raise SesscredError(f"{path}: {e}") from None
        now = None if data is None else digest(data)
        if expected is not False and now != expected:
            raise Stale(
                f"{path} changed since it was read; nothing was written"
            )
        current = parse_toml(data) if data else {}
        new = edit(current)
        if new is None:
            new = current
        text = None
        if edit_text is not None:
            text = _edited(edit_text, data, new)
        anew = text is None
        if anew:
            text = dump(new).encode("utf-8")
        problems = []
        rules = load(base, problems, kinds, main_data=text)
        if problems:
            raise ConfigError(problems)
        if anew:
            rules.backup = _keep_comments(path, data)
        # A link (into a dotfiles repository, say) stays one: the file it
        # points to is replaced, keeping its mode.
        target = Path(os.path.realpath(path))
        try:
            mode = stat.S_IMODE(target.stat().st_mode) & ~0o022
        except FileNotFoundError:
            mode = 0o600
        fd, tmp = tempfile.mkstemp(prefix=".rules.", dir=target.parent)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, mode)
            os.replace(tmp, target)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return rules


def _has_comments(data):
    from .editor.files import has_comments

    return bool(data) and has_comments(data.decode("utf-8"))


def keeps_comments(data, edit_text, new):
    """True if :func:`change`, with this ``edit_text``, would lose no
    comment.

    Args:
        data: The file's bytes, or None.
        edit_text: As for :func:`change`.
        new: The data the change gives.
    """
    return not _has_comments(data) or _edited(edit_text, data, new) is not None


def _keep_comments(path, data):
    """Copy the rules file, about to be written without its comments, to
    ``rules.toml.bak`` (``.bak2``... if there is another file there).

    Returns:
        Path or None: The copy; None if there are no comments to lose.
    """
    from .runtime import write_private

    if not _has_comments(data):
        return None
    copy = backup_path(path, data)
    if not os.path.lexists(copy):
        write_private(copy, data)
    return copy


def backup_path(path, data):
    """Where the rules file's bytes are kept if its comments are lost:
    the first of ``rules.toml.bak``, ``.bak2``... that does not exist, or
    is a copy of them already (a link is not: it may lead to the file
    about to be replaced)."""
    n = 1
    while True:
        copy = path.with_name(f"{path.name}.bak{n if n > 1 else ''}")
        if not os.path.lexists(copy):
            return copy
        try:
            if not copy.is_symlink() and copy.read_bytes() == data:
                return copy
        except OSError:
            pass
        n += 1


def comments_lost(rules):
    """What to tell the user after :func:`change`: that the comments were
    lost, and where the old file is; "" if they were not."""
    if rules.backup is None:
        return ""
    return (
        "The comments of rules.toml could not be kept; the file as it was "
        f"is {display(str(rules.backup), 300)}"
    )


def _edited(edit_text, data, new):
    """The file's text changed by ``edit_text``, as bytes, if it parses
    to ``new``; else None."""
    try:
        old = (data or b"").decode("utf-8")
        text = edit_text(old)
        if tomllib.loads(text) == new:
            return text.encode("utf-8")
        log.debug("rules file: the change keeping comments differs")
    except Exception as e:  # noqa: BLE001 - written anew instead
        log.debug("rules file: comments not kept: %s", type(e).__name__)
    return None


def approve(base, name, sha, expected=False, kinds=None):
    """Approve a file: record the SHA-256 of the bytes shown.

    Args:
        base: The directory of the rules file.
        name: The name of a file of ``rules.d``, or
            ``credentials.d/NAME``.
        sha: Its SHA-256, as shown to the user.
        expected: As for :func:`change`.

    Returns:
        RuleSet: The rules as written.
    """

    def edit(data):
        data.setdefault("approved", {})[name] = sha
        return data

    def edit_text(text):
        from .editor.mainfile import RulesFile

        f = RulesFile(text)
        f.set(("approved",), name, sha)
        return f.text

    return change(base, edit, expected, kinds, edit_text=edit_text)
