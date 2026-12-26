# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Command store, ``type = "command"`` (DESIGN §12.8b).

Gets credentials by running a password manager's command-line tool
(``pass``, ``gopass``, ``rbw``, ``bw``, ``op``, ...), and stores them
with another command when ``save`` is set. One configured instance per
tool::

    [store.pass]
    type = "command"
    get  = ["pass", "show", "{lookup}"]
    save = ["pass", "insert", "-m", "-f", "{lookup}"]
    save_input = "entry"

    [[credential]]
    domain = "myhost[sudo]"
    stores = ["pass"]
    pass = "system/sudo"

Rules:

- The command runs directly, never through a shell. ``{domain}``,
  ``{user}`` and ``{lookup}`` (the block's ``NAME = "..."``, else the
  domain) are replaced inside arguments; ``{{`` and ``}}`` are literal
  braces. An argument that is just ``{user}`` is left out when there is
  no user. A replaced value that would make an argument start with
  ``-`` is refused, so a domain cannot become an option.
- Secrets travel only through the tool's standard input and output,
  never in its arguments or environment. Its error output is read only
  to match ``not_found``'s message, and never logged or shown (it might
  contain secrets).
- Exit status 0 means found; ``not_found`` says what "no such entry"
  looks like: exit codes (default 1) and, in the table form, a text the
  tool prints on its error output (``not_found = { exit = [1], message
  = "is not in the password store" }``); anything else, or a timeout,
  means unavailable. A store that can ``save`` needs the message, so a
  save never rests on an exit code that might also mean "locked".
- Output (``format``): ``"lines"``, the first line is the password and
  a ``login:``, ``user:`` or ``username:`` line gives the user (the
  ``pass`` convention); ``"json"``, the values at the dotted paths
  ``json_password`` and ``json_user``.
- Saving writes the password (and, with ``save_input =
  "password-and-login"``, a ``login:`` line) to the ``save`` command's
  standard input. An existing entry with another password, or whose
  password was not understood, is never overwritten, except to correct
  the entry a wrong password came from. If that entry has other lines,
  it is corrected only with ``save_input = "entry"``, which says that
  ``save`` stores all it reads: then it is written back whole, with its
  first line replaced. A ``json`` entry is not corrected.

The tool may show its own dialogs (a GPG pinentry, a vault unlock) and
must finish within ``timeout``.
"""

import json
import logging
import re
import subprocess
import time
from dataclasses import dataclass, field
from typing import Optional

from .. import schema as S
from ..errors import StoreUnavailable
from ..schema import Setting
from ..values import _has_control, display, has_line_break
from . import INFO, Conflict, Field, Found, Reader, Saved, Writer

log = logging.getLogger("sesscred")

#: The placeholders a command may use.
PLACEHOLDERS = ("domain", "user", "lookup")
#: ``{name}``, ``{{`` or ``}}`` in an argument template.
_TOKEN = re.compile(r"\{\{|\}\}|\{([^{}]*)\}")
#: Lines giving the user in ``lines`` output (case-insensitive).
_LOGIN = re.compile(r"(?i)^(login|user|username)\s*:\s*(.*)$")
#: Largest output read from the tool, in bytes.
MAX_OUTPUT = 64 * 1024
#: Seconds between looks at whether a tool whose output is still open
#: has ended, and those given to its last output once it has.
POLL, AFTER_EXIT = 0.1, 0.5


def _template(value):
    """Check function for a command: a non-empty list of strings using
    only the known placeholders."""
    argv = S.list_of(S.string)(value)
    if not argv or not argv[0]:
        raise ValueError(
            'expected a command as a list, such as ["pass", "show", '
            '"{lookup}"]'
        )
    for arg in argv:
        rest = _TOKEN.sub("", arg)
        if "{" in rest or "}" in rest:
            raise ValueError(
                f"unbalanced brace in {arg!r} (write {{{{ or }}}})"
            )
        for m in _TOKEN.finditer(arg):
            if m.group(1) is not None and m.group(1) not in PLACEHOLDERS:
                raise ValueError(
                    f'unknown placeholder "{{{m.group(1)}}}" in {arg!r}; '
                    "use " + ", ".join("{" + p + "}" for p in PLACEHOLDERS)
                )
    return argv


def _optional_template(value):
    return None if value is None else _template(value)


def _not_found(value):
    """Check function for ``not_found``: exit codes, or ``{ exit,
    message }``.

    Returns:
        dict: ``{"exit": (codes...), "message": str or None}``.
    """

    def codes(item):
        if isinstance(item, int) and not isinstance(item, bool):
            item = [item]  # exit = 1, as well as exit = [1, 3]
        return S.list_of(S.integer(1, 255))(item)

    if not isinstance(value, dict):
        return {"exit": tuple(codes(value)), "message": None}
    unknown = set(value) - {"exit", "message"}
    if unknown:
        raise ValueError(
            f'unknown key "{sorted(unknown)[0]}": expected exit and message'
        )
    out = {"exit": tuple(codes(value.get("exit", [1]))), "message": None}
    if "message" in value:
        message = S.nonempty_string(value["message"])
        if _has_control(message):
            raise ValueError("message: contains control characters")
        out["message"] = message
    if not out["exit"]:
        raise ValueError("exit: needs at least one exit code")
    return out


def _path(value):
    path = S.nonempty_string(value)
    if any(not part for part in path.split(".")):
        raise ValueError('expected a dotted path such as "data.password"')
    return path


_path.kind = "text"


def _timeout(value):
    if value is None:
        return None
    return S.integer(1, 3600)(value)


_timeout.kind = "int"


def expand(argv, values):
    """Build the command line from a template.

    Args:
        argv: The checked template.
        values: Placeholder name to value (None for "none").

    Returns:
        list: The arguments.

    Raises:
        StoreUnavailable: A value would make an argument start with
            ``-``, or contains control characters.
    """
    out = []
    for arg in argv:
        if arg == "{user}" and not values.get("user"):
            continue

        def replace(m):
            if m.group(0) == "{{":
                return "{"
            if m.group(0) == "}}":
                return "}"
            value = values.get(m.group(1)) or ""
            if _has_control(value):
                raise StoreUnavailable("a value contains control characters")
            return value

        result = _TOKEN.sub(replace, arg)
        if result.startswith("-") and not arg.startswith("-"):
            shown = display(result, 60)
            raise StoreUnavailable(
                f"refusing an argument starting with '-': {shown!r}"
            )
        out.append(result)
    return out


def _communicate(proc, data, timeout, whole=False):
    """Give a tool its input; return its (output, error output).

    As ``Popen.communicate``, but until the tool ends, not until its
    output is closed: a program it leaves running (an agent it started)
    may keep that open.

    Args:
        whole: If it succeeded, its output must end with a whole line;
            else what is left running may still be printing it: wait for
            that too.

    Raises:
        subprocess.TimeoutExpired: It did not end in time.
    """
    deadline = time.monotonic() + timeout
    while True:
        left = deadline - time.monotonic()
        ended = proc.poll() is not None
        try:
            return proc.communicate(
                data, timeout=AFTER_EXIT if ended else max(0, min(POLL, left))
            )
        except subprocess.TimeoutExpired as e:
            out = e.output or b""
            if ended and (not whole or proc.returncode or out.endswith(b"\n")):
                return out, e.stderr or b""
            if left <= 0:
                raise
            data = None  # it goes on with what it was given


def _dig(data, path):
    """The value at a dotted path in parsed JSON, or None."""
    for part in path.split("."):
        if isinstance(data, dict):
            data = data.get(part)
        elif isinstance(data, list) and part.isdigit():
            index = int(part)
            data = data[index] if index < len(data) else None
        else:
            return None
    return data


@dataclass(frozen=True)
class _Entry:
    """What ``get`` printed for an entry that exists."""

    #: Its password, or None if none was found in the output.
    password: Optional[str] = field(repr=False)
    #: Its login, or None.
    login: Optional[str]
    #: The whole output.
    output: bytes = field(repr=False)


class CommandStore(Reader, Writer):
    """Credentials from a password manager's command-line tool.

    Args:
        settings: Checked ``[store.NAME]`` settings.
        context: A :class:`~sesscred.stores.StoreContext`.
    """

    type = "command"
    name = "command"
    NEEDS_TABLE = True
    LOOKUP_HINT = "The entry's name in the password manager, such as web/nas."
    SETTINGS = {
        "get": Setting(
            _template,
            None,
            'Command printing the credential, e.g. ["pass", "show",'
            ' "{lookup}"]. Required.',
            dangerous=True,
        ),
        "save": Setting(
            _optional_template,
            None,
            "Command storing a credential, read from its standard input"
            " (none: the store cannot save).",
            dangerous=True,
        ),
        "format": Setting(
            S.choice("lines", "json"),
            "lines",
            'Output of "get": "lines" (password first, then "login: USER")'
            ' or "json".',
        ),
        "json_password": Setting(
            _path, "password", 'Path of the password in "json" output.'
        ),
        "json_user": Setting(
            _path, "username", 'Path of the user in "json" output.'
        ),
        "save_input": Setting(
            S.choice("password", "password-and-login", "entry"),
            "password",
            'What "save" reads: "password", that line; "password-and-login",'
            ' it and a "login: USER" line; "entry", the same for a new entry,'
            " and to correct one the whole entry with its first line changed"
            " (the command must store all it reads).",
        ),
        "not_found": Setting(
            _not_found,
            {"exit": (1,), "message": None},
            'What "no such entry" looks like: exit codes ([1]), or { exit ='
            ' [1], message = "TEXT" } where TEXT is printed by the tool on'
            ' its error output (required with "save").',
        ),
        "timeout": Setting(
            _timeout,
            None,
            "Seconds the tool may take, including its own dialogs"
            " (default: the [prompt] timeout).",
        ),
    }

    @classmethod
    def check_settings(cls, settings):
        if not settings.get("get"):
            raise ValueError('missing required key "get" (the command to run)')
        not_found = settings.get("not_found") or {}
        if settings.get("save") and not not_found.get("message"):
            raise ValueError(
                'with "save", not_found needs the message the tool prints '
                "for a missing entry, e.g. not_found = { exit = [1], "
                'message = "is not in the password store" }: an exit code '
                "alone may also mean a locked store, and the save would "
                "then overwrite the entry"
            )

    @classmethod
    def writable(cls, settings):
        return bool(settings.get("save"))

    @classmethod
    def check_lookup(cls, value):
        """``NAME = "ENTRY"``: the entry name, e.g. ``"web/nas"``."""
        value = S.nonempty_string(value)
        if _has_control(value):
            raise ValueError("contains control characters")
        return value

    def __init__(self, settings, context):
        super().__init__(settings, context)
        self.timeout = settings.get("timeout") or context.timeout

    def _run(self, argv, stdin=None):
        """Run the tool; return (exit status, output, error output).

        The error output is only matched against ``not_found``; it is
        never logged or shown.

        Raises:
            StoreUnavailable: It is missing, failed to start, or did
                not finish in time.
        """
        try:
            with subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ) as proc:
                try:
                    out, err = _communicate(
                        proc, stdin, self.timeout, whole=stdin is None
                    )
                except BaseException:  # too late, SIGTERM, Ctrl-C
                    proc.kill()
                    raise
        except FileNotFoundError:
            raise StoreUnavailable(
                f"{display(argv[0], 60)}: not found"
            ) from None
        except subprocess.TimeoutExpired:
            raise StoreUnavailable(
                f"{display(argv[0], 60)} did not finish in {self.timeout}s"
            ) from None
        except OSError as e:
            raise StoreUnavailable(
                f"{display(argv[0], 60)}: {e.strerror or e}"
            ) from None
        # One byte more shows that there was more (see update()).
        return proc.returncode, out[: MAX_OUTPUT + 1], err[:MAX_OUTPUT]

    def _values(self, domain, user, entry):
        return {"domain": domain, "user": user, "lookup": entry or domain}

    def _get(self, domain, user, entry):
        """Run ``get``; return the :class:`_Entry`, or None if there is
        none (also if nothing at all was printed: nothing to lose)."""
        argv = expand(self.settings["get"], self._values(domain, user, entry))
        status, out, err = self._run(argv)
        if status != 0 and self._missing(status, err):
            return None
        if status != 0:
            raise StoreUnavailable(
                f"{display(argv[0], 60)} failed (exit {status})"
            )
        as_json = self.settings.get("format") == "json"
        try:  # the password's part: any other may be in another encoding
            (out if as_json else out.partition(b"\n")[0]).decode("utf-8")
        except UnicodeDecodeError:
            raise StoreUnavailable(
                f"what {display(argv[0], 60)} printed is not UTF-8 text"
                if as_json
                else "the password found is not UTF-8 text"
            ) from None
        text = out.decode("utf-8", errors="replace")
        if as_json:
            try:
                data = json.loads(text)
            except ValueError:
                raise StoreUnavailable(
                    f"{display(argv[0], 60)} did not print JSON"
                ) from None
            if not data:  # null, {} or []: some tools' "nothing found"
                return None
            password = _dig(
                data, self.settings.get("json_password", "password")
            )
            login = _dig(data, self.settings.get("json_user", "username"))
            try:  # JSON can escape what is not a character ("\\ud800")
                str(password).encode("utf-8")
            except UnicodeEncodeError:
                raise StoreUnavailable(
                    "the password found is not UTF-8 text"
                ) from None
            return _Entry(
                password if isinstance(password, str) and password else None,
                login if isinstance(login, str) else None,
                out,
            )
        if not text.strip("\r\n"):  # a password may be spaces
            return None
        lines = text.split("\n")
        login = None
        for line in lines[1:]:
            m = _LOGIN.match(line.rstrip("\r"))
            if m:
                login = m.group(2).strip()
                break
        return _Entry(lines[0].rstrip("\r") or None, login, out)

    def _missing(self, status, err):
        """True if a failed ``get`` means "no such entry"."""
        rule = self.settings.get("not_found") or {"exit": (1,)}
        if status not in rule.get("exit", (1,)):
            return False
        message = rule.get("message")
        if message is None:
            return True
        text = err.decode("utf-8", errors="replace")
        return message.casefold() in text.casefold()

    def find(self, domain, user, lookup):
        """Run ``get`` for the request."""
        found = self._get(domain, user, lookup)
        if found is None:
            return None
        if found.password is None:
            log.warning("%s: the entry %r exists, but no password was found"
                        " in it", self.name,
                        display(lookup or domain, 80))  # fmt: skip
            return None
        password, login = found.password, found.login
        if user is not None and login and login != user:
            log.debug("%s: the entry is for another user", self.name)
            return None
        entry = lookup or domain
        return Found(
            user=user if user is not None else (login or ""),
            password=password,
            entry=display(entry, 80),
            ref=entry,
        )

    # Writing --------------------------------------------------------------

    def save_fields(self, domain, user, lookup):
        """The entry name (e.g. ``web/nas``) and the user (shown)."""
        return [
            Field("entry", "Entry", lookup or domain, required=True),
            Field("user", "User name", user, kind=INFO),
        ]

    def _store(self, domain, user, password, entry, others=None):
        """Run ``save`` with the password line and ``others``, the bytes
        after it (default: those of a new entry).

        Raises:
            StoreUnavailable: It failed, or the password has a line
                break: only its first line would be read back.
        """
        if has_line_break(password):
            raise StoreUnavailable("the password has a line break")
        argv = expand(self.settings["save"], self._values(domain, user, entry))
        if others is None:
            others = self._new_lines(user)
        data = password.encode("utf-8") + b"\n" + others
        status, _, _ = self._run(argv, data)
        if status != 0:
            raise StoreUnavailable(
                f"{display(argv[0], 60)} failed (exit {status})"
            )
        return Saved(entry, display(entry, 80))

    def _new_lines(self, user):
        """What sesscred writes after the password of a new entry."""
        if self.settings.get("save_input", "password") == "password":
            return b""
        return f"login: {user}\n".encode("utf-8") if user else b""

    def save(self, domain, user, password, lookup, values):
        """Store a new entry; never overwrite one with another password,
        or whose password was not found."""
        if not self.settings.get("save"):
            raise StoreUnavailable(f"{self.name} has no save command")
        entry = values.get("entry") or lookup or domain
        if entry.startswith("-"):
            raise StoreUnavailable("an entry name must not start with '-'")
        current = self._get(domain, user, entry)
        if current is not None:
            if current.password is None:
                raise Conflict(
                    f"{display(entry, 80)!r} already exists, but no password "
                    "was found in it; not saved"
                )
            if current.password == password:
                return Saved(entry, display(entry, 80))
            raise Conflict(
                f"{display(entry, 80)!r} already holds another password; "
                "not saved"
            )
        return self._store(domain, user, password, entry)

    def update(self, ref, domain, user, password, lookup):
        """Replace the password of the entry a wrong one came from. Its
        other lines are kept, or it is refused: only the user knows
        whether ``save`` stores all it reads or takes it all for the
        password (``save_input``)."""
        if not self.settings.get("save"):
            raise StoreUnavailable(f"{self.name} has no save command")
        current = self._get(domain, user, ref)
        if current is None:
            raise Conflict("the entry no longer exists")
        if current.password is None:
            raise Conflict("no password was found in the entry")
        if current.login and user and current.login != user:
            raise Conflict("the entry no longer matches the credential")
        if self.settings.get("format") == "json":
            raise Conflict(
                "sesscred cannot change only the password of a JSON entry; "
                "change it with the password manager"
            )
        if len(current.output) > MAX_OUTPUT:
            raise Conflict("the entry is too long to be written back")
        others = current.output.partition(b"\n")[2]
        if self.settings.get("save_input") == "entry":
            return self._store(domain, user, password, ref, others)
        if others.strip() not in (b"", self._new_lines(user).strip()):
            raise Conflict(
                "the entry has other lines, which would be lost; if the "
                "save command stores all it reads (as pass insert -m does), "
                'set save_input = "entry" in '
                f"[store.{display(self.name, 60)}]"
            )
        return self._store(domain, user, password, ref)
