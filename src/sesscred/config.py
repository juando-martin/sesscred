# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Configuration: loading, checking, resolution and explanation.

The file format is described in DESIGN §10 and in the user manual. In
short: optional ``[session]``, ``[prompt]`` and ``[defaults]`` tables,
an ordered list of ``[[credential]]`` blocks (the first one matching a
request wins), ``[[question]]`` tables (which password an askpass prompt
means), ``[recognize.NAME]`` entries (what a process is) and
``[store.NAME]`` settings. Files of ``credentials.d``, beside it, add
blocks and questions once the user approves them. Who gets which
credential is in the rules files beside it (:mod:`sesscred.rulefiles`).

The schemas below (:data:`POLICY`, :data:`SESSION`, :data:`PROMPT`) are
the single description of every setting: checking, ``sesscred config
explain``, ``config example``, the manual's configuration reference and
the editor all use them.

Loading reads that file and the rules files, and imports the installed
store plug-ins (to check their settings); it has no other side effects.
"""

import os
import re
import shlex
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Optional

from . import recognize as R
from . import rulefiles
from . import schema as S
from .errors import ConfigError, UsageError
from .questions import check_question
from .schema import Setting, check_table, suggestion
from .values import Pattern, check_user, display, format_duration

#: Dialog programs, in the default order of preference.
UIS = ("gtk", "zenity", "kdialog", "yad", "tty")
#: Available cache backends.
BACKENDS = ("keyring",)
_NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")


def _name(value):
    """Check function for cache and requester names."""
    if not isinstance(value, str) or not _NAME.fullmatch(value):
        raise ValueError(
            "expected a name of letters, digits, '.', '_' or '-' "
            "(at most 64)"
        )
    return value


_name.kind = "text"


def check_cache_name(value):
    """Check a cache name given on the command line or to the library.

    Args:
        value: The name: 1 to 64 letters, digits, ``.``, ``_`` or ``-``.

    Returns:
        str: The name.

    Raises:
        sesscred.errors.UsageError: The name is invalid.
    """
    try:
        return _name(value)
    except ValueError as e:
        raise UsageError(f"invalid cache name: {e}") from None


#: The ``save`` entry meaning "every store that can save credentials".
ANY_WRITER = "*"

#: Policy settings, allowed in ``[defaults]`` and ``[[credential]]``
#: blocks (DESIGN §7).
POLICY = {
    "stores": Setting(
        S.list_of(S.nonempty_string),
        (),
        "Password stores to ask, in order, before asking the user.",
    ),
    "cache": Setting(
        S.cache_value,
        True,
        "Keep the credential for the session (true), never (false), or "
        'at most this long ("8h").',
    ),
    "input": Setting(
        S.boolean,
        True,
        "Whether the user may be asked to type this credential.",
    ),
    "allow_session": Setting(
        S.boolean,
        True,
        'Offer "Allow for this session" in confirmations: the same'
        " requester then gets this credential without asking until it"
        " leaves the cache.",
    ),
    "save": Setting(
        S.list_of(S.nonempty_string),
        (),
        "Stores that may save what the user types (or corrects after a"
        ' wrong password), always after asking; "*" means every store'
        " that can. With several, the form asks which.",
    ),
}

#: Settings of the ``[session]`` table.
SESSION = {
    "backend": Setting(
        S.choice(*BACKENDS), "keyring", "Cache backend.", dangerous=True
    ),
    "name": Setting(_name, "default", "Cache name (-n overrides it)."),
}


def _remember(value):
    """Check function for ``remember_requests``."""
    if isinstance(value, bool):
        return "asked" if value else "none"
    return S.choice("asked", "saved", "all", "none")(value)


_remember.kind = "choice"
_remember.options = ("asked", "saved", "all", "none")
_remember.legacy_booleans = True


#: Settings of the ``[prompt]`` table.
PROMPT = {
    "ui": Setting(
        S.list_of(S.choice(*UIS)),
        UIS,
        "Dialog programs to use, in order of preference.",
    ),
    "timeout": Setting(
        S.integer(5, 3600),
        120,
        "Seconds (5 to 3600) before an unanswered dialog counts as "
        "cancelled.",
    ),
    "details": Setting(
        S.boolean,
        False,
        'Show everything about a request at once: without "More…", '
        "or with sesscred's own dialog's Details open.",
    ),
    "remember_requests": Setting(
        _remember,
        "asked",
        "Requests kept to make rules from: every one that showed a"
        ' dialog ("asked", or true), only those you save in a dialog'
        ' ("saved"), also those decided without asking ("all"), or'
        ' "none" (or false). They include command lines, which may hold'
        " secrets of other programs.",
    ),
    "keep_requests": Setting(
        S.choice("session", "disk"),
        "session",
        "Where recorded requests are kept: in memory until you log out"
        ' ("session", only where $XDG_RUNTIME_DIR is a tmpfs), or in a'
        ' file only you can read ("disk", at most 200 and 30 days), so'
        " that those made while you were away are still there. On disk,"
        " command lines that hold secrets stay there too.",
        dangerous=True,
    ),
}


#: Top-level keys and tables, with a one-line description each.
TOP = {
    "version": "Format version; optional: 2 (1 is read the same).",
    "session": "Cache settings.",
    "prompt": "Dialog settings.",
    "defaults": "Policy for every domain without its own setting.",
    "credential": "Per-domain blocks; the first match is used.",
    "question": "Which password a prompt of a program means (askpass).",
    "recognize": "What a process is: interpreters, wrappers, tools, origins.",
    "store": "Settings of each password store.",
    "look": "Appearance of the graphical interface.",
}

#: The directory of further blocks and questions, beside the
#: configuration file.
CREDENTIALS_DIR = "credentials.d"
#: What its files may hold.
FILE_KEYS = ("credential", "question")

#: Settings of before 0.11, now in the rules file; a file using them
#: must be converted.
REMOVED = {
    "requester": "[program.NAME] and [[rule]] in rules.toml",
    "requester_dir": "rules.d",
    "wrappers": '[recognize.NAME] with role = "wrapper"',
    "scope_limits": '[recognize.NAME] with role = "origin"',
}
#: Policy settings of before 0.11, now rules.
REMOVED_POLICY = ("otherwise", "trusted", "blocked", "confirm")
#: The conversion script, for messages.
CONVERT = "tools/convert-rules.py (in sesscred's sources)"


def _font(value):
    """Check ``Family 12``: a font family and point size 8..24."""
    if not isinstance(value, str) or value != value.strip():
        raise ValueError('expected "Family 12"')
    try:
        family, size = value.rsplit(None, 1)
        points = int(size)
    except (ValueError, TypeError):
        raise ValueError('expected "Family 12"') from None
    if not family or not family.isprintable():
        raise ValueError('expected "Family 12"')
    if not 8 <= points <= 24:
        raise ValueError("font size must be between 8 and 24")
    return f"{family} {points}"


_font.kind = "text"


#: ``[look]``, settings of the editor (GTK3).
LOOK = {
    "font": Setting(
        _font,
        None,
        'Font family and point size (8 to 24), such as "Ubuntu 12".',
    )
}


@dataclass(frozen=True)
class Block:
    """One checked ``[[credential]]`` block."""

    #: Position in the file, counting from 1.
    index: int
    #: Domain patterns (:class:`~sesscred.values.Pattern`).
    domains: tuple
    #: The block's ``user``, or None.
    user: Optional[str]
    #: Policy settings the block sets (only those present).
    settings: dict
    #: Store name to the checked value of ``NAME = ...`` in the block.
    lookups: dict
    #: The file of ``credentials.d`` it is in (``credentials.d/NAME``),
    #: or None for the configuration file.
    file: Optional[str] = None
    #: Whether that file is approved, or it is the configuration file.
    #: If not, what the block matches can only be typed.
    approved: bool = True
    #: The table as written.
    raw: dict = field(default_factory=dict, compare=False)

    def matches(self, domain, user):
        """Return True if this block applies to a request.

        Args:
            domain: Requested domain.
            user: Requested user, or None. A block with a ``user``
                applies to requests for that user and to requests that
                name no user.
        """
        if not any(p.match(domain) for p in self.domains):
            return False
        return self.user is None or user is None or self.user == user

    def describe(self):
        """Return a short description for messages and ``explain``."""
        domains = ", ".join(f'"{p.text}"' for p in self.domains)
        if len(self.domains) > 1:
            domains = f"[{domains}]"
        where = f" of {display(self.file, 120)}" if self.file else ""
        text = f"[[credential]] #{self.index}{where} (domain = {domains}"
        if self.user is not None:
            text += f', user = "{self.user}"'
        return text + ")"


@dataclass(frozen=True)
class CredentialFile:
    """One file of ``credentials.d``."""

    #: ``credentials.d/NAME``: its name in messages and in the rules
    #: file's ``[approved]``.
    name: str
    #: Its SHA-256.
    digest: str
    #: True if the rules file approves exactly these bytes.
    approved: bool
    #: Its tables as written, ``{"credential": [...], ...}``.
    data: dict = field(default_factory=dict, compare=False)


@dataclass(frozen=True)
class Policy:
    """The resolved policy of one request (DESIGN §7).

    Each field is the value of the policy setting of the same name,
    taken from the matching block, else ``[defaults]``, else the
    built-in default (:data:`POLICY`).
    """

    #: Store names to ask, in order.
    stores: tuple
    #: True (until the session ends), False (never), or seconds.
    cache: object
    #: Whether the user may be asked to type the credential.
    input: bool
    #: Whether confirmations offer "Allow for this session".
    allow_session: bool = True
    #: Store names that may store typed credentials, after asking.
    save: tuple = ()
    #: Where each setting's value came from, by setting name
    #: (``"block #N"``, ``"[defaults]"`` or ``"built-in"``).
    origins: dict = field(default_factory=dict, compare=False)

    @property
    def ttl(self):
        """Seconds to keep the entry, None for the whole session."""
        return None if isinstance(self.cache, bool) else self.cache

    @property
    def cached(self):
        """True if the credential may be cached at all."""
        return self.cache is not False


@dataclass(frozen=True)
class Resolution:
    """How the configuration answers one request (DESIGN §10.4)."""

    #: The requested domain.
    domain: str
    #: The requested user, else the block's ``user``, else None.
    user: Optional[str]
    #: Where ``user`` came from (``"request"``, ``"block"`` or ``"none"``).
    user_origin: str
    #: The matching block, or None.
    block: Optional[Block]
    #: The resolved :class:`Policy`.
    policy: Policy
    #: Store name to lookup value, from the block only.
    lookups: dict

    @property
    def waiting(self):
        """The file of the matching block if it is not approved, else
        None. The credential can then only be typed: leaving the block
        out would let ``[defaults]`` look it up, or offer to save it,
        where the block says not to."""
        if self.block is None or self.block.approved:
            return None
        return self.block.file


@dataclass
class Config:
    """A loaded and checked configuration.

    Built by :func:`load` or :func:`parse`; ``Config(path=None)`` is the
    configuration used when there is no file (all defaults).
    """

    #: The file it was read from, or None.
    path: Optional[Path]
    #: The user's ``[recognize.NAME]`` entries
    #: (:class:`~sesscred.recognize.Entry`), in file order.
    recognize: tuple = ()
    #: The programs and rules (:class:`~sesscred.rulefiles.RuleSet`).
    rules: rulefiles.RuleSet = field(default_factory=rulefiles.RuleSet)
    #: ``session.backend``.
    backend: str = "keyring"
    #: ``session.name``: the default cache name.
    name: str = "default"
    #: ``prompt.ui``: dialog programs in order of preference.
    ui: tuple = UIS
    #: ``prompt.timeout`` in seconds.
    timeout: int = 120
    #: ``prompt.details``: confirmations show everything at once.
    details: bool = False
    #: ``prompt.remember_requests``.
    remember_requests: str = "asked"
    #: ``prompt.keep_requests``.
    keep_requests: str = "session"
    #: The editor's font, ``[look] font``; None uses the desktop's.
    font: Optional[str] = None
    #: Policy settings present in ``[defaults]``.
    defaults: dict = field(default_factory=dict)
    #: The ``[[credential]]`` blocks (:class:`Block`), in the order they
    #: are tried: the configuration file's, then each file's of
    #: ``credentials.d``.
    blocks: tuple = ()
    #: The ``[[question]]`` tables
    #: (:class:`~sesscred.questions.Question`), in the same order.
    questions: tuple = ()
    #: The files of ``credentials.d`` (:class:`CredentialFile`).
    credential_files: tuple = ()
    #: Store instance name to its checked ``[store.NAME]`` settings.
    store_tables: dict = field(default_factory=dict)
    #: Store instance name to its type name, for every ``[store.NAME]``
    #: table whose type is installed.
    store_types: dict = field(default_factory=dict)
    #: Store instance name to its ``start`` command (a tuple), for the
    #: tables that have one.
    store_starts: dict = field(default_factory=dict)
    #: Names from before 0.6 used in the file, with their new names.
    old_names: dict = field(default_factory=dict)

    def resolve(self, domain, user=None):
        """Resolve the policy for a request (DESIGN §10.4).

        Takes the first block matching the domain and user; each policy
        setting comes from that block, else ``[defaults]``, else the
        built-in default. Lists are replaced, not merged. A block of a
        file that is not approved gives nothing but the right to be
        asked (:attr:`Resolution.waiting`).

        Args:
            domain: The requested domain (already checked).
            user: The requested user, or None.

        Returns:
            Resolution: The block, policy, effective user and lookups.
        """
        block = next((b for b in self.blocks if b.matches(domain, user)), None)
        if block is not None and not block.approved:
            return Resolution(
                domain=domain,
                user=user,
                user_origin="none" if user is None else "request",
                block=block,
                policy=Policy(
                    stores=(),
                    cache=False,
                    input=self.defaults.get("input", True),
                    allow_session=False,
                    origins=dict.fromkeys(POLICY, "file not approved"),
                ),
                lookups={},
            )
        values, origins = {}, {}
        for key, setting in POLICY.items():
            if block is not None and key in block.settings:
                values[key] = block.settings[key]
                origins[key] = f"block #{block.index}" + (
                    f" of {display(block.file, 120)}" if block.file else ""
                )
            elif key in self.defaults:
                values[key] = self.defaults[key]
                origins[key] = "[defaults]"
            else:
                values[key] = setting.default
                origins[key] = "built-in"
        if user is not None:
            eff_user, user_origin = user, "request"
        elif block is not None and block.user is not None:
            eff_user, user_origin = block.user, "block"
        else:
            eff_user, user_origin = None, "none"
        return Resolution(
            domain=domain,
            user=eff_user,
            user_origin=user_origin,
            block=block,
            policy=Policy(origins=origins, **values),
            lookups=dict(block.lookups) if block else {},
        )

    def store_type(self, name):
        """Return the type name of the store instance ``name``.

        An instance without a ``[store.NAME]`` table, or whose table
        has no ``type``, is of the type ``NAME``.
        """
        return self.store_types.get(name, name)

    def store_start(self, name):
        """The command that starts the store ``name`` (``start`` in its
        ``[store.NAME]``), a tuple; None if it has none."""
        return self.store_starts.get(name)

    def store_title(self, name):
        """The store ``name`` as said to the user: its type's
        ``TITLE`` ("KeePassXC") if it has the type's own name, else the
        name it was given."""
        cls = self.store_class(name)
        title = getattr(cls, "TITLE", "")
        if isinstance(title, str) and title and name == self.store_type(name):
            return title
        return name

    def store_class(self, name):
        """Return the installed class of the instance ``name``, or None."""
        from .stores import registry

        reg = registry().get(self.store_type(name))
        return reg.cls if reg else None

    def store_instances(self):
        """Return every usable store instance, as (name, type, class).

        The configured ``[store.NAME]`` tables first, in file order,
        then the installed types without a table (each an instance of
        its own name), sorted.
        """
        from .stores import registry

        out = []
        for name, type_name in self.store_types.items():
            reg = registry().get(type_name)
            if reg is not None and reg.cls is not None:
                out.append((name, type_name, reg.cls))
        for name, reg in sorted(registry().items()):
            if (
                reg.cls is not None
                and name not in self.store_types
                and not reg.cls.NEEDS_TABLE
            ):
                out.append((name, name, reg.cls))
        return out

    def writers(self, names):
        """Expand ``save`` names: :data:`ANY_WRITER` becomes every store
        instance that can store credentials.

        Returns:
            list: The names, in order, each once.
        """
        from .stores import capabilities

        out = []
        for name in names:
            if name == ANY_WRITER:
                out += [
                    n
                    for n, _, cls in self.store_instances()
                    if "write"
                    in capabilities(cls, self.store_settings(n, cls))
                ]
            else:
                out.append(name)
        return list(dict.fromkeys(out))

    def store_settings(self, name, cls=None):
        """Return the settings to create a store instance with.

        Args:
            name: Store instance name.
            cls: The store class, when it does not come from the
                registry (``Engine(stores=...)``).

        Returns:
            dict: The checked ``[store.NAME]`` table with defaults
            filled in (without ``type``); the type's defaults if the
            table is absent; ``{}`` if the type is not installed.
        """
        if name in self.store_tables:
            return self.store_tables[name]
        if cls is None:
            cls = self.store_class(name)
        if cls is None:
            return {}
        return {k: s.default for k, s in cls.SETTINGS.items()}

    @property
    def table(self):
        """The recognition table (:class:`~sesscred.recognize.Table`)."""
        return R.Table(self.recognize)

    @property
    def otherwise(self):
        """What decides when no rule fits."""
        return self.rules.otherwise

    def waiting_files(self):
        """The files of ``credentials.d`` not approved (new or
        changed)."""
        return tuple(f for f in self.credential_files if not f.approved)

    @property
    def rules_dir(self):
        """The directory of the rules files, or None."""
        return None if self.rules.path is None else self.rules.path.parent


# Loading ----------------------------------------------------------------


def standard_path():
    """Return the default location of the configuration file, whatever
    ``$SESSCRED_CONFIG`` says: ``$XDG_CONFIG_HOME/sesscred/config.toml``,
    normally ``~/.config/sesscred/config.toml`` (a ``pathlib.Path``)."""
    base = os.environ.get("XDG_CONFIG_HOME")
    if not base or not os.path.isabs(base):  # relative: ignored (XDG)
        base = os.path.join(os.path.expanduser("~"), ".config")
    return Path(base) / "sesscred" / "config.toml"


def default_path():
    """Return the configuration file to use when none is given.

    Returns:
        ``$SESSCRED_CONFIG`` if set, else
        ``$XDG_CONFIG_HOME/sesscred/config.toml`` (normally
        ``~/.config/sesscred/config.toml``), as a ``pathlib.Path``.
    """
    env = os.environ.get("SESSCRED_CONFIG")
    if env:
        return Path(env)
    return standard_path()


def config_path(path=None):
    """Return the file to use and whether it was named explicitly.

    Args:
        path: A path given with ``-c`` or to the library, or None.

    Returns:
        tuple: ``(path, explicit)``. ``explicit`` is True for ``path``
        or ``$SESSCRED_CONFIG``; an explicit file must exist.
    """
    if path is not None:
        return Path(path), True
    return default_path(), bool(os.environ.get("SESSCRED_CONFIG"))


def load(path=None):
    """Load and check the configuration file and the rules files.

    A missing file at the default location means all defaults. The file
    must be a regular file owned by the user and not writable by group
    or others, since it decides who gets which credential.

    Args:
        path: File to read instead of ``$SESSCRED_CONFIG`` or the
            default location.

    Returns:
        Config: The checked configuration.

    Raises:
        sesscred.errors.ConfigError: The file is missing (when named
            explicitly), unsafe, unreadable, not valid TOML, or has any
            problem; all problems are reported together.
    """
    p, explicit = config_path(path)
    try:
        st = os.stat(p)
    except FileNotFoundError:
        if explicit:
            raise ConfigError("file not found", p) from None
        link = rulefiles.broken_link(p)
        if link is not None:  # not "no file": its rules would be lost
            raise ConfigError(f"{link} is a broken link", p) from None
        try:
            cfg = _build({}, p, rule_files=True)
        except ConfigError as e:
            raise ConfigError(e.problems) from None  # not in that file
        cfg.path = None
        return cfg
    except OSError as e:
        raise ConfigError(f"cannot read: {e.strerror}", p) from None
    bad = rulefiles.problem(st, p)
    if bad:
        raise ConfigError(bad, p)
    try:
        text = p.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError(f"cannot read: {e}", p) from None
    return parse(text, p, rule_files=True)


def _new_names(data, problems):
    """Replace names from before 0.6 (*sources* for *stores*).

    Args:
        data: The parsed file; not changed.
        problems: List of problems, extended when both names are used.

    Returns:
        tuple: The data with new names, and the old names found with
        their new ones (a dict).
    """
    data, old = dict(data), {}

    def policy(table, where):
        if not isinstance(table, dict):
            return table
        if "sources" not in table:
            return table
        old["sources"] = "stores"
        if "stores" in table:
            problems.append(
                f"{where}: stores and sources are the same setting; "
                "keep only stores"
            )
        rest = {k: v for k, v in table.items() if k != "sources"}
        return {"stores": table["sources"], **rest}

    if "defaults" in data:
        data["defaults"] = policy(data["defaults"], "[defaults]")
    if isinstance(data.get("credential"), list):
        data["credential"] = [
            policy(table, f"[[credential]] #{i}")
            for i, table in enumerate(data["credential"], 1)
        ]
    if "source" in data:
        old["[source.NAME]"] = "[store.NAME]"
        tables, new = data.pop("source"), data.get("store", {})
        if isinstance(tables, dict) and isinstance(new, dict):
            for name in tables.keys() & new.keys():
                problems.append(
                    f"[store.{name}] and [source.{name}] are the same "
                    "table; keep only the first"
                )
            data["store"] = {**tables, **new}
        else:
            data["store"] = new if isinstance(tables, dict) else tables
    return data, old


def parse(text, path=None, rule_files=False, rules_data=None):
    """Parse and check configuration text.

    Args:
        text: TOML text.
        path: File name used in messages and stored in the result.
        rule_files: Also read the rules files beside ``path`` (beside
            the default location when ``path`` is None).
        rules_data: The rules file's bytes to take instead of reading it
            (``b""``: none), with ``rule_files``.

    Returns:
        Config: The checked configuration.

    Raises:
        sesscred.errors.ConfigError: Invalid TOML, or any problem.
    """
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"invalid TOML: {e}", path) from None
    return _build(data, path, rule_files, rules_data)


def build(data, path=None):
    """Check parsed TOML data and build a :class:`Config`, without
    rules files.

    Checks every table against its schema, and every store name and
    lookup against the installed plug-ins.

    Args:
        data: The ``dict`` produced by ``tomllib.loads``.
        path: File name used in messages.

    Returns:
        Config: The checked configuration.

    Raises:
        sesscred.errors.ConfigError: With every problem found.
    """
    return _build(data, path)


def _read_files(base, problems):
    """Read ``credentials.d``: a list of :class:`CredentialFile`, none
    approved yet. A file with a problem stops sesscred: without it, its
    credentials would be looked up as ``[defaults]`` says."""
    out = []
    for path, raw in rulefiles.read_dir(base / CREDENTIALS_DIR, problems):
        name = f"{CREDENTIALS_DIR}/{path.name}"
        try:
            data = rulefiles.parse_toml(raw)
        except ValueError as e:
            problems.append(f"{display(str(path), 300)}: {e}")
            continue
        for key in data:
            if key not in FILE_KEYS:
                problems.append(
                    f'{display(name, 120)}: "{display(key, 60)}" does not '
                    "belong here: only [[credential]] and [[question]] do"
                )
        out.append(CredentialFile(name, rulefiles.digest(raw), False, data))
    return out


def _build(data, path=None, rule_files=False, rules_data=None):
    """:func:`build`, optionally with the rules files."""
    from .stores import (
        RESERVED,
        START_KEY,
        START_SETTING,
        TYPE_KEY,
        capabilities,
        registry,
    )

    problems = []
    data, old_names = _new_names(data, problems)
    removed = []
    for key in data:
        if key in REMOVED:
            removed.append(f"{key} (now {REMOVED[key]})")
        elif key not in TOP:
            problems.append(f'unknown key "{key}"' + suggestion(key, TOP))
    tables = [("[defaults]", data.get("defaults"))]
    if isinstance(data.get("credential"), list):
        tables += [
            (f"[[credential]] #{i}", b)
            for i, b in enumerate(data["credential"], 1)
        ]
    for where, table in tables:
        if isinstance(table, dict):
            removed += [
                f"{where}.{k} (now rules)"
                for k in REMOVED_POLICY
                if k in table
            ]

    def strip(table):
        if not isinstance(table, dict):
            return table
        return {k: v for k, v in table.items() if k not in REMOVED_POLICY}

    # Reported once, above: not again as unknown keys.
    data = {k: v for k, v in data.items() if k not in REMOVED}
    if "defaults" in data:
        data["defaults"] = strip(data["defaults"])
    if isinstance(data.get("credential"), list):
        data["credential"] = [strip(b) for b in data["credential"]]
    if removed:
        problems.append(
            "settings of before 0.11, now in the rules files: "
            + "; ".join(removed)
            + f". Convert the file with {CONVERT}"
        )
    cfg = Config(path=path, old_names=old_names)

    version = data.get("version", 1)
    if version not in (1, 2) or isinstance(version, bool):
        problems.append("version: expected 1 or 2")

    entries = data.get("recognize", {})
    if not isinstance(entries, dict):
        problems.append("recognize: must be tables [recognize.NAME]")
        entries = {}
    found = []
    for name, table in entries.items():
        try:
            _name(name)
            found.append(R.check_entry(name, table))
        except ValueError as e:
            problems.append(f"[recognize.{display(name, 64)}]: {e}")
    cfg.recognize = tuple(found)

    session = check_table(data.get("session", {}), SESSION, "[session]",
                          problems)  # fmt: skip
    cfg.backend = session.get("backend", "keyring")
    cfg.name = session.get("name", "default")

    prompt = check_table(data.get("prompt", {}), PROMPT, "[prompt]", problems)
    cfg.ui = prompt.get("ui", UIS)
    cfg.timeout = prompt.get("timeout", 120)
    cfg.details = prompt.get("details", False)
    cfg.remember_requests = prompt.get("remember_requests", "asked")
    cfg.keep_requests = prompt.get("keep_requests", "session")
    look = check_table(data.get("look", {}), LOOK, "[look]", problems)
    cfg.font = look.get("font")

    cfg.defaults = check_table(
        data.get("defaults", {}), POLICY, "[defaults]", problems, False
    )

    stores = registry()
    usable = {n for n, r in stores.items() if r.cls is not None}
    # Instances whose table was already reported as unusable.
    broken = set()

    def check_type(type_name, where, what="store named"):
        if type_name in usable:
            return True
        reg = stores.get(type_name)
        if reg is not None and reg.error:
            problems.append(f'{where}: store "{type_name}": {reg.error}')
        else:
            problems.append(
                f'{where}: no {what} "{type_name}" is installed'
                + suggestion(type_name, usable)
            )
        return False

    tables = data.get("store", {})
    if not isinstance(tables, dict):
        problems.append("store: must be tables [store.NAME]")
        tables = {}
    for name, table in tables.items():
        where = f"[store.{name}]"
        if not isinstance(table, dict):
            problems.append(f"{where}: must be a table")
            broken.add(name)
            continue
        type_name = table.get(TYPE_KEY, name)
        try:
            _name(name)
            if name in RESERVED:
                raise ValueError(f'"{name}" is a reserved name')
            type_name = _name(type_name)
        except ValueError as e:
            problems.append(f"{where}: {e}")
            broken.add(name)
            continue
        if type_name != name and name in stores:
            problems.append(
                f'{where}: "{name}" is the name of an installed store '
                f'type, so it cannot be of type "{type_name}"; give the '
                "instance another name"
            )
            broken.add(name)
            continue
        what = "store type" if TYPE_KEY in table else "store named"
        if not check_type(type_name, where, what):
            broken.add(name)
            continue
        cls = stores[type_name].cls
        body = {k: v for k, v in table.items() if k != TYPE_KEY}
        cfg.store_tables[name] = check_table(
            body, {TYPE_KEY: Setting(str, None, ""),
                   START_KEY: START_SETTING, **cls.SETTINGS},
            where, problems,
        )  # fmt: skip
        cfg.store_tables[name].pop(TYPE_KEY, None)
        start = cfg.store_tables[name].pop(START_KEY, None)
        if start:
            cfg.store_starts[name] = tuple(start)
        try:
            cls.check_settings(cfg.store_tables[name])
        except ValueError as e:
            problems.append(f"{where}: {e}")
        cfg.store_types[name] = type_name
    known = {n for n in usable if not stores[n].cls.NEEDS_TABLE}
    known |= set(cfg.store_types)

    def check_store_name(name, where):
        if name in known:
            return True
        if name in broken:
            return False  # its table was reported
        if name in usable:  # a type that needs its table
            problems.append(
                f'{where}: the "{name}" store type needs a table: '
                f'[store.NAME] with type = "{name}"'
            )
            return False
        if name in stores:
            return check_type(name, where)
        problems.append(
            f'{where}: no store named "{name}" is installed or '
            "configured" + suggestion(name, known)
        )
        return False

    def store_class(name):
        return stores[cfg.store_types.get(name, name)].cls

    def tables_of(data, key, what, before):
        """The ``[[key]]`` tables of a file, as (index, place, table)."""
        found = data.get(key, [])
        if isinstance(found, dict):
            problems.append(
                f"{before}{key}: write [[{key}]] (double brackets): it is a "
                f"list of {what}"
            )
            return
        if not isinstance(found, list):
            problems.append(f"{before}{key}: must be [[{key}]] {what}")
            return
        for index, table in enumerate(found, 1):
            where = f"{before}[[{key}]] #{index}"
            if isinstance(table, dict):
                yield index, where, table
            else:
                problems.append(f"{where}: must be a table")

    def check_block(index, where, table, file):
        policy_part = {k: v for k, v in table.items() if k in POLICY}
        settings = check_table(policy_part, POLICY, where, problems, False)
        domains = ()
        if "domain" not in table:
            problems.append(f'{where}: missing required key "domain"')
        else:
            try:
                domains = S.list_of(S.pattern, allow_single=True)(
                    table["domain"]
                )
                if not domains:
                    raise ValueError("needs at least one domain")
            except ValueError as e:
                problems.append(f"{where}.domain: {e}")
        user = None
        if "user" in table:
            try:
                user = check_user(S.string(table["user"]))
            except ValueError as e:
                problems.append(f"{where}.user: {e}")
        lookups = {}
        for key, value in table.items():
            if key in POLICY or key in ("domain", "user"):
                continue
            if key in known:
                try:
                    lookups[key] = store_class(key).check_lookup(value)
                except ValueError as e:
                    problems.append(f"{where}.{key}: {e}")
            elif key in stores or key in broken:
                check_store_name(key, where)
            else:
                choices = set(POLICY) | {"domain", "user"} | known
                problems.append(
                    f'{where}: unknown key "{key}"' + suggestion(key, choices)
                )
        return Block(index, domains, user, settings, lookups, file,
                     raw=table)  # fmt: skip

    base = (path if path is not None else default_path()).parent
    files = _read_files(base, problems) if rule_files else []
    places = [("[defaults]", cfg.defaults)]
    built, questions = [], []
    for name, tables in [
        (None, data), *((f.name, f.data) for f in files)
    ]:  # fmt: skip
        before = f"{display(name, 120)}: " if name else ""
        for index, where, table in tables_of(
            tables, "credential", "blocks", before
        ):
            built.append(check_block(index, where, table, name))
            places.append((where, built[-1].settings))
        for index, where, table in tables_of(
            tables, "question", "tables", before
        ):
            found = check_question(table, index, where, problems, name)
            if found is not None:
                questions.append(found)

    # Cross-references.
    for where, settings in places:
        for name in settings.get("stores", ()):
            if check_store_name(name, f"{where}.stores") and (
                "read" not in capabilities(store_class(name),
                                           cfg.store_settings(name))
            ):  # fmt: skip
                problems.append(
                    f'{where}.stores: the store "{name}" cannot read'
                )
        for name in settings.get("save", ()):
            if name == ANY_WRITER:
                continue
            if check_store_name(name, f"{where}.save") and (
                "write" not in capabilities(store_class(name),
                                            cfg.store_settings(name))
            ):  # fmt: skip
                problems.append(
                    f'{where}.save: the store "{name}" cannot save '
                    "credentials"
                )

    if rule_files:
        cfg.rules = rulefiles.load(base, problems, main_data=rules_data)
    approved = {
        f.name for f in files if cfg.rules.approved.get(f.name) == f.digest
    }
    cfg.credential_files = tuple(
        replace(f, approved=f.name in approved) for f in files
    )
    cfg.blocks, cfg.questions = (
        tuple(
            replace(x, approved=x.file is None or x.file in approved)
            for x in found
        )
        for found in (built, questions)
    )

    if problems:
        raise ConfigError(problems, path)
    return cfg


# Explanation and example ------------------------------------------------


def _show(value):
    """Format a checked value back in TOML-like syntax for ``explain``."""
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return f'"{format_duration(value)}"'
    if isinstance(value, tuple):
        return "[" + ", ".join(_show(v) for v in value) + "]"
    if isinstance(value, Pattern):
        return f'"{value.text}"'
    if isinstance(value, dict):
        return (
            "{ "
            + ", ".join(f"{k} = {_show(v)}" for k, v in value.items())
            + " }"
        )
    return f'"{value}"'


def how_to_approve(name):
    """How to approve a file, ``credentials.d/NAME`` or ``rules.d/NAME``,
    in words."""
    directory, _, file = name.partition("/")
    what = "config" if directory == CREDENTIALS_DIR else "rule"
    return (
        "To see and approve the file: "
        f"sesscred {what} approve {display(shlex.quote(file), 120)}"
    )


def not_approved(name):
    """What to tell the user about a request for a credential of a file
    of ``credentials.d`` that is not approved."""
    return (
        f"{display(name, 120)} is not approved, so this can only be typed: "
        f"it is not looked up, kept or saved. {how_to_approve(name)}"
    )


def rule_not_approved(rule):
    """What to tell the user when a rule that would allow asks, since its
    file of ``rules.d`` is not approved; None for any other rule."""
    if rule is None or rule.approved or rule.action != "allow":
        return None
    name = f"{rulefiles.DIRECTORY}/{rule.file.name}"
    return (
        f"{display(name, 120)} is not approved, so its rule asks instead of "
        f"allowing. {how_to_approve(name)}"
    )


def describe_waiting(cfg):
    """What does not work as written because a file is not approved: a
    line for each file, empty if all are."""
    out = [
        f"{display(f.name, 120)} is not approved: its credentials can only "
        "be typed, and its questions get a plain window. "
        + how_to_approve(f.name)
        for f in cfg.waiting_files()
    ]
    for p in cfg.rules.unapproved():
        name = f"{rulefiles.DIRECTORY}/{p.path.name}"
        out.append(
            f"{display(name, 120)} is not approved: its allow rules ask. "
            + how_to_approve(name)
        )
    return out


def explain(cfg, domain, user=None):
    """Describe how a request would be handled (``config explain``).

    Purely descriptive: nothing is looked up, cached or asked.

    Args:
        cfg: The configuration.
        domain: The domain (already checked).
        user: The user, or None.

    Returns:
        list: Text lines: the file, the effective user, the matching
        block, each policy setting with its origin, and the store
        lookups.
    """
    res = cfg.resolve(domain, user)
    lines = [f"Configuration: {cfg.path or '(none: built-in defaults)'}"]
    if cfg.rules.path is not None:
        lines.append(f"Rules: {display(str(cfg.rules.path), 300)}")
    lines.append(f"Domain: {domain}")
    if res.user_origin == "request":
        lines.append(f"User: {res.user}")
    elif res.user_origin == "block":
        lines.append(f"User: {res.user}  (from the block)")
    else:
        lines.append("User: (asked, or chosen by the store)")
    if res.block is None:
        lines.append("Matching block: none")
    else:
        lines.append(f"Matching block: {res.block.describe()}")
    if res.waiting:
        lines.append(f"  {not_approved(res.waiting)}")
    lines.append("Policy:")
    width = max(len(k) for k in POLICY)
    for key in POLICY:
        value = _show(getattr(res.policy, key))
        origin = res.policy.origins[key]
        lines.append(f"  {key:<{width}} = {value:<30} ({origin})")
    if res.policy.stores:
        lines.append("Store lookups:")
        for name in res.policy.stores:
            type_name = cfg.store_type(name)
            kind = "" if type_name == name else f"  (type {type_name})"
            if name in res.lookups:
                lines.append(f"  {name}: {_show(res.lookups[name])}{kind}")
            else:
                lines.append(f"  {name}: default lookup{kind}")
    return lines + describe_permissions(cfg, domain, res.user)


def describe_permissions(cfg, domain, user=None):
    """Describe the rules that may decide for a domain, for ``explain``.

    Args:
        cfg: The configuration.
        domain: The domain.
        user: The user, or None: rules for any user are shown.

    Returns:
        list: Text lines, in the order rules are tried.
    """
    from .rules import describe_rule

    lines = []
    for rule in cfg.rules.rules:
        if rule.domains is not None and not any(
            d.match(domain) for d in rule.domains
        ):
            continue
        if (
            user is not None
            and rule.user is not None
            and not rule.user.match(user)
        ):
            continue
        lines.append("  " + describe_rule(rule, cfg.rules.programs))
    lines.append(f"  otherwise: {cfg.otherwise}")
    return ["Rules that may decide, in order:", *lines]


def describe_stores(cfg):
    """Describe the usable store instances, for ``config check``.

    Args:
        cfg: A :class:`Config`.

    Returns:
        list: Text lines: each instance with its type (when it differs
        from the name), what it can do, and remarks about its class.
    """
    from .stores import capabilities, notes

    instances = cfg.store_instances()
    if not instances:
        return ["Stores: none installed"]
    lines = ["Stores:"]
    for name, type_name, cls in instances:
        kind = "" if type_name == name else f"  (type {type_name})"
        caps = capabilities(cls, cfg.store_settings(name, cls))
        lines.append(f"  {name}: {', '.join(caps)}{kind}")
        for note in notes(cls):
            lines.append(f"    note: {note}")
    lines += [
        f"Note: {old} is now called {new} (the old name still works)"
        for old, new in cfg.old_names.items()
    ]
    return lines


def describe_rule_files(cfg):
    """Describe the rules files in use and their warnings (a list of
    lines), for ``config check``."""
    from .rules import warnings

    rs = cfg.rules
    if rs.path is None:
        return []
    own = len(rs.own_rules)
    there = "" if rs.digest is not None else " (none yet)"
    lines = [f"Rules: {display(str(rs.path), 300)}{there}: {own} rules,"
             f" otherwise {rs.otherwise}"]  # fmt: skip
    for pkg in rs.packages:
        state = "approved" if pkg.approved else "NOT APPROVED: its allows ask"
        lines.append(
            f"  {display(pkg.path.name, 100)}: {len(pkg.rules)} rules, {state}"
        )
    lines += [f"Warning: {w}" for w in warnings(rs.rules, rs.programs)]
    return lines


def describe_credential_files(cfg):
    """Describe the questions and the files of ``credentials.d``, for
    ``config check`` (a list of lines)."""
    own = sum(q.file is None for q in cfg.questions)
    lines = [f"Questions: {own}"] if own else []
    if cfg.credential_files:
        lines.append(f"{CREDENTIALS_DIR}:")
    for f in cfg.credential_files:
        numbers = [(len(f.data.get(key, [])), key) for key in FILE_KEYS]
        counts = ", ".join(
            f"{n} {key}{'' if n == 1 else 's'}" for n, key in numbers
        )
        state = "approved" if f.approved else (
            "NOT APPROVED: its credentials can only be typed, its "
            "questions get a plain window"
        )  # fmt: skip
        name = f.name.partition("/")[2]
        lines.append(f"  {display(name, 100)}: {counts}, {state}")
    if cfg.waiting_files():
        lines.append("  See and approve them with: sesscred config approve")
    return lines


#: The commented example printed by ``sesscred config example``.
EXAMPLE = """\
# sesscred configuration: ~/.config/sesscred/config.toml
# Every setting is optional. Check this file with: sesscred config check
# See how a domain is handled with:            sesscred config explain DOMAIN
# Who gets which credential is in rules.toml, beside this file
# (sesscred rule example).

[defaults]                 # policy for every domain...
stores = ["keepassxc"]     # ask KeePassXC before asking you
cache = true               # keep credentials until you log out
input = true               # you may be asked to type a credential

# ...unless the first [[credential]] block matching the domain says
# otherwise. "*" is the only wildcard; "host[sudo]" is literal.

[[credential]]
domain = "myhost[sudo]"    # sudo passwords, via sesscred-askpass
user = "me"
keepassxc = { url = "https://myhost.example", title = "My laptop" }

[[credential]]
domain = ["example.com", "*.example.com"]
keepassxc = "https://example.com"
cache = "8h"               # keep for at most 8 hours

# Which password another program's question means (sesscred-askpass),
# for a program that can ask through an askpass helper.
# Try it with: sesscred config question 'backup: passphrase of /srv/data:'

[[question]]
text = '''backup: passphrase of (?P<path>/.+):'''
domain = "{path}[backup]"  # its own word in brackets at the end

[[credential]]
domain = "*[backup]"
cache = false

# What a process is, when sesscred cannot tell: an interpreter that
# runs the program named in its arguments, a wrapper to look through,
# a tool that asks for others, or where requests start.
# See what sesscred makes of a request with: sesscred requester

[recognize.java]
path = "java"
role = "runs"
program = { option = "-jar" }    # the program is the value of -jar
value_options = ["-cp", "-classpath"]

[session]
name = "default"           # several independent caches: sesscred -n NAME

[prompt]
ui = ["gtk", "zenity", "kdialog", "yad", "tty"]   # first usable is used
timeout = 120              # seconds

[store.keepassxc]
unlock = true              # show KeePassXC's unlock dialog when locked
"""
