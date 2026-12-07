# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Configuration: loading, checking, resolution and explanation.

The file format is described in DESIGN §10 and in the user manual. In
short: optional ``[session]``, ``[prompt]`` and ``[defaults]`` tables,
an ordered list of ``[[credential]]`` blocks (the first one matching a
request wins), ``[requester.NAME]`` definitions and ``[store.NAME]``
settings.

The schemas below (:data:`POLICY`, :data:`SESSION`, :data:`PROMPT`,
:data:`REQUESTER`) are the single description of every setting:
checking, ``sesscred config explain``, ``config example``, the manual's
configuration reference and the future editor all use them.

Loading reads that file and the requester files (see
:mod:`sesscred.reqfiles`), and imports the installed store plug-ins (to
check their settings); it has no other side effects.
"""

import errno
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from . import reqfiles
from . import schema as S
from .errors import ConfigError, UsageError
from .requester import (
    ANY,
    DEFAULT_PRIORITY,
    SHOW_COMMAND,
    SHOW_LABEL,
    Definition,
    Element,
    Target,
)
from .schema import Setting, check_table, suggestion
from .values import Pattern, check_user, display, format_duration

#: Dialog programs, in the default order of preference.
UIS = ("zenity", "kdialog", "yad", "tty")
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
    "otherwise": Setting(
        S.choice("ask", "allow", "deny"),
        "ask",
        "What to do when no requester definition decides: ask before"
        " releasing, allow without asking, or deny.",
        dangerous=True,
    ),
    "trusted": Setting(
        S.list_of(_name),
        (),
        "Requesters released to without confirmation.",
        dangerous=True,
    ),
    "blocked": Setting(
        S.list_of(_name),
        (),
        "Requesters always refused, without asking.",
        dangerous=True,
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
        return "all" if value else "none"
    return S.choice("saved", "all", "none")(value)


_remember.kind, _remember.options = "choice", ("saved", "all", "none")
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
        "Seconds before an unanswered dialog counts as cancelled.",
    ),
    "details": Setting(
        S.boolean,
        False,
        'Show everything about a request at once, without "More…".',
    ),
    "remember_requests": Setting(
        _remember,
        "saved",
        'Requests kept for "sesscred requester define": those you save in'
        ' a dialog ("saved"), also the last ones that showed a dialog and'
        ' that no requester covers wholly ("all", or true), or "none" (or'
        " false). They include command lines,"
        " which may hold secrets of other programs. Only kept in memory"
        " (tmpfs).",
    ),
}


def _args(value):
    """Check the ``args`` of a chain element.

    Returns:
        What :attr:`sesscred.requester.Element.args` holds.
    """
    if value is None or value == "":
        return value
    if not isinstance(value, list):
        return Pattern(value)
    out = []
    for i, item in enumerate(value):
        if item == "":
            out.append("")
        elif item != ANY:
            try:
                out.append(Pattern(item))
            except ValueError as e:
                raise ValueError(f"args, item {i + 1}: {e}") from None
        elif i < len(value) - 1:
            raise ValueError('args: "..." is only allowed at the end')
        else:
            out.append(ANY)
    if out and out[-1] == "":
        raise ValueError(
            'args: "" cannot be the last: empty arguments at the end of a '
            "command line are not seen"
        )
    return tuple(out)


def _chain(value):
    """Check function for a requester ``chain`` (DESIGN §8.4).

    Returns:
        tuple: :class:`~sesscred.requester.Element` objects and
        :data:`~sesscred.requester.ANY` markers, outermost first.
    """
    if not isinstance(value, list) or not value:
        raise ValueError(
            'expected a non-empty list such as ["mount-nas.sh", "sudo"]'
        )
    out = []
    for i, item in enumerate(value):
        where = f"item {i + 1}"
        if item == ANY:
            out.append(ANY)
        elif isinstance(item, str):
            try:
                out.append(Element(Pattern(item)))
            except ValueError as e:
                raise ValueError(f"{where}: {e}") from None
        elif isinstance(item, dict):
            unknown = set(item) - {"path", "args"}
            if unknown:
                key = sorted(unknown)[0]
                raise ValueError(
                    f'{where}: unknown key "{key}"'
                    + suggestion(key, ("path", "args"))
                )
            if "path" not in item:
                raise ValueError(f'{where}: missing "path"')
            try:
                out.append(
                    Element(Pattern(item["path"]), _args(item.get("args")))
                )
            except ValueError as e:
                raise ValueError(f"{where}: {e}") from None
        else:
            raise ValueError(
                f'{where}: expected a pattern, "...", or a table '
                "{ path = ..., args = ... }"
            )
    if all(e == ANY for e in out):
        raise ValueError('a chain needs at least one pattern besides "..."')
    return tuple(out)


def _target(value):
    """Check function for an item of ``deny``, ``ask`` or ``allow``.

    Returns:
        sesscred.requester.Target: The domain pattern and the user.
    """
    if isinstance(value, str):
        return Target(S.pattern(value))
    if not isinstance(value, dict):
        raise ValueError(
            "expected a domain pattern or a table "
            "{ domain = ..., user = ... }"
        )
    for key in value:
        if key not in ("domain", "user"):
            raise ValueError(
                f'unknown key "{key}"' + suggestion(key, ("domain", "user"))
            )
    for key in ("domain", "user"):
        if key not in value:
            raise ValueError(f'missing "{key}"')
    return Target(
        S.pattern(value["domain"]), check_user(S.string(value["user"]))
    )


def _check_show(value):
    """Check function for a requester's ``show``."""
    if value == SHOW_LABEL:
        return value
    if (
        isinstance(value, str)
        and value.startswith(SHOW_COMMAND)
        and value[len(SHOW_COMMAND) :].strip()
    ):
        return value
    raise ValueError('expected "label" or "command of NAME"')


#: Settings of a ``[requester.NAME]`` table.
REQUESTER = {
    "chain": Setting(
        _chain,
        help="Processes, outermost first; the last one called sesscred.",
        required=True,
    ),
    "label": Setting(S.nonempty_string, None, "Name shown in dialogs."),
    "priority": Setting(
        S.integer(0, 100),
        DEFAULT_PRIORITY,
        "Of the matching requesters, the highest decides (0 to 100); on a"
        " tie, the strictest.",
    ),
    "deny": Setting(
        S.list_of(_target),
        (),
        "Domains it is refused, without asking.",
    ),
    "ask": Setting(
        S.list_of(_target),
        (),
        "Domains to ask about before releasing.",
    ),
    "allow": Setting(
        S.list_of(_target),
        (),
        "Domains released without asking.",
    ),
    "final": Setting(
        S.boolean,
        False,
        "No priority, and not trusted either, beats its deny.",
    ),
    "show": Setting(
        _check_show,
        None,
        'What dialogs show with its label: nothing else ("label"), what'
        ' the process NAME of its chain does ("command of NAME"), or, if'
        " not set, what the nearest process does.",
    ),
    "text": Setting(
        S.nonempty_string,
        None,
        'Text dialogs show instead of what "show" chooses; "{command}" in'
        " it becomes what the nearest process does.",
    ),
}

#: Top-level keys and tables, with a one-line description each.
TOP = {
    "version": "Format version; optional, only 1 exists.",
    "wrappers": "Extra programs to look through when finding the requester.",
    "scope_limits": "Extra programs a request's scope stops below.",
    "requester_dir": "Directory of requester files, instead of the default.",
    "session": "Cache settings.",
    "prompt": "Dialog settings.",
    "defaults": "Policy for every domain without its own setting.",
    "credential": "Per-domain blocks; the first match is used.",
    "requester": "Named requester definitions.",
    "store": "Settings of each password store.",
    "look": "Appearance of the graphical interface.",
}


#: The top-level keys the editor changes, as settings.
TOP_SETTINGS = {
    "wrappers": Setting(
        S.list_of(S.pattern), (), TOP["wrappers"], dangerous=True
    ),
    "scope_limits": Setting(
        S.list_of(S.pattern), (), TOP["scope_limits"], dangerous=True
    ),
    "requester_dir": Setting(
        S.nonempty_string, None, TOP["requester_dir"], dangerous=True
    ),
}


def _font(value):
    """Check ``Family 12``: a Tk font family and point size 8..24."""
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


#: The shared look of the Tk interface. More settings will be added with UI.
LOOK = {
    "font": Setting(
        _font, None, 'Font family and point size, such as "Ubuntu 12".'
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
        text = f"[[credential]] #{self.index} (domain = {domains}"
        if self.user is not None:
            text += f', user = "{self.user}"'
        return text + ")"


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
    #: ``"ask"``, ``"allow"`` or ``"deny"``, used when no requester
    #: definition decides.
    otherwise: str
    #: Requester names released to without confirmation.
    trusted: tuple
    #: Requester names always refused.
    blocked: tuple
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


@dataclass
class Config:
    """A loaded and checked configuration.

    Built by :func:`load` or :func:`parse`; ``Config(path=None)`` is the
    configuration used when there is no file (all defaults).
    """

    #: The file it was read from, or None.
    path: Optional[Path]
    #: Extra wrapper patterns (top-level ``wrappers``).
    wrappers: tuple = ()
    #: Extra scope limits (top-level ``scope_limits``).
    scope_limits: tuple = ()
    #: The directory of requester files in use, or None.
    requester_dir: Optional[Path] = None
    #: Requester name to the file (``pathlib.Path``) that defines it, for
    #: those not in the main file.
    requester_files: dict = field(default_factory=dict)
    #: The requester files read (``pathlib.Path`` objects).
    requester_file_list: tuple = ()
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
    remember_requests: str = "saved"
    #: Shared Tk look, as ``[look] font``; None uses the desktop defaults.
    font: Optional[str] = None
    #: Policy settings present in ``[defaults]``.
    defaults: dict = field(default_factory=dict)
    #: The ``[[credential]]`` blocks (:class:`Block`), in file order.
    blocks: tuple = ()
    #: Requester name to :class:`~sesscred.requester.Definition`.
    requesters: dict = field(default_factory=dict)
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
        built-in default. Lists are replaced, not merged.

        Args:
            domain: The requested domain (already checked).
            user: The requested user, or None.

        Returns:
            Resolution: The block, policy, effective user and lookups.
        """
        block = next((b for b in self.blocks if b.matches(domain, user)), None)
        values, origins = {}, {}
        for key, setting in POLICY.items():
            if block is not None and key in block.settings:
                values[key] = block.settings[key]
                origins[key] = f"block #{block.index}"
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
    def definitions(self):
        """The requester definitions, in file order (a tuple)."""
        return tuple(self.requesters.values())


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
    """Load and check the configuration file and the requester files.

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
        link = reqfiles.broken_link(p)
        if link is not None:  # not "no file": its rules would be lost
            raise ConfigError(f"{link} is a broken link", p) from None
        try:
            cfg = _build({}, p, requester_files=True)
        except ConfigError as e:
            raise ConfigError(e.problems) from None  # not in that file
        cfg.path = None
        return cfg
    except OSError as e:
        raise ConfigError(f"cannot read: {e.strerror}", p) from None
    bad = reqfiles.problem(st, p)
    if bad:
        raise ConfigError(bad, p)
    try:
        text = p.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError(f"cannot read: {e}", p) from None
    return parse(text, p, requester_files=True)


def _is_standard(path):
    """Return True if ``path`` is the default configuration file, by any
    name; it need not exist.

    Raises:
        OSError: It cannot be told.
    """
    standard = standard_path()
    if os.path.abspath(path) == os.path.abspath(standard):
        return True
    try:
        there = os.stat(standard)
    except NotADirectoryError:
        return False  # it cannot exist
    except FileNotFoundError:
        link = reqfiles.broken_link(standard)
        if link is not None:
            raise OSError(errno.ENOENT, f"{link} is a broken link") from None
        return False
    try:
        return os.path.samestat(os.stat(path), there)
    except FileNotFoundError:
        return False


def _requester_dir_value(value, problems):
    """Check the ``requester_dir`` setting; return the path as a string
    (``~`` expanded), or None if it is absent or invalid."""
    if value is None:
        return None
    try:
        value = os.path.expanduser(S.nonempty_string(value))
        try:
            os.fsencode(value)
        except UnicodeEncodeError:
            raise ValueError("not a path in this locale") from None
        if "\0" in value:
            raise ValueError("invalid path")
    except ValueError as e:
        problems.append(f"requester_dir: {e}")
        return None
    return value


def _requester_dir(value, path, problems):
    """Return the directory of requester files to read, or None.

    The default configuration has ``requesters.d`` beside it, if it
    exists. Any other file has none unless it says so: a file tried out
    in ``/tmp`` must not pick up a directory that happens to be there.
    A directory that cannot be examined is a problem, not "none": its
    denies would be lost.

    Args:
        value: The checked ``requester_dir`` setting, or None.
        path: The configuration file (it need not exist), or None.
        problems: List of problem messages, extended.
    """
    if value is not None and os.path.isabs(value):
        return Path(value)
    if path is None:
        if value is not None:
            problems.append("requester_dir: no file to be relative to")
        return None
    try:
        is_standard = _is_standard(path)
    except OSError as e:
        problems.append(
            "cannot tell whether this is the default configuration "
            f"({standard_path()}: {e.strerror}), which would have requester "
            "files; fix that, or set requester_dir to an absolute path"
        )
        return None
    base = (standard_path() if is_standard else Path(path)).parent
    if value is not None:
        return base / value
    if not is_standard:
        return None
    directory = base / reqfiles.DIRECTORY
    try:
        os.lstat(directory)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as e:
        problems.append(f"{directory}: cannot read: {e.strerror}")
        return None
    return directory


def _new_names(data, problems):
    """Replace names from before 0.6 (*sources* for *stores*, and
    ``confirm`` for ``otherwise``).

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
        if "confirm" in table:
            old["confirm = true (or false)"] = 'otherwise = "ask" (or "allow")'
            value = table["confirm"]
            if not isinstance(value, bool):
                problems.append(f"{where}.confirm: expected true or false")
            if "otherwise" in table:
                problems.append(
                    f"{where}: otherwise replaces confirm; keep only "
                    "otherwise"
                )
            rest = {k: v for k, v in table.items() if k != "confirm"}
            table = {"otherwise": "allow" if value is False else "ask", **rest}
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


def parse(text, path=None, requester_files=False, replace=None):
    """Parse and check configuration text.

    Args:
        text: TOML text.
        path: File name used in messages and stored in the result.
        requester_files: Also read the requester files that belong to
            ``path``; otherwise only the text counts.
        replace: Requester files to take instead of those read: file
            path to its requester tables, or None to leave it out.

    Returns:
        Config: The checked configuration.

    Raises:
        sesscred.errors.ConfigError: Invalid TOML, or any problem.
    """
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"invalid TOML: {e}", path) from None
    return _build(data, path, requester_files, replace)


def build(data, path=None):
    """Check parsed TOML data and build a :class:`Config`, without
    requester files.

    Checks every table against its schema, every store name and lookup
    against the installed plug-ins, and every requester name used in
    ``trusted`` and ``blocked`` against the definitions.

    Args:
        data: The ``dict`` produced by ``tomllib.loads``.
        path: File name used in messages.

    Returns:
        Config: The checked configuration.

    Raises:
        sesscred.errors.ConfigError: With every problem found.
    """
    return _build(data, path)


def _build(data, path=None, requester_files=False, replace=None):
    """:func:`build`, optionally with the requester files."""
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
    for key in data:
        if key not in TOP:
            problems.append(f'unknown key "{key}"' + suggestion(key, TOP))
    cfg = Config(path=path, old_names=old_names)

    version = data.get("version", 1)
    if version != 1 or isinstance(version, bool):
        problems.append("version: only version = 1 exists")

    if "wrappers" in data:
        try:
            cfg.wrappers = S.list_of(S.pattern)(data["wrappers"])
        except ValueError as e:
            problems.append(f"wrappers: {e}")

    if "scope_limits" in data:
        try:
            cfg.scope_limits = S.list_of(S.pattern)(data["scope_limits"])
        except ValueError as e:
            problems.append(f"scope_limits: {e}")

    session = check_table(data.get("session", {}), SESSION, "[session]",
                          problems)  # fmt: skip
    cfg.backend = session.get("backend", "keyring")
    cfg.name = session.get("name", "default")

    prompt = check_table(data.get("prompt", {}), PROMPT, "[prompt]", problems)
    cfg.ui = prompt.get("ui", UIS)
    cfg.timeout = prompt.get("timeout", 120)
    cfg.details = prompt.get("details", False)
    cfg.remember_requests = prompt.get("remember_requests", "saved")
    look = check_table(data.get("look", {}), LOOK, "[look]", problems)
    cfg.font = look.get("font")

    cfg.defaults = check_table(
        data.get("defaults", {}), POLICY, "[defaults]", problems, False
    )

    reqs = data.get("requester", {})
    if not isinstance(reqs, dict):
        problems.append("requester: must be tables [requester.NAME]")
        reqs = {}
    wanted = _requester_dir_value(data.get("requester_dir"), problems)
    origin, unread = {}, False
    if requester_files:
        before = len(problems)
        cfg.requester_dir = _requester_dir(wanted, path, problems)
        files = {}
        if cfg.requester_dir is not None:
            files = reqfiles.read(cfg.requester_dir, problems)
        for file, tables in (replace or {}).items():
            files.pop(file, None)
            if tables is not None:
                files[file] = tables
        if replace and len(files) > reqfiles.MAX_FILES:
            problems.append(
                f"{cfg.requester_dir}: more than {reqfiles.MAX_FILES} files"
            )
        unread = len(problems) > before
        cfg.requester_file_list = tuple(Path(f) for f in files)
        reqs, origin = reqfiles.merge(reqs, path, files, problems)
        cfg.requester_files = {n: Path(p) for n, p in origin.items()}
    for name, table in reqs.items():
        where = f"[requester.{name}]"
        if name in origin:
            where = f"{display(origin[name], 300)}: {where}"
        try:
            _name(name)
        except ValueError as e:
            problems.append(f"{where}: {e}")
            continue
        values = check_table(table, REQUESTER, where, problems)
        if "chain" in values:
            # A setting that failed its check is already a problem.
            cfg.requesters[name] = Definition(name, **values)
            if values.get("final") and not table.get("deny"):
                problems.append(f"{where}: final needs a deny")
            show = values.get("show")
            if show is not None and values.get("text") is not None:
                problems.append(f"{where}: show and text exclude each other")
            if show is not None and show != SHOW_LABEL:
                wanted = show[len(SHOW_COMMAND) :]
                known = cfg.requesters[name].literal_names()
                if wanted not in known:
                    problems.append(
                        f'{where}.show: no program of its chain is named "'
                        f'{wanted}"' + suggestion(wanted, known)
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

    blocks = data.get("credential", [])
    if isinstance(blocks, dict):
        problems.append(
            "credential: write [[credential]] (double brackets): it is a "
            "list of blocks"
        )
        blocks = []
    elif not isinstance(blocks, list):
        problems.append("credential: must be [[credential]] blocks")
        blocks = []
    built = []
    for index, table in enumerate(blocks, 1):
        where = f"[[credential]] #{index}"
        if not isinstance(table, dict):
            problems.append(f"{where}: must be a table")
            continue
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
        built.append(Block(index, domains, user, settings, lookups))
    cfg.blocks = tuple(built)

    # Cross-references.
    places = [("[defaults]", cfg.defaults)] + [
        (f"[[credential]] #{b.index}", b.settings) for b in cfg.blocks
    ]
    for where, settings in places:
        for key in ("trusted", "blocked"):
            for name in settings.get(key, ()):
                # One whose file or table is bad was reported above.
                if name not in reqs and not unread:
                    problems.append(
                        f"{where}.{key}: no [requester.{name}] is defined"
                        + suggestion(name, cfg.requesters)
                    )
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
    if cfg.requester_dir is not None:
        lines.append(
            f"Requester files: {display(str(cfg.requester_dir), 300)}"
        )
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
    """Describe the requesters that mention a domain, for ``explain``.

    Args:
        cfg: The configuration.
        domain: The domain.
        user: The user, or None: permissions for any user are shown.

    Returns:
        list: Text lines, the highest priority first; empty if none.
    """
    lines = []
    for d in sorted(cfg.definitions, key=lambda d: (-d.priority, d.name)):
        found = [
            f"{name} {t}"
            for name, t in d.mentions(domain)
            if user is None or t.user in (None, user)
        ]
        if found:
            final = "  final" if d.final else ""
            lines.append(
                f"  {d.priority:>3} {d.name}: {', '.join(found)}{final}"
            )
    return ["Requesters with permissions on it:", *lines] if lines else []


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


def describe_requester_files(cfg):
    """Describe the requester files in use (a list of lines), for
    ``config check``."""
    if cfg.requester_dir is None:
        return []
    lines = [f"Requester files: {display(str(cfg.requester_dir), 300)}"]
    for path in cfg.requester_file_list:
        names = [n for n, p in cfg.requester_files.items() if p == path]
        what = ", ".join(names) or "(no definitions)"
        lines.append(f"  {display(path.name, 100)}: {what}")
    return lines if len(lines) > 1 else [lines[0] + " (none)"]


def describe_catch_all(cfg):
    """Return a note (a list of lines) when the file leaves ``otherwise``
    to the built-in default, for ``config check``."""
    if "otherwise" in cfg.defaults:
        return []
    return [
        "Note: [defaults] does not set otherwise: sesscred asks before "
        "releasing a credential that no requester definition decides on"
    ]


#: The commented example printed by ``sesscred config example``.
EXAMPLE = """\
# sesscred configuration: ~/.config/sesscred/config.toml
# Every setting is optional. Check this file with: sesscred config check
# See how a domain is handled with:            sesscred config explain DOMAIN

[defaults]                 # policy for every domain...
stores = ["keepassxc"]     # ask KeePassXC before asking you
cache = true               # keep credentials until you log out
otherwise = "ask"          # if no requester below decides: ask, allow, deny
trusted = []               # requesters that never need confirmation
blocked = []               # requesters always refused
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

# Requesters: who asked, as a chain of processes, outermost first.
# The last one is the process that called sesscred. "..." means any
# number of processes. Patterns with "/" match full paths, others the
# program or script name. See them with: sesscred requester
# They can also be in files of their own, requesters.d/*.toml.

# deny, ask and allow list the domains it may have; of the requesters
# that match, the highest priority decides (50 if not set).

[requester.mount-nas]
label = "NAS mount script"
chain = ["mount-nas.sh", "sudo"]
allow = ["myhost[sudo]", { domain = "nas", user = "me" }]

[session]
name = "default"           # several independent caches: sesscred -n NAME

[prompt]
ui = ["zenity", "kdialog", "yad", "tty"]   # first one usable is used
timeout = 120              # seconds

[store.keepassxc]
unlock = true              # show KeePassXC's unlock dialog when locked
"""
