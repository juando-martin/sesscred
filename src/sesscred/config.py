# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Configuration: loading, checking, resolution and explanation.

The file format is described in DESIGN §10 and in the user manual. In
short: optional ``[session]``, ``[prompt]`` and ``[defaults]`` tables,
an ordered list of ``[[credential]]`` blocks (the first one matching a
request wins), ``[requester.NAME]`` definitions and ``[source.NAME]``
settings.

The schemas below (:data:`POLICY`, :data:`SESSION`, :data:`PROMPT`,
:data:`REQUESTER`) are the single description of every setting:
checking, ``sesscred config explain``, ``config example``, the manual's
configuration reference and the future editor all use them.

Loading reads one file and imports the installed source plug-ins (to
check their settings); it has no other side effects.
"""

import os
import re
import stat
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from . import schema as S
from .errors import ConfigError, UsageError
from .requester import ANY, Definition, Element
from .schema import Setting, check_table, suggestion
from .values import Pattern, check_user, format_duration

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


#: The ``save`` entry meaning "every source that can store credentials".
ANY_WRITER = "*"

#: Policy settings, allowed in ``[defaults]`` and ``[[credential]]``
#: blocks (DESIGN §7).
POLICY = {
    "sources": Setting(
        S.list_of(S.nonempty_string),
        (),
        "Password sources to ask, in order, before asking the user.",
    ),
    "cache": Setting(
        S.cache_value,
        True,
        "Keep the credential for the session (true), never (false), or "
        'at most this long ("8h").',
    ),
    "confirm": Setting(
        S.boolean,
        False,
        "Ask before releasing a credential the user did not just type.",
    ),
    "trusted": Setting(
        S.list_of(_name),
        (),
        "Requesters released to without confirmation.",
    ),
    "blocked": Setting(
        S.list_of(_name),
        (),
        "Requesters always refused, without asking.",
    ),
    "input": Setting(
        S.boolean,
        True,
        "Whether the user may be asked to type this credential.",
    ),
    "save": Setting(
        S.list_of(S.nonempty_string),
        (),
        "Sources that may store what the user types (or corrects after a"
        ' wrong password), always after asking; "*" means every source'
        " that can. With several, the form asks which.",
    ),
}

#: Settings of the ``[session]`` table.
SESSION = {
    "backend": Setting(S.choice(*BACKENDS), "keyring", "Cache backend."),
    "name": Setting(_name, "default", "Cache name (-n overrides it)."),
}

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
}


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
                args = item.get("args")
                out.append(
                    Element(
                        Pattern(item["path"]),
                        Pattern(args) if args is not None else None,
                    )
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


#: Settings of a ``[requester.NAME]`` table.
REQUESTER = {
    "chain": Setting(
        _chain,
        help="Processes, outermost first; the last one called sesscred.",
        required=True,
    ),
    "label": Setting(S.nonempty_string, None, "Name shown in dialogs."),
}

#: Top-level keys and tables, with a one-line description each.
TOP = {
    "version": "Format version; optional, only 1 exists.",
    "wrappers": "Extra programs to look through when finding the requester.",
    "session": "Cache settings.",
    "prompt": "Dialog settings.",
    "defaults": "Policy for every domain without its own setting.",
    "credential": "Per-domain blocks; the first match is used.",
    "requester": "Named requester definitions.",
    "source": "Settings of each password source.",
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
    #: Source name to the checked value of ``NAME = ...`` in the block.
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

    #: Source names to ask, in order.
    sources: tuple
    #: True (until the session ends), False (never), or seconds.
    cache: object
    #: Ask before releasing a credential the user did not just type.
    confirm: bool
    #: Requester names released to without confirmation.
    trusted: tuple
    #: Requester names always refused.
    blocked: tuple
    #: Whether the user may be asked to type the credential.
    input: bool
    #: Source names that may store typed credentials, after asking.
    save: tuple = ()
    #: Where each setting's value came from, by setting name
    #: (``"block #N"``, ``"[defaults]"`` or ``"built-in"``).
    origins: dict = field(default_factory=dict, compare=False)

    @property
    def ttl(self):
        """Seconds to keep the entry, None for the whole session."""
        return None if isinstance(self.cache, bool) else self.cache

    @property
    def store(self):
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
    #: Source name to lookup value, from the block only.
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
    #: ``session.backend``.
    backend: str = "keyring"
    #: ``session.name``: the default cache name.
    name: str = "default"
    #: ``prompt.ui``: dialog programs in order of preference.
    ui: tuple = UIS
    #: ``prompt.timeout`` in seconds.
    timeout: int = 120
    #: Policy settings present in ``[defaults]``.
    defaults: dict = field(default_factory=dict)
    #: The ``[[credential]]`` blocks (:class:`Block`), in file order.
    blocks: tuple = ()
    #: Requester name to :class:`~sesscred.requester.Definition`.
    requesters: dict = field(default_factory=dict)
    #: Source instance name to its checked ``[source.NAME]`` settings.
    source_tables: dict = field(default_factory=dict)
    #: Source instance name to its type name, for every ``[source.NAME]``
    #: table whose type is installed.
    source_types: dict = field(default_factory=dict)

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

    def source_type(self, name):
        """Return the type name of the source instance ``name``.

        An instance without a ``[source.NAME]`` table, or whose table
        has no ``type``, is of the type ``NAME``.
        """
        return self.source_types.get(name, name)

    def source_class(self, name):
        """Return the installed class of the instance ``name``, or None."""
        from .sources import registry

        reg = registry().get(self.source_type(name))
        return reg.cls if reg else None

    def source_instances(self):
        """Return every usable source instance, as (name, type, class).

        The configured ``[source.NAME]`` tables first, in file order,
        then the installed types without a table (each an instance of
        its own name), sorted.
        """
        from .sources import registry

        out = []
        for name, type_name in self.source_types.items():
            reg = registry().get(type_name)
            if reg is not None and reg.cls is not None:
                out.append((name, type_name, reg.cls))
        for name, reg in sorted(registry().items()):
            if reg.cls is not None and name not in self.source_types:
                out.append((name, name, reg.cls))
        return out

    def source_settings(self, name, cls=None):
        """Return the settings to create a source instance with.

        Args:
            name: Source instance name.
            cls: The source class, when it does not come from the
                registry (``Engine(sources=...)``).

        Returns:
            dict: The checked ``[source.NAME]`` table with defaults
            filled in (without ``type``); the type's defaults if the
            table is absent; ``{}`` if the type is not installed.
        """
        if name in self.source_tables:
            return self.source_tables[name]
        if cls is None:
            cls = self.source_class(name)
        if cls is None:
            return {}
        return {k: s.default for k, s in cls.SETTINGS.items()}

    @property
    def definitions(self):
        """The requester definitions, in file order (a tuple)."""
        return tuple(self.requesters.values())


# Loading ----------------------------------------------------------------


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
    base = os.environ.get("XDG_CONFIG_HOME")
    if not base or not os.path.isabs(base):  # relative: ignored (XDG)
        base = os.path.join(os.path.expanduser("~"), ".config")
    return Path(base) / "sesscred" / "config.toml"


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
    """Load and check the configuration file.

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
        return Config(path=None)
    except OSError as e:
        raise ConfigError(f"cannot read: {e.strerror}", p) from None
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError("not a regular file", p)
    if st.st_uid != os.getuid():
        raise ConfigError("not owned by you; sesscred refuses to use it", p)
    if st.st_mode & 0o022:
        raise ConfigError(
            f"writable by group or others; fix it with: chmod go-w {p}", p
        )
    try:
        text = p.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError(f"cannot read: {e}", p) from None
    return parse(text, p)


def parse(text, path=None):
    """Parse and check configuration text.

    Args:
        text: TOML text.
        path: File name used in messages and stored in the result.

    Returns:
        Config: The checked configuration.

    Raises:
        sesscred.errors.ConfigError: Invalid TOML, or any problem.
    """
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"invalid TOML: {e}", path) from None
    return build(data, path)


def build(data, path=None):
    """Check parsed TOML data and build a :class:`Config`.

    Checks every table against its schema, every source name and lookup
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
    from .sources import RESERVED, TYPE_KEY, capabilities, registry

    problems = []
    for key in data:
        if key not in TOP:
            problems.append(f'unknown key "{key}"' + suggestion(key, TOP))
    cfg = Config(path=path)

    version = data.get("version", 1)
    if version != 1 or isinstance(version, bool):
        problems.append("version: only version = 1 exists")

    if "wrappers" in data:
        try:
            cfg.wrappers = S.list_of(S.pattern)(data["wrappers"])
        except ValueError as e:
            problems.append(f"wrappers: {e}")

    session = check_table(data.get("session", {}), SESSION, "[session]",
                          problems)  # fmt: skip
    cfg.backend = session.get("backend", "keyring")
    cfg.name = session.get("name", "default")

    prompt = check_table(data.get("prompt", {}), PROMPT, "[prompt]", problems)
    cfg.ui = prompt.get("ui", UIS)
    cfg.timeout = prompt.get("timeout", 120)

    cfg.defaults = check_table(
        data.get("defaults", {}), POLICY, "[defaults]", problems, False
    )

    reqs = data.get("requester", {})
    if not isinstance(reqs, dict):
        problems.append("requester: must be tables [requester.NAME]")
        reqs = {}
    for name, table in reqs.items():
        where = f"[requester.{name}]"
        try:
            _name(name)
        except ValueError as e:
            problems.append(f"{where}: {e}")
            continue
        values = check_table(table, REQUESTER, where, problems)
        if "chain" in values:
            cfg.requesters[name] = Definition(
                name, values["chain"], values.get("label")
            )

    sources = registry()
    usable = {n for n, r in sources.items() if r.cls is not None}
    # Instances whose table was already reported as unusable.
    broken = set()

    def check_type(type_name, where, what="source named"):
        if type_name in usable:
            return True
        reg = sources.get(type_name)
        if reg is not None and reg.error:
            problems.append(f'{where}: source "{type_name}": {reg.error}')
        else:
            problems.append(
                f'{where}: no {what} "{type_name}" is installed'
                + suggestion(type_name, usable)
            )
        return False

    tables = data.get("source", {})
    if not isinstance(tables, dict):
        problems.append("source: must be tables [source.NAME]")
        tables = {}
    for name, table in tables.items():
        where = f"[source.{name}]"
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
        if type_name != name and name in sources:
            problems.append(
                f'{where}: "{name}" is the name of an installed source '
                f'type, so it cannot be of type "{type_name}"; give the '
                "instance another name"
            )
            broken.add(name)
            continue
        what = "source type" if TYPE_KEY in table else "source named"
        if not check_type(type_name, where, what):
            broken.add(name)
            continue
        cls = sources[type_name].cls
        body = {k: v for k, v in table.items() if k != TYPE_KEY}
        cfg.source_tables[name] = check_table(
            body, {TYPE_KEY: Setting(str, None, ""), **cls.SETTINGS},
            where, problems,
        )  # fmt: skip
        cfg.source_tables[name].pop(TYPE_KEY, None)
        cfg.source_types[name] = type_name
    known = usable | set(cfg.source_types)

    def check_source_name(name, where):
        if name in known:
            return True
        if name in broken:
            return False  # its table was reported
        if name in sources:
            return check_type(name, where)
        problems.append(
            f'{where}: no source named "{name}" is installed or '
            "configured" + suggestion(name, known)
        )
        return False

    def source_class(name):
        return sources[cfg.source_types.get(name, name)].cls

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
                    lookups[key] = source_class(key).check_lookup(value)
                except ValueError as e:
                    problems.append(f"{where}.{key}: {e}")
            elif key in sources or key in broken:
                check_source_name(key, where)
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
                if name not in cfg.requesters:
                    problems.append(
                        f"{where}.{key}: no [requester.{name}] is defined"
                        + suggestion(name, cfg.requesters)
                    )
        for name in settings.get("sources", ()):
            if check_source_name(name, f"{where}.sources") and (
                "read" not in capabilities(source_class(name))
            ):
                problems.append(
                    f'{where}.sources: the source "{name}" cannot read'
                )
        for name in settings.get("save", ()):
            if name == ANY_WRITER:
                continue
            if check_source_name(name, f"{where}.save") and (
                "write" not in capabilities(source_class(name))
            ):
                problems.append(
                    f'{where}.save: the source "{name}" cannot store '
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
        block, each policy setting with its origin, and the source
        lookups.
    """
    res = cfg.resolve(domain, user)
    lines = [f"Configuration: {cfg.path or '(none: built-in defaults)'}"]
    lines.append(f"Domain: {domain}")
    if res.user_origin == "request":
        lines.append(f"User: {res.user}")
    elif res.user_origin == "block":
        lines.append(f"User: {res.user}  (from the block)")
    else:
        lines.append("User: (asked, or chosen by the source)")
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
    if res.policy.sources:
        lines.append("Source lookups:")
        for name in res.policy.sources:
            type_name = cfg.source_type(name)
            kind = "" if type_name == name else f"  (type {type_name})"
            if name in res.lookups:
                lines.append(f"  {name}: {_show(res.lookups[name])}{kind}")
            else:
                lines.append(f"  {name}: default lookup{kind}")
    return lines


def describe_sources(cfg):
    """Describe the usable source instances, for ``config check``.

    Args:
        cfg: A :class:`Config`.

    Returns:
        list: Text lines: each instance with its type (when it differs
        from the name), what it can do, and remarks about its class.
    """
    from .sources import capabilities, notes

    instances = cfg.source_instances()
    if not instances:
        return ["Sources: none installed"]
    lines = ["Sources:"]
    for name, type_name, cls in instances:
        kind = "" if type_name == name else f"  (type {type_name})"
        lines.append(f"  {name}: {', '.join(capabilities(cls))}{kind}")
        for note in notes(cls):
            lines.append(f"    note: {note}")
    return lines


#: The commented example printed by ``sesscred config example``.
EXAMPLE = """\
# sesscred configuration: ~/.config/sesscred/config.toml
# Every setting is optional. Check this file with: sesscred config check
# See how a domain is handled with:            sesscred config explain DOMAIN

[defaults]                 # policy for every domain...
sources = ["keepassxc"]    # ask KeePassXC before asking you
cache = true               # keep credentials until you log out
confirm = false            # true: ask before handing out a stored credential
trusted = []               # requesters that never need confirmation
blocked = []               # requesters always refused
input = true               # you may be asked to type a credential

# ...unless the first [[credential]] block matching the domain says
# otherwise. "*" is the only wildcard; "host[sudo]" is literal.

[[credential]]
domain = "myhost[sudo]"    # sudo passwords, via sesscred-askpass
user = "me"
keepassxc = { url = "https://myhost.example", title = "My laptop" }
confirm = true
trusted = ["mount-nas"]

[[credential]]
domain = ["example.com", "*.example.com"]
keepassxc = "https://example.com"
cache = "8h"               # keep for at most 8 hours

# Requesters: who asked, as a chain of processes, outermost first.
# The last one is the process that called sesscred. "..." means any
# number of processes. Patterns with "/" match full paths, others the
# program or script name. See them with: sesscred requester

[requester.mount-nas]
label = "NAS mount script"
chain = ["mount-nas.sh", "sudo"]

[session]
name = "default"           # several independent caches: sesscred -n NAME

[prompt]
ui = ["zenity", "kdialog", "yad", "tty"]   # first one usable is used
timeout = 120              # seconds

[source.keepassxc]
unlock = true              # show KeePassXC's unlock dialog when locked
"""
