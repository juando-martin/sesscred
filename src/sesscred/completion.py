# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Bash completion: argcomplete completers and the installer.

``sesscred completion install`` writes sesscred's argcomplete
registration, and one file per alias (``alias sg='sesscred get'``),
into bash-completion's per-user directory, which bash-completion loads
on demand.

The completers suggest domains, users and cache names. They read the
configuration and the *names* of cached entries only: never a password,
never a password store, never a dialog. Any problem (no session
keyring, an invalid configuration) just means no suggestions.
"""

import os
import re
from pathlib import Path

_ALIAS = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*\Z")
COMMAND = "sesscred"
#: How the second line of an alias's file starts.
_OURS = re.compile(r"# Completion for the \S+ alias of a sesscred command")


# Installation -----------------------------------------------------------


def completion_dir(environ=None):
    """Return bash-completion's per-user completions directory.

    Found the way bash-completion finds it: ``$BASH_COMPLETION_USER_DIR``,
    else ``$XDG_DATA_HOME/bash-completion``, else
    ``~/.local/share/bash-completion``, each followed by
    ``completions``.

    Args:
        environ: Environment mapping to use instead of ``os.environ``.

    Returns:
        The directory, as a ``pathlib.Path``; it may not exist yet.
    """
    env = os.environ if environ is None else environ
    if env.get("BASH_COMPLETION_USER_DIR"):
        base = Path(env["BASH_COMPLETION_USER_DIR"])
    else:
        home = Path(env.get("HOME") or os.path.expanduser("~"))
        data = env.get("XDG_DATA_HOME") or str(home / ".local" / "share")
        base = Path(data) / "bash-completion"
    return base / "completions"


def registration():
    """Return sesscred's argcomplete registration script for Bash."""
    import argcomplete

    return argcomplete.shellcode([COMMAND], shell="bash")


def alias_script(name):
    """Return the completion script for an alias of a sesscred command.

    The script completes whatever the alias expands to (for example
    ``sesscred get``), by rewriting the command line before calling
    argcomplete's Bash function, so the alias itself can be changed
    later without reinstalling.

    Args:
        name: Alias name, e.g. ``sg``.

    Returns:
        str: The script text.

    Raises:
        ValueError: If ``name`` is not a valid alias name or is
            ``sesscred`` itself.
    """
    if not _ALIAS.fullmatch(name) or name == COMMAND:
        raise ValueError(f"invalid alias name: {name!r}")
    function = "_" + name.replace("-", "_") + "_sesscred_complete"
    return (
        "# SPDX-License-Identifier: GPL-3.0-or-later\n"
        f"# Completion for the {name} alias of a sesscred command: "
        "completes the\n"
        "# alias's expansion through sesscred's argcomplete function.\n"
        'source "${BASH_SOURCE[0]%/*}/sesscred"\n'
        "\n"
        f"{function}() {{\n"
        "    local prefix\n"
        f"    prefix=$(alias {name} 2>/dev/null) || return\n"
        f"    prefix=${{prefix#alias {name}=\\'}}\n"
        "    prefix=${prefix%\\'}\n"
        f'    local COMP_LINE="$prefix${{COMP_LINE#{name}}}"\n'
        "    local COMP_POINT=$((COMP_POINT + ${#prefix} - "
        f"{len(name)}))\n"
        f"    _python_argcomplete {COMMAND}\n"
        "}\n"
        "complete -o nospace -o default -o bashdefault "
        f"-F {function} {name}\n"
    )


def _ours(path):
    """True if there is no file at ``path``, or it is one that
    :func:`alias_script` made (its second line says so)."""
    try:
        text = path.read_bytes().decode("utf-8", "replace")
    except FileNotFoundError:
        return not os.path.islink(path)
    lines = text.split("\n")
    return len(lines) > 1 and bool(_OURS.match(lines[1]))


def install(*, aliases=(), dry_run=False, environ=None, out=print):
    """Write (or show what would change in) the completion files.

    Files already up to date are left alone. Nothing else is read or
    written: no configuration, no cache. An alias's file that sesscred
    did not write (your own completion for ``git``, say) is never
    replaced: nothing is written then.

    Args:
        aliases: Alias names to complete as well.
        dry_run: Only report what would change.
        environ: Environment mapping to use instead of ``os.environ``.
        out: Function called with each line of the report.

    Returns:
        int: The exit status, 0.

    Raises:
        ValueError: If an alias name is invalid, or its file is not
            sesscred's.
        OSError: If a file cannot be written.
    """
    from .runtime import write_private

    directory = completion_dir(environ)
    files = {COMMAND: registration()}
    for name in aliases:
        files[name] = alias_script(name)
        if not _ours(directory / name):
            raise ValueError(
                f"{directory / name} is not a file sesscred wrote, so it is "
                "not replaced; choose another alias, or move that file away"
            )
    for name, text in files.items():
        path = directory / name
        try:
            current = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            current = None
        if current == text:
            out(f"{path}: unchanged")
            continue
        new = current is None
        if dry_run:
            out(f"{path}: would {'install' if new else 'update'}")
            continue
        directory.mkdir(parents=True, exist_ok=True)
        write_private(path, text.encode("utf-8"))
        out(f"{path}: {'installed' if new else 'updated'}")
    if dry_run:
        out("Dry run: nothing was changed.")
    else:
        names = "".join(f" and {n}" for n in aliases)
        out(
            f"New shells complete {COMMAND}{names}; in this one: "
            f"source {directory / COMMAND}"
        )
    for name in aliases:
        out(
            f"The alias itself belongs in ~/.bashrc, e.g. alias {name}="
            f"'{COMMAND} get'."
        )
    return 0


# Completers ---------------------------------------------------------------


def _quietly(function, default=()):
    """Run ``function``; return ``default`` on any error.

    Completion must never print or fail: a broken configuration or a
    missing session keyring just yields no suggestions.
    """
    try:
        return function()
    except Exception:
        return default


def _config(parsed_args):
    """Load the configuration named by ``-c`` (or the default)."""
    from .config import load

    return load(getattr(parsed_args, "config", None))


def _cache_keys(parsed_args):
    """The (domain, user) names in the selected cache, no passwords."""
    from .cache import open_cache

    cfg = _config(parsed_args)
    name = getattr(parsed_args, "name", None) or cfg.name
    return open_cache(cfg.backend, name).keys()


def _config_pairs(parsed_args):
    """Literal (domain, user) pairs from ``[[credential]]`` blocks."""
    cfg = _config(parsed_args)
    pairs = []
    for block in cfg.blocks:
        for pattern in block.domains:
            if "*" not in pattern.text:
                pairs.append((pattern.text, block.user))
    return pairs


#: The commands that act on cached entries only, so their completions
#: come from the cache and not from the configuration.
CACHE_ONLY = {"forget", "list", "save"}


def _pairs(parsed_args):
    """The (domain, user) pairs to suggest: the cache's, plus the
    configuration's literal ones except for :data:`CACHE_ONLY`
    commands."""
    pairs = list(_quietly(lambda: _cache_keys(parsed_args)))
    if getattr(parsed_args, "command", None) not in CACHE_ONLY:
        pairs += _quietly(lambda: _config_pairs(parsed_args))
    return pairs


def domain_completer(prefix, parsed_args, **_):
    """Suggest cached domains, and literal domains of the configuration
    (except for commands that act on cached entries: ``forget``,
    ``list``, ``save``).

    Args:
        prefix: What has been typed so far.
        parsed_args: The arguments parsed so far (for ``-c``, ``-n``
            and the command).

    Returns:
        list: Matching domain names, sorted.
    """
    domains = {d for d, _ in _pairs(parsed_args)}
    return sorted(d for d in domains if d.startswith(prefix))


def user_completer(prefix, parsed_args, **_):
    """Suggest users cached (or, as for domains, configured) for the
    domain already typed.

    Args:
        prefix: What has been typed so far.
        parsed_args: The arguments parsed so far; ``domain`` selects
            the users.

    Returns:
        list: Matching user names, sorted.
    """
    domain = getattr(parsed_args, "domain", None)
    users = {u for d, u in _pairs(parsed_args) if d == domain and u}
    return sorted(u for u in users if u.startswith(prefix))


def name_completer(prefix, parsed_args, **_):
    """Suggest cache names: existing caches and the configured one.

    Args:
        prefix: What has been typed so far.
        parsed_args: The arguments parsed so far (for ``-c``).

    Returns:
        list: Matching cache names, sorted.
    """
    from .cache.keyring import cache_names

    names = set(_quietly(cache_names))
    names |= set(_quietly(lambda: [_config(parsed_args).name]))
    return sorted(n for n in names if n.startswith(prefix))


def writer_completer(prefix, parsed_args, **_):
    """Suggest the store instances that can store credentials.

    Args:
        prefix: What has been typed so far.
        parsed_args: The arguments parsed so far (for ``-c``).

    Returns:
        list: Matching store names, sorted.
    """
    from .stores import capabilities

    def names():
        cfg = _config(parsed_args)
        return [
            n
            for n, _, cls in cfg.store_instances()
            if "write" in capabilities(cls, cfg.store_settings(n, cls))
        ]

    return sorted(n for n in _quietly(names) if n.startswith(prefix))


# Quoting -------------------------------------------------------------------


def bracket_is_literal(text):
    """True if bash passes ``text``, unquoted, with its ``[`` and ``]``
    unchanged: no file matches it as a pattern.

    ``*`` and ``?`` stay escaped in any case, so only the bracket
    expressions count. (With ``failglob`` or ``nullglob`` set, bash
    treats an unmatched pattern differently; those are not defaults.)
    """
    import glob

    pattern = "".join(glob.escape(c) if c in "*?" else c for c in text)
    try:
        return not glob.glob(pattern)
    except (OSError, ValueError):
        return False


def finder():
    """Return argcomplete's completion finder, with plain brackets.

    Unquoted completions keep argcomplete's escaping, except that ``[``
    and ``]`` are not escaped when no file matches the name as a
    pattern, so ``myhost[sudo]`` is listed and inserted as typed.
    """
    import argcomplete

    class Finder(argcomplete.CompletionFinder):
        def quote_completions(self, completions, cword_prequote,
                              last_wordbreak_pos):  # fmt: skip
            quoted = super().quote_completions(
                completions, cword_prequote, last_wordbreak_pos
            )
            shell = os.environ.get("_ARGCOMPLETE_SHELL", "bash")
            if cword_prequote or shell != "bash":
                return quoted
            return [
                (
                    q.replace("\\[", "[").replace("\\]", "]")
                    if ("[" in c or "]" in c) and bracket_is_literal(c)
                    else q
                )
                for c, q in zip(completions, quoted)
            ]

    return Finder()
