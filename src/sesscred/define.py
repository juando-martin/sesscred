# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""``sesscred requester define``: a requester definition from a recent
request (DESIGN §8.7).

The questions (:func:`run`) are separate from building the definition
(:func:`build_chain`), judging it (:func:`warnings`, :func:`preview`)
and editing the configuration (:func:`edit`, :func:`write`). Nothing is
written without a final "y", and only an edit whose result is the old
configuration plus exactly the intended change.
"""

import copy
import dataclasses
import difflib
import enum
import os
import stat
import tempfile
import time
import tomllib
from pathlib import Path

from .config import _chain, _name, config_path, load, parse
from .errors import ConfigError, SesscredError
from .policy import decide
from .requester import AGENTS, ANY, Definition, argument_text, matching
from .values import display


class Arguments(enum.Enum):
    """The argument choices that are not patterns. Not strings: a typed
    pattern must never be taken for one of them."""

    #: The recorded ones.
    EXACT = "exact"
    #: Any.
    ANY = "any"


#: The recorded arguments.
EXACT = Arguments.EXACT
#: Any arguments.
ANY_ARGS = Arguments.ANY


class Refused(SesscredError):
    """The definition or the edit cannot be made; nothing was written."""

    exit_status = 3


class Changed(Refused):
    """A file is not what was read any more."""


def element(process, args=EXACT):
    """Return the chain element (TOML value) for a process.

    Args:
        process: A :class:`~sesscred.recent.SeenProcess`.
        args: :data:`EXACT`, :data:`ANY_ARGS` or a pattern.

    Raises:
        Refused: The path cannot be written as a literal pattern.
    """
    path = process.path if process.verified else process.name
    if "*" in path:
        raise Refused(f"{display(path, 100)!r} contains *, a wildcard")
    if args == ANY_ARGS:
        return path if path != ANY else {"path": path}
    if args != EXACT:
        return {"path": path, "args": args}
    if _as_text(process):
        return {"path": path, "args": process.args}
    return {"path": path, "args": list(process.arg_list)}


def _as_text(process):
    """True if its exact arguments must be written as joined text: they
    are not known one by one, or one is ``"..."``, not literal there."""
    return process.arg_list is None or ANY in process.arg_list


def _problem(process, args):
    """Why an arguments choice cannot be written, or None."""
    try:
        value = element(process, args)
        _chain([value])
        for text in _texts(value):
            text.encode("utf-8")
    except UnicodeEncodeError:
        return "it is not valid UTF-8"
    except (Refused, ValueError) as e:
        return str(e)
    return None


def _texts(value):
    """Every string in a TOML value."""
    if isinstance(value, str):
        return [value]
    parts = value.values() if isinstance(value, dict) else value
    return [text for part in parts for text in _texts(part)]


def build_chain(processes, choices):
    """Return the ``chain`` value, outermost first.

    Args:
        processes: The recorded chain, nearest first.
        choices: Index in ``processes`` to the arguments choice of each
            selected process. Processes between, and nearer than, the
            selected ones become ``"..."``.

    Raises:
        Refused: Nothing is selected, or an element cannot be written.
    """
    if not choices:
        raise Refused("select at least one process")
    chain = []
    for i in range(max(choices), -1, -1):
        if i in choices:
            chain.append(element(processes[i], choices[i]))
        elif not chain or chain[-1] != ANY:
            chain.append(ANY)
    try:
        _chain(chain)
        for text in _texts(chain):
            text.encode("utf-8")
    except UnicodeEncodeError:
        raise Refused("a path or argument is not valid UTF-8") from None
    except ValueError as e:
        raise Refused(f"cannot express this chain: {e}") from None
    return chain


def warnings(processes, choices, chain):
    """Return remarks about a definition broader than it may look."""
    out = []
    chosen = [processes[i] for i in choices]
    if all(p.name in AGENTS for p in chosen):
        out.append("it names only sudo/ssh-like programs: anything run "
                   "through them would match")  # fmt: skip
    if not any(p.verified for p in chosen):
        out.append("no process has a verified path: any program calling "
                   "itself by these names would match")  # fmt: skip
    for i, args in choices.items():
        name = display(processes[i].name, 60)
        if args == ANY_ARGS:
            out.append(f"{name} matches with any arguments")
        elif args == EXACT:
            if "*" in processes[i].args:
                out.append(
                    f"the * in the arguments of {name} matches anything"
                )
            if processes[i].arg_list is not None and _as_text(processes[i]):
                out.append(f'an argument of {name} is "...", so they are '
                           "matched joined by spaces")  # fmt: skip
    if ANY in chain:
        out.append('"..." matches any processes in between')
    return out


def running(wrappers=(), proc="/proc"):
    """Return the requester chains of the user's running processes."""
    from .process import process_chain, requester_chain

    chains = []
    for entry in os.listdir(proc):
        try:
            if not entry.isdigit() or (
                os.stat(os.path.join(proc, entry)).st_uid != os.getuid()
            ):
                continue
            chains.append(requester_chain(process_chain(int(entry)), wrappers))
        except OSError:
            continue
    return [c for c in chains if c]


def preview(chain, seen, chains):
    """Return (recent requests, running commands) a chain matches.

    Args:
        chain: The TOML value of ``chain``.
        seen: Recent requests.
        chains: Running chains (:func:`running`).
    """
    definition = Definition("preview", _chain(chain))
    recent = [s for s in seen if definition.match(s.processes)]
    texts = {
        " ".join(filter(None, (c[0].path, argument_text(c[0]))))
        for c in chains
        if definition.match(c)
    }
    return recent, sorted(texts)


# Editing the configuration --------------------------------------------------


def change(data, name, label, chain, allow, domain, user):
    """Return ``data`` (parsed TOML) with the definition added.

    Args:
        data: The parsed configuration; not modified.
        name: The definition's name.
        label: Its label, or None.
        chain: Its ``chain`` value.
        allow: ``"domain"`` (the request's domain, and user if it has
            one), ``"all"`` (every domain) or None.
        domain: The request's domain.
        user: The request's user, or None.

    Returns:
        tuple: (new data, the ``[requester.NAME]`` table).

    Raises:
        Refused: The name is taken, or the domain cannot be a pattern.
    """
    if name in data.get("requester", {}):
        raise Refused(f"[requester.{name}] already exists")
    table = {"label": label, "chain": chain} if label else {"chain": chain}
    if allow == "all":
        table["allow"] = ["*"]
    elif allow == "domain":
        if "*" in domain:
            raise Refused("the domain contains *, a wildcard")
        table["allow"] = [
            domain if user is None else {"domain": domain, "user": user}
        ]
    new = copy.deepcopy(data)
    new.setdefault("requester", {})[name] = table
    return new, table


def edit(text, new_data, name, path=None):
    """Return the configuration text with ``[requester.NAME]`` added,
    keeping comments.

    Args:
        text: The present text.
        new_data: The intended configuration (see :func:`change`).
        name: The name of the definition to add.
        path: The configuration file, whose requester files count too.

    Raises:
        Refused: tomlkit is missing, or the result is not exactly the
            intended configuration.
    """
    try:
        import tomlkit
    except ImportError:
        raise Refused(
            "editing needs tomlkit; install sesscred[edit]"
        ) from None
    try:
        doc = tomlkit.parse(text)
        item = tomlkit.table()
        for key, v in new_data["requester"][name].items():
            item.add(key, _inline(tomlkit, v))
        if "requester" not in doc:  # [requester] needs no header
            doc["requester"] = tomlkit.table(is_super_table=True)
        doc["requester"][name] = item
        result = tomlkit.dumps(doc)
        same = tomllib.loads(result) == new_data
        result.encode("utf-8")
    except Exception as e:  # tomlkit has its own exceptions, and bugs
        raise Refused(f"cannot edit the file: {type(e).__name__}") from None
    if not same:
        raise Refused("the edited file would not be what was intended")
    try:
        parse(result, path, requester_files=True)
    except ConfigError as e:
        raise Refused(f"the edited file would be invalid: {e}") from None
    return result


def _inline(tomlkit, value):
    """A tomlkit value; tables inside it are inline."""
    if isinstance(value, dict):
        out = tomlkit.inline_table()
        out.update({k: _inline(tomlkit, v) for k, v in value.items()})
        return out
    if isinstance(value, list):
        out = tomlkit.array()
        for v in value:
            out.append(_inline(tomlkit, v))
        return out
    return value


def unsure(cfg, request):
    """Return the names of the definitions that decide on a request's
    credential and may match it through processes outside its record."""
    policy = cfg.resolve(request.domain, request.user).policy
    out = []
    for d in cfg.definitions:
        if request.user is None:
            decides = bool(d.mentions(request.domain))
        else:
            decides = d.verdict(request.domain, request.user) is not None
        if not decides and d.name not in (*policy.trusted, *policy.blocked):
            continue
        if not d.match(request.processes) and d.may_match(request.processes):
            out.append(d.name)
    return sorted(out)


def snippet(name, table):
    """The definition as TOML to paste by hand."""

    def show(v):
        if isinstance(v, dict):
            inner = ", ".join(f"{k} = {show(x)}" for k, x in v.items())
            return "{ " + inner + " }"
        if isinstance(v, list):
            return "[" + ", ".join(show(x) for x in v) + "]"
        text = str(v).replace("\\", "\\\\").replace('"', '\\"')
        return f'"{text}"'

    lines = [f"[requester.{show(name)}]"]
    lines += [f"{k} = {show(v)}" for k, v in table.items()]
    return "\n".join(lines)


def write(path, old_text, new_text):
    """Replace the configuration file, if it is still ``old_text``.

    Keeps its mode; follows a symlink to the real file.

    Raises:
        Changed: The file changed meanwhile.
        OSError: It cannot be written.
    """
    path = Path(os.path.realpath(path))
    mode = 0o600
    try:
        current = path.read_bytes().decode("utf-8")
        mode = stat.S_IMODE(path.stat().st_mode)
    except FileNotFoundError:
        current = ""
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if current != old_text:
        raise Changed(f"{path} changed meanwhile; nothing written")
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(new_text.encode("utf-8"))
            os.fchmod(f.fileno(), mode)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


# The questions --------------------------------------------------


def no_requests(cfg):
    """Return why there may be no recent requests, for display."""
    from . import recent

    if cfg.remember_requests == "none":
        return (
            "No recorded requests: recording is off. Set remember_requests"
            ' in [prompt] to "saved" (those you save) or "all". Records'
            " include command lines, which may hold secrets."
        )
    if not recent.usable():
        return (
            "No recent requests: they are only recorded when "
            "$XDG_RUNTIME_DIR is in memory (tmpfs)."
        )
    if cfg.remember_requests == "saved":
        return (
            "No saved requests: press Save request, under More…, in a "
            "confirmation, or run 'sesscred requester mark' in your script."
        )
    return (
        "No recent requests: make one that shows a dialog first. Those that "
        "a requester covers wholly are not recorded."
    )


def lines(seen):
    """Return the recent requests as numbered display lines."""
    out = []
    for n, s in enumerate(seen, 1):
        local = time.localtime(s.time)
        today = local[:3] == time.localtime()[:3]
        when = time.strftime("%H:%M" if today else "%Y-%m-%d %H:%M", local)
        who = f" ({display(s.user, 40)})" if s.user else ""
        what = f"{display(s.domain, 60) or '(any domain)'}{who}"
        words, answer = display(s.words, 120), display(s.answer, 30)
        star = "*" if s.saved else " "
        out.append(f"{n:3}.{star}{when}  {what}  {words}  {answer}")
    return out


def _number(ask, text, count):
    """Ask for a number from 1 to ``count``; None to cancel."""
    while True:
        answer = ask(text).strip()
        if not answer:
            return None
        if answer.isascii() and answer.isdigit() and 1 <= int(answer) <= count:
            return int(answer)


def _ask_agent(ask):
    """Ask which program asks on behalf of a marked script; None for the
    script itself."""
    names = ", ".join(sorted(AGENTS))
    while True:
        answer = ask(
            f"Does the script ask through another program ({names})? Its "
            "name, or Enter for no: "
        ).strip()
        if not answer:
            return None
        if answer in AGENTS:
            return answer


def _ask_processes(processes, ask, out):
    """Ask which processes and arguments count; index to choice."""
    marked = {i for i, p in enumerate(processes) if p.script}
    marked |= {0}
    while True:
        out('The processes, outermost first (a gap becomes "..."):')
        for n, p in enumerate(reversed(processes), 1):
            i = len(processes) - n
            box = "[x]" if i in marked else "[ ]"
            note = "" if p.verified else "  (unverified: by name only)"
            args = f"  {display(argument_text(p), 100)}" if p.args else ""
            out(f"  {box} {n}. {display(p.path, 120)}{args}{note}")
        answer = ask("Numbers to change, Enter when done: ").split()
        if not answer:
            if marked:
                break
            out("Select at least one.")
            continue
        for word in answer:
            if word.isascii() and word.isdigit():
                i = len(processes) - int(word)
                if 0 <= i < len(processes):
                    marked ^= {i}
    choices = {}
    for i in sorted(marked, reverse=True):
        p = processes[i]
        shown = display(argument_text(p), 200) if p.args else "(none)"
        pattern = "a pattern"
        if argument_text(p) != p.args:  # what a pattern is matched with
            pattern += f" for the text {display(p.args, 200)}"
        while True:
            answer = ask(
                f"Arguments of {display(p.name, 60)}: Enter for exactly "
                f"{shown}, * for any, or {pattern}: "
            ).strip()
            choice = {"": EXACT, "*": ANY_ARGS}.get(answer, answer)
            problem = _problem(p, choice)
            # Other arguments do not help if it is about the path.
            if problem is None or _problem(p, ANY_ARGS) is not None:
                break
            out(f"That cannot be written: {display(problem, 200)}.")
        choices[i] = choice
    return choices


def run(config=None, ask=input, out=print):
    """Ask the questions and write the definition.

    Args:
        config: Configuration file, as for :func:`sesscred.config.load`.
        ask: Function showing a prompt and returning a line.
        out: Function showing a line.

    Returns:
        bool: True if the configuration was changed.

    Raises:
        Refused: The definition or the edit cannot be made.
        sesscred.errors.ConfigError: The present file is invalid.
    """
    from . import recent

    path, _ = config_path(config)
    cfg = load(config)
    text = path.read_bytes().decode("utf-8") if cfg.path else ""
    recent.purge(mode=cfg.remember_requests)
    seen = recent.load()
    if not seen:
        out(no_requests(cfg))
        return False
    out("Recent requests:")
    for line in lines(seen):
        out(line)
    number = _number(ask, "Which request (Enter to cancel)? ", len(seen))
    if number is None:
        return False
    request = seen[number - 1]
    agent = _ask_agent(ask) if request.marked else None
    choices = _ask_processes(request.processes, ask, out)
    if agent is not None:
        # What the real request will have nearest, by name.
        near = recent.SeenProcess(agent, None, False)
        request = dataclasses.replace(
            request, processes=(near, *request.processes)
        )
        choices = {i + 1: c for i, c in choices.items()}
        choices[0] = ANY_ARGS
    chain = build_chain(request.processes, choices)
    while True:
        name = ask("Name of the definition: ").strip()
        if not name:
            return False
        try:
            _name(name)
        except ValueError as e:
            out(str(e))
            continue
        if name not in cfg.requesters:
            break
        out(f"[requester.{name}] already exists.")
    label = ask(f"Label shown in dialogs [{name}]: ").strip() or None
    matched, commands = preview(chain, seen, running(cfg.wrappers))
    out("")
    out(f"It matches {len(matched)} of the {len(seen)} recent requests"
        + (" (more than half)." if len(matched) * 2 > len(seen) > 1
           else "."))  # fmt: skip
    if commands:
        out("It would also match requests from these running now:")
        for command in commands[:10]:
            out("  " + display(command, 150))
        if len(commands) > 10:
            out(f"  … and {len(commands) - 10} more")
    for warning in warnings(request.processes, choices, chain):
        out(f"Note: {warning}.")
    where = request.domain
    if request.user is not None:
        where = f'{request.user or "(no user)"} on {where}'
    this = f"[d] {display(where, 150)}, " if request.domain else ""
    answer = ask(
        f"Allow without asking: {this}[a] every domain, or [n] only "
        "define it? [n] "
    ).strip().lower()  # fmt: skip
    allow = {"a": "all"}.get(answer)
    if answer == "d" and request.domain:
        allow = "domain"
    data = tomllib.loads(text)
    new_data, table = change(data, name, label, chain, allow,
                             request.domain, request.user)  # fmt: skip
    own_file = cfg.requester_dir is not None
    try:
        if own_file:
            from .editor.model import check_unchanged, create, prepare

            target = cfg.requester_dir / f"{name}.toml"
            old_text = ""
            new_text, new_cfg = prepare(path, text, target, name, table)
        else:
            target, old_text = path, text
            new_text = edit(text, new_data, name, path)
            new_cfg = parse(new_text, path, requester_files=True)
    except Refused as e:
        out(f"Not written: {e}. Add this by hand:")
        out("")
        for line in snippet(name, table).split("\n"):
            out(display(line, 2000))
        raise
    if request.domain:  # none if it was marked without one
        ruling = decide(
            new_cfg.resolve(request.domain, request.user).policy,
            matching(new_cfg.definitions, request.processes),
            request.domain,
            request.user,
        )
        out("By the recorded processes, this request would be: "
            f"{ruling.decision.value} ({ruling.explain()}).")  # fmt: skip
        names = unsure(new_cfg, request)
        if names:
            out("Note: that could change, as these may match processes that "
                f"were not recorded: {', '.join(names)}.")  # fmt: skip
    out("")
    for line in difflib.unified_diff(
        old_text.splitlines(), new_text.splitlines(),
        str(target), str(target),
        lineterm="",
    ):  # fmt: skip
        out(display(line, 1 << 30))  # whole: it is what is confirmed
    if ask("Write this? [y/N] ").strip().lower() not in ("y", "yes"):
        out("Nothing written.")
        return False
    if own_file:
        try:
            check_unchanged(path, text)
        except Changed as e:
            raise Changed(f"{e}; nothing written") from None
        create(target, new_text)
    else:
        write(target, old_text, new_text)
    out(f"Written: {target}")
    return True
