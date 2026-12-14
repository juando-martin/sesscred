#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Convert a sesscred 0.10 configuration to rules (DESIGN §7b.11).

Reads a 0.10 ``config.toml`` and its requester files, and writes to a new
directory:

- ``rules.toml``: the rules that decide as the old permissions did;
- ``config.toml``: the configuration without the removed settings
  (``[requester.NAME]``, ``trusted``, ``blocked``, ``otherwise``,
  ``confirm``, ``wrappers``, ``scope_limits``, ``requester_dir``), with
  ``[recognize.NAME]`` tables for the old ``wrappers`` and
  ``scope_limits``; its comments are kept;
- ``report.txt``: what could not be converted, what is wider than
  before, and every request on which the old and new rules differ.

It never writes your files: read the report, then copy the two files
into place yourself. The old decisions come from sesscred 0.10 itself,
taken from the ``v0.10.0`` tag of this repository (or ``--old-src``),
run in a separate process.

Usage::

    python3 tools/convert-rules.py [CONFIG] --out DIR
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

from sesscred import rulefiles  # noqa: E402
from sesscred.config import parse  # noqa: E402
from sesscred.process import Process, identify  # noqa: E402
from sesscred.recent import load as load_recent  # noqa: E402
from sesscred.recognize import TOOLS, Table, facts  # noqa: E402
from sesscred.rules import Request, decide  # noqa: E402
from sesscred.values import Pattern  # noqa: E402

#: Settings of 0.10 that are gone: removed wherever they are.
POLICY_KEYS = ("otherwise", "trusted", "blocked", "confirm")
TOP_KEYS = ("wrappers", "scope_limits", "requester_dir")
STRICTNESS = ("deny", "ask", "allow")
ANY = "..."

# The old side: runs under sesscred 0.10 ---------------------------------

OLD = r"""
import json, sys
from sesscred.config import load, POLICY
from sesscred.policy import decide
from sesscred.process import Process, identify, requester_chain
from sesscred.requester import ANY, matching
from sesscred.recent import load as load_recent


def element(e):
    if e == ANY:
        return {"any": True}
    args = e.args
    if args is not None and not isinstance(args, str):
        if isinstance(args, tuple):
            args = [ANY if a == ANY else getattr(a, "text", a) for a in args]
        else:
            args = args.text
    return {"path": e.path.text, "args": args}


def target(t):
    return {"domain": t.domain.text, "user": t.user}


def process(d):
    path, args, kind = identify(d["exe"], tuple(d["argv"]), "/")
    return Process(d["pid"], 0, 0, d["argv"][0][:15], d["exe"],
                   tuple(d["argv"]), "/", 0, path, " ".join(args), kind,
                   tuple(args))


job = json.load(sys.stdin)
cfg = load(job["config"])
if job["what"] == "describe":
    out = {
        "definitions": [{
            "name": d.name, "chain": [element(e) for e in d.chain],
            "label": d.label, "show": d.show, "text": d.text,
            "priority": d.priority, "final": d.final,
            **{p: [target(t) for t in getattr(d, p)]
               for p in ("deny", "ask", "allow")},
        } for d in cfg.definitions],
        "blocks": [{
            "domains": [p.text for p in b.domains], "user": b.user,
            "settings": {k: b.settings[k] for k in
                         ("otherwise", "trusted", "blocked")
                         if k in b.settings},
        } for b in cfg.blocks],
        "defaults": {k: cfg.defaults.get(k, POLICY[k].default)
                     for k in ("otherwise", "trusted", "blocked")},
        "wrappers": [p.text for p in cfg.wrappers],
        "scope_limits": [p.text for p in cfg.scope_limits],
        "files": [str(f) for f in cfg.requester_file_list],
    }
    for key in ("trusted", "blocked"):
        out["defaults"][key] = list(out["defaults"][key])
        for b in out["blocks"]:
            if key in b["settings"]:
                b["settings"][key] = list(b["settings"][key])
    print(json.dumps(out))
elif job["what"] == "decide":
    out = []
    for req in job["requests"]:
        raw = [process(p) for p in req["chain"]]
        chain = requester_chain(raw, cfg.wrappers)
        policy = cfg.resolve(req["domain"], req["user"]).policy
        r = decide(policy, matching(cfg.definitions, chain),
                   req["domain"], req["user"])
        out.append(r.decision.value)
    print(json.dumps(out))
else:  # the recorded requests
    out = []
    for s in load_recent():
        policy = cfg.resolve(s.domain, s.user).policy
        r = decide(policy, matching(cfg.definitions, s.processes),
                   s.domain, s.user)
        out.append(r.decision.value)
    print(json.dumps(out))
"""


def old_source(where):
    """A directory with sesscred 0.10's package, and a cleanup."""
    if where:
        return Path(where), None
    tmp = tempfile.TemporaryDirectory(prefix="sesscred-0.10-")
    archive = subprocess.run(
        ["git", "-C", str(REPO), "archive", "v0.10.0", "src/sesscred"],
        check=True, capture_output=True,
    ).stdout  # fmt: skip
    path = Path(tmp.name) / "archive.tar"
    path.write_bytes(archive)
    with tarfile.open(path) as tar:
        tar.extractall(tmp.name, filter="data")
    return Path(tmp.name) / "src", tmp


def run_old(src, config, what, **kw):
    """Run the old side; return its JSON answer."""
    env = dict(os.environ, PYTHONPATH=str(src))
    job = json.dumps({"config": str(config), "what": what, **kw})
    r = subprocess.run(
        [sys.executable, "-c", OLD], input=job, text=True,
        capture_output=True, env=env, cwd=str(src),
    )  # fmt: skip
    if r.returncode:
        sys.exit(f"sesscred 0.10 could not read {config}:\n{r.stderr}")
    return json.loads(r.stdout)


# Who a definition is, in the new terms -----------------------------------


class NotExpressible(Exception):
    """A chain the new rules cannot say."""


def _name(text, taken):
    """A program name made from ``text``, not in ``taken``."""
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", os.path.basename(text)) or "p"
    base = base.strip("-")[:56] or "p"
    name, n = base, 2
    while name in taken or name == "none":
        name, n = f"{base}-{n}", n + 1
    return name


def _args(args):
    """An old ``args`` as a new value (the forms are the same)."""
    return args


def who(definition, programs, notes):
    """The rule keys that say who a definition is, or raise
    :class:`NotExpressible`. ``programs`` gains the programs used:
    path text to (name, table)."""
    chain = list(reversed(definition["chain"]))  # nearest first
    while chain and chain[-1].get("any"):
        chain.pop()  # an outermost "..." changes nothing
    keys = {}
    wider = []
    if chain and not chain[0].get("any"):
        first = chain[0]
        base = os.path.basename(first["path"])
        if base in TOOLS and "*" not in first["path"]:
            keys["tool"] = base
            if first["args"] is not None:
                keys["command"] = _args(first["args"])
            chain = chain[1:]
        else:
            keys["tool"] = "none"
    named = []
    # Must the next program come right after the previous one (or after
    # the tool, or be the nearest)? Only a "..." lets others in between.
    gap = "tool" not in keys
    adjacent = []
    for e in chain:
        if e.get("any"):
            gap = True
            continue
        named.append(e)
        adjacent.append(not gap)
        gap = False
    if len(named) > 2:
        raise NotExpressible("it names three or more programs")
    # A rule's program is any program of the request, so these widen.
    if named and adjacent[0]:
        if keys["tool"] == "none":
            wider.append(
                f"{named[0]['path']} also fits when another program of "
                "yours is between it and sesscred"
            )
        else:
            wider.append(
                f"{named[0]['path']} also fits when it is not the program "
                f"that ran {keys['tool']} itself"
            )
    if len(named) == 2 and adjacent[1]:
        wider.append(
            f"{named[1]['path']} also fits when it ran {named[0]['path']} "
            "through other programs"
        )
    names = []
    for i, e in enumerate(named):
        if e["path"] in programs:
            name = programs[e["path"]][0]
        else:
            taken = {n for n, _ in programs.values()}
            name = _name(definition["name"] if i == 0 else e["path"], taken)
            programs[e["path"]] = (name, {"path": e["path"]})
        names.append(name)
    if named:
        keys["program"] = names[0]
        if named[0]["args"] is not None:
            keys["args"] = _args(named[0]["args"])
        table = programs[named[0]["path"]][1]
        for key in ("label", "text"):
            if definition.get(key) and key not in table:
                table[key] = definition[key]
    if len(named) == 2:
        under = {"program": names[1]}
        if named[1]["args"] is not None:
            under["args"] = _args(named[1]["args"])
        keys["under"] = under if "args" in under else names[1]
    if definition.get("label") and not named:
        notes.append(
            f'requester "{definition["name"]}": its label '
            f'"{definition["label"]}" is not kept (rules name no program)'
        )
    if definition.get("show"):
        notes.append(
            f'requester "{definition["name"]}": show = '
            f'"{definition["show"]}" has no equivalent; dialogs show what '
            "the tool does"
        )
    for text in wider:
        notes.append(f'requester "{definition["name"]}" is wider: {text}')
    return keys


# Domains: what two patterns have in common -------------------------------


def _common(a, b):
    """A domain pattern for what patterns ``a`` and ``b`` both match,
    None if nothing, or False if it cannot be said exactly."""
    if "*" not in a:
        return a if Pattern(b).match(a) else None
    if "*" not in b:
        return b if Pattern(a).match(b) else None
    if a == b or a == "*":
        return b
    if b == "*":
        return a
    return False


def common_domains(targets, block, notes, where):
    """The target domains within a block's domains."""
    out = []
    for t in targets:
        for b in block:
            c = _common(t, b)
            if c is False:
                notes.append(
                    f"{where}: {t!r} within {b!r} cannot be said exactly; "
                    f"the rule uses {t!r}"
                )
                c = t
            if c is not None and c not in out:
                out.append(c)
    return out


# The rules ---------------------------------------------------------------


def convert(old):
    """Return (rules data, recognize tables, notes)."""
    notes, programs, whos = [], {}, {}
    for d in old["definitions"]:
        try:
            whos[d["name"]] = who(d, programs, notes)
        except NotExpressible as e:
            notes.append(
                f'NOT CONVERTED: requester "{d["name"]}": {e}; its '
                "permissions are left out"
            )
    defaults = old["defaults"]
    policies = [
        {k: b["settings"].get(k, defaults[k]) for k in defaults}
        for b in old["blocks"]
    ]
    # A block decides its domains even when its policy is the defaults':
    # a later block must not get them. Only after the last block with a
    # policy of its own can blocks be left to the defaults.
    last = max(
        (i for i, p in enumerate(policies) if p != defaults), default=-1
    )
    sections = []
    for i, (b, policy) in enumerate(zip(old["blocks"], policies)):
        if i <= last:
            sections.append(
                (f"block #{i + 1}", b["domains"], b["user"], policy)
            )
    sections.append(("[defaults]", None, None, defaults))
    rules = []

    def add(rule, where):
        rule["note"] = f"converted: {where}"
        rules.append(rule)

    def targets(d, permission, domains, user, where):
        """Rules for the targets of a definition within a section."""
        for t in d[permission]:
            if user is not None and t["user"] not in (None, user):
                continue
            ds = [t["domain"]]
            if domains is not None:
                ds = common_domains(ds, domains, notes, where)
                if not ds:
                    continue
            rule = dict(whos[d["name"]])
            rule["domain"] = ds[0] if len(ds) == 1 else ds
            u = t["user"] if t["user"] is not None else user
            if u is not None:
                rule["user"] = {"exact": u}
            rule["action"] = permission
            yield rule

    for where, domains, user, policy in sections:
        scope = {}
        if domains is not None:
            scope["domain"] = domains[0] if len(domains) == 1 else domains
        if user is not None:
            scope["user"] = {"exact": user}
        for name in policy["blocked"]:
            if name in whos:
                add({**whos[name], **scope, "action": "deny"},
                    f"blocked in {where}")  # fmt: skip
        for d in old["definitions"]:
            if d["final"] and d["name"] in whos:
                for rule in targets(d, "deny", domains, user, where):
                    add(rule, f'final deny of "{d["name"]}" ({where})')
        for name in policy["trusted"]:
            if name in whos and name not in policy["blocked"]:
                add({**whos[name], **scope, "action": "allow"},
                    f"trusted in {where}")  # fmt: skip
        ranked = sorted(
            (d for d in old["definitions"] if d["name"] in whos),
            key=lambda d: -d["priority"],
        )
        priorities = sorted({d["priority"] for d in ranked}, reverse=True)
        for prio in priorities:
            for permission in STRICTNESS:
                for d in ranked:
                    if d["priority"] != prio:
                        continue
                    for rule in targets(d, permission, domains, user, where):
                        add(rule, f'{permission} of "{d["name"]}" '
                            f"(priority {prio}, {where})")  # fmt: skip
        if domains is not None:
            add({**scope, "action": policy["otherwise"]},
                f"otherwise of {where}")  # fmt: skip
    data = {"otherwise": defaults["otherwise"]}
    if programs:
        data["program"] = {name: table for name, table in programs.values()}
    if rules:
        data["rule"] = rules
    recognize = {}
    for i, text in enumerate(old["wrappers"], 1):
        recognize[f"wrapper-{i}"] = {"path": text, "role": "wrapper"}
    for i, text in enumerate(old["scope_limits"], 1):
        recognize[f"desktop-{i}"] = {
            "path": text, "role": "origin", "origin": "desktop",
        }  # fmt: skip
    if old["files"]:
        notes.append(
            "The requesters of " + ", ".join(old["files"]) + " were "
            "converted with the others, into rules.toml, not rules.d: "
            "rules.d is for packages, and the order of rules counts."
        )
    return data, recognize, notes


# The configuration file, without the removed settings --------------------


_HEADER = re.compile(r"^\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*(#.*)?$")
_KEY = re.compile(r"^\s*([A-Za-z0-9_-]+|\"[^\"]*\")\s*=")


def _balanced(text):
    """True if brackets and braces outside strings are closed."""
    depth, quote, i = 0, None, 0
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c == "#":
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        elif c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
        i += 1
    return depth <= 0 and quote is None


def strip_config(text):
    """The configuration text without the removed settings and
    ``[requester.NAME]`` tables, comments kept. Returns (text, exact):
    exact is False when the result had to be written anew."""
    data = tomllib.loads(text)
    lines = text.splitlines(keepends=True)
    out, table, skip_table, i = [], None, False, 0
    while i < len(lines):
        line = lines[i]
        m = _HEADER.match(line)
        if m and not line.lstrip().startswith("#"):
            table = m.group(1).strip()
            skip_table = table == "requester" or table.startswith(
                ("requester.", '"requester".')
            )
            if not skip_table:
                out.append(line)
            i += 1
            continue
        if skip_table:
            i += 1
            continue
        k = _KEY.match(line)
        key = k.group(1).strip('"') if k else None
        top = table is None
        if key and (
            (top and key in TOP_KEYS + ("version",))
            or (table in ("defaults", "credential") and key in POLICY_KEYS)
        ):
            value = line
            while not _balanced(value.split("=", 1)[1]) and i + 1 < len(lines):
                i += 1
                value += lines[i]
            i += 1
            continue
        out.append(line)
        i += 1
    result = "".join(out)
    expected = _without(data)
    try:
        if tomllib.loads(result) == expected:
            return result, True
    except tomllib.TOMLDecodeError:
        pass
    return rulefiles.dump(expected).replace("version = 2\n", ""), False


def _without(data):
    """The settings as they should be after removing the old ones."""
    data = {k: v for k, v in data.items()
            if k not in TOP_KEYS + ("version", "requester")}  # fmt: skip
    if "defaults" in data:
        data["defaults"] = {k: v for k, v in data["defaults"].items()
                            if k not in POLICY_KEYS}  # fmt: skip
    if "credential" in data:
        data["credential"] = [
            {k: v for k, v in b.items() if k not in POLICY_KEYS}
            for b in data["credential"]
        ]
    return data


def recognize_text(tables):
    """``[recognize.NAME]`` tables as TOML."""
    out = []
    for name, table in tables.items():
        out.append(f"\n[recognize.{name}]\n")
        for key, value in table.items():
            out.append(f"{key} = {rulefiles.toml_value(value)}\n")
    return "".join(out)


# The check ---------------------------------------------------------------


def _sample(pattern):
    return pattern.replace("*", "x")


def _process(pid, path, args):
    """A process for a chain element (a dict both sides read)."""
    base = os.path.basename(path)
    if base in TOOLS and "/" not in path:
        return {"pid": pid, "exe": None, "argv": [base, *args]}
    exe = path if path.startswith("/") else "/usr/bin/" + path
    return {"pid": pid, "exe": exe, "argv": [exe, *args]}


def _arg_sample(args):
    if args is None:
        return []
    if isinstance(args, str):
        return _sample(args).split()
    return [_sample(a) for a in args if a != ANY]


def chains(old):
    """Process chains (nearest first) for every old definition, and one
    no definition names."""
    out = [[_process(1, "/usr/bin/other-program", [])]]
    for d in old["definitions"]:
        chain = []
        for e in reversed(d["chain"]):
            if e.get("any"):
                continue
            chain.append(_process(len(chain) + 1, _sample(e["path"]),
                                  _arg_sample(e["args"])))  # fmt: skip
        if chain:
            out.append(chain)
    return out


def requests(old):
    """(domain, user) pairs worth trying."""
    domains, users = ["unlisted.example"], {"someone"}
    for b in old["blocks"]:
        domains += [_sample(p) for p in b["domains"]]
        if b["user"]:
            users.add(b["user"])
    for d in old["definitions"]:
        for p in STRICTNESS:
            for t in d[p]:
                domains.append(_sample(t["domain"]))
                if t["user"]:
                    users.add(t["user"])
    return [(d, u) for d in dict.fromkeys(domains) for u in sorted(users)]


def new_process(d):
    path, args, kind = identify(d["exe"], tuple(d["argv"]), "/")
    return Process(d["pid"], 0, 0, d["argv"][0][:15], d["exe"],
                   tuple(d["argv"]), "/", 0, path, " ".join(args), kind,
                   tuple(args))  # fmt: skip


def check(src, config, old, rules_text, recognize):
    """Lines for each request the old and the new rules decide
    differently."""
    rs = rulefiles.from_text(rules_text)
    table = Table(
        parse(recognize_text(recognize)).recognize if recognize else ()
    )
    jobs = []
    for chain in chains(old):
        for domain, user in requests(old):
            jobs.append({"chain": chain, "domain": domain, "user": user})
    olds = run_old(src, config, "decide", requests=jobs)
    out = []
    for job, before in zip(jobs, olds):
        raw = tuple(new_process(p) for p in job["chain"])
        r = decide(rs.rules, rs.programs,
                   Request(facts(raw, table), job["domain"], job["user"]),
                   rs.otherwise)  # fmt: skip
        after = r.decision.value
        if after != before:
            who = " <- ".join(" ".join(p["argv"]) for p in job["chain"])
            out.append(
                f"{job['domain']} for {job['user']}, asked by {who}: "
                f"was {before}, now {after} ({r.explain()})"
            )
    return out


# Simplifying ---------------------------------------------------------------


def _numbered(chain):
    return [{**p, "pid": k + 1} for k, p in enumerate(chain)]


def samples(old):
    """Requests to compare two rule lists on: every chain of
    :func:`chains`, also with an unknown program between its first two
    and outside it, for every (domain, user) of :func:`requests`. Only
    known users: with none yet, the walk says what might happen, and
    the engine decides again once the user is known."""
    other = _process(0, "/usr/bin/unrelated-program", [])
    out_chains = []
    for chain in chains(old):
        out_chains.append(chain)
        if len(chain) > 1:
            out_chains.append([chain[0], other, *chain[1:]])
        out_chains.append([*chain, other])
    pairs = requests(old)
    raws = [tuple(new_process(p) for p in _numbered(c)) for c in out_chains]
    return raws, pairs


def _decisions(data, raws, pairs, table):
    rs = rulefiles.from_text(rulefiles.dump(data))
    out = []
    for raw in raws:
        f = facts(raw, table)
        for domain, user in pairs:
            r = decide(rs.rules, rs.programs, Request(f, domain, user),
                       rs.otherwise)  # fmt: skip
            out.append(r.decision)
    return out


def simplify(data, old, recognize):
    """Leave out the rules that change no decision: from the last one
    up, a rule goes when every sample request (:func:`samples`) is
    still decided as by all the rules, and the programs no rule names
    go with them.

    Returns:
        tuple: (the data, the rules left out, in their order).
    """
    table = Table(
        parse(recognize_text(recognize)).recognize if recognize else ()
    )
    raws, pairs = samples(old)
    want = _decisions(data, raws, pairs, table)
    rules = list(data.get("rule", []))
    removed = []
    for k in reversed(range(len(rules))):
        trial = {**data, "rule": rules[:k] + rules[k + 1 :]}
        if _decisions(trial, raws, pairs, table) == want:
            removed.insert(0, rules[k])
            rules = trial["rule"]
    data = {**data, "rule": rules}
    named = {r.get("program") for r in rules}
    for r in rules:
        under = r.get("under")
        named.add(under.get("program") if isinstance(under, dict) else under)
    programs = {n: p for n, p in data.get("program", {}).items()
                if n in named}  # fmt: skip
    if programs:
        data["program"] = programs
    else:
        data.pop("program", None)
    return data, removed


def left_out(rule):
    """A rule left out, in words: where it came from and what it said."""
    where = rule.get("note", "").removeprefix("converted: ") or "a rule"
    who = rule.get("program") or "any program"
    under = rule.get("under")
    if under:
        under = under.get("program") if isinstance(under, dict) else under
        who += f" run by {under}"
    domain = rule.get("domain", "any password")
    if isinstance(domain, list):
        domain = ", ".join(domain)
    return f"{where}: {rule['action']} {who} for {domain}"


def check_recorded(src, config, rules_text):
    """The same for the recorded requests of this session.

    Returns:
        tuple: (the differences, how many were compared).
    """
    try:
        seen = load_recent()
    except OSError:
        return [], 0
    if not seen:
        return [], 0
    olds = run_old(src, config, "recorded")
    rs = rulefiles.from_text(rules_text)
    out = []
    for s, before in zip(seen, olds):
        f = s.facts()
        r = decide(rs.rules, rs.programs, Request(f, s.domain, s.user),
                   rs.otherwise)  # fmt: skip
        after = r.decision.value
        if after != before and s.user is not None:
            out.append(f"recorded: {s.domain} for {s.user}, {s.words}: was "
                       f"{before}, now {after}")  # fmt: skip
    return out, sum(s.user is not None for s in seen)


def write_private(path, text):
    """Write a file only its owner can read, from its creation."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)


# Main ----------------------------------------------------------------------


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Convert a sesscred 0.10 configuration to rules. "
        "Writes rules.toml, config.toml and report.txt to a new "
        "directory; never your files.",
    )
    parser.add_argument(
        "config", nargs="?",
        default=os.path.join(
            os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser(
                "~/.config"
            ), "sesscred", "config.toml",
        ),
        help="the 0.10 configuration (default: the standard one)",
    )  # fmt: skip
    parser.add_argument(
        "--out", required=True, help="a new or empty directory for the results"
    )
    parser.add_argument(
        "--old-src",
        help="a directory holding sesscred 0.10's package "
        "(default: the v0.10.0 tag of this repository)",
    )
    args = parser.parse_args(argv)
    config = Path(args.config).resolve()
    out = Path(args.out)
    if out.exists() and any(out.iterdir()):
        sys.exit(f"{out} is not empty")
    src, tmp = old_source(args.old_src)
    try:
        old = run_old(src, config, "describe")
        data, recognize, notes = convert(old)
        data, removed = simplify(data, old, recognize)
        if removed:
            notes.append(
                f"{len(removed)} rules were left out: without them, every "
                "request tried is decided as with them:\n"
                + "\n".join(f"  - {left_out(r)}" for r in removed)
            )
        rules_text = rulefiles.dump(data)
        rulefiles.from_text(rules_text)  # valid, or this is a bug
        text, exact = strip_config(config.read_text())
        if recognize:
            text = text.rstrip("\n") + "\n" + recognize_text(recognize)
        parse(text)  # the new configuration is valid
        if not exact:
            notes.append(
                "config.toml could not be changed line by line: it is "
                "written anew, without its comments"
            )
        differences = check(src, config, old, rules_text, recognize)
        more, recorded = check_recorded(src, config, rules_text)
        differences += more
    finally:
        if tmp is not None:
            tmp.cleanup()
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name, content in (("rules.toml", rules_text), ("config.toml", text)):
        write_private(out / name, content)
    report = [f"Converted {config}", ""]
    report += [f"- {n}" for n in notes] or ["Nothing was left out."]
    report.append("")
    if differences:
        report.append("Requests the new rules decide differently:")
        report += [f"- {d}" for d in differences]
    else:
        report.append(
            f"The new rules decide as the old ones on the "
            f"{len(chains(old)) * len(requests(old))} requests tried"
            f" and {recorded} recorded."
        )
    write_private(out / "report.txt", "\n".join(report) + "\n")
    print("\n".join(report))
    print(f"\nWritten to {out}. Read the report, then copy rules.toml and "
          f"config.toml next to {config} yourself.")  # fmt: skip
    return 1 if differences or any(n.startswith("NOT") for n in notes) else 0


if __name__ == "__main__":
    sys.exit(main())
