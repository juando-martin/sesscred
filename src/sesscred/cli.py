# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The ``sesscred`` command (DESIGN §11).

Subcommands: ``get``, ``list``, ``forget``, ``run``, ``askpass``,
``requester``, ``config`` and ``completion``. The parser is built by
:func:`build_parser`, which has no side effects, so the manual's
command reference is generated from it.

Output conventions: data on standard output, messages on standard
error prefixed ``sesscred:``. Passwords are never written to a terminal
(``********`` instead). Exit statuses: :data:`EXIT_OK`,
:data:`EXIT_NONE`, :data:`EXIT_USAGE`, :data:`EXIT_ERROR`.
"""

import argparse
import json
import logging
import os
import sys
import time

from . import __version__
from .errors import SesscredError, SessionError, UsageError

log = logging.getLogger("sesscred")

#: Exit status for success.
EXIT_OK = 0
#: Exit status when there is no credential (not found, cancelled,
#: refused) or nothing to forget.
EXIT_NONE = 1
#: Exit status for usage and configuration errors.
EXIT_USAGE = 2
#: Exit status for other errors (no session keyring, backend failure).
EXIT_ERROR = 3
#: What is printed instead of a password on a terminal.
MASK = "********"


class _Formatter(logging.Formatter):
    """Format log records as ``sesscred: [warning: |error: ]message``."""

    def format(self, record):
        """Return the record's message with the prefix."""
        prefix = "sesscred: "
        if record.levelno >= logging.ERROR:
            prefix += "error: "
        elif record.levelno >= logging.WARNING:
            prefix += "warning: "
        return prefix + record.getMessage()


def env_flag(value):
    """Read a yes/no environment variable such as ``SESSCRED_VERBOSE``.

    Args:
        value: The variable's value, or None when it is unset.

    Returns:
        bool: False when unset, empty, ``0``, ``false``, ``no`` or
        ``off`` (in any case), else True.
    """
    return (value or "").strip().lower() not in ("", "0", "false", "no", "off")


def setup_logging(verbose):
    """Send sesscred's log messages to standard error.

    Warnings and errors are always shown; ``verbose`` adds the debug
    messages that explain each step (never secrets). Calling it again
    replaces the handler.

    Args:
        verbose: Show debug messages if true.
    """
    logger = logging.getLogger("sesscred")
    for h in list(logger.handlers):
        if getattr(h, "_sesscred_cli", False):
            logger.removeHandler(h)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_Formatter())
    handler._sesscred_cli = True
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG if verbose else logging.WARNING)
    logger.propagate = False


def print_information(argv, program, usage):
    """Print the usage or the version of a helper that has no options of
    its own (``sesscred-askpass``, ``git-credential-sesscred``).

    Args:
        argv: The arguments. Only ``--help``, ``-h``, ``--version`` or
            ``-V`` as the whole and only one counts: the helpers get
            texts of other programs, which may begin with ``-``.
        program: The helper's name.
        usage: What ``--help`` prints.

    Returns:
        bool: True if it printed something: the helper then ends.
    """
    if argv in (["--help"], ["-h"]):
        sys.stdout.write(usage)
    elif argv in (["--version"], ["-V"]):
        sys.stdout.write(f"{program} {__version__}\n")
    else:
        return False
    return True


class _Parser(argparse.ArgumentParser):
    """ArgumentParser whose usage errors exit with status 2 (EXIT_USAGE)."""

    def error(self, message):
        """Print the usage and the message on stderr; exit 2."""
        self.print_usage(sys.stderr)
        sys.stderr.write(f"sesscred: error: {message}\n")
        sys.exit(EXIT_USAGE)


def _common():
    """Return a parent parser holding the global options.

    Every subcommand includes it, so ``-c``, ``-n`` and ``-v`` work
    before or after the command. Their default is ``SUPPRESS``, so an
    option given in either place is never reset by the other.
    """
    from argcomplete.completers import FilesCompleter

    from .completion import name_completer

    p = argparse.ArgumentParser(add_help=False)
    g = p.add_argument_group("global options")
    g.add_argument(
        "-c", "--config", metavar="FILE", default=argparse.SUPPRESS,
        help="configuration file (default: $SESSCRED_CONFIG or "
        "~/.config/sesscred/config.toml)",
    ).completer = FilesCompleter(("toml",))  # fmt: skip
    g.add_argument(
        "-n", "--name", metavar="NAME", default=argparse.SUPPRESS,
        help="cache name (default: session.name, normally 'default')",
    ).completer = name_completer  # fmt: skip
    g.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=argparse.SUPPRESS,
        help="explain on stderr what happens (never secrets)",
    )
    return p  # fmt: skip


def _domain_user(parser, domain_required=True):
    """Add completed DOMAIN and USER positionals to ``parser``."""
    from .completion import domain_completer, user_completer

    parser.add_argument(
        "domain", metavar="DOMAIN", nargs=None if domain_required else "?",
        help="what the credential is for, e.g. example.com or host[sudo]",
    ).completer = domain_completer  # fmt: skip
    parser.add_argument(
        "user", metavar="USER", nargs="?", help="account name"
    ).completer = user_completer


def build_parser():
    """Return the ``sesscred`` argument parser.

    Building it has no side effects: it reads no configuration and
    touches no cache, so documentation and completion can use it.

    Returns:
        The ``argparse.ArgumentParser``, with argcomplete completers
        attached to domain, user, cache-name and file arguments.
    """
    common = _common()
    parser = _Parser(
        prog="sesscred",
        parents=[common],
        description="Session-scoped credential store: gives any program "
        "the credentials it needs (scripts, sudo, ssh, ...), asking at "
        "most once per session.",
        epilog="Run 'sesscred COMMAND -h' for help on a command. Exit "
        "status: 0 success, 1 no credential (not found, cancelled, "
        "refused) or nothing to forget, 2 usage or configuration error, "
        "3 other errors.",
    )
    parser.add_argument("-V", "--version", action="version",
                        version=f"sesscred {__version__}")  # fmt: skip
    sub = parser.add_subparsers(dest="command", metavar="COMMAND",
                                parser_class=_Parser)  # fmt: skip
    sub.required = True

    p = sub.add_parser(
        "get", parents=[common], help="obtain a credential",
        description="Obtain a credential: from the session cache, a "
        "password store, or by asking you. Prints the user and the "
        "password; on a terminal the password is shown as ********.",
    )  # fmt: skip
    _domain_user(p)
    p.add_argument("--retry", action="store_true",
                   help="the previous credential was wrong: forget it and "
                   "ask")  # fmt: skip
    p.add_argument("--no-input", action="store_true",
                   help="never ask to type it (required confirmations are "
                   "still shown)")  # fmt: skip
    p.add_argument("--format", choices=("lines", "password", "json"),
                   default="lines",
                   help="output: user and password lines (default), only "
                   "the password, or JSON")  # fmt: skip

    p = sub.add_parser(
        "save", parents=[common],
        help="save a cached credential in a password store",
        description="Save the cached credential of DOMAIN (and USER) in "
        "a password store such as the desktop keyring, after showing "
        "its save form. Use it once the credential is known to work.",
    )  # fmt: skip
    _domain_user(p)
    from .completion import writer_completer

    p.add_argument("--to", metavar="STORE",
                   help="the store to save it in (default: the save "
                   "stores of the configuration, or any that can save; "
                   "with several, you are asked)",
                   ).completer = writer_completer  # fmt: skip

    p = sub.add_parser(
        "list", parents=[common], help="list cached entries",
        description="List the cached entries, optionally only those of "
        "DOMAIN (and USER). Passwords are never shown.",
    )  # fmt: skip
    _domain_user(p, domain_required=False)

    p = sub.add_parser(
        "forget", parents=[common], help="remove entries",
        description="Remove the cached entry of DOMAIN and USER, every "
        "entry of DOMAIN, or with --all every entry.",
    )  # fmt: skip
    _domain_user(p, domain_required=False)
    p.add_argument("--all", action="store_true", help="remove every entry")

    p = sub.add_parser(
        "run", parents=[common],
        help="run a command with a private cache",
        description="Run COMMAND (default: your shell) with a cache of its "
        "own, shared by its descendants and discarded when they all exit.",
    )  # fmt: skip
    p.add_argument("argv", nargs=argparse.REMAINDER, metavar="COMMAND ...")

    p = sub.add_parser(
        "askpass", parents=[common],
        help="answer a sudo/ssh askpass prompt",
        description="Answer one SUDO_ASKPASS or SSH_ASKPASS prompt, like "
        "sesscred-askpass PROMPT.",
    )  # fmt: skip
    p.add_argument("prompt", metavar="PROMPT", nargs="?", default="",
                   help="the prompt text sudo or ssh passes")  # fmt: skip

    p = sub.add_parser(
        "requester", parents=[common],
        help="show how sesscred sees the calling processes",
        description="Show the processes that ran this command, what "
        "each was taken for, and where the request started. 'recent' "
        "lists the recorded requests: those saved in a dialog or with "
        "'mark', and unless remember_requests = \"saved\" the last ones "
        "that showed a dialog; 'mark', run in a script, saves that script as "
        "a request; 'edit' opens the editor; 'clear' erases all the "
        "records.",
    )  # fmt: skip
    rsub = p.add_subparsers(dest="action", metavar="ACTION",
                            parser_class=_Parser)  # fmt: skip
    p.set_defaults(action="show", domain=None, user=None)
    r = rsub.add_parser(
        "show", parents=[common],
        help="the calling processes (default); with DOMAIN, also the "
        "rule that decides",
        description="Show the processes that ran this command and, with "
        "DOMAIN, the rules tried and the one that decides.",
    )  # fmt: skip
    _domain_user(r, domain_required=False)
    r = rsub.add_parser(
        "mark", parents=[common],
        help="save the script that runs this as a request",
        description="Run in a script: save the processes that ran this "
        "command as a request, to make a rule from it.",
    )  # fmt: skip
    _domain_user(r, domain_required=False)
    for action, text in (
        ("recent", "list the recorded requests, the saved ones with *"),
        ("edit", "the same as 'sesscred edit'"),
        ("clear", "erase the recorded requests"),
    ):
        rsub.add_parser(
            action,
            parents=[common],
            help=text,
            description=text[0].upper() + text[1:] + ".",
        )

    p = sub.add_parser(
        "rule", parents=[common], help="explain or approve rules",
        description="Rules say who gets which credential (rules.toml "
        "and rules.d beside the configuration file). 'explain' walks "
        "them for a request from here; 'approve' shows a package file "
        "of rules.d and approves it; 'example' prints a commented "
        "rules file.",
    )  # fmt: skip
    rsub = p.add_subparsers(dest="action", metavar="ACTION",
                            parser_class=_Parser)  # fmt: skip
    rsub.required = True
    r = rsub.add_parser(
        "explain", parents=[common],
        help="which rule decides a request made from here",
        description="Walk the rules for DOMAIN as if this terminal "
        "asked: each rule tried, why it does not fit, and the one that "
        "decides.",
    )  # fmt: skip
    _domain_user(r)
    r = rsub.add_parser(
        "approve", parents=[common],
        help="approve a package file of rules.d",
        description="Show the programs and rules of a file of rules.d, "
        "then approve it: until then its allow rules ask.",
    )  # fmt: skip
    r.add_argument(
        "file", metavar="FILE", help="its name, e.g. 50-backup.toml"
    )
    r.add_argument("-y", "--yes", action="store_true",
                   help="approve without asking")  # fmt: skip
    rsub.add_parser(
        "example", parents=[common], help="print a commented rules file",
        description="Print a commented example of rules.toml.",
    )  # fmt: skip

    p = sub.add_parser(
        "config", parents=[common], help="check or explain the configuration",
        description="Check, explain or locate the configuration file.",
    )  # fmt: skip
    csub = p.add_subparsers(dest="action", metavar="ACTION",
                            parser_class=_Parser)  # fmt: skip
    csub.required = True
    c = csub.add_parser(
        "check",
        parents=[common],
        help="validate the file",
        description="Report every problem in the file.",
    )
    c.add_argument(
        "file",
        metavar="FILE",
        nargs="?",
        help="file to check (default: the file in use)",
    )
    c = csub.add_parser(
        "explain", parents=[common], help="show how a domain is handled",
        description="Show the matching [[credential]] block and the "
        "resulting policy, with the origin of each value.",
    )  # fmt: skip
    _domain_user(c)
    c = csub.add_parser(
        "question", parents=[common],
        help="show which password a question means",
        description="Show what sesscred-askpass makes of a question: the "
        "[[question]] that matches, the password it means and the policy "
        "for it. Nothing is asked, looked up or handed out. Exits 1 if "
        "it cannot tell the password.",
    )  # fmt: skip
    c.add_argument("text", metavar="TEXT",
                   help="the question, as the program asks it")  # fmt: skip
    c = csub.add_parser(
        "approve", parents=[common],
        help="show and approve files of credentials.d",
        description="Show the credentials and questions of a file of "
        "credentials.d, then approve it: until then they can only be "
        "typed. Without FILE, every file that is not approved, one by one.",
    )  # fmt: skip
    c.add_argument("file", metavar="FILE", nargs="?",
                   help="its name, e.g. 50-backup.toml")  # fmt: skip
    c.add_argument("-y", "--yes", action="store_true",
                   help="approve FILE without asking")  # fmt: skip
    csub.add_parser("path", parents=[common], help="show the file in use")
    csub.add_parser("example", parents=[common],
                    help="print a commented example")  # fmt: skip

    sub.add_parser(
        "edit", parents=[common],
        help="change the rules and the configuration in a window",
        description="Change the rules, the passwords' settings, stores, "
        "dialogs and the cache's settings in a window (GTK3), see recent "
        "requests, and forget cached passwords (-n NAME: those of another "
        "cache). Every change is shown, and asked, before it is written.",
    )  # fmt: skip

    p = sub.add_parser(
        "completion", parents=[common], help="install Bash completion",
        description="Install Bash completion for sesscred (and aliases) in "
        "bash-completion's per-user directory.",
    )  # fmt: skip
    csub = p.add_subparsers(dest="action", metavar="ACTION",
                            parser_class=_Parser)  # fmt: skip
    csub.required = True
    c = csub.add_parser(
        "install", parents=[common], help="write the completion files",
        description="Write sesscred's completion, and one for each --alias, "
        "into ~/.local/share/bash-completion/completions (or "
        "$BASH_COMPLETION_USER_DIR). Reads no configuration.",
    )  # fmt: skip
    c.add_argument(
        "--alias",
        metavar="NAME",
        action="append",
        default=[],
        help="also complete this alias of a sesscred command, "
        "e.g. sg for alias sg='sesscred get' (repeatable)",
    )
    c.add_argument("--dry-run", action="store_true",
                   help="only show what would change")  # fmt: skip
    return parser


# Commands -----------------------------------------------------------------


def _engine(args):
    """Create the Engine for a command, from ``-c`` and ``-n``; the
    requester chain starts at the command's parent."""
    from .config import check_cache_name, load
    from .engine import Engine

    cfg = load(getattr(args, "config", None))
    name = getattr(args, "name", None)
    if name is not None:
        check_cache_name(name)
    return Engine(cfg, name=name, start_pid=os.getppid(), guess_retries=True)


def _has_newline(text):
    """True if ``text`` cannot be printed as one line."""
    return "\n" in text or "\r" in text


def cmd_get(args):
    """``get``: print a credential in the requested format.

    The password is masked when standard output is a terminal. A user
    or password containing a newline cannot be printed as lines; JSON
    is required then.
    """
    engine = _engine(args)
    result = engine.get(
        args.domain,
        args.user,
        retry=args.retry,
        interactive=not args.no_input,
    )
    if not result.ok:
        sys.stderr.write(f"sesscred: {result.message}\n")
        return EXIT_NONE
    user, password = result.credential
    shown = MASK if sys.stdout.isatty() else password
    if args.format == "json":
        out = json.dumps({"user": user, "password": shown}) + "\n"
    else:
        if _has_newline(password) or (
            args.format == "lines" and _has_newline(user)
        ):
            log.error("the credential contains a newline; use --format json")
            return EXIT_ERROR
        if args.format == "password":
            out = shown + "\n"
        else:
            out = f"{user}\n{shown}\n"
    sys.stdout.write(out)
    sys.stdout.flush()
    return EXIT_OK


def cmd_save(args):
    """``save``: save a cached credential in a store (exit 0 saved, 1
    not cached, cancelled or refused, 3 the store failed)."""
    from .engine import Status

    result = _engine(args).save(args.domain, args.user, to=args.to)
    if result.ok:
        print(f"Saved in {result.source}.")
        return EXIT_OK
    sys.stderr.write(f"sesscred: {result.message}\n")
    return EXIT_ERROR if result.status is Status.FAILED else EXIT_NONE


def _when(timestamp):
    """Format a time for ``list``: ``YYYY-MM-DD HH:MM``, or ``-``."""
    if not timestamp:
        return "-"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(timestamp))


def _updatable(cfg, info):
    """True if a wrong password for the entry ``info`` would offer to
    update its item: it knows the item, and its store is in the
    domain's ``save`` setting."""
    save = cfg.resolve(info.domain, info.user).policy.save
    return info.source in save or "*" in save


def cmd_list(args):
    """``list``: print a table of cached entries; never passwords."""
    from .values import check_domain, check_user, display

    domain = check_domain(args.domain) if args.domain else None
    user = check_user(args.user)
    engine = _engine(args)
    rows = [
        e
        for e in engine.entries()
        if (domain is None or e.domain == domain)
        and (user is None or e.user == user)
    ]
    if not rows:
        if sys.stdout.isatty():
            print("No cached credentials.")
        return EXIT_OK
    table = [("DOMAIN", "USER", "SOURCE", "STORED", "EXPIRES")]
    for e in rows:
        source = e.source + (f": {e.entry}" if e.entry else "")
        if e.pending:
            source += f" (save to {e.pending} when it works)"
        elif e.linked and _updatable(engine.config, e):
            source += " (updatable)"
        if e.allowed:
            who = (
                "1 requester" if e.allowed == 1 else f"{e.allowed} requesters"
            )
            source += f" (allowed for {who} this session)"
        table.append(
            (
                display(e.domain, 60),
                display(e.user, 40),
                display(source, 70),
                _when(e.stored),
                _when(e.expires) if e.expires else "logout",
            )
        )
    widths = [max(len(r[i]) for r in table) for i in range(len(table[0]))]
    for r in table:
        print("  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip())
    return EXIT_OK


def cmd_forget(args):
    """``forget``: remove entries; exit 1 if there was nothing."""
    if args.all:
        if args.domain:
            raise UsageError("give a domain or --all, not both")
        count = _engine(args).forget(everything=True)
    else:
        if not args.domain:
            raise UsageError("give a DOMAIN (and optionally USER), or --all")
        count = _engine(args).forget(args.domain, args.user)
    noun = "entry" if count == 1 else "entries"
    sys.stderr.write(f"sesscred: forgot {count} {noun}\n")
    return EXIT_OK if count else EXIT_NONE


def cmd_run(args):
    """``run``: join a new session keyring and exec the command.

    The process settings changed by hardening are restored first, so the
    command runs as it would without sesscred. Only returns on error.
    """
    import linux_keyctl as K

    argv = list(args.argv)
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        argv = [os.environ.get("SHELL") or "/bin/sh"]
    from .hardening import restore

    try:
        K.join_session_keyring(None)
    except OSError as e:
        log.error("cannot create a session keyring: %s", e.strerror)
        return EXIT_ERROR
    restore()
    try:
        os.execvp(argv[0], argv)
    except OSError as e:
        log.error("cannot run %s: %s", argv[0], e.strerror)
        return 127


def cmd_askpass(args):
    """``askpass``: answer a prompt as ``sesscred-askpass`` does."""
    from .askpass import run
    from .config import check_cache_name

    name = getattr(args, "name", None)
    if name is not None:
        check_cache_name(name)
    return run(
        args.prompt,
        config=getattr(args, "config", None),
        name=name,
    )


def _mark(args):
    """``requester mark``: save the calling processes as a request."""
    from . import recent
    from .config import load
    from .engine import current_requester
    from .values import check_domain, check_user

    domain = "" if args.domain is None else check_domain(args.domain)
    user = check_user(args.user)
    cfg = load(getattr(args, "config", None))
    if cfg.remember_requests == "none":
        raise UsageError('remember_requests is "none" in [prompt]')
    requester = current_requester(cfg, os.getppid())
    try:
        recent.save(
            domain,
            user,
            requester,
            unsaved=cfg.remember_requests != "saved",
            answer=recent.MARKED,
            keep=cfg.keep_requests,
        )
    except SessionError as e:
        raise SessionError(f"not saved: {e}") from None
    # Not on standard output, which may be the script's data.
    sys.stderr.write(
        f"sesscred: saved, with its command lines: {requester.words}\n"
    )
    return EXIT_OK


def _edit(args):
    """``edit`` and ``requester edit``: the graphical editor (GTK3)."""
    name = getattr(args, "name", None)
    if name is not None:
        from .config import check_cache_name

        check_cache_name(name)
    try:
        import gi

        gi.require_version("Gtk", "3.0")
        from .editor import gtk_view
    except (ImportError, ValueError):
        raise SessionError(
            "the editor needs PyGObject and GTK3 (Debian: python3-gi, "
            "gir1.2-gtk-3.0)"
        ) from None
    try:
        gtk_view.run(getattr(args, "config", None), name)
    except RuntimeError as e:
        raise SessionError(f"cannot show the editor: {e}") from None
    return EXIT_OK


def _show_facts(requester):
    """Print what was made of the calling processes."""
    from .recognize import ORIGIN, TOOL
    from .requester import describe_process
    from .values import display

    f = requester.facts
    print("Processes, nearest first (from the one that ran sesscred):")
    steps = {id(s.process) for s in f.steps}
    for p, r, inside in f.annotated:
        if not inside and r.role != ORIGIN:
            continue
        text = describe_process(p)
        if r.role == TOOL and f.tool_step and p is f.tool_step.process:
            what = f"the tool {display(f.tool, 30)}"
        elif id(p) in steps:
            name = display(r.name, 200)
            what = "a program" if r.name == (p.exe or "") else f"runs {name}"
            if r.by:
                what += f" (as {display(r.by, 60)} says)"
            if r.inferred:
                what += ", probably: inferred from the name it gave itself"
            elif not r.verified:
                what += ", name not verified"
        elif r.role == ORIGIN:
            what = f"where it started: {r.origin}"
        elif r.role == "looked through":
            what = "looked through: nothing to run, or inline code"
        else:
            what = f"looked through: a {r.role}"
        print(f"  {text}\n      {what}")
        if r.role == ORIGIN:
            break
    print(f"Started from: {f.origin}")
    if requester.changed:
        print(
            "Note: a process changed while being read, or not all could be "
            "read: an allow would ask"
        )
    tty = requester.tty
    print(f"Terminal: {tty or '(none)'}")
    print(f"In words: {requester.words or '(nothing known)'}")


def _walk(cfg, request):
    """Print the walk of the rules for a request; return the ruling."""
    from .rules import MAYBE, decide, describe_rule
    from .values import display

    rs = cfg.rules
    ruling = decide(rs.rules, rs.programs, request, rs.otherwise)
    for rule, fit in ruling.walk:
        mark = "?" if fit.result == MAYBE else "-"
        why = display(fit.reason, 100)
        print(f"  {mark} {describe_rule(rule, rs.programs)}\n      {why}")
    if ruling.rule is not None:
        print(f"  > {describe_rule(ruling.rule, rs.programs)}")
    else:
        print(f"  > otherwise: {rs.otherwise}")
    print(f"Permission: {ruling.decision.value} ({ruling.explain()})")
    if len(ruling.possible) > 1:
        words = sorted(d.value for d in ruling.possible)
        print("  for an unknown user; decided again when it is known, "
              f"possibly: {', '.join(words)}")  # fmt: skip
    return ruling


def _with_rulings(cfg, seen, lines):
    """Each line of a recorded request, with what the rules would decide
    for it now (a simulation from the record: DESIGN §7b.9)."""
    from .rules import Request, decide

    rs = cfg.rules
    out = []
    for s, line in zip(seen, lines):
        ruling = decide(rs.rules, rs.programs,
                        Request(s.facts(cfg.table), s.domain,
                                s.user),
                        rs.otherwise)  # fmt: skip
        if s.changed:
            ruling = ruling.lower()
        where = ruling.rule.where() if ruling.rule else "otherwise"
        out.append(f"{line}\n      now: {ruling.decision.value} ({where})")
    return out


def cmd_requester(args):
    """``requester``: show what was made of the calling processes and,
    with a domain, the rule that decides; ``recent``, ``mark``, ``edit``
    and ``clear`` work on the recorded requests."""
    from . import recent

    if args.action == "clear":
        try:
            erased = recent.clear()
        except OSError as e:
            raise SessionError(
                f"cannot erase the recorded requests: {e.strerror or e}"
            ) from None
        print("Recorded requests erased." if erased
              else "No recorded requests.")  # fmt: skip
        return EXIT_OK
    if args.action == "recent":
        from .config import load

        cfg = load(getattr(args, "config", None))
        recent.purge(mode=cfg.remember_requests, keep=cfg.keep_requests)
        seen = recent.load(keep=cfg.keep_requests)
        if not seen:
            print(recent.no_requests(cfg))
            return EXIT_OK
        print("\n".join(_with_rulings(cfg, seen, recent.lines(seen))))
        return EXIT_OK
    if args.action == "mark":
        return _mark(args)
    if args.action == "edit":
        return _edit(args)
    from .config import load
    from .engine import current_requester
    from .rules import Request
    from .values import check_domain, check_user

    cfg = load(getattr(args, "config", None))
    requester = current_requester(cfg, os.getppid())
    _show_facts(requester)
    if args.domain is not None:
        domain = check_domain(args.domain)
        res = cfg.resolve(domain, check_user(args.user))
        print("Rules, in order:")
        _walk(cfg, Request(requester.facts, domain, res.user))
    return EXIT_OK


def cmd_rule(args):
    """``rule explain|approve|example``."""
    from .rules import EXAMPLE

    if args.action == "example":
        sys.stdout.write(EXAMPLE)
        return EXIT_OK
    from .config import load
    from .values import check_domain, check_user, display

    cfg = load(getattr(args, "config", None))
    if args.action == "approve":
        return _approve(cfg, args.file, args.yes)
    from .engine import current_requester
    from .rules import Request

    requester = current_requester(cfg, os.getppid())
    domain = check_domain(args.domain)
    res = cfg.resolve(domain, check_user(args.user))
    print(f"Request: {domain}"
          + (f" as {display(res.user, 60)}" if res.user else "")
          + f", by {requester.words or '(nothing known)'}")  # fmt: skip
    print("Rules, in order (a simulation: this terminal is the requester):")
    _walk(cfg, Request(requester.facts, domain, res.user))
    return EXIT_OK


def _approve(cfg, name, yes):
    """``rule approve FILE``: show a package file, then approve it."""
    from . import rulefiles
    from .rules import describe_rule
    from .values import display

    rs = cfg.rules
    if rs.path is None:
        raise UsageError("no rules file in use")
    wanted = os.path.basename(name or "")
    found = [p for p in rs.packages if p.path.name == wanted]
    if not found:
        names = ", ".join(display(p.path.name, 80) for p in rs.packages)
        raise UsageError(
            f"no such file in {rs.directory}"
            + (f"; there are: {names}" if names else "")
        )
    pkg = found[0]
    print(f"{display(str(pkg.path), 300)} (SHA-256 {pkg.digest}):")
    for prog in pkg.programs.values():
        label = f" ({display(prog.label, 60)})" if prog.label else ""
        print(f"  program {display(prog.name, 64)}: {prog.describe()}{label}")
    for rule in pkg.rules:
        print("  " + describe_rule(rule, rs.programs))
    if pkg.approved:
        print("Already approved.")
        return EXIT_OK
    if not yes:
        if not sys.stdin.isatty():
            raise UsageError("approve needs a terminal, or --yes")
        answer = input("Approve these rules? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("Not approved.")
            return EXIT_NONE
    new = rulefiles.approve(
        rs.path.parent, pkg.path.name, pkg.digest, rs.digest
    )
    print("Approved.")
    lost = rulefiles.comments_lost(new)
    if lost:
        print(lost + ".")
    return EXIT_OK


def cmd_config(args):
    """``config check|explain|question|approve|path|example``.

    ``check`` exits 0 when there is no file at the default location
    (defaults apply) and 2 on any problem.
    """
    from .config import (
        EXAMPLE,
        config_path,
        describe_credential_files,
        describe_rule_files,
        describe_stores,
        explain,
        load,
    )

    if args.action == "example":
        sys.stdout.write(EXAMPLE)
        return EXIT_OK
    if args.action == "path":
        path, explicit = config_path(getattr(args, "config", None))
        state = ""
        if not path.exists():
            from .errors import ConfigError
            from .rulefiles import RULES_FILE, broken_link

            link = None if explicit else broken_link(path)
            if link is not None:
                raise ConfigError(f"{link} is a broken link", path)
            state = "  (does not exist: defaults apply)"
            if explicit:
                state = "  (does not exist)"
            elif os.path.lexists(path.parent / RULES_FILE):
                state = (
                    "  (does not exist: defaults and "
                    f"{path.parent / RULES_FILE} apply)"
                )
        print(f"{path}{state}")
        return EXIT_OK
    if args.action == "check":
        target = args.file or getattr(args, "config", None)
        path, explicit = config_path(target)
        cfg = load(target)
        if cfg.path is None:
            print(f"No file at {path}: built-in defaults apply.")
            for line in describe_credential_files(cfg) + describe_rule_files(
                cfg
            ):
                print(line)
            return EXIT_OK
        print(f"{path}: OK")
        for line in (
            describe_stores(cfg)
            + describe_credential_files(cfg)
            + describe_rule_files(cfg)
        ):
            print(line)
        return EXIT_OK
    cfg = load(getattr(args, "config", None))
    if args.action == "approve":
        return _approve_credentials(cfg, args.file, args.yes)
    if args.action == "question":
        return _question(cfg, args.text)
    from .values import check_domain, check_user

    for line in explain(cfg, check_domain(args.domain), check_user(args.user)):
        print(line)
    return EXIT_OK


def _question(cfg, prompt):
    """``config question TEXT``: what the askpass helper makes of it."""
    import shlex

    from .askpass import SSH_KEY, classify, configured
    from .config import explain
    from .questions import NoAnswer
    from .values import display

    kind = classify(prompt, None, {})
    if kind.action == "confirm":
        print("Known question of ssh: yes or no; no password is meant.")
        return EXIT_OK
    if kind.action == "password":
        print("Known question of sudo or ssh.")
        if SSH_KEY.fullmatch(prompt.strip()) and kind.domain[0] != "/":
            print("The key's path is relative, and the folder of the program "
                  "that asks is not known here. Write the question with the "
                  "whole path of the key.")  # fmt: skip
            return EXIT_NONE
    else:
        try:
            kind = configured(prompt, cfg.questions)
        except NoAnswer as e:
            print(f"No stored password is used: {e}")
            print("It is asked in a plain window, and nothing is kept.")
            return EXIT_NONE
        if kind.action == "text":
            print("No question matches: it is asked in a plain window, and "
                  "nothing is looked up or kept.")  # fmt: skip
            return EXIT_NONE
        print(f"Matching question: {kind.question.describe()}")
    for line in explain(cfg, kind.domain, kind.user):
        print(line)
    what = f"{shlex.quote(kind.domain)} {shlex.quote(kind.user)}"
    print("If the password given is wrong: correct it in its store, then run")
    print(f"  sesscred forget {display(what, 600)}")
    return EXIT_OK


def _show_tables(f):
    """Print the blocks and questions of a file of ``credentials.d``,
    whole: approving it approves all of them."""
    from .config import FILE_KEYS
    from .rulefiles import toml_value
    from .values import display, whole

    print(f"{display(f.name, 300)} (SHA-256 {f.digest}):")
    for key in FILE_KEYS:
        for table in f.data.get(key, []):
            print(f"  [[{key}]]")
            for name, value in table.items():
                try:
                    value = toml_value(value)
                except TypeError:  # a plug-in's setting, say a float
                    value = repr(value)
                print(f"    {whole(name)} = {whole(value)}")


def _approve_credentials(cfg, name, yes):
    """``config approve [FILE]``: show files of ``credentials.d``, then
    approve them, each after asking."""
    from . import rulefiles
    from .config import CREDENTIALS_DIR
    from .values import display

    rs = cfg.rules
    directory = rs.path.parent / CREDENTIALS_DIR
    if name is None:
        if yes:
            raise UsageError("--yes needs the name of the file")
        files = cfg.waiting_files()
        if not files:
            print("No file is waiting for approval.")
            return EXIT_OK
    else:
        wanted = f"{CREDENTIALS_DIR}/{os.path.basename(name)}"
        files = [f for f in cfg.credential_files if f.name == wanted]
        if not files:
            names = ", ".join(
                display(f.name.partition("/")[2], 80)
                for f in cfg.credential_files
            )
            raise UsageError(
                f"no such file in {directory}"
                + (f"; there are: {names}" if names else "")
            )
    expected, status = rs.digest, EXIT_OK
    for f in files:
        _show_tables(f)
        if f.approved:
            print("Already approved.")
            continue
        if not yes:
            if not sys.stdin.isatty():
                raise UsageError("approve needs a terminal, or FILE and --yes")
            answer = input("Approve this file? [y/N] ").strip().lower()
            if answer not in ("y", "yes"):
                print("Not approved.")
                status = EXIT_NONE
                continue
        new = rulefiles.approve(rs.path.parent, f.name, f.digest, expected)
        expected = new.digest
        print("Approved.")
        lost = rulefiles.comments_lost(new)
        if lost:
            print(lost + ".")
    return status


def cmd_completion(args):
    """``completion install``: write the Bash completion files."""
    from .completion import install

    try:
        return install(aliases=args.alias, dry_run=args.dry_run)
    except ValueError as e:
        raise UsageError(str(e)) from None
    except OSError as e:
        log.error("cannot write the completion files: %s", e)
        return EXIT_ERROR


#: Subcommand name to function.
COMMANDS = {
    "get": cmd_get,
    "save": cmd_save,
    "list": cmd_list,
    "forget": cmd_forget,
    "run": cmd_run,
    "askpass": cmd_askpass,
    "requester": cmd_requester,
    "rule": cmd_rule,
    "config": cmd_config,
    "edit": _edit,
    "completion": cmd_completion,
}


def main(argv=None):
    """Run the ``sesscred`` command; return its exit status.

    When called by Bash completion (argcomplete's environment variables
    set), prints the completions and exits instead. Otherwise hardens
    the process (see :mod:`sesscred.hardening`), parses ``argv``
    (default: ``sys.argv[1:]``) and runs the command.

    Args:
        argv: Arguments, without the program name.

    Returns:
        int: 0 success; 1 no credential or nothing to forget; 2 usage or
        configuration error; 3 other errors; 127 ``run`` could not
        start its command.
    """
    from .completion import finder
    from .hardening import Terminated, harden

    parser = build_parser()
    finder()(parser, always_complete_options=False)
    harden()
    args = parser.parse_args(argv)
    setup_logging(getattr(args, "verbose", 0))
    try:
        status = COMMANDS[args.command](args)
        sys.stdout.flush()  # a closed pipe is reported here, not at exit
        return status
    except SesscredError as e:
        if e.exit_status == EXIT_USAGE:
            sys.stderr.write(f"sesscred: {e}\n")
        else:
            log.error("%s", e)
        return e.exit_status
    except KeyboardInterrupt:
        sys.stderr.write("\n")
        return EXIT_NONE
    except Terminated:
        return EXIT_NONE
    except BrokenPipeError:
        # The reader went away. Drop what is still buffered, or the
        # flush at exit fails again and Python exits with status 120.
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
            os.close(devnull)
        except (OSError, ValueError):
            pass
        return EXIT_ERROR
    except OSError as e:  # should have been a SesscredError: no traceback
        log.error("%s", e)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
