# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The short text of dialogs (DESIGN §7.2).

Who wants the credential, what for, and who started it, in a few lines.
Everything comes from other processes' command lines: it is information
for the user, and is sanitised here.

:func:`agent_command` reads the command line of the programs that ask on
behalf of others (``sudo``, ``ssh``...). It knows a few options of each;
with any other one it returns None, and the dialog shows all the
arguments: it never guesses where the command starts.
"""

import re
import shlex

from .requester import (
    COMMAND,
    SHOW_COMMAND,
    SHOW_LABEL,
    _actor,
    argument_text,
    is_agent,
    short_path,
)
from .values import cut, secret_word

#: Longest line of other programs' text, in characters.
LINE = 100
#: What is said when the program is unknown.
UNKNOWN = "an unknown program"
UNKNOWN_COMMAND = "(unknown)"
#: The mark of a definition whose program names are not verified.
NOT_VERIFIED = "name not verified"
WITH_ARGUMENTS = "with arguments: "
STARTED_BY = "started by: "


class _Unclear(Exception):
    """An option that is not known."""


def _options(args, flags, values, longs):
    """Split the options at the start of ``args``.

    Args:
        args: Arguments, as a list.
        flags: Letters of options without a value.
        values: Letters of options with one.
        longs: Long option (without ``--``) to a letter of the above.

    Returns:
        tuple: (list of (letter, value or None), the rest, True if
        ``--`` ended the options).

    Raises:
        _Unclear: An unknown option, or a missing value.
    """
    out, args = [], list(args)

    def value():
        if not args:
            raise _Unclear
        return args.pop(0)

    while args:
        word = args[0]
        if word == "--":
            return out, args[1:], True
        if not word.startswith("-") or word == "-":
            break
        args.pop(0)
        if word.startswith("--"):
            name, has_value, text = word[2:].partition("=")
            letter = longs.get(name)
            if letter is None:
                raise _Unclear
            if letter == "E" and has_value:
                # sudo --preserve-env=LIST, whose commas sudo replaces in
                # its own arguments: "=A,B" is seen as "=A" "B", and any
                # text may be in the list, "-A" or "--" too. But sudo
                # stops at a name with "=": such a word is not of the list.
                if not args or "=" not in args[0]:
                    raise _Unclear
                out.append((letter, None))
                continue
            if letter in values:
                out.append((letter, text if has_value else value()))
            elif has_value:
                raise _Unclear
            else:
                out.append((letter, None))
            continue
        rest = word[1:]
        while rest:
            letter, rest = rest[0], rest[1:]
            if letter in values:
                out.append((letter, rest or value()))
                rest = ""
            elif letter in flags:
                out.append((letter, None))
            else:
                raise _Unclear
    return out, args, False


def _one(options, letter):
    """The value of an option given at most once, or None."""
    found = [v for o, v in options if o == letter]
    if len(found) > 1:
        raise _Unclear
    return found[0] if found else None


# The readers return what runs and what must be shown after it even if
# that is cut.


def _as(text, user):
    return text, "" if user is None else f", as {user}"


def _sudo(args):
    # Others change what runs or where (-g, -h, -D, -R, -r, -t) or run
    # nothing (-l, -v): all the arguments are shown.
    longs = {
        "askpass": "A", "background": "b", "bell": "B", "edit": "e",
        "set-home": "H", "login": "i", "reset-timestamp": "k",
        "non-interactive": "n", "no-update": "N", "preserve-groups": "P",
        "prompt": "p", "stdin": "S", "shell": "s", "user": "u",
        "command-timeout": "T", "close-from": "C", "preserve-env": "E",
    }  # fmt: skip
    options, variables, rest = [], [], list(args)
    while True:
        found, rest, ended = _options(rest, "AbBeEHiknNPsS", "pTCu", longs)
        options += found
        # VAR=value may come between options.
        if ended or not rest or rest[0][0:1] == "/" or "=" not in rest[0]:
            break
        variables.append(rest.pop(0))
    user = _one(options, "u")
    letters = {o for o, _ in options}
    if "e" in letters:
        if not rest or variables or letters & {"i", "s"}:
            raise _Unclear
        return _as("edit " + shlex.join(rest), user)
    words = " ".join([*map(_assignment, variables), shlex.join(rest)]).strip()
    if rest:
        return _as(words, user)
    if not letters & {"i", "s"}:
        raise _Unclear  # sudo -k, say
    return _as(f"{words} a shell".strip(), user)


def _assignment(word):
    name, _, value = word.partition("=")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        raise _Unclear
    return f"{name}={shlex.quote(value) if value else ''}"


def _doas(args):
    options, rest, _ = _options(args, "ns", "u", {})
    user = _one(options, "u")
    if rest:
        return _as(shlex.join(rest), user)
    if ("s", None) not in options:
        raise _Unclear
    return _as("a shell", user)


def _pkexec(args):
    longs = {"user": "u", "disable-internal-agent": "d", "keep-cwd": "k"}
    if any(a.startswith("--user=") for a in args[:3]):
        raise _Unclear  # pkexec only knows "--user NAME"
    options, rest, _ = _options(args, "", "u", longs)
    if any(len(a) == 2 and a[0] == "-" for a in args[: len(args) - len(rest)]):
        raise _Unclear
    return _as(shlex.join(rest) if rest else "a shell", _one(options, "u"))


def _su(args):
    longs = {"command": "c", "login": "l", "preserve-environment": "p"}
    options, words, rest = [], [], list(args)
    while True:  # options may follow the user
        found, rest, ended = _options(rest, "lmp", "c", longs)
        options += found
        if ended or not rest:
            words += rest
            break
        words.append(rest.pop(0))
    if words and words[0] == "-":
        words.pop(0)
    if len(words) > 1:
        raise _Unclear  # arguments for the shell
    user = words[0] if words else "root"
    command = _one(options, "c")
    return _as("a shell" if command is None else command, user)


#: ``ssh -o`` settings that do not change where it connects to.
_SSH_HARMLESS = {
    "batchmode", "connecttimeout", "loglevel", "sendenv",
    "serveralivecountmax", "serveraliveinterval",
}  # fmt: skip


def _ssh(args):
    # Others (-F, -J, -O, -W, most -o) change where it connects to.
    flags, values = "46AaCfgKkMNnqsTtvXxYy", "BbcDEeILRSilmopw"
    options, rest, ended = _options(args, flags, values, {})
    if not rest:
        raise _Unclear
    host, rest = rest[0], rest[1:]
    if rest and rest[0].startswith("-") and not ended:  # more, after it
        more, _, _ = _options(rest, flags, values, {})
        options += more
    for name in (v for o, v in options if o == "o"):
        key = name.replace("=", " ").split()
        if not key or key[0].lower() not in _SSH_HARMLESS:
            raise _Unclear
    user, port = _one(options, "l"), _one(options, "p")
    if user is not None:
        if "@" in host or "://" in host:
            raise _Unclear
        host = f"{user}@{host}"
    return host, "" if port is None else f" port {port}"


_READERS = {
    "sudo": ("to run: ", _sudo),
    "doas": ("to run: ", _doas),
    "pkexec": ("to run: ", _pkexec),
    "su": ("to run: ", _su),
    "ssh": ("to connect to: ", _ssh),
}


def _read(p):
    """What an agent is about to do, as (introduction, text); None if it
    is not clear. The text is sanitised and cut, but never the user it
    runs as."""
    intro, read = _READERS[p.name]
    try:
        text, after = read(p.argv[1:])
    except _Unclear:
        return None
    return intro, cut(text, LINE) + cut(after, LINE)


def agent_command(p):
    """Return what an agent is about to do, or None if it is not clear.

    Args:
        p: The agent's :class:`~sesscred.process.Process`.

    Returns:
        str or None: For example ``to run: mount /mnt/nas``, sanitised
        and cut, but never the user it runs as.
    """
    found = _read(p)
    return None if found is None else "".join(found)


def _doing(p):
    """What a process is doing, as (introduction, text): an agent's
    command, else its own command line; sanitised and cut."""
    found = _read(p) if is_agent(p) else None
    if found is not None:
        return found
    text = short_path(p.path)
    if p.args:
        text += f" {cut(argument_text(p), LINE)}"
    return "running: ", text


def what_for(p):
    """Return what a process is doing: an agent's command, else its own
    command line; sanitised and cut."""
    return "".join(_doing(p))


def own_text(text, p):
    """Return a definition's ``text``, with what ``p`` does in it."""
    command = _doing(p)[1] if p is not None else UNKNOWN_COMMAND
    # Each part is cut on its own, so a long one cannot hide the command.
    parts = [cut(part, LINE) for part in text.split(COMMAND)]
    return command.join(parts)


def leading(matched, ruling=None):
    """Return the definition that names the requester in dialogs.

    Args:
        matched: The matching definitions.
        ruling: The :class:`~sesscred.policy.Ruling`, if known.

    Returns:
        sesscred.requester.Definition or None: Of the highest priority;
        on a tie, the one that decided; then the first by name.
    """
    decided = ruling.requester if ruling is not None else None
    return min(
        matched,
        key=lambda d: (-d.priority, d is not decided, d.name),
        default=None,
    )


def _parts(requester, ruling):
    """The parts of a short dialog: (who, marks, doing, own_text,
    started_by), as :class:`~sesscred.ui.base.Subject` has them."""
    chain = requester.processes
    definition = leading(requester.matched, ruling)
    marks, named_only, text = (), None, None
    if definition is not None:
        named = definition.named(chain)
        covered = named[-1] + 1 if named else 0
        who = cut(definition.title, LINE)
        if any(
            not chain[i].name_verified and not is_agent(chain[i])
            for i in named
        ):
            marks = (NOT_VERIFIED,)
        subject = chain[0] if chain else None
        text, show = definition.text, definition.show
        if show == SHOW_LABEL:
            subject = None
        elif show is not None:
            name = show[len(SHOW_COMMAND) :]
            subject = next(
                (chain[i] for i in named if chain[i].name == name), subject
            )
    else:
        # As the description: what is outside the scope (the terminal
        # emulator of a shell) is not the requester.
        chain = requester.scoped
        covered = 0
        while covered < len(chain) - 1 and is_agent(chain[covered]):
            covered += 1
        covered += 1  # the one the description names
        who = cut(requester.words, 2 * LINE) if requester.words else UNKNOWN
        subject = chain[0] if chain else None
        if subject is not None and covered == 1 and not is_agent(subject):
            # The description has named it.
            named_only, subject = subject, None
    doing = own = started_by = None
    if text is not None:
        own = own_text(text, subject)
    elif subject is not None:
        doing = _doing(subject)
    elif named_only is not None and named_only.args:
        words = argument_text(named_only)
        line = cut(f"{WITH_ARGUMENTS}{words}", LINE)
        doing = (WITH_ARGUMENTS, line[len(WITH_ARGUMENTS) :])
    outer = requester.scoped[covered:]
    if outer:
        line = cut(STARTED_BY + _actor(outer[0]), 2 * LINE)
        started_by = line[len(STARTED_BY) :]
    return who, marks, doing, own, started_by


def short(requester, wants, ruling=None):
    """Return the lines of a short dialog.

    Args:
        requester: The :class:`~sesscred.requester.Requester`.
        wants: What it wants, sanitised, e.g. ``the password of alice
            for nas``.
        ruling: The :class:`~sesscred.policy.Ruling`, if known.

    Returns:
        list: The lines, sanitised: who wants it, what for (unless the
        definition hides it), and who started the program.
    """
    return _lines(*_parts(requester, ruling), wants)


def subject(requester, user, domain, ruling=None):
    """Return who asks, and for what, as a
    :class:`~sesscred.ui.base.Subject`.

    Args:
        requester: The :class:`~sesscred.requester.Requester`.
        user: The user; None when the dialog asks for one.
        domain: The domain.
        ruling: The :class:`~sesscred.policy.Ruling`, if known.
    """
    from .ui.base import Subject

    who, marks, doing, own, started_by = _parts(requester, ruling)
    return Subject(
        who=who,
        user=None if user is None else cut(user, 60),
        domain=cut(domain, 120),
        marks=marks,
        doing=doing,
        own_text=own,
        started_by=started_by,
        secret=secret_word(domain),
    )


def wants(subject):
    """Return what a :class:`~sesscred.ui.base.Subject` wants, e.g.
    ``the password of alice for nas``, or ``the passphrase of the ssh
    key /home/alice/.ssh/id_ed25519``."""
    if subject.secret == "passphrase":
        path = subject.domain
        if path.endswith("[ssh]"):  # else cut
            path = path[: -len("[ssh]")]
        return "the passphrase of the ssh key " + path
    if subject.user is None:
        return f"a user and password for {subject.domain}"
    if subject.user:
        return f"the password of {subject.user} for {subject.domain}"
    return f"the password for {subject.domain}"


def lines(subject):
    """Return the lines of a short dialog for a
    :class:`~sesscred.ui.base.Subject`, as :func:`short` does."""
    return _lines(
        subject.who, subject.marks, subject.doing, subject.own_text,
        subject.started_by, wants(subject),
    )  # fmt: skip


def _lines(who, marks, doing, own, started_by, wants):
    """Join the parts of a short dialog into its lines."""
    out = [who + "".join(f" ({m})" for m in marks) + f" wants {wants}"]
    if own is not None:
        out.append(own)
    elif doing is not None:
        out.append("".join(doing))
    if started_by is not None:
        out.append(STARTED_BY + started_by)
    return out
