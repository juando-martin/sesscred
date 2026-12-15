# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Shared helpers of the tests."""


def with_rules(cfg, rules="", allow=True):
    """A configuration with the rules of ``rules`` (rules.toml text).
    Unless that sets ``otherwise``, it is "allow" (``allow``): what the
    tests of other features need."""
    from sesscred.rulefiles import from_text

    if allow and "otherwise =" not in rules:
        rules = 'otherwise = "allow"\n' + rules
    cfg.rules = from_text(rules)
    return cfg


def allowing(text, rules=""):
    """Configuration text parsed, with rules as for :func:`with_rules`."""
    from sesscred.config import parse

    return with_rules(parse(text), rules)


def step(path, *args, verified=True, role="program"):
    """A :class:`~sesscred.recognize.Step` of a program at ``path``."""
    from sesscred.process import Process
    from sesscred.recognize import Recognized, Step

    name = path.rsplit("/", 1)[-1]
    process = Process(
        pid=1000, ppid=1, start=1, comm=name[:15],
        exe=path if verified else None, argv=(path, *args), cwd="/",
        tty_nr=0, path=path, args=" ".join(args), kind="program",
        arg_list=tuple(args),
    )  # fmt: skip
    return Step(process, Recognized(role, path, tuple(args), verified))


def requester(*steps, tool=None, command=(), origin="unknown"):
    """A :class:`~sesscred.requester.Requester` of programs (``step``
    results or paths, nearest first), asking through ``tool``."""
    from sesscred.recognize import TOOL, Facts
    from sesscred.requester import Requester

    steps = tuple(s if not isinstance(s, str) else step(s) for s in steps)
    tool_step = None
    if tool is not None:
        tool_step = step(f"/usr/bin/{tool}", *command, role=TOOL)
    return Requester(Facts(tool, tool_step, steps, origin))


def wait_for_display(display, server, seconds=20):
    """Wait until the X server ``server`` (a Popen) accepts connections
    on ``display`` (":N"): a test display may take a while to start (an
    Xephyr wrapper on a busy desktop). Fails the test if it ends or does
    not come."""
    import socket
    import time

    path = f"/tmp/.X11-unix/X{display.lstrip(':')}"
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        assert server.poll() is None, "the X server ended"
        with socket.socket(socket.AF_UNIX) as s:
            try:
                s.connect(path)
                return
            except OSError:
                pass
        time.sleep(0.2)
    raise AssertionError(f"no X server on {display}")
