# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
from fakeproc import sudo_mount_tree
from sesscred.config import parse
from sesscred.policy import Decision, decide
from sesscred.process import process_chain, requester_chain
from sesscred.requester import describe, matching


def chain(tmp_path):
    start = sudo_mount_tree(tmp_path)
    return requester_chain(process_chain(start, proc=str(tmp_path)))


REQS = """
[requester.mount]
label = "NAS mount"
chain = ["mount-nas.sh", "sudo"]
[requester.mount-full]
chain = ["/home/u/bin/mount-nas.sh", { path = "sudo", args = "-A mount *" }]
[requester.anywhere]
chain = ["xterm", "..."]
[requester.direct-script]
chain = ["mount-nas.sh"]
[requester.sudo-full-path]
chain = ["/usr/bin/sudo"]
[requester.gap]
chain = ["xterm", "...", "sudo"]
[requester.wrong-order]
chain = ["sudo", "mount-nas.sh"]
"""


def test_matching(tmp_path):
    cfg = parse(REQS)
    names = [d.name for d in matching(cfg.definitions, chain(tmp_path))]
    assert names == ["mount", "mount-full", "anywhere", "gap"]


def test_describe(tmp_path):
    cfg = parse(REQS)
    c = chain(tmp_path)
    lines = describe(c, matching(cfg.definitions, c)[:1])
    assert lines[0] == "Requested by: NAS mount"
    assert lines[1] == "  sudo -A mount /nas  (pid 40)"
    assert lines[2] == "  /home/u/bin/mount-nas.sh --all  (pid 30)"
    assert lines[-1] == "Terminal: /dev/pts/3"


class P:
    def __init__(self, **kw):
        self.__dict__.update(
            sources=(), cache=True, confirm=False, trusted=(), blocked=(),
            input=True,
        )  # fmt: skip
        self.__dict__.update(kw)


def test_policy():
    assert decide(P(), set()) is Decision.ALLOW
    assert decide(P(confirm=True), set()) is Decision.ASK
    assert decide(P(confirm=True, trusted=("a",)), {"a"}) is Decision.ALLOW
    assert decide(P(confirm=True), set(), typed=True) is Decision.ALLOW
    blocked = P(blocked=("a",), trusted=("a",))
    assert decide(blocked, {"a"}, typed=True) is Decision.DENY
    assert decide(blocked, {"b"}) is Decision.ALLOW
