# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Build a fake /proc tree for process-inspection tests."""

import os


def add(
    root,
    pid,
    ppid,
    argv,
    exe=None,
    cwd="/home/u",
    comm=None,
    tty_nr=0,
    start=None,
    uid=None,
    cgroup=None,
    environ=None,
    fds=None,
):
    """A process; ``uid`` is its effective user: by default root when
    ``exe`` is None (as for sudo), else ours. ``cgroup``: the text of
    ``/proc/PID/cgroup``. ``fds``: open files, number to path."""
    d = root / str(pid)
    d.mkdir(parents=True)
    comm = comm or os.path.basename(argv[0])[:15]
    start = start if start is not None else 1000 + pid
    fields = (
        ["S", str(ppid), "0", "0", str(tty_nr)] + ["0"] * 14 + [str(start)]
    )
    (d / "stat").write_text(f"{pid} ({comm}) " + " ".join(fields) + " 0 0\n")
    (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
    if uid is None:
        uid = 0 if exe is None else os.geteuid()
    (d / "status").write_text(
        f"Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
    )
    if exe is not None:
        os.symlink(exe, d / "exe")
    if cwd is not None:
        os.symlink(cwd, d / "cwd")
    if cgroup is not None:
        (d / "cgroup").write_text(cgroup)
    if environ is not None:
        (d / "environ").write_bytes(
            b"".join(f"{k}={v}".encode() + b"\0" for k, v in environ.items())
        )
    for fd, target in (fds or {}).items():
        (d / "fd").mkdir(exist_ok=True)
        os.symlink(target, d / "fd" / str(fd))
    return pid


def sudo_mount_tree(root):
    """sesscred-askpass <- sudo <- bash mount-nas.sh <- bash <- xterm."""
    add(root, 10, 1, ["xterm"], exe="/usr/bin/xterm")
    add(root, 20, 10, ["-bash"], exe="/usr/bin/bash", tty_nr=(136 << 8) | 3)
    add(
        root,
        30,
        20,
        ["/bin/bash", "./mount-nas.sh", "--all"],
        exe="/usr/bin/bash",
        cwd="/home/u/bin",
        fds={255: "/home/u/bin/mount-nas.sh"},
        tty_nr=(136 << 8) | 3,
    )
    add(root, 40, 30, ["sudo", "-A", "mount", "/nas"], exe=None,
        comm="sudo", tty_nr=(136 << 8) | 3)  # fmt: skip
    return 40
