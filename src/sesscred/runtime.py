# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Private directories, file locks and private files (DESIGN §12.5).

sesscred keeps two directories, both mode 0700 and checked (not just
created so) before use:

- the *runtime directory* (:func:`runtime_dir`) for lock files and
  askpass retry state, which disappear at logout with
  ``$XDG_RUNTIME_DIR``;
- the *state directory* (:func:`state_dir`) for persistent data such as
  the KeePassXC association.

Passwords are never written to either.
"""

import errno
import fcntl
import os
import stat
import tempfile
import time
from pathlib import Path

from .errors import SessionError


def _check_dir(path):
    """Raise SessionError unless ``path`` is a real directory (not a
    symlink) owned by the user with no group or other access."""
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        raise SessionError(f"{path} is not a directory (or is a symlink)")
    if st.st_uid != os.getuid():
        raise SessionError(f"{path} is not owned by you")
    if st.st_mode & 0o077:
        raise SessionError(
            f"{path} is accessible by group or others; fix it with: "
            f"chmod 700 {path}"
        )


def private_dir(path):
    """Create a private directory if needed and check that it is private.

    Missing parents are created with mode 0700 too. An existing
    directory is never repaired: if someone else owns it, or it is a
    symlink, or it is accessible by others, sesscred refuses to use it
    (a classic attack on predictable names under ``/tmp``).

    Args:
        path: The directory.

    Returns:
        The directory, as a ``pathlib.Path``.

    Raises:
        sesscred.errors.SessionError: The directory is not private, or
            cannot be created or checked.
    """
    path = Path(path)
    try:
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
        except FileNotFoundError:
            os.makedirs(path.parent, 0o700, exist_ok=True)
            try:
                os.mkdir(path, 0o700)
            except FileExistsError:
                pass
        _check_dir(path)
    except OSError as e:
        raise SessionError(f"cannot use {path}: {e.strerror or e}") from None
    return path


def runtime_dir():
    """Return the private runtime directory, creating it if needed.

    Returns:
        ``$XDG_RUNTIME_DIR/sesscred``, or ``/tmp/sesscred-UID`` when
        ``$XDG_RUNTIME_DIR`` is unset, as a ``pathlib.Path``.

    Raises:
        sesscred.errors.SessionError: The directory is not private.
    """
    base = os.environ.get("XDG_RUNTIME_DIR")
    if base and os.path.isabs(base) and os.path.isdir(base):
        return private_dir(Path(base) / "sesscred")
    return private_dir(Path(tempfile.gettempdir()) / f"sesscred-{os.getuid()}")


def state_dir():
    """Return the private state directory, creating it if needed.

    Returns:
        ``$XDG_STATE_HOME/sesscred``, normally
        ``~/.local/state/sesscred``, as a ``pathlib.Path``.

    Raises:
        sesscred.errors.SessionError: The directory is not private.
    """
    base = os.environ.get("XDG_STATE_HOME")
    if not base or not os.path.isabs(base):
        base = os.path.join(os.path.expanduser("~"), ".local", "state")
    return private_dir(Path(base) / "sesscred")


def source_state_dir(instance, type_name):
    """Return the private state directory of a source instance.

    The instance named like its type (``[source.keepassxc]``, or no
    table) uses :func:`state_dir` itself, as in sesscred 0.1; another
    instance gets ``state_dir()/source/NAME``.

    Args:
        instance: The instance name.
        type_name: Its type name.

    Raises:
        sesscred.errors.SessionError: A directory is not private.
    """
    base = state_dir()
    if instance == type_name:
        return base
    return private_dir(private_dir(base / "source") / instance)


class LockTimeout(SessionError):
    """Waiting for a lock took too long."""


class FileLock:
    """An exclusive ``flock`` on a file, with a timeout.

    Usable as a context manager. The lock file is created empty (mode
    0600, never following a symlink) and never removed: removing lock
    files races with other processes locking them. The lock is released
    when the file is closed, including when the process dies.

    Args:
        path: Lock file.
        timeout: Seconds to wait for the lock.
        what: Description used in the timeout message.
    """

    def __init__(self, path, timeout, what="lock"):
        self.path = Path(path)
        self.timeout = timeout
        self.what = what
        self._fd = None

    def acquire(self):
        """Take the lock, polling until the timeout.

        Returns:
            FileLock: ``self``.

        Raises:
            LockTimeout: The lock was not obtained in time.
            sesscred.errors.SessionError: The lock file cannot be opened.
        """
        try:
            fd = os.open(
                self.path,
                os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
            )
        except OSError as e:
            raise SessionError(
                f"cannot open the lock file {self.path}: {e.strerror or e}"
            ) from None
        deadline = time.monotonic() + self.timeout
        delay = 0.02
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as e:
                if e.errno not in (errno.EAGAIN, errno.EACCES):
                    os.close(fd)
                    raise SessionError(
                        f"cannot lock {self.path}: {e.strerror}"
                    ) from None
            if time.monotonic() >= deadline:
                os.close(fd)
                raise LockTimeout(f"timed out waiting for the {self.what}")
            time.sleep(delay)
            delay = min(delay * 2, 0.25)
        self._fd = fd
        return self

    def release(self):
        """Release the lock; harmless if it is not held."""
        if self._fd is not None:
            os.close(self._fd)  # closing releases the flock
            self._fd = None

    def __enter__(self):
        return self.acquire()

    def __exit__(self, *exc):
        self.release()


def write_private(path, data):
    """Atomically replace a file with private content.

    The data is written to a temporary file (mode 0600) in the same
    directory, synced, and renamed over ``path``, so readers see either
    the old or the new content, never a partial file.

    Args:
        path: Destination file; its directory must exist.
        data: Content, as ``bytes``.

    Raises:
        OSError: The file cannot be written; no temporary file is left.
    """
    path = Path(path)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_private(path):
    """Read a private file, checking that it is still private.

    Args:
        path: The file (a symlink is refused).

    Returns:
        bytes or None: The content, or None if the file does not exist.

    Raises:
        sesscred.errors.SessionError: The file is not owned by the user
            or is accessible by others.
        OSError: The file cannot be read.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise SessionError(f"{path} is not private to you")
        return f.read()
