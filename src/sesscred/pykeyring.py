# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""python-keyring backend: Python programs asking sesscred (DESIGN §12.11).

Programs that use the ``keyring`` library (twine, poetry, pip with a
private index, your own scripts) get their credentials through
sesscred's policy, cache, stores and dialogs when this backend is
selected:

- per user, in ``~/.config/python_keyring/keyringrc.cfg``::

      [backend]
      default-keyring = sesscred.pykeyring.SesscredKeyring

- per command: ``PYTHON_KEYRING_BACKEND=sesscred.pykeyring.SesscredKeyring``.

Its priority is negative, so keyring never chooses it, or chains it
after other backends, on its own: installing sesscred changes nothing
until it is selected. Requires the ``keyring`` package (the ``keyring``
extra); this module is imported only by keyring, through the
``keyring.backends`` entry point.

Mapping: the *service* is the sesscred domain and the *username* the
user. ``set_password`` caches the credential and offers to save it like
one typed in a sesscred dialog. ``delete_password`` forgets the cached
entry (never anything in a store) and remembers its password as
refused: the next lookup within ten minutes asks the user to type it
and offers to update the store item it came from, and until logout a
store still returning it is skipped. Lookups are not retry-guessed
(keyring programs ask repeatedly in normal use).
"""

import os

from keyring.backend import KeyringBackend
from keyring.credentials import SimpleCredential
from keyring.errors import KeyringError, PasswordDeleteError, PasswordSetError

from .errors import SesscredError


class SesscredKeyring(KeyringBackend):
    """The sesscred keyring backend.

    The requester sesscred shows and checks is the calling Python
    program itself.
    """

    #: Below zero, so it is used only when selected explicitly (see the
    #: module).
    priority = -1

    def _engine(self):
        from .config import load
        from .engine import Engine

        return Engine(load(), start_pid=os.getpid())

    def _get(self, service, username):
        try:
            from .refusals import origin, signal_user, take_retry
            from .values import check_user

            engine = self._engine()
            signal = take_retry("keyring", service, check_user(username))
            return engine.get(
                service,
                signal_user(signal, username),
                retry=signal is not None,
                refused_from=origin(signal),
            ).credential
        except SesscredError as e:
            raise KeyringError(str(e)) from None

    def get_password(self, service, username):
        """Return the password, asking the user if needed; None if there
        is none (not found, cancelled or refused)."""
        cred = self._get(service, username)
        return cred.password if cred is not None else None

    def get_credential(self, service, username):
        """Return a credential; ``username`` may be None (sesscred, its
        stores or the user then choose it)."""
        cred = self._get(service, username)
        if cred is None:
            return None
        return SimpleCredential(cred.user, cred.password)

    def set_password(self, service, username, password):
        """Cache the credential and offer to save it (DESIGN §7a).

        Raises:
            keyring.errors.PasswordSetError: The requester is denied or
                the value is invalid.
        """
        try:
            result = self._engine().put(service, username, password)
        except SesscredError as e:
            raise PasswordSetError(str(e)) from None
        if not result.ok:
            raise PasswordSetError(result.message)

    def delete_password(self, service, username):
        """Forget the cached entry and remember its password as refused:
        the next lookup within ten minutes is a retry.

        Raises:
            keyring.errors.PasswordDeleteError: Nothing was cached for it.
        """
        try:
            from .refusals import mark_retry
            from .values import check_user

            engine = self._engine()
            removed = engine.refuse(service, username)
            if removed is not None:
                # The entry is gone: the retry needs to know where the
                # password came from to offer to update it.
                mark_retry(
                    "keyring",
                    service,
                    check_user(username),
                    origin=(removed.source, removed.entry, removed.ref),
                )
        except SesscredError as e:
            raise PasswordDeleteError(str(e)) from None
        if removed is None:
            raise PasswordDeleteError("not in the sesscred cache")
