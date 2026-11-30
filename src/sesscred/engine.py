# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The query flow (DESIGN §5).

:class:`Engine` ties the configuration, the cache, the sources, the
dialogs and the requester together and runs one query at a time:

1. resolve the policy and identify the requester; deny a blocked one;
2. with ``retry``, forget the cached entry and ask the user;
3. on a cache hit, confirm if the policy says so and return it;
4. on a miss, under the session lock, ask each source in order, then
   the user; confirm and cache as the policy says.

A refused confirmation ends the query: it never falls through to
another source or to the password dialog. The public entry points are
the functions of :mod:`sesscred`; this class is internal.
"""

import dataclasses
import enum
import functools
import time
import logging
import os
from dataclasses import dataclass
from typing import NamedTuple, Optional

from . import prompt as prompts
from .cache import make_entry, open_cache
from .errors import BackendError, SourceUnavailable
from .policy import Decision, decide
from .process import (
    is_alive,
    is_interactive_shell,
    process_chain,
    read_process,
    requester_chain,
)
from .requester import Requester, matching
from .runtime import FileLock, runtime_dir, source_state_dir
from .config import ANY_WRITER
from .prompt import CHOICE, Field
from .sources import Conflict, SourceContext, capabilities
from .values import check_domain, check_user, display

log = logging.getLogger("sesscred")

#: Title of every dialog.
TITLE = "sesscred"
#: Seconds added to the longest lock hold when waiting for the lock.
LOCK_GRACE = 30
#: Waits a source may make for its own user interface in one query
#: (KeePassXC: unlock, connection approval, entry access).
SOURCE_WAITS = 3
#: Dialogs one query may show under the lock (kdialog asks the user
#: and the password separately; or a confirmation).
LOCK_DIALOGS = 2
#: Further dialogs when the configuration has ``save`` sources: the save
#: form or update question (kdialog: one dialog per field).
SAVE_DIALOGS = 4


class Credential(NamedTuple):
    """A user and password, as returned by
    :func:`sesscred.get_credentials`.

    A named tuple, so ``user, password = cred`` works. Its ``repr()``
    hides the password.
    """

    #: The user name (may be empty).
    user: str
    #: The password.
    password: str

    def __repr__(self):
        return f"Credential(user={self.user!r}, password='********')"


class Status(enum.Enum):
    """How a query ended."""

    #: A credential was returned.
    OK = "ok"
    #: No source had it and the user could not be asked.
    NOT_FOUND = "not found"
    #: The user cancelled the dialog, or it timed out.
    CANCELLED = "cancelled"
    #: The requester is blocked, or the user refused the release.
    DENIED = "denied"
    #: The store could not save the credential (:meth:`Engine.save`).
    FAILED = "failed"


@dataclass
class Result:
    """The outcome of :meth:`Engine.get`."""

    #: How the query ended.
    status: Status
    #: The credential when ``status`` is OK, else None.
    credential: Optional[Credential] = None
    #: Why there is no credential, for the user.
    message: str = ""
    #: ``"cache"``, a source name or ``"prompt"`` when OK.
    source: Optional[str] = None

    @property
    def ok(self):
        """True if a credential was returned."""
        return self.status is Status.OK


_UNSET = object()
#: What :meth:`Engine._offer_save` returns when nothing was written.
_DECLINED, _FAILED = "declined", "failed"
#: Cache origin of a credential stored nowhere but the cache.
_TYPED = ("prompt", None, None, None)

#: The save form's choice of when to write (DESIGN §7a).
WHEN_WORKS, WHEN_NOW = "when it works", "now"
#: Seconds a requester that asks again on a wrong password (sudo, ssh)
#: must keep running, without asking again, for its password to count
#: as accepted.
SETTLE = 10
#: Attempts sudo (``passwd_tries``) and ssh (``NumberOfPasswordPrompts``)
#: allow by default: ending after the last one is not evidence.
TRIES = 3


@dataclass(frozen=True)
class Asker:
    """The process a query answers, for pending saves.

    Attributes:
        pid: Its process ID.
        start: Its start time (``/proc/PID/stat``), so a reused PID is
            not mistaken for it.
        retries: It asks again when the password is wrong (sudo, ssh
            through the askpass helper).
        attempt: Which of its attempts this is (1 for the first).
        interactive: It is an interactive shell: the user typed the
            command, so the save form suggests saving at once.
    """

    pid: int
    start: int
    retries: bool = False
    attempt: int = 1
    interactive: bool = False


def current_requester(config, start_pid):
    """Identify the requester starting at a process.

    Args:
        config: The :class:`~sesscred.config.Config` (wrappers and
            requester definitions).
        start_pid: The nearest process to consider.

    Returns:
        Requester: The requester chain and the matching definitions.
    """
    raw = process_chain(start_pid)
    chain = requester_chain(raw, config.wrappers)
    return Requester(
        tuple(chain), tuple(matching(config.definitions, chain)), tuple(raw)
    )


class Engine:
    """Runs queries against one configuration and cache.

    Collaborators are created on first use. Tests and embedding
    programs can inject them instead.

    Args:
        config: The :class:`~sesscred.config.Config`.
        name: Cache name; default ``config.name``.
        start_pid: Where requester identification starts: the parent
            for the command and askpass helper, the calling process for
            the library (the default).
        cache: A :class:`~sesscred.cache.Cache` to use instead of
            opening the configured backend.
        prompter: A :class:`~sesscred.prompt.Prompter`, or None for "no
            dialog can be shown"; default: chosen from ``prompt.ui``.
        requester: A :class:`~sesscred.requester.Requester` to use
            instead of reading ``/proc``.
        sources: Mapping of source name to class, instead of the
            installed plug-ins.
        asker: The :class:`Asker`, when the caller knows more than
            ``start_pid`` (the askpass helper); default ``start_pid``,
            not retrying.

    An engine is not thread-safe; use one per query or per thread.
    """

    def __init__(
        self,
        config,
        *,
        name=None,
        start_pid=None,
        cache=None,
        prompter=_UNSET,
        requester=None,
        sources=None,
        asker=None,
    ):
        self.config = config
        self.name = name or config.name
        self.start_pid = start_pid or os.getpid()
        self._cache = cache
        self._prompter = prompter
        self._requester = requester
        self._source_classes = sources
        self._sources = {}
        self._asker = asker

    # Collaborators -------------------------------------------------------

    @property
    def cache(self):
        """The cache, opened on first use.

        Raises:
            sesscred.errors.SessionError: It cannot be used here.
        """
        if self._cache is None:
            self._cache = open_cache(self.config.backend, self.name)
        return self._cache

    @property
    def prompter(self):
        """The dialog to use, chosen on first use; None if none is usable."""
        if self._prompter is _UNSET:
            self._prompter = prompts.select(self.config.ui)
            log.debug(
                "dialog: %s",
                self._prompter.name if self._prompter else "none usable",
            )
        return self._prompter

    @property
    def requester(self):
        """The current :class:`~sesscred.requester.Requester`, read from
        ``/proc`` on first use."""
        if self._requester is None:
            self._requester = current_requester(self.config, self.start_pid)
        return self._requester

    @property
    def asker(self):
        """The :class:`Asker` (from ``start_pid`` unless given), or None
        if that process cannot be read."""
        if self._asker is None:
            proc = read_process(self.start_pid)
            if proc is not None:
                self._asker = Asker(
                    proc.pid, proc.start,
                    interactive=is_interactive_shell(proc),
                )  # fmt: skip
        return self._asker

    def _source(self, name):
        """Return the source instance ``name``, creating it on first use.

        Raises:
            sesscred.errors.SourceUnavailable: Its type is not installed.
        """
        if name in self._sources:
            return self._sources[name]
        type_name = self.config.source_type(name)
        if self._source_classes is not None:
            cls = self._source_classes.get(name)
            if cls is None:
                cls = self._source_classes.get(type_name)
        else:
            cls = self.config.source_class(name)
        if cls is None:
            raise SourceUnavailable(f'source "{name}" is not installed')
        if not cls.type:
            cls.type = type_name  # an injected class, as register() does
        if not cls.name:
            cls.name = cls.type
        context = SourceContext(
            timeout=self.config.timeout,
            state_dir=functools.partial(source_state_dir, name, cls.type),
            runtime_dir=runtime_dir,
            name=name,
        )
        src = cls(self.config.source_settings(name, cls), context)
        src.name = name  # also for a plug-in not calling Source.__init__
        self._sources[name] = src
        return src

    def close(self):
        """Close the sources created by the last query."""
        for name, src in self._sources.items():
            try:
                src.close()
            except Exception as e:
                log.debug("closing source %s: %s", name, e)
        self._sources.clear()

    def lock_wait(self):
        """Seconds to wait for the session lock.

        Another query may hold it while each of its sources waits for
        its own user interface (:data:`SOURCE_WAITS` times the source's
        ``timeout`` setting, else the dialog timeout) and then through
        :data:`LOCK_DIALOGS` dialogs, plus :data:`SAVE_DIALOGS` when
        the configuration can offer to save. Its policy is unknown, so
        every source the configuration names counts.
        """
        cfg = self.config
        names = set(cfg.defaults.get("sources", ()))
        saving = set(cfg.defaults.get("save", ()))
        for block in cfg.blocks:
            names.update(block.settings.get("sources", ()))
            saving.update(block.settings.get("save", ()))
        names |= saving
        dialogs = LOCK_DIALOGS + (SAVE_DIALOGS if saving else 0)
        waits = 0
        for name in names:
            timeout = cfg.source_settings(name).get("timeout")
            if not isinstance(timeout, int) or timeout <= 0:
                timeout = cfg.timeout
            waits += SOURCE_WAITS * timeout
        return waits + dialogs * cfg.timeout + LOCK_GRACE

    def lock(self):
        """Return the session lock serialising "miss, ask, store".

        Two scripts asking for credentials at the same time thus cause
        one dialog at a time; the second then finds the first one's
        credential in the cache. May create the cache's storage; when
        that fails, a lock named after the cache name is used, so the
        query still runs (storing is only a warning).
        """
        try:
            lock_id = self.cache.lock_id()
        except BackendError as e:
            log.debug("cache storage unavailable: %s", e)
            lock_id = f"{self.config.backend}-{self.name}"
        return FileLock(
            runtime_dir() / f"cache-{lock_id}.lock",
            self.lock_wait(),
            "lock held by another sesscred dialog",
        )

    # Dialog requests ---------------------------------------------------------

    def _request(self, message, details=(), user=None, domain=None, **kw):
        """Build a dialog request that also shows who is asking."""
        return prompts.Request(
            title=TITLE,
            message=message,
            domain=domain,
            user=user,
            details=tuple(details) + tuple(self.requester.describe()),
            timeout=self.config.timeout,
            **kw,
        )

    def _form_prompter(self):
        """The dialog for a save form: yad, which can pre-fill fields,
        when zenity was chosen and yad is configured and usable."""
        prompter = self.prompter
        if (
            prompter is not None
            and prompter.name == "zenity"
            and "yad" in self.config.ui
        ):
            yad = prompts.prompter_classes()["yad"]
            if yad.usable():
                return yad()
        return prompter

    def _confirm(self, domain, user, origin):
        """Ask whether to release a credential; False unless "yes"."""
        prompter = self.prompter
        if prompter is None:
            log.warning("confirmation required but no dialog can be shown")
            return False
        req = self._request(
            f"Allow access to the password of {display(user, 60)!s} "
            f"for {display(domain, 120)}?",
            [f"From: {origin}"],
        )
        answer = prompter.confirm(req)
        log.debug("confirmation: %s", "allowed" if answer else "refused")
        return answer

    # Query -------------------------------------------------------------------

    def get(self, domain, user=None, *, retry=False, interactive=True):
        """Run the query flow for one credential.

        May read ``/proc``, the cache and the configured sources, and
        show dialogs; stores in the cache as the policy allows.

        Args:
            domain: The domain (``str`` or UTF-8 ``bytes``).
            user: The user, or None.
            retry: The previous credential was wrong: forget it, skip
                the sources and ask the user.
            interactive: False forbids asking the user to type it;
                confirmations the policy requires are still asked.

        Returns:
            Result: Never raises for "no credential"; see
            :class:`Status`.

        Raises:
            sesscred.errors.UsageError: Invalid domain or user.
            sesscred.errors.SessionError: The cache cannot be used, or
                the lock could not be obtained in time.
        """
        domain = check_domain(domain)
        user = check_user(user)
        try:
            return self._get(domain, user, retry, interactive)
        finally:
            self.close()

    def _get(self, domain, user, retry, interactive):
        """:meth:`get` after argument checks."""
        res = self.config.resolve(domain, user)
        policy = res.policy
        user = res.user
        req = self.requester
        if res.block:
            log.debug("matching block: %s", res.block.describe())
        else:
            log.debug("no matching block: using [defaults]")
        log.debug(
            "requester: %s",
            ", ".join(sorted(req.names)) or "(no definition matches)",
        )
        if decide(policy, req.names, typed=True) is Decision.DENY:
            return Result(Status.DENIED, message="requester is blocked")

        cache = self.cache
        self._settle()
        if retry:
            old = cache.get(domain, user)
            if old is not None:
                cache.remove(old.domain, old.user)
                user = old.user
                log.debug("retry: forgot the cached entry")
            with self.lock():
                return self._ask_user(res, user, interactive, previous=old)

        hit = cache.get(domain, user)
        if hit is not None:
            return self._release_cached(hit, res)
        log.debug("cache: miss")
        with self.lock():
            hit = cache.get(domain, user)
            if hit is not None:
                return self._release_cached(hit, res, locked=True)
            result = self._from_sources(res, user)
            if result is not None:
                return result
            return self._ask_user(res, user, interactive)

    def _release_cached(self, hit, res, locked=False):
        """Release a cached entry after the policy's confirmation.

        A pending save made for a script is written now if another
        process reuses the entry (DESIGN §7a).
        """
        log.debug("cache: hit (from %s)", hit.source)
        decision = decide(res.policy, self.requester.names)
        if decision is Decision.ASK:
            origin = "the session cache"
            if hit.entry:
                origin += f" ({hit.source}: {hit.entry})"
            if not self._confirm(hit.domain, hit.user, origin):
                return Result(Status.DENIED, message="refused")
        pending = hit.pending or {}
        if pending.get("kind") == "reuse" and self._same_asker(pending):
            log.debug(
                "pending save to %s: waiting (asked by the same process "
                "that typed it; another process must reuse it, or run "
                "'sesscred save %s')",
                pending.get("to"), hit.domain,
            )  # fmt: skip
        elif pending.get("kind") == "reuse":
            log.debug("pending save: reused by another process")
            if locked:
                self._commit(hit)
            else:
                with self.lock():
                    self._commit(hit)
        return Result(
            Status.OK, Credential(hit.user, hit.password), source="cache"
        )

    def _from_sources(self, res, user):
        """Ask the policy's sources in order; None if none had it.

        A source's failure is logged and the next one is asked; a
        refused confirmation returns a DENIED result at once.
        """
        policy = res.policy
        for name in policy.sources:
            try:
                src = self._source(name)
                if "read" not in capabilities(type(src)):
                    raise SourceUnavailable("this source cannot read")
                found = src.find(res.domain, user, res.lookups.get(name))
            except SourceUnavailable as e:
                log.warning("%s: %s", name, e)
                continue
            except Exception as e:  # a broken plug-in must not stop us
                # Not its message, which might contain secrets.
                log.warning("%s failed: %s", name, type(e).__name__)
                continue
            if found is None:
                log.debug("%s: nothing found", name)
                continue
            try:
                if not isinstance(found.user, str):
                    raise ValueError("not a string")
                found_user = check_user(found.user)
            except ValueError:
                log.warning("%s returned an invalid user name", name)
                continue
            if not isinstance(found.password, str):
                log.warning("%s returned an invalid password", name)
                continue
            log.debug("%s: found %s", name, found.entry or "an entry")
            if decide(policy, self.requester.names) is Decision.ASK:
                origin = name + (f": {found.entry}" if found.entry else "")
                if not self._confirm(res.domain, found_user, origin):
                    return Result(Status.DENIED, message="refused")
            ref = found.ref if isinstance(found.ref, str) else None
            self._store(
                res, found_user, found.password, name, found.entry, ref
            )
            return Result(
                Status.OK, Credential(found_user, found.password), source=name
            )
        return None

    def _ask_user(self, res, user, interactive, previous=None):
        """Ask the user to type the credential, if allowed; then offer
        to store it (:meth:`_offer_write`).

        Args:
            previous: The cache entry a retry forgot, or None.
        """
        if not res.policy.input:
            return Result(
                Status.NOT_FOUND, message="not found; typing it is disabled"
            )
        if not interactive:
            return Result(Status.NOT_FOUND, message="not found")
        prompter = self.prompter
        if prompter is None:
            return Result(
                Status.NOT_FOUND, message="not found and no dialog available"
            )
        if user is None:
            message = f"User and password for {display(res.domain, 120)}"
        else:
            message = (
                f"Password of {display(user, 60)} for "
                f"{display(res.domain, 120)}"
            )
        answer = prompter.ask_credentials(
            self._request(message, user=user, domain=res.domain)
        )
        if answer is None:
            return Result(Status.CANCELLED, message="cancelled")
        try:
            typed_user = check_user(answer.user)
        except ValueError as e:
            return Result(Status.CANCELLED, message=str(e))
        source, entry, ref, pending = self._offer_write(
            res, typed_user, answer.password, previous
        )
        self._store(res, typed_user, answer.password, source, entry, ref,
                    pending)  # fmt: skip
        return Result(
            Status.OK, Credential(typed_user, answer.password), source="prompt"
        )

    # Writing to sources (DESIGN §7a) ------------------------------------

    def _writer(self, name):
        """Return the source ``name`` if it can write now, else None
        (logged)."""
        try:
            src = self._source(name)
        except SourceUnavailable as e:
            log.warning("%s: %s", name, e)
            return None
        if "write" not in capabilities(type(src)):
            log.warning("%s cannot store credentials", name)
            return None
        return src

    def _write(self, name, action, call):
        """Run a write; return its :class:`~sesscred.sources.Saved`, or
        None after logging why it failed (never the exception's text
        for unexpected errors, which might contain the secret)."""
        try:
            return call()
        except Conflict as e:
            log.warning("%s: not %s: %s", name, action, e)
        except SourceUnavailable as e:
            log.warning("%s: not %s: %s", name, action, e)
        except Exception as e:  # a broken plug-in must not stop us
            log.warning("%s: not %s: %s", name, action, type(e).__name__)
        return None

    def _offer_write(self, res, user, password, previous, works=False,
                     given=False):  # fmt: skip
        """Offer to store a credential the user just typed.

        After a retry whose forgotten entry came from a ``save`` source
        and names its item, offer to update that item (F3); otherwise
        offer a save form for the first usable ``save`` source (F2).
        Nothing is written without a "yes"; a failed write is a
        warning, and the credential is returned anyway.

        Args:
            works: The credential is known to work (git's ``store``):
                save at once, no "when it works".
            given: It was given by a program (:meth:`put`), not typed.

        Returns:
            tuple: (source, entry, ref, pending) for the cache entry:
            where the credential now lives, or ``("prompt", None, None,
            PENDING)`` with the pending save, if any.
        """
        policy = res.policy
        if self.prompter is None:
            return _TYPED
        if (
            previous is not None
            and previous.ref
            and previous.source in policy.save
            and previous.user == user
        ):
            writer = self._writer(previous.source)
            if writer is not None:
                return self._offer_update(res, user, password, previous,
                                          writer)  # fmt: skip
        picked = self._choose(res, user, self._targets(policy.save))
        if picked is None:
            return _TYPED
        written = self._offer_save(res, user, password, *picked,
                                   works=works, given=given)  # fmt: skip
        if written is None or written in (_DECLINED, _FAILED):
            return _TYPED
        return written

    def _targets(self, names):
        """Expand ``save`` names: :data:`~sesscred.config.ANY_WRITER`
        becomes every source instance that can store credentials."""
        out = []
        for name in names:
            if name == ANY_WRITER:
                out += [
                    n
                    for n, _, cls in self.config.source_instances()
                    if "write" in capabilities(cls)
                ]
            else:
                out.append(name)
        return list(dict.fromkeys(out))

    def _choose(self, res, user, names, cached=False):
        """Pick the source to save to.

        With one usable source, that one; with several, a form asks
        ("Save to", the first pre-selected).

        Returns:
            tuple or None: ``(name, writer)``, or None when none is
            usable or the user declined.
        """
        usable = []
        for name in names:
            writer = self._writer(name)
            if writer is not None:
                usable.append((name, writer))
        if len(usable) <= 1:
            return usable[0] if usable else None
        choices = tuple(name for name, _ in usable)
        what = "cached" if cached else "you just typed"
        req = self._request(
            f"Save the password {what} for {display(user, 60) or '(no user)'}"
            f" on {display(res.domain, 120)}? Choose where.",
            accept="Next",
            reject="Don't save",
        )
        prompter = self._form_prompter()
        field = Field("to", "Save to", choices[0], kind=CHOICE,
                      choices=choices, required=True, strict=True)  # fmt: skip
        values = prompter.ask_form(req, [field]) if prompter else None
        if values is None:
            log.debug("save: no destination chosen")
            return None
        return values["to"], dict(usable)[values["to"]]

    def _offer_update(self, res, user, password, previous, writer):
        """Ask whether to update the item a wrong password came from."""
        name = previous.source
        where = name + (f" ({previous.entry})" if previous.entry else "")
        req = self._request(
            f"Update the password of {display(user, 60)} for "
            f"{display(res.domain, 120)} in {display(where, 120)}?",
            ["The password you just typed replaces the stored one."],
            accept="Update",
            reject="Keep",
        )
        if not self.prompter.confirm(req):
            log.debug("%s: update declined", name)
            return _TYPED
        saved = self._write(
            name,
            "updated",
            lambda: writer.update(previous.ref, res.domain, user, password,
                                  res.lookups.get(name)),
        )  # fmt: skip
        if saved is None:
            return _TYPED
        log.debug("%s: updated %s", name, saved.entry or "the item")
        return (name, saved.entry or previous.entry,
                saved.ref or previous.ref, None)  # fmt: skip

    def _offer_save(self, res, user, password, name, writer, cached=False,
                    works=False, given=False):  # fmt: skip
        """Show the save form of ``writer`` and save on "Save".

        The form of a credential just typed (and cached) also asks
        *when* to save: :data:`WHEN_WORKS` (the default) only records a
        pending save (:meth:`_pending`), written once there is evidence
        the password works; :data:`WHEN_NOW` writes at once.

        Returns:
            (source, entry, ref, pending) when saved or pending;
            :data:`_DECLINED` or :data:`_FAILED` when nothing was
            written; None when the source cannot build its form (try
            the next one).
        """
        lookup = res.lookups.get(name)
        try:
            fields = list(writer.save_fields(res.domain, user, lookup))
        except SourceUnavailable as e:
            log.warning("%s: %s", name, e)
            return None
        except Exception as e:
            log.warning("%s failed: %s", name, type(e).__name__)
            return None
        deferrable = not cached and not works and res.policy.store
        if deferrable:
            # Typed at a shell prompt, nothing else will show that it
            # worked: suggest saving at once.
            asker = self.asker
            first = (WHEN_NOW if asker is not None and asker.interactive
                     else WHEN_WORKS)  # fmt: skip
            fields.append(Field("when", "Save", first, kind=CHOICE,
                                choices=(WHEN_WORKS, WHEN_NOW)))  # fmt: skip
        what = ("cached" if cached else "just given to sesscred" if given
                else "you just typed")  # fmt: skip
        req = self._request(
            f"Save the password {what} for {display(user, 60) or '(no user)'}"
            f" on {display(res.domain, 120)} in {display(name, 60)}?",
            accept="Save",
            reject="Don't save",
        )
        prompter = self._form_prompter()
        values = prompter.ask_form(req, fields) if prompter else None
        if values is None:
            log.debug("%s: not saved (declined)", name)
            return _DECLINED
        when = values.pop("when", WHEN_NOW)
        if deferrable and when != WHEN_NOW:
            log.debug("%s: will be saved once the password works", name)
            return ("prompt", None, None, self._pending(name, values))
        saved = self._write(
            name,
            "saved",
            lambda: writer.save(res.domain, user, password, lookup, values),
        )
        if saved is None:
            return _FAILED
        log.debug("%s: saved %s", name, saved.entry or "the item")
        return (name, saved.entry, saved.ref, None)

    def put(self, domain, user, password, *, works=False, known=False):
        """Take a credential from a program: cache it and offer to save
        it, as if the user had typed it.

        Used by the python-keyring backend (``set_password``) and the
        git credential helper (``store``). When the same credential is
        already cached, nothing is asked; with ``works`` its pending
        save is written at once (git only stores what worked).

        Args:
            domain: The domain.
            user: The user (None means empty).
            password: The password.
            works: The credential is known to work.
            known: Act only if sesscred already has this very
                credential cached (git's ``store`` also reports
                credentials that other helpers gave): otherwise
                nothing is cached or asked.

        Returns:
            Result: OK (no credential, ``source`` where it is now
            stored), or DENIED for a blocked requester.
        """
        domain = check_domain(domain)
        user = check_user(user) or ""
        if not isinstance(password, str):
            raise TypeError("password must be a string")
        try:
            return self._put(domain, user, password, works, known)
        finally:
            self.close()

    def _put(self, domain, user, password, works, known=False):
        """:meth:`put` after argument checks."""
        res = self.config.resolve(domain, user)
        if decide(res.policy, self.requester.names, typed=True) is (
            Decision.DENY
        ):
            return Result(Status.DENIED, message="requester is blocked")
        self._settle()
        with self.lock():
            hit = self.cache.get(domain, user)
            if known and (hit is None or hit.password != password):
                log.debug("not a credential sesscred gave: ignored")
                return Result(Status.NOT_FOUND, message="not from sesscred")
            if hit is not None and hit.password == password:
                if works and hit.pending:
                    log.debug("pending save: the credential worked")
                    return Result(
                        Status.OK, source=self._commit(hit) or hit.source
                    )
                return Result(Status.OK, source=hit.source)
            source, entry, ref, pending = self._offer_write(
                res, user, password, hit, works=works, given=True
            )
            self._store(res, user, password, source, entry, ref, pending)
            return Result(Status.OK, source=source)

    def save(self, domain, user=None, *, to=None):
        """Store a cached credential in a source (F4), after its save
        form.

        Args:
            domain: The domain.
            user: The user, or None for the domain's cached entry.
            to: The source instance; default the policy's first
                ``save`` source.

        Returns:
            Result: OK with ``source`` set when saved (no credential);
            NOT_FOUND when nothing is cached or no source can store it;
            CANCELLED when the form was cancelled; DENIED for a blocked
            requester; FAILED when the store refused.
        """
        domain = check_domain(domain)
        user = check_user(user)
        try:
            return self._save(domain, user, to)
        finally:
            self.close()

    def _save(self, domain, user, to):
        """:meth:`save` after argument checks."""
        res = self.config.resolve(domain, user)
        if decide(res.policy, self.requester.names, typed=True) is (
            Decision.DENY
        ):
            return Result(Status.DENIED, message="requester is blocked")
        targets = (
            [to] if to else self._targets(res.policy.save or [ANY_WRITER])
        )
        with self.lock():
            hit = self.cache.get(domain, res.user)
            if hit is None:
                return Result(Status.NOT_FOUND, message="not in the cache")
            if hit.pending and (not to or to == hit.pending.get("to")):
                source = self._commit(hit)
                if source is None:
                    return Result(
                        Status.FAILED, message="the pending save failed"
                    )
                return Result(Status.OK, source=source)
            if not targets:
                return Result(
                    Status.NOT_FOUND, message="no source can store credentials"
                )
            if self.prompter is None:
                return Result(
                    Status.CANCELLED, message="no dialog can be shown"
                )
            picked = self._choose(res, hit.user, targets, cached=True)
            if picked is None:
                return Result(
                    Status.CANCELLED, message="not saved (no source chosen)"
                )
            name, writer = picked
            written = self._offer_save(
                res, hit.user, hit.password, name, writer, cached=True
            )
            if written is None:
                return Result(
                    Status.FAILED, message=f"{name} cannot be used now"
                )
            if written == _DECLINED:
                return Result(Status.CANCELLED, message="not saved")
            if written == _FAILED:
                return Result(
                    Status.FAILED, message=f"{name} could not save it"
                )
            source, entry, ref, _ = written
            self._restore(hit, source, entry, ref)
            return Result(Status.OK, source=source)

    # Pending saves (DESIGN §7a) -------------------------------------------

    def _pending(self, name, values):
        """A pending save of the current query's credential to ``name``."""
        asker = self.asker
        return {
            "to": name,
            "values": dict(values),
            "kind": "exit" if asker and asker.retries else "reuse",
            "pid": asker.pid if asker else 0,
            "start": asker.start if asker else 0,
            "attempt": asker.attempt if asker else 1,
            "at": time.time(),
        }

    def _same_asker(self, pending):
        """True if the current query answers the process that made the
        pending save."""
        asker = self.asker
        return asker is not None and (asker.pid, asker.start) == (
            pending.get("pid"),
            pending.get("start"),
        )

    def _verdict(self, pending, now):
        """Judge a pending save made for sudo or ssh.

        Returns:
            True (it works: write), False (discard) or None (wait).
        """
        if self._same_asker(pending):
            return None  # it is asking again right now: a retry, if any
        pid, start = pending.get("pid"), pending.get("start")
        if not isinstance(pid, int) or not isinstance(start, int):
            return False
        if is_alive(pid, start):
            return True if now - pending.get("at", now) >= SETTLE else None
        # It ended without asking again: accepted, unless that was its
        # last attempt (then it gave up).
        return pending.get("attempt", 1) < TRIES

    def _settle(self):
        """Write or discard the pending saves that sudo or ssh decided.

        Runs at the start of each query when the configuration can
        save; reads no passwords unless an entry has a pending save.
        """
        cfg = self.config
        if not cfg.defaults.get("save") and not any(
            b.settings.get("save") for b in cfg.blocks
        ):
            return
        try:
            waiting = [e for e in self.cache.entries() if e.pending]
        except BackendError as e:
            log.debug("pending saves: %s", e)
            return
        now = time.time()
        for info in waiting:
            entry = self.cache.get(info.domain, info.user)
            if entry is None or not entry.pending:
                continue
            if entry.pending.get("kind") != "exit":
                continue
            verdict = self._verdict(entry.pending, now)
            if verdict is None:
                log.debug(
                    "pending save to %s for %s: waiting (%s)",
                    entry.pending.get("to"), entry.domain,
                    "the process that asked is asking now"
                    if self._same_asker(entry.pending)
                    else f"it is still running, less than {SETTLE}s",
                )  # fmt: skip
                continue
            with self.lock():
                entry = self.cache.get(info.domain, info.user)
                if entry is None or not entry.pending:
                    continue  # another query settled it
                if verdict:
                    log.debug("pending save: the password was accepted")
                    self._commit(entry)
                else:
                    log.debug("pending save: discarded (attempts used up)")
                    self._restore(entry, entry.source, entry.entry,
                                  entry.ref)  # fmt: skip
        self.close()

    def _commit(self, entry):
        """Write a pending save (the user approved it in the save form);
        record the outcome in the cache. Call under the lock.

        Returns:
            str or None: The source written to, or None if it failed.
        """
        pending = entry.pending
        name = pending.get("to")
        values = pending.get("values")
        values = values if isinstance(values, dict) else {}
        res = self.config.resolve(entry.domain, entry.user)
        writer = self._writer(name) if isinstance(name, str) else None
        saved = None
        if writer is not None:
            saved = self._write(
                name,
                "saved",
                lambda: writer.save(entry.domain, entry.user, entry.password,
                                    res.lookups.get(name), values),
            )  # fmt: skip
        if saved is None:
            self._restore(entry, entry.source, entry.entry, entry.ref)
            return None
        log.debug("%s: saved %s", name, saved.entry or "the item")
        self._restore(entry, name, saved.entry, saved.ref)
        return name

    def _restore(self, hit, source, entry, ref, pending=None):
        """Record in the cache where a cached credential is now stored
        (and its pending save, if any), keeping its expiry."""
        ttl = None
        if hit.expires is not None:
            ttl = max(1, int(hit.expires - time.time()))
        new = dataclasses.replace(
            hit, source=source, entry=entry, ref=ref, pending=pending
        )
        try:
            self.cache.put(new, ttl)
        except BackendError as e:
            log.warning("could not update the cache entry: %s", e)

    def _store(self, res, user, password, source, entry, ref=None,
               pending=None):  # fmt: skip
        """Cache a credential if the policy allows; a failure is only a
        warning, since the caller still gets the credential."""
        policy = res.policy
        if not policy.store:
            log.debug("not cached (cache = false)")
            return
        try:
            new = make_entry(res.domain, user, password, source, entry,
                             policy.ttl, ref)  # fmt: skip
            if pending:
                new = dataclasses.replace(new, pending=pending)
            self.cache.put(new, policy.ttl)
            log.debug("cached%s", f" for {policy.ttl}s" if policy.ttl else "")
        except BackendError as e:
            log.warning("could not cache the credential: %s", e)

    # Other operations ----------------------------------------------------

    def forget(self, domain=None, user=None, everything=False):
        """Remove cached entries.

        Args:
            domain: The domain (required unless ``everything``).
            user: The user, or None for every user of the domain.
            everything: Remove every entry of the cache.

        Returns:
            int: The number of entries removed.

        Raises:
            sesscred.errors.UsageError: Invalid or missing domain.
        """
        if everything:
            return self.cache.clear()
        domain = check_domain(domain)
        return self.cache.remove(domain, check_user(user))

    def entries(self):
        """Return the cached entries (no passwords), sorted."""
        return self.cache.entries()
