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

import enum
import functools
import logging
import os
from dataclasses import dataclass
from typing import NamedTuple, Optional

from . import prompt as prompts
from .cache import make_entry, open_cache
from .errors import BackendError, SourceUnavailable
from .policy import Decision, decide
from .process import process_chain, requester_chain
from .requester import Requester, matching
from .runtime import FileLock, runtime_dir, source_state_dir
from .sources import SourceContext, capabilities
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
    ):
        self.config = config
        self.name = name or config.name
        self.start_pid = start_pid or os.getpid()
        self._cache = cache
        self._prompter = prompter
        self._requester = requester
        self._source_classes = sources
        self._sources = {}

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
        :data:`LOCK_DIALOGS` dialogs. Its policy is unknown, so every
        source the configuration names counts.
        """
        cfg = self.config
        names = set(cfg.defaults.get("sources", ()))
        for block in cfg.blocks:
            names.update(block.settings.get("sources", ()))
        waits = 0
        for name in names:
            timeout = cfg.source_settings(name).get("timeout")
            if not isinstance(timeout, int) or timeout <= 0:
                timeout = cfg.timeout
            waits += SOURCE_WAITS * timeout
        return waits + LOCK_DIALOGS * cfg.timeout + LOCK_GRACE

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

    def _request(self, message, details=(), user=None, domain=None):
        """Build a dialog request that also shows who is asking."""
        return prompts.Request(
            title=TITLE,
            message=message,
            domain=domain,
            user=user,
            details=tuple(details) + tuple(self.requester.describe()),
            timeout=self.config.timeout,
        )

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
        if retry:
            old = cache.get(domain, user)
            if old is not None:
                cache.remove(old.domain, old.user)
                user = old.user
                log.debug("retry: forgot the cached entry")
            with self.lock():
                return self._ask_user(res, user, interactive)

        hit = cache.get(domain, user)
        if hit is not None:
            return self._release_cached(hit, res)
        log.debug("cache: miss")
        with self.lock():
            hit = cache.get(domain, user)
            if hit is not None:
                return self._release_cached(hit, res)
            result = self._from_sources(res, user)
            if result is not None:
                return result
            return self._ask_user(res, user, interactive)

    def _release_cached(self, hit, res):
        """Release a cached entry after the policy's confirmation."""
        log.debug("cache: hit (from %s)", hit.source)
        decision = decide(res.policy, self.requester.names)
        if decision is Decision.ASK:
            origin = "the session cache"
            if hit.entry:
                origin += f" ({hit.source}: {hit.entry})"
            if not self._confirm(hit.domain, hit.user, origin):
                return Result(Status.DENIED, message="refused")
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
            self._store(res, found_user, found.password, name, found.entry)
            return Result(
                Status.OK, Credential(found_user, found.password), source=name
            )
        return None

    def _ask_user(self, res, user, interactive):
        """Ask the user to type the credential, if allowed."""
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
        self._store(res, typed_user, answer.password, "prompt", None)
        return Result(
            Status.OK, Credential(typed_user, answer.password), source="prompt"
        )

    def _store(self, res, user, password, source, entry):
        """Cache a credential if the policy allows; a failure is only a
        warning, since the caller still gets the credential."""
        policy = res.policy
        if not policy.store:
            log.debug("not cached (cache = false)")
            return
        try:
            self.cache.put(
                make_entry(res.domain, user, password, source, entry,
                           policy.ttl),
                policy.ttl,
            )  # fmt: skip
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
