# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The query flow (DESIGN §5).

:class:`Engine` ties the configuration, the cache, the stores, the
dialogs and the requester together and runs one query at a time:

1. resolve the policy and identify the requester; stop at a deny;
2. with ``guess_retries`` (the command, the library), a request for
   what the same caller got under 60 seconds ago asks the user whether
   it was wrong; if so, it is a retry;
3. with ``retry``, remember the cached password as refused, forget it
   and ask the user;
4. on a cache hit, decide for its user (perhaps ask) and return it;
5. on a miss, under the session lock, ask each store in order (a
   password refused earlier is skipped), then the user; confirm and
   cache as the policy says.

A refused confirmation ends the query: it never falls through to
another store or to the password dialog. The public entry points are
the functions of :mod:`sesscred`; this class is internal.
"""

import contextlib
import dataclasses
import enum
import functools
import hashlib
import hmac
import json
import time
import logging
import os
import shlex
import shutil
import subprocess
from dataclasses import dataclass
from typing import NamedTuple, Optional

from . import prompt as prompts
from . import ui as uis
from . import recent
from .cache import MAX_ALLOWED, make_entry, open_cache
from .errors import (
    BackendError,
    SesscredError,
    StoreLocked,
    StoreNotRunning,
    StoreUnavailable,
)
from .process import (
    is_alive,
    is_interactive_shell,
    read_chain,
    read_process,
    unchanged,
)
from .recognize import facts as read_facts
from .requester import Requester
from .rules import Decision, Request, decide
from .runtime import FileLock, runtime_dir, store_state_dir
from . import hardening, refusals
from .config import ANY_WRITER, load, not_approved, rule_not_approved
from .prompt import CHOICE, EXTRA, NO, YES, Field
from .stores import Conflict, Found, Match, StoreContext, capabilities
from .values import check_domain, check_user, cut, display, secret_word
from .ui import Confirm, Details, Form, Lookup, Pick, Type, YesNo
from .ui.base import AFTER_SAVE, EXTRA as THIRD
from .ui.lines import (  # noqa: F401 (here before 0.10)
    MIN_DIALOG,
    MORE_LABEL,
    SAVE_LABEL,
    SESSION_LABEL,
)
from .wording import subject

log = logging.getLogger("sesscred")

#: Title of every dialog.
TITLE = "sesscred"
#: What Save request says (DESIGN §8.7).
SAVED = (
    "Saved, with its command lines, until you log out. See it with: "
    "sesscred requester recent"
)
#: Seconds added to the longest lock hold when waiting for the lock.
LOCK_GRACE = 30
#: Waits a store may make for its own user interface in one query
#: (KeePassXC: unlock, connection approval, entry access).
STORE_WAITS = 3
#: Dialogs one query may show under the lock (kdialog asks the user
#: and the password separately; or a confirmation).
LOCK_DIALOGS = 2
#: Further dialogs when the configuration has ``save`` stores: the save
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
    #: No store had it and the user could not be asked.
    NOT_FOUND = "not found"
    #: The user cancelled the dialog, or it timed out.
    CANCELLED = "cancelled"
    #: The requester is denied (§7), or the user refused the release.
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
    #: ``"cache"``, a store name or ``"prompt"`` when OK.
    source: Optional[str] = None

    @property
    def ok(self):
        """True if a credential was returned."""
        return self.status is Status.OK


#: Seconds to wait for the lock of the hand-out records (held only to
#: read and write a small file).
HANDED_WAIT = 10
#: Seconds to wait for the lock around one change of a cache entry.
CHANGE_WAIT = 5

_UNSET = object()
#: What :meth:`Engine._offer_save` returns when nothing was written.
_DECLINED, _FAILED = "declined", "failed"
#: Cache origin of a credential stored nowhere but the cache.
_TYPED = ("prompt", None, None, None)

#: The save form's choice of when to write (DESIGN §7a).
WHEN_WORKS, WHEN_NOW = "when it works", "now"
#: How many seconds a hand-out is remembered, the same as a question asked
#: again counts as a retry (:data:`sesscred.askpass.ASKED_AGAIN`).
HANDED_FOR = 600
#: Seconds in which the same request again makes sesscred ask whether the
#: password was wrong.
GUESS_FOR = 60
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
        unproved: Nothing it does shows whether the password was right
            (a ``[[question]]``): the save form suggests saving at once,
            and says so.
    """

    pid: int
    start: int
    retries: bool = False
    attempt: int = 1
    interactive: bool = False
    unproved: bool = False


#: Most times the password dialog and the "Use a stored entry" dialogs
#: are shown again in one query (going back and forth).
POINT_ROUNDS = 5


def _place(cfg, name, lookup):
    """What tells where the store ``name`` would save: a digest of its
    type, its settings and the lookup."""
    where = [cfg.store_type(name), cfg.store_settings(name), lookup]
    text = json.dumps(where, sort_keys=True, default=lambda o: str(type(o)))
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _handed_key(record):
    """What a hand-out record is about: a later one with the same key
    replaces it."""
    return (record["domain"], record["user"], record["pid"],
            record["start"], record.get("question", ""))  # fmt: skip


def _for(user, match):
    """The user an entry picked for a request is remembered for: the
    requested one, else the entry's, else none."""
    if user is not None:
        return user
    return match.user or None


def _valid_match(m):
    """True for a :class:`~sesscred.stores.Match` that can be shown."""
    return (
        isinstance(m, Match)
        and (m.entry is None or isinstance(m.entry, str))
        and isinstance(m.user, str)
        and len(m.user) <= 1000
        and (m.entry is None or len(m.entry) <= 1000)
    )


def _checked_found(found, user):
    """``found`` with its user (the requested one, else the entry's)
    checked as a store's answer is, its ref kept only if text and its
    entry only if text; None if it cannot be used."""
    try:
        got = user if user is not None else found.user
        if not isinstance(got, str):
            return None
        got = check_user(got) or ""
    except (ValueError, AttributeError):
        return None
    password = getattr(found, "password", None)
    if not isinstance(password, str):
        return None
    ref = getattr(found, "ref", None)
    entry = getattr(found, "entry", None)
    return Found(got, password, entry if isinstance(entry, str) else None,
                 ref if isinstance(ref, str) else None)  # fmt: skip


def _entry_words(match):
    """An entry found, in words (no secret)."""
    title = display(match.entry, 100) if match.entry else "(no title)"
    who = display(match.user, 100) if match.user else "no user"
    return f"{title} ({who})"


def current_requester(config, start_pid):
    """Identify the requester starting at a process.

    Each process is read once (DESIGN §8.3), then checked again: if
    one went away, was replaced or runs another program, or not all of
    them could be read, the chain may not be the one asking
    (:attr:`~sesscred.requester.Requester.changed`).

    Args:
        config: The :class:`~sesscred.config.Config` (its
            ``[recognize]`` entries).
        start_pid: The nearest process to consider.

    Returns:
        Requester: Who is asking.

    Raises:
        sesscred.recognize.RecognizerError: A recognizer failed.
    """
    raw, whole = read_chain(start_pid)
    raw = tuple(raw)
    facts = read_facts(raw, config.table)
    changed = not (whole or facts.cut) or not all(unchanged(p) for p in raw)
    return Requester(facts, raw, changed)


#: How many times stores that could not be asked are tried again, at
#: the user's choice, before the query fails without a typing dialog
#: (the question's own timeout counts as "try again").
STORE_ROUNDS = 3

#: Seconds a store just started may take to be running.
START_WAIT = 30

#: Seconds to see whether its start command could run at all.
START_SPAWN = 1

#: The stores started (:meth:`Engine._start_store`) and still running,
#: kept so that they are not reported as still running when collected;
#: those that ended are reaped (waited for) at the next start.
_STARTED = []

#: What ``Engine._retry`` returns when the user cancels.
CANCEL = object()


def _refused_note(refused_in):
    """Says which stores returned a password refused earlier."""
    if len(refused_in) == 1:
        return (
            f"The password in {refused_in[0]} was refused earlier: it has "
            "probably changed."
        )
    return (
        f"The passwords in {', '.join(refused_in[:-1])} and "
        f"{refused_in[-1]} were refused earlier: they have probably "
        "changed."
    )


def _reason(error):
    """Why a store could not be asked, as the user is told: a
    StoreUnavailable's message, else only the error's type (its message
    might hold secrets)."""
    if isinstance(error, StoreUnavailable):
        return cut(str(error), 160).rstrip(".")
    return f"failed ({type(error).__name__})"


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
        ui: A :class:`~sesscred.ui.base.UI`, or None for "no dialog
            can be shown"; default: chosen from ``prompt.ui``.
        prompter: A :class:`~sesscred.prompt.Prompter`, used as the UI
            (:func:`sesscred.ui.wrap`); or None as for ``ui``. Not with
            ``ui``.
        requester: A :class:`~sesscred.requester.Requester` to use
            instead of reading ``/proc``.
        stores: Mapping of store name to class, instead of the
            installed plug-ins.
        asker: The :class:`Asker`, when the caller knows more than
            ``start_pid`` (the askpass helper); default ``start_pid``,
            not retrying.
        guess_retries: Record what is handed out, and ask whether a
            request from the same caller for the same credential within
            60 seconds means the previous password was wrong (the
            command and the library; DESIGN §9).
        record_handouts: Only record what is handed out, so that a retry
            can tell the password its caller had from one cached since
            (the askpass helper).
        question: The prompt a ``[[question]]`` recognised, shown in the
            dialogs, or None.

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
        ui=_UNSET,
        requester=None,
        stores=None,
        sources=None,
        asker=None,
        guess_retries=False,
        record_handouts=False,
        question=None,
    ):
        self.config = config
        self.name = name or config.name
        self.start_pid = start_pid or os.getpid()
        self._cache = cache
        if prompter is not _UNSET and ui is not _UNSET:
            raise ValueError("give a ui or a prompter, not both")
        self._prompter = prompter
        self._ui = ui
        self._requester = requester
        # sources is the old name (before 0.6)
        self._store_classes = sources if stores is None else stores
        self._stores = {}
        # Store name to why its start command ended at once with an
        # error (it was waited for anyway; said if it did not come).
        self._start_ended = {}
        self._asker = asker
        self.question = question
        self.guess_retries = guess_retries
        self.record_handouts = record_handouts or guess_retries
        self._handout_entry = None
        #: True once this query's confirmation was recorded or answered.
        self._recorded = False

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
    def ui(self):
        """The :class:`~sesscred.ui.base.UI`, chosen on first use; None
        if none is usable. Unless one was given, it is made of
        :attr:`prompter`."""
        if self._ui is _UNSET:
            self._ui = uis.wrap(
                self.prompter, self.config.ui, self.config.details
            )
        return self._ui

    @property
    def prompter(self):
        """The :class:`~sesscred.prompt.Prompter` the UI is made of,
        chosen on first use; None if none is usable, or if the UI given
        is not made of one."""
        if self._ui is not _UNSET:
            return getattr(self._ui, "prompter", None)
        if self._prompter is _UNSET:
            self._prompter = prompts.select(self.config.ui)
            log.debug(
                "dialog: %s",
                self._prompter.name if self._prompter else "none usable",
            )
        return self._prompter

    def ask(self, question):
        """Ask through the UI (:func:`sesscred.ui.ask`)."""
        recent.purge(mode=self.config.remember_requests,
                     keep=self.config.keep_requests)  # fmt: skip
        return uis.ask(self.ui, question)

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

    def _open_store(self, name):
        """Return the store instance ``name``, creating it on first use.

        Raises:
            sesscred.errors.StoreUnavailable: Its type is not installed.
        """
        if name in self._stores:
            return self._stores[name]
        type_name = self.config.store_type(name)
        if self._store_classes is not None:
            cls = self._store_classes.get(name)
            if cls is None:
                cls = self._store_classes.get(type_name)
        else:
            cls = self.config.store_class(name)
        if cls is None:
            raise StoreUnavailable(f'store "{name}" is not installed')
        if not cls.type:
            cls.type = type_name  # an injected class, as register() does
        if not cls.name:
            cls.name = cls.type
        context = StoreContext(
            timeout=self.config.timeout,
            state_dir=functools.partial(store_state_dir, name, cls.type),
            runtime_dir=runtime_dir,
            name=name,
        )
        src = cls(self.config.store_settings(name, cls), context)
        src.name = name  # also for a plug-in not calling Store.__init__
        self._stores[name] = src
        return src

    def close(self):
        """Close the stores created by the last query."""
        for name, src in self._stores.items():
            try:
                src.close()
            except Exception as e:
                log.debug("closing store %s: %s", name, e)
        self._stores.clear()

    def lock_wait(self):
        """Seconds to wait for the session lock.

        Another query may hold it while each of its stores waits for
        its own user interface (:data:`STORE_WAITS` times the store's
        ``timeout`` setting, else the dialog timeout), again after each
        of :data:`STORE_ROUNDS` rounds of questions (open it?, try it
        again?) about a closed or locked store (and :data:`START_WAIT`
        for one it starts), and then through :data:`LOCK_DIALOGS`
        dialogs, plus
        :data:`SAVE_DIALOGS` when the configuration can offer to save.
        Its policy is unknown, so every store the configuration names
        counts.
        """
        cfg = self.config
        names = set(cfg.defaults.get("stores", ()))
        saving = set(cfg.defaults.get("save", ()))
        for block in cfg.blocks:
            names.update(block.settings.get("stores", ()))
            saving.update(block.settings.get("save", ()))
        names |= saving
        # A store closed or locked may be tried again STORE_ROUNDS times,
        # each after a question, and started, if it has a command.
        dialogs = LOCK_DIALOGS + 2 * STORE_ROUNDS  # open?, try again?
        dialogs += SAVE_DIALOGS if saving else 0
        waits = 0
        for name in names:
            timeout = cfg.store_settings(name).get("timeout")
            if not isinstance(timeout, int) or timeout <= 0:
                timeout = cfg.timeout
            waits += STORE_WAITS * timeout * (1 + STORE_ROUNDS)
            if cfg.store_start(name):
                waits += (START_SPAWN + START_WAIT) * STORE_ROUNDS
        return waits + dialogs * cfg.timeout + AFTER_SAVE + LOCK_GRACE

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

    def _details(self, whole=False, title=None, **kw):
        """The :class:`~sesscred.ui.base.Details` of a question: ``kw``
        and the processes asking (headed by ``title``, a program's
        label)."""
        lines = self.requester.describe(whole, title)
        return Details(processes=tuple(lines), **kw)

    def _subject(self, user, domain, ruling):
        """Who asks and for what, with the question asked, if known."""
        return subject(self.requester, user, domain, ruling, self.question)

    def _confirm(self, domain, user, origin, ruling, session=False):
        """Ask whether to release a credential (DESIGN §7.2).

        Args:
            ruling: Why it is asked.
            session: Offer "Allow for this session" too.

        Returns:
            str: :data:`~sesscred.prompt.YES`,
            :data:`~sesscred.prompt.EXTRA` (for this session) or
            :data:`~sesscred.prompt.NO`, also when no dialog can be
            shown.
        """
        notice = rule_not_approved(ruling.rule)
        if self.ui is None:
            log.warning("confirmation required but no dialog can be shown")
            if notice:
                log.warning("%s", notice)
            return NO
        can_save = (
            self.config.remember_requests != "none"
            and self.config.timeout >= AFTER_SAVE
            and recent.recordable(self.requester, self.config.keep_requests)
        )
        saved = []

        def save():
            request, note = self._save_request(domain, user)
            saved.append(request)
            return note

        def always():
            from .always import propose

            return propose(self.config, self.requester, domain, user, ruling)

        # A rule is never made from a chain that changed while it was
        # read: what it would name may not be what asked.
        can_always = (
            self.config.rules_dir is not None
            and not self.requester.changed
            and not ruling.lowered
        )

        answer = self.ask(Confirm(
            title=TITLE,
            timeout=self.config.timeout,
            subject=dataclasses.replace(
                self._subject(user or "", domain, ruling), notice=notice
            ),
            details=self._details(
                True,
                origin=origin,
                permission=ruling.decision.value,
                reason=ruling.explain(),
                title=ruling.program.title if ruling.program else None,
            ),
            sessions=session,
            save=save if can_save else None,
            always=always if can_always else None,
        ))  # fmt: skip
        answer = {uis.ONCE: YES, uis.SESSION: EXTRA}.get(answer, NO)
        text = {YES: "allowed", EXTRA: "allowed for this session"}.get(
            answer, "refused"
        )
        log.debug("confirmation: %s", text)
        self._recorded = True  # recorded, or saved and answered
        if saved and saved[0] is not None:
            recent.answer(saved[0], text, self.config.keep_requests)
        else:
            self._remember(domain, user, text)
        return answer

    def _save_request(self, domain, user):
        """Save the current request (DESIGN §8.7).

        Returns:
            tuple: (its id or None, what to tell the user).
        """
        try:
            return (
                recent.save(
                    domain, user, self.requester,
                    unsaved=self.config.remember_requests != "saved",
                    keep=self.config.keep_requests,
                ),
                SAVED,
            )  # fmt: skip
        except SesscredError as e:
            return None, f"Not saved: {e}"
        except Exception as e:  # shown in the dialog, which goes on
            log.warning("request not saved: %s", type(e).__name__)
            return None, f"Not saved: {type(e).__name__}"

    def _remember(self, domain, user, answer):
        """Record a request that showed a dialog (DESIGN §8.7), unless
        ``remember_requests`` is "saved" or "none"."""
        self._recorded = True
        if self.config.remember_requests in ("asked", "all"):
            recent.record(domain, user, self.requester, answer,
                          self.config.keep_requests)  # fmt: skip

    def _remember_unasked(self, domain, user, result):
        """Record a request decided without a dialog, with
        ``remember_requests = "all"``: its answer is how it ended."""
        if self.config.remember_requests == "all":
            recent.record(domain, user, self.requester,
                          f"{result.status.value}, not asked",
                          self.config.keep_requests)  # fmt: skip

    def _decide(self, policy, domain, user):
        """The :class:`~sesscred.rules.Ruling` for the current
        requester (logged). ``policy`` is not used: rules decide."""
        rules = self.config.rules
        ruling = decide(
            rules.rules, rules.programs,
            Request(self.requester.facts, domain, user), rules.otherwise,
        )  # fmt: skip
        if self.requester.changed:
            ruling = ruling.lower()
        log.debug("permission: %s", ruling.explain())
        return ruling

    @staticmethod
    def _denied(ruling):
        """The result of a deny."""
        return Result(Status.DENIED, message=ruling.explain())

    def _session_ok(self, policy):
        """True if a confirmation may offer "Allow for this session":
        allowed by the policy, the credential is cached, and the
        requester can be identified."""
        return bool(
            policy.allow_session
            and policy.cached
            and self.requester.fingerprint is not None
        )

    def _allow(self, entry, locked=False):
        """Remember that the current requester may have ``entry`` for
        this session; return the updated entry."""
        fp = self.requester.fingerprint

        def update():
            current = self.cache.get(entry.domain, entry.user)
            if current is None or current.password != entry.password:
                return entry  # forgotten or replaced meanwhile
            allowed = tuple(a for a in current.allowed if a != fp) + (fp,)
            return self._rewrite(current, allowed=allowed[-MAX_ALLOWED:])

        if locked:
            return update()
        with self.lock():
            return update()

    # Query -------------------------------------------------------------------

    def get(
        self,
        domain,
        user=None,
        *,
        retry=False,
        interactive=True,
        refused_from=None,
    ):
        """Run the query flow for one credential.

        May read ``/proc``, the cache and the configured stores, and
        show dialogs; stores in the cache as the policy allows.

        Args:
            domain: The domain (``str`` or UTF-8 ``bytes``).
            user: The user, or None.
            retry: The previous credential was wrong: remember it as
                refused, forget it, skip the stores and ask the user.
            interactive: False forbids asking the user to type it;
                confirmations the policy requires are still asked, and
                so is whether the last password was wrong (a quick
                repeat; "It was wrong" then fails the query). A store's
                password refused earlier is then not handed out: the
                result says why.
            refused_from: With ``retry``, ``(source, entry, ref)`` of the
                refused credential when its cache entry is already gone
                (python-keyring's ``delete_password``, git's ``erase``):
                the store item it came from is still offered for update.
                A password cached since, not the refused one, is then
                handed out instead: another program cached it.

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
            self._handout_entry = None
            self._recorded = False
            result = self._get(domain, user, retry, interactive, refused_from)
            if not self._recorded:  # decided without a dialog
                self._remember_unasked(domain, user, result)
            if result.ok and self.record_handouts:
                self._record_handed(result)
            return result
        finally:
            self.close()

    def _get(self, domain, user, retry, interactive, refused_from=None):
        """:meth:`get` after argument checks."""
        res = self.config.resolve(domain, user)
        policy = res.policy
        user = res.user
        req = self.requester
        if res.block:
            log.debug("matching block: %s", res.block.describe())
        else:
            log.debug("no matching block: using [defaults]")
        log.debug("requester: %s", req.words or "(nothing known)")
        # While the user is unknown this may not be the last word: every
        # release below decides again for the user it is about.
        ruling = self._decide(policy, domain, user)
        if ruling.decision is Decision.DENY and not ruling.provisional:
            return self._denied(ruling)
        if res.waiting:
            note = not_approved(res.waiting)
            log.warning("%s", note)
            with self.lock():
                return self._ask_user(
                    res, user, interactive, note=note, retry=retry
                )

        cache = self.cache
        guessed = None
        # Asked also when nothing can be typed: "It was wrong" then makes
        # the query fail, instead of handing out the wrong password again
        # (a script retrying could lock the account).
        if self.guess_retries and not retry:
            try:
                guessed = self._guess_retry(domain, user)
            except (SesscredError, OSError) as e:
                # Only a guess: the query goes on as if none was made.
                log.warning(
                    "could not check for a quick retry: %s", type(e).__name__
                )
            if guessed is not None:
                retry = True
                self._remember_refusal(
                    domain, guessed["user"], mark=guessed["mark"]
                )
                refused_from = (
                    guessed["origin"],
                    guessed["entry"],
                    guessed["ref"],
                )
        self._settle()
        if retry:
            return self._get_again(
                res, user, interactive, guessed, refused_from
            )

        hit = cache.get(domain, user)
        if hit is None:
            log.debug("cache: miss")
        else:
            result = self._release_cached(hit, res)
            if result is not None:
                return result
        with self.lock():
            # Another query may have stored it, or allowed this requester
            # for the session, while we waited.
            hit = cache.get(domain, user)
            if hit is not None:
                return self._release_cached(hit, res, locked=True)
            result = self._from_stores(res, user, interactive)
            if result is not None:
                return result
            return self._ask_user(res, user, interactive)

    def _get_again(self, res, user, interactive, guessed, refused_from):
        """The query of a retry: forget the wrong password and ask, or
        hand out one that another query cached since it was given.

        What is wrong is judged, and forgotten, under the session lock:
        another retry of the same password may be asking for it now.

        Args:
            guessed: The hand-out the user said was wrong, or None.
            refused_from: As for :meth:`get`.
        """
        domain = res.domain
        # Which password the caller had: the hand-out the user was asked
        # about, or else the last one recorded for this caller.
        given = guessed
        if given is None and refused_from is None:
            given = self._given(domain, user)
        whose = user if given is None else given["user"]
        mark = None if given is None else given["mark"]

        def known_wrong(entry):
            # None: nothing says which password the caller had.
            if mark is None and refused_from is None:
                return None
            if mark is not None and self._is_mark(entry.password, mark):
                return True
            return self._was_refused(entry.domain, entry.user, entry.password)

        seen = self.cache.get(domain, whose)
        if seen is not None:
            ruling = self._decide(res.policy, seen.domain, seen.user)
            if ruling.decision is Decision.DENY:
                return self._denied(ruling)
            if known_wrong(seen) is False:
                log.info("a password was cached since the refused one")
                result = self._release_cached(seen, res)
                if result is not None:
                    return result
                seen = None  # it needs a dialog: below, under the lock
        with self.lock():
            old = self.cache.get(domain, whose)
            if old is not None:
                wrong = known_wrong(old)
                if wrong is None:
                    wrong = (
                        seen is not None and seen.password == old.password
                    ) or self._was_refused(old.domain, old.user, old.password)
                if not wrong:
                    log.info("a password was cached since the refused one")
                    return self._release_cached(old, res, locked=True)
                ruling = self._decide(res.policy, old.domain, old.user)
                if ruling.decision is Decision.DENY:
                    return self._denied(ruling)
            else:
                old = seen  # forgotten while waiting: where it came from
            if old is not None:
                if guessed is None:  # else remembered already
                    self._remember_refusal(old.domain, old.user, old.password)
                self._drop(old)
                user = old.user
                log.debug("retry: forgot the cached entry")
            elif given is not None or refused_from is not None:
                # Forgotten already: where it came from, for F3.
                if given is not None:
                    user = given["user"]
                    refused_from = (
                        given["origin"], given["entry"], given["ref"]
                    )  # fmt: skip
                    self._remember_refusal(domain, user, mark=mark)
                if user is not None:
                    source, entry, ref = refused_from
                    old = make_entry(domain, user, "", source, entry, ref=ref)
            note = None
            if guessed is not None and not (interactive and res.policy.input):
                word = secret_word(domain)
                note = f"The {word} given last was marked wrong."
            return self._ask_user(
                res, user, interactive, previous=old, note=note, retry=True
            )

    def _release_cached(self, hit, res, locked=False):
        """Release a cached entry after the policy's confirmation.

        Returns None, having asked nothing, when it needs a dialog and
        the session lock is not held: one dialog at a time.

        A pending save made for a script is written now if another
        process reuses the entry (DESIGN §7a).
        """
        log.debug("cache: hit (from %s)", hit.source)
        ruling = self._decide(res.policy, hit.domain, hit.user)
        decision = ruling.decision
        if decision is Decision.DENY:
            return self._denied(ruling)
        fp = self.requester.fingerprint
        if decision is Decision.ASK and fp is not None and fp in hit.allowed:
            log.debug("allowed for this session: not asking")
        elif decision is Decision.ASK:
            if not locked and self.ui is not None:
                return None
            origin = "the session cache"
            if hit.entry:
                origin += f" ({hit.source}: {hit.entry})"
            session = self._session_ok(res.policy)
            answer = self._confirm(
                hit.domain, hit.user, origin, ruling, session
            )
            if answer == NO:
                return Result(Status.DENIED, message="refused")
            if answer == EXTRA:
                hit = self._allow(hit, locked)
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
                self._commit_same(hit)
            else:
                with self.lock():
                    self._commit_same(hit)
        self._handout_entry = hit
        return Result(
            Status.OK, Credential(hit.user, hit.password), source="cache"
        )

    def _from_stores(self, res, user, interactive=True):
        """Ask the policy's stores in order; None if none had it.

        A store's failure is logged and the next one is asked; a
        refused confirmation returns a DENIED result at once. If a
        store could not be asked, the user chooses (:meth:`_retry`):
        to start it or try it again, to type the password, with a note
        saying which store and why, or to cancel (the result says why
        when nothing can be typed). A store not running or locked is
        not offered to save what is typed.
        """
        policy = res.policy
        refused = None  # the first store's: the one offered for update
        refused_in = []
        names = list(policy.stores)
        started = set()
        held = set()  # not running or locked: may hold it, not saved in
        start_errors = {}  # store: why its start command did not run
        kept = {}  # passed over in an earlier round, not tried again
        for round_ in range(STORE_ROUNDS + 1):
            missed = {}  # stores that could not be asked: the error
            for name in names:
                try:
                    src = self._open_store(name)
                    if "read" not in capabilities(type(src), src.settings):
                        raise StoreUnavailable("this store cannot read")
                    found = self._find(src, name, res, user, name in started)
                except StoreUnavailable as e:
                    log.warning("%s: %s", name, e)
                    missed[name] = e
                    continue
                except Exception as e:  # a broken plug-in must not stop us
                    # Not its message, which might contain secrets.
                    log.warning("%s failed: %s", name, type(e).__name__)
                    missed[name] = e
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
                ref = found.ref if isinstance(found.ref, str) else None
                ruling = self._decide(policy, res.domain, found_user)
                if ruling.decision is Decision.DENY:
                    return self._denied(ruling)
                if self._was_refused(res.domain, found_user, found.password):
                    log.info("%s returned a password refused earlier", name)
                    if refused is None:
                        refused = make_entry(
                            res.domain,
                            found_user,
                            found.password,
                            name,
                            found.entry,
                            ref=ref,
                        )
                    refused_in.append(
                        name + (f" ({found.entry})" if found.entry else "")
                    )
                    continue
                log.debug("%s: found %s", name, found.entry or "an entry")
                allowed = ()
                if ruling.decision is Decision.ASK:
                    origin = name + (f": {found.entry}" if found.entry else "")
                    session = self._session_ok(policy)
                    answer = self._confirm(
                        res.domain, found_user, origin, ruling, session
                    )
                    if answer == NO:
                        return Result(Status.DENIED, message="refused")
                    if answer == EXTRA:
                        allowed = (self.requester.fingerprint,)
                self._handout_entry = make_entry(
                    res.domain,
                    found_user,
                    found.password,
                    name,
                    found.entry,
                    ref=ref,
                )
                self._put_entry(
                    res, found_user, found.password, name, found.entry, ref,
                    allowed=allowed,
                )  # fmt: skip
                return Result(
                    Status.OK,
                    Credential(found_user, found.password),
                    source=name,
                )
            # A start command that ended with an error was waited for in
            # case it handed over; the store did not come: that was why.
            # Said, not offered again, and no longer waited for.
            for n in list(started):
                why = self._start_ended.pop(n, None)
                if why and isinstance(missed.get(n), StoreNotRunning):
                    start_errors[n] = why
                    started.discard(n)
            # Only a store closed or locked may do better if tried again.
            waiting = [
                n
                for n, e in missed.items()
                # One just started may fail otherwise while it starts,
                # its unlock dialog already open.
                if isinstance(e, StoreNotRunning)
                or (isinstance(e, StoreLocked) and e.waited)
                or n in started
            ]
            held.update(waiting)
            held.update(n for n, e in missed.items()
                        if isinstance(e, StoreLocked))  # fmt: skip
            if not waiting:
                break
            unused = self._not_asked(missed, start_errors)
            if not (interactive and policy.input) or self.ui is None:
                break  # nothing to choose: said in the result
            if round_ == STORE_ROUNDS:
                # Never chose to type: keystrokes meant for a store's
                # own dialog could land in a typing dialog.
                unused = self._not_asked({**kept, **missed}, start_errors)
                if refused is not None:
                    unused = _refused_note(refused_in) + " " + unused
                return Result(
                    Status.NOT_FOUND,
                    message=f"not found. {unused} Not typed: you did "
                    "not choose to.",
                )
            chosen = self._retry(res, user, missed, unused, start_errors,
                                 started)  # fmt: skip
            if chosen is CANCEL:
                return Result(Status.CANCELLED, message="cancelled")
            if chosen is None:
                break  # type it
            started |= chosen
            names = [n for n in policy.stores if n in waiting]
            # The others stay passed over: said in the typing dialog.
            for n in missed:
                if n not in waiting:
                    kept[n] = missed[n]
        # Said in the typing dialog, or in the result when it cannot be
        # typed: else nothing shows why the store was passed over.
        missed = {**kept, **missed}
        # Not saved in: those still not running or locked at the end (one
        # that recovered after "Try again" may be updated or saved in).
        still = tuple(n for n in held if n in missed)
        unused = None
        if missed:
            unused = self._not_asked(missed, start_errors)
        if refused is not None:
            note = _refused_note(refused_in)
            if unused:
                note += " " + unused
            return self._ask_user(
                res, refused.user, interactive, previous=refused, note=note,
                unreachable=still,
            )  # fmt: skip
        if unused:
            return self._ask_user(res, user, interactive, note=unused,
                                  unreachable=still)  # fmt: skip
        return None

    def _not_asked(self, missed, start_errors=None):
        """Say why stores were passed over: "Not asked: NAME: why", the
        store named as in the Open question; a reason that already
        names it ("KeePassXC is not running") is said alone. Then why
        a ``start`` command did not start its store, if it did not."""
        parts = []
        for n, e in missed.items():
            title, why = self.config.store_title(n), _reason(e)
            # Only a store of the type's own name, its title followed by
            # a non-word character ("KeePassXC is", "KeePassXC:"); a
            # name the user gave is always said.
            rest = why[len(title) : len(title) + 1]
            named = (self.config.store_type(n) == n and why.startswith(title)
                     and not (rest.isalnum() or rest == "_"))  # fmt: skip
            parts.append(why if named else f"{display(title, 60)}: {why}")
        note = "Not asked: " + "; ".join(parts) + "."
        for n, why in (start_errors or {}).items():
            title = display(self.config.store_title(n), 60)
            note += f" Could not start {title}: {why}."
        return note

    def _retry(self, res, user, missed, unused, start_errors, started=()):
        """Ask what to do about stores that could not be asked: first,
        if some are not running and have a ``start`` command, whether to
        open them ("Not now" is the default: only a click runs it); then
        whether to try them again (the default: Enter, and Escape or
        closing it except with kdialog), type it, or cancel; no answer
        (the timeout) cancels. Enter never opens a typing dialog, which
        could take the rest of a master password typed into a store's
        unlock dialog. Nor does it cancel, except with kdialog where Qt
        uses GNOME's button order (GNOME, XFCE, MATE): Enter presses
        the first button, Cancel there.

        Args:
            start_errors: Store name to why its ``start`` command did
                not run; said, and not offered again. Updated.
            started: The stores started in an earlier round: their
                unlock dialog may be open.

        Returns:
            set: The stores started, possibly none: try again. None:
            type it. :data:`CANCEL`: the user clicked Cancel.
        """
        startable = [
            n for n, e in missed.items()
            if isinstance(e, StoreNotRunning) and self.config.store_start(n)
            and n not in start_errors
        ]  # fmt: skip
        word = secret_word(res.domain)
        whose = f" of {display(user, 60)}" if user else ""
        locked = any(
            (isinstance(e, StoreLocked) and e.waited) or n in started
            for n, e in missed.items()
        )
        message = (
            f"No store gave the {word}{whose} for "
            f"{display(res.domain, 120)}. {unused}"
        )
        title = self.config.store_title  # start_errors: said in unused
        if locked:
            message += " If an unlock dialog is open, finish there first."
        if startable:
            # Its own question: a program is run only on a click, never
            # by default, Enter or the timeout.
            names = ", ".join(display(title(n), 60) for n in startable)
            log.info("stores not running; asking whether to open them")
            if self.ask(YesNo(
                title=TITLE,
                timeout=self.config.timeout,
                details=self._details(),
                message=f"{message} Open {names}?",
                accept=f"Open {names}",
                reject="Not now",
            )):  # fmt: skip
                started = set()
                for name in startable:
                    why = self._start_store(name)
                    if why is None:
                        started.add(name)
                    else:
                        start_errors[name] = why
                        message += (
                            f" Could not start {display(title(name), 60)}:"
                            f" {why}."
                        )
                if started:
                    return started
                # None ran: on to the next question now.
        log.info("stores not asked; asking: try again, type it or cancel")
        answer = self.ask(YesNo(
            title=TITLE,
            timeout=self.config.timeout,
            details=self._details(),
            message=f"{message} Try again, or type it?",
            accept="Type it",
            reject="Try again",
            extra="Cancel",
            extra_safe=True,
        ))  # fmt: skip
        if answer is True:
            return None
        if answer is None or answer == THIRD:
            # Cancel, or no answer (a timeout, a failed dialog, Ctrl-C):
            # not trying again for nobody, each time waiting for the
            # store and maybe showing its unlock dialog again.
            return CANCEL
        # Enter, Escape or closing it (with kdialog these two give
        # Cancel, and so may Enter, see above): a stray Enter meant for
        # a store's unlock dialog should not cancel the query.
        return set()

    def _start_store(self, name):
        """Run the store's ``start`` command in its own session, without
        waiting for it (it keeps running after this process ends).

        Returns:
            None if it was started, else why not. A command that ended,
            even with an error, counts as started (a launcher may hand
            over to a running store): the error is said by ``_retry``
            if the store does not come.
        """
        self._start_ended.pop(name, None)
        command = list(self.config.store_start(name))
        log.info("%s: starting it: %s", name, command[0])
        if shutil.which(command[0]) is None:
            why = f"no program {cut(command[0], 80)}"
            log.warning("%s: could not start it: %s", name, why)
            return why
        # As if started by the user: not sesscred's umask, core limit,
        # signals or coerced locale (as sesscred run). Set by a shell
        # that then becomes the store (exec): Python code between fork
        # and exec is unsafe with threads, and a command started with
        # "&" by a shell has SIGINT and SIGQUIT ignored.
        env, umask, core = hardening.for_child()
        script = (
            '[ -n "$1" ] && umask "$1"; '
            '[ -n "$2" ] && ulimit -S -c "$2" 2>/dev/null; '
            'shift 2; exec "$@"'
        )
        try:
            store = subprocess.Popen(
                ["/bin/sh", "-c", script, "sh", umask or "", core or "",
                 *command],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
                env=env,
            )  # fmt: skip
        except OSError as e:
            log.warning("%s: could not start it: %s", name, e)
            return type(e).__name__
        # Reap the stores that ended: a Popen kept here is never reaped
        # by later Popen calls, and would stay a zombie.
        _STARTED[:] = [p for p in _STARTED if p.poll() is None]
        _STARTED.append(store)
        try:
            status = store.wait(timeout=START_SPAWN)
        except subprocess.TimeoutExpired:
            return None  # running
        if status in (126, 127):  # the shell could not run it
            why = f"{cut(command[0], 80)} could not run"
        elif status < 0:
            why = f"{cut(command[0], 80)} was killed (signal {-status})"
        else:
            # A launcher that ended, even with an error: some hand over
            # to a running store and exit non-zero. Waited for anyway,
            # and said if the store does not come (_retry).
            if status:
                log.warning("%s: %s exited with status %d; waiting for "
                            "the store anyway", name, command[0],
                            status)  # fmt: skip
                self._start_ended[name] = (
                    f"{cut(command[0], 80)} failed (exit status {status})"
                )
            return None
        log.warning("%s: could not start it: %s", name, why)
        return why

    def _find(self, src, name, res, user, started):
        """``src.find()``; for a store just started, again while it is
        not running yet, for up to :data:`START_WAIT` seconds."""
        deadline = time.monotonic() + START_WAIT
        while True:
            try:
                return src.find(res.domain, user, res.lookups.get(name))
            except StoreNotRunning:
                if not started or time.monotonic() >= deadline:
                    raise
                time.sleep(0.5)

    def _ask_user(
        self, res, user, interactive, previous=None, note=None, retry=False,
        unreachable=(),
    ):  # fmt: skip
        """Ask the user to type the credential, if allowed; then offer
        to store it (:meth:`_offer_write`).

        Typing is a store like any other: what the permissions say about
        the user typed applies. The dialog is also the confirmation of
        an "ask", so it offers the same choice, once or this session.

        Args:
            previous: The cache entry a retry forgot, or None.
            note: Why it is asked, shown in the dialog; when it cannot be
                asked, said in the result (a store's password refused
                earlier is not handed out instead: it could lock the
                account).
            retry: The previous credential was wrong (the dialog says so).
            unreachable: Stores not running or locked (or just
                started): not offered to save in (it would fail, and
                they likely hold it).
        """
        why = f" {note}" if note else ""
        if not res.policy.input:
            return Result(
                Status.NOT_FOUND,
                message="not found; typing it is disabled." + why,
            )
        if not interactive:
            return Result(Status.NOT_FOUND, message="not found." + why)
        if self.ui is None:
            return Result(
                Status.NOT_FOUND,
                message="not found and no dialog available." + why,
            )
        before = self._decide(res.policy, res.domain, user)
        offer = Decision.ASK in before.possible and self._session_ok(
            res.policy
        )
        notes = (note,) if note else ()
        pointable = () if res.waiting else self._pointable(res)

        def remember(how):
            # The user as requested: what was typed could be a slip.
            self._remember(res.domain, user, how)

        for _ in range(POINT_ROUNDS):
            answer = self.ask(Type(
                title=TITLE,
                timeout=self.config.timeout,
                subject=self._subject(user, res.domain, before),
                details=self._details(notes=notes),
                user=user,
                sessions=offer,
                retry=retry,
                stored=bool(pointable),
            ))  # fmt: skip
            if answer is None or not answer.stored:
                break
            session = offer and answer.session
            done = self._use_stored(res, user, before, session, pointable)
            if done is not None:
                return done
        else:
            answer = None
        if answer is None:
            remember("cancelled")
            return Result(Status.CANCELLED, message="cancelled")
        try:
            typed_user = check_user(answer.user)
        except ValueError as e:
            remember("cancelled")
            return Result(Status.CANCELLED, message=str(e))
        ruling = self._decide(res.policy, res.domain, typed_user)
        if ruling.decision is Decision.DENY:
            remember("denied")
            return self._denied(ruling)
        remember("typed")
        self._forget_refusal(res.domain, typed_user, answer.password)
        allowed = ()
        if (
            ruling.decision is Decision.ASK
            and offer
            and answer.session is True
        ):
            allowed = (self.requester.fingerprint,)
        source, entry, ref, pending = self._offer_write(
            res, typed_user, answer.password, previous, skip=unreachable
        )
        self._handout_entry = make_entry(
            res.domain, typed_user, answer.password, source, entry, ref=ref
        )
        self._put_entry(res, typed_user, answer.password, source, entry, ref,
                        pending, allowed)  # fmt: skip
        return Result(
            Status.OK, Credential(typed_user, answer.password), source="prompt"
        )

    def _pointable(self, res):
        """The stores the user may point to an entry in ("Use a stored
        entry", DESIGN §7.1b), as ``(name, hint)``: those the policy
        asks first, then the others that can read and take a lookup."""
        out = []
        asked = list(res.policy.stores)
        order = {n: i for i, n in enumerate(asked)}
        instances = sorted(
            self.config.store_instances(),
            key=lambda s: order.get(s[0], len(order)),
        )
        for name, _, cls in instances:
            if "read" not in capabilities(cls):
                continue
            try:
                cls.check_lookup("x")
            except Exception:
                continue  # no lookup, or not one typed as text
            hint = getattr(cls, "LOOKUP_HINT", "") or (
                f'How {name} names the entry, as in {name} = "..."'
            )
            out.append((name, hint))
        return tuple(out)

    def _use_stored(self, res, user, before, session, pointable):
        """ "Use a stored entry": ask which store and how to find the
        entry, find it, let the user pick one, and hand it out as from
        that store; remember it in the configuration if asked
        (:mod:`sesscred.pointing`). Pointing to it is the user's word,
        as typing it is; a deny rule still refuses.

        Returns:
            Result or None: None to go back to the password dialog.
        """
        from . import pointing

        word = secret_word(res.domain)
        who = display(user, 60) if user else "(any user)"
        message = (f"Use a {word} already in a store, for {who} on "
                   f"{display(res.domain, 120)}.")  # fmt: skip
        store, text, problem = pointable[0][0], "", None
        subj = self._subject(user, res.domain, before)
        for _ in range(POINT_ROUNDS):
            got = self.ask(Lookup(
                title=TITLE, timeout=self.config.timeout, subject=subj,
                message=message, stores=pointable, store=store, text=text,
                problem=problem,
            ))  # fmt: skip
            if got is None:
                return None
            store, text = got
            problem = None
            if not text:
                problem = "Type how to find the entry."
                continue
            try:
                src = self._open_store(store)
                checked = type(src).check_lookup(text)
                matches = self._matches(src, res, user, text, checked)
            except (ValueError, StoreUnavailable) as e:
                problem = f"{display(store, 60)}: {display(str(e), 300)}"
                continue
            except Exception as e:  # never its text: it may hold a secret
                problem = (
                    f"{display(store, 60)}: it failed ({type(e).__name__})"
                )
                continue
            if not matches:
                missing = getattr(type(src), "LOOKUP_MISSING", "")
                problem = (
                    missing or "{store} has no entry for {text}."
                ).format(store=display(store, 60), text=display(text, 200))
                continue
            plans = [pointing.plan(self.config, res, _for(user, m), store,
                                   m.lookup) for m in matches]  # fmt: skip
            whole = all(plans)
            picked = self.ask(Pick(
                title=TITLE, timeout=self.config.timeout, subject=subj,
                message=f"{display(store, 60)} has these entries for "
                f"{display(text, 200)}:",
                entries=tuple(_entry_words(m) for m in matches),
                blocks=tuple(p.block for p in plans) if whole else None,
                affects=(tuple("; ".join(p.affects) for p in plans)
                         if whole else None),  # fmt: skip
            ))  # fmt: skip
            if picked is None:
                continue  # back to the store and entry
            index, keep = picked
            match = matches[index]
            try:
                checked = type(src).check_lookup(match.lookup)
                found = src.find(res.domain, user, checked)
            except (ValueError, StoreUnavailable) as e:
                problem = f"{display(store, 60)}: {display(str(e), 300)}"
                continue
            except Exception as e:  # never its text: it may hold a secret
                problem = (
                    f"{display(store, 60)}: it failed ({type(e).__name__})"
                )
                continue
            if found is None:
                problem = "That entry could not be read. Try again."
                continue
            found = _checked_found(found, user)
            if found is None:
                log.warning("%s returned an invalid entry", store)
                problem = (f"{display(store, 60)} returned an entry that "
                           "cannot be used.")  # fmt: skip
                continue
            return self._hand_stored(
                res,
                user,
                store,
                found,
                before,
                session,
                plans[index] if keep else None,
            )
        return None

    @staticmethod
    def _matches(src, res, user, text, checked):
        """The entries ``src`` has for the lookup: listed if it can,
        else the one :meth:`~sesscred.stores.Reader.find` finds.

        Raises:
            sesscred.errors.StoreUnavailable: It cannot be used.
        """
        try:
            lister = getattr(src, "matches", None)  # not in old plug-ins
            listed = None if lister is None else lister(res.domain, user,
                                                        checked)  # fmt: skip
            if listed is not None:
                return [m for m in listed if _valid_match(m)]
            found = src.find(res.domain, user, checked)
        except StoreUnavailable:
            raise
        except Exception as e:  # never its text: it may hold a secret
            raise StoreUnavailable(f"it failed ({type(e).__name__})") from None
        if found is None:
            return []
        found = _checked_found(found, user)
        if found is None:
            return []
        return [Match(found.entry, found.user, text)]

    def _hand_stored(self, res, user, store, found, before, session, plan):
        """Hand out an entry the user pointed to, as a store's credential
        is, after the rules; write ``plan`` if given."""
        got_user = found.user  # checked: the requested user, else its
        ruling = self._decide(res.policy, res.domain, got_user)
        if ruling.decision is Decision.DENY:
            self._remember(res.domain, user, "denied")
            return self._denied(ruling)
        self._remember(res.domain, user, f"pointed to {store}")
        self._forget_refusal(res.domain, got_user, found.password)
        allowed = ()
        if ruling.decision is Decision.ASK and session:
            allowed = (self.requester.fingerprint,)
        if plan is not None:
            try:
                plan.save()
                log.info("remembered in %s: %s for %s", plan.path, store,
                         res.domain)  # fmt: skip
            except SesscredError as e:
                log.warning("not remembered: %s", e)
        self._handout_entry = make_entry(
            res.domain, got_user, found.password, store, found.entry,
            ref=found.ref,
        )  # fmt: skip
        self._put_entry(res, got_user, found.password, store, found.entry,
                        found.ref, None, allowed)  # fmt: skip
        return Result(Status.OK, Credential(got_user, found.password),
                      source=store)  # fmt: skip

    def _remember_refusal(self, domain, user, password=None, mark=None):
        """Record a refused password without writing the password."""
        try:
            mark = mark or refusals.digest(self.cache, password)
            refusals.remember(domain, user, mark)
        except Exception as e:  # bookkeeping must not fail the query
            log.warning(
                "could not remember a refused password: %s", type(e).__name__
            )

    def _was_refused(self, domain, user, password):
        """Whether ``password`` was refused earlier for this credential;
        False if that cannot be known (the cache has no key)."""
        try:
            if not refusals.any_for(domain, user):
                return False  # no key made just to check
            mark = refusals.digest(self.cache, password)
            return refusals.contains(domain, user, mark)
        except Exception as e:  # the store's password is still good
            log.warning(
                "could not check for refused passwords: %s", type(e).__name__
            )
            return False

    def _is_mark(self, password, mark):
        """Whether ``mark`` is the keyed digest of ``password``; True if
        that cannot be known."""
        try:
            return hmac.compare_digest(
                refusals.digest(self.cache, password), mark
            )
        except Exception as e:
            log.warning("could not compare passwords: %s", type(e).__name__)
            return True

    def _forget_refusal(self, domain, user, password):
        """The user typed ``password`` again: it is not refused any
        more (a mistaken "It was wrong", a server that failed once)."""
        try:
            if refusals.any_for(domain, user):
                refusals.forget(
                    domain, user, refusals.digest(self.cache, password)
                )
        except Exception as e:
            log.warning(
                "could not forget a refused password: %s", type(e).__name__
            )

    @staticmethod
    def _handed_lock():
        """The lock of :file:`handed.json`: held only to read and write
        it, never during a dialog."""
        return FileLock(
            runtime_dir() / "handed.lock", HANDED_WAIT, "hand-out lock"
        )

    def _record_handed(self, result):
        """Record a successful hand-out without storing its password."""
        entry = self._handout_entry
        asker = self.asker
        if entry is None or asker is None:
            return
        try:
            mark = refusals.digest(self.cache, result.credential.password)
            now = time.time()
            record = {
                "domain": entry.domain,
                "user": entry.user,
                "pid": asker.pid,
                "start": asker.start,
                "at": now,
                "origin": entry.source,
                "entry": entry.entry,
                "ref": entry.ref,
                "mark": mark,
                "right": False,
                "question": self._question_mark(),
            }
            key = _handed_key(record)
            with self._handed_lock():
                records = self._read_handed(now)
                prior = next(
                    (
                        r
                        for r in records
                        if _handed_key(r) == key
                        and r["right"]
                        and r["mark"] == mark  # not said of another one
                    ),
                    None,
                )
                records = [r for r in records if _handed_key(r) != key]
                if prior is not None:
                    record["right"] = True
                records.append(record)
                self._write_handed(records)
        except Exception as e:  # the credential is found: hand it out
            log.warning(
                "could not record the credential hand-out: %s",
                type(e).__name__,
            )
            # An older record would make each retry of this caller hand
            # out the same password again: better none.
            try:
                self._handed_path().unlink(missing_ok=True)
            except (SesscredError, OSError):
                pass

    def _question_mark(self):
        """What tells the ``[[question]]`` answered from another one for
        the same password: a digest of its text, "" without one."""
        if self.question is None:
            return ""
        text = self.question.encode("utf-8", "surrogatepass")
        return hashlib.sha256(text).hexdigest()

    def _given(self, domain, user):
        """The last hand-out recorded for this caller (for ``user``, if
        given), or None if there is none or it cannot be read."""
        asker = self.asker if self.record_handouts else None
        if asker is None:
            return None
        try:
            with self._handed_lock():
                records = self._read_handed(time.time())
        except (SesscredError, OSError) as e:
            log.warning(
                "could not read the recorded hand-outs: %s", type(e).__name__
            )
            return None
        mine = [
            r
            for r in records
            if r["domain"] == domain
            and (r["pid"], r["start"]) == (asker.pid, asker.start)
            and r.get("question", "") == self._question_mark()
            and (user is None or r["user"] == user)
        ]
        return max(mine, key=lambda r: r["at"], default=None)

    @staticmethod
    def _handed_path():
        return runtime_dir() / "handed.json"

    def _read_handed(self, now):
        """Read and purge hand-outs under the session lock."""
        from .runtime import read_private, write_private

        try:
            raw = read_private(self._handed_path())
            values = json.loads(raw) if raw else []
        except (ValueError, OSError):
            return []
        if not isinstance(values, list):
            return []
        records = []
        for item in values:
            if not isinstance(item, dict):
                continue
            if (
                not isinstance(item.get("domain"), str)
                or not isinstance(item.get("user"), str)
                or type(item.get("pid")) is not int
                or type(item.get("start")) is not int
                or not isinstance(item.get("at"), (int, float))
                or not isinstance(item.get("origin"), str)
                or item.get("entry") is not None
                and not isinstance(item.get("entry"), str)
                or item.get("ref") is not None
                and not isinstance(item.get("ref"), str)
                or not isinstance(item.get("mark"), str)
                or len(item["mark"]) != 64
                or type(item.get("right")) is not bool
                or not isinstance(item.get("question", ""), str)
            ):
                continue
            if not is_alive(item["pid"], item["start"]):
                continue
            age = now - item["at"]
            if age < 0 or age > HANDED_FOR:
                if not item["right"]:
                    continue
            records.append(item)
        if records != values:
            write_private(self._handed_path(), json.dumps(records).encode())
        return records

    def _write_handed(self, records):
        from .runtime import write_private

        write_private(self._handed_path(), json.dumps(records).encode())

    def _guess_retry(self, domain, user):
        """Ask whether a recent hand-out to this asker was refused."""
        asker = self.asker
        if asker is None:
            return None
        now = time.time()
        with self._handed_lock():
            records = self._read_handed(now)
        resolved_user = user
        if resolved_user is None and records:
            cached = self.cache.get(domain)
            if cached is not None:
                resolved_user = cached.user
        matching = [
            r
            for r in records
            if r["domain"] == domain
            and r["pid"] == asker.pid
            and r["start"] == asker.start
            and not r["right"]
            and now - r["at"] <= GUESS_FOR
            and (r["user"] == resolved_user or resolved_user is None)
        ]
        if resolved_user is None and len(matching) != 1:
            matching = []
        if not matching:
            return None
        candidate = matching[-1]
        if self.ui is None:
            log.warning(
                "asked again within 60 seconds; the password may be wrong"
            )
            return None
        who = subject(
            self.requester,
            candidate["user"],
            domain,
            self._decide(
                self.config.resolve(domain, candidate["user"]).policy,
                domain,
                candidate["user"],
            ),
        ).who
        if candidate["origin"] == "prompt":
            message = (
                f"{display(who, 80)} asked again for the password of "
                f"{display(candidate['user'], 60)} for {display(domain, 120)} "
                "less than a minute after getting it. It is a password you "
                "typed: if it was refused, it may have been mistyped."
            )
        else:
            where = display(candidate["origin"], 60)
            if candidate["entry"]:
                where += f" ({display(candidate['entry'], 80)})"
            message = (
                f"{display(who, 80)} asked again for the password of "
                f"{display(candidate['user'], 60)} for {display(domain, 120)} "
                f"less than a minute after getting it from {where}. If it "
                "was refused, the password has probably changed."
            )
        question = YesNo(
            title=TITLE,
            timeout=self.config.timeout,
            details=self._details(),
            message=message,
            accept="It was wrong",
            reject="It was right",
        )
        with self.lock():  # one sesscred dialog at a time
            wrong = self.ask(question)
        try:
            self._answered(candidate, wrong)
        except Exception as e:  # the answer counts all the same
            log.warning("could not record the answer: %s", type(e).__name__)
        return candidate if wrong else None

    def _answered(self, candidate, wrong):
        """Record the answer about a hand-out in :file:`handed.json`."""
        key = _handed_key(candidate)
        with self._handed_lock():
            current = self._read_handed(time.time())
            for record in current:
                if _handed_key(record) == key:
                    record["right"] = not wrong
                    break
            else:
                if not wrong:
                    # Purged while the user answered: still right.
                    current.append(dict(candidate, right=True))
            self._write_handed(current)

    # Writing to stores (DESIGN §7a) ------------------------------------

    def _writer(self, name):
        """Return the store ``name`` if it can write now, else None
        (logged)."""
        try:
            src = self._open_store(name)
        except StoreUnavailable as e:
            log.warning("%s: %s", name, e)
            return None
        if "write" not in capabilities(type(src), src.settings):
            log.warning("%s cannot save credentials", name)
            return None
        return src

    def _write(self, name, action, call):
        """Run a write; return its :class:`~sesscred.stores.Saved`, or
        None after logging why it failed (never the exception's text
        for unexpected errors, which might contain the secret)."""
        try:
            return call()
        except Conflict as e:
            log.warning("%s: not %s: %s", name, action, e)
        except StoreUnavailable as e:
            log.warning("%s: not %s: %s", name, action, e)
        except Exception as e:  # a broken plug-in must not stop us
            log.warning("%s: not %s: %s", name, action, type(e).__name__)
        return None

    def _offer_write(self, res, user, password, previous, works=False,
                     given=False, skip=()):  # fmt: skip
        """Offer to store a credential the user just typed.

        After a retry whose forgotten entry came from a ``save`` store
        and names its item, offer to update that item (F3); otherwise
        offer a save form for the first usable ``save`` store (F2).
        Nothing is written without a "yes"; a failed write is a
        warning, and the credential is returned anyway.

        Args:
            works: The credential is known to work (git's ``store``):
                save at once, no "when it works".
            given: It was given by a program (:meth:`put`), not typed.
            skip: Stores not to offer: not running or locked (or just
                started) in this query, so likely holding it.

        Returns:
            tuple: (source, entry, ref, pending) for the cache entry:
            where the credential now lives, or ``("prompt", None, None,
            PENDING)`` with the pending save, if any.
        """
        policy = res.policy
        if self.ui is None:
            return _TYPED
        if (
            previous is not None
            and previous.ref
            and previous.source in policy.save
            and previous.source not in skip
            and previous.user == user
        ):
            writer = self._writer(previous.source)
            if writer is not None:
                return self._offer_update(res, user, password, previous,
                                          writer)  # fmt: skip
        targets = self._targets(policy.save)
        left = [n for n in targets if n in skip]
        if left:
            log.debug("not offered to save in (not running or locked): %s",
                      ", ".join(left))  # fmt: skip
        targets = [n for n in targets if n not in skip]
        picked = self._choose(res, user, targets)
        if picked is None:
            return _TYPED
        written = self._offer_save(res, user, password, *picked,
                                   works=works, given=given)  # fmt: skip
        if written is None or written in (_DECLINED, _FAILED):
            return _TYPED
        return written

    def _targets(self, names):
        """Expand ``save`` names: :data:`~sesscred.config.ANY_WRITER`
        becomes every store instance that can store credentials."""
        return self.config.writers(names)

    def _choose(self, res, user, names, cached=False):
        """Pick the store to save to.

        With one usable store, that one; with several, a form asks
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
        field = Field("to", "Save to", choices[0], kind=CHOICE,
                      choices=choices, required=True, strict=True)  # fmt: skip
        values = self.ask(Form(
            title=TITLE,
            timeout=self.config.timeout,
            details=self._details(),
            message=f"Save the password {what} for "
            f"{display(user, 60) or '(no user)'} on "
            f"{display(res.domain, 120)}? Choose where.",
            fields=(field,),
            accept="Next",
            reject="Don't save",
        ))  # fmt: skip
        if values is None:
            log.debug("save: no destination chosen")
            return None
        return values["to"], dict(usable)[values["to"]]

    def _offer_update(self, res, user, password, previous, writer):
        """Ask whether to update the item a wrong password came from."""
        name = previous.source
        where = name + (f" ({previous.entry})" if previous.entry else "")
        yes = self.ask(YesNo(
            title=TITLE,
            timeout=self.config.timeout,
            details=self._details(notes=(
                "The password you just typed replaces the stored one.",
            )),
            message=f"Update the password of {display(user, 60)} for "
            f"{display(res.domain, 120)} in {display(where, 120)}?",
            accept="Update",
            reject="Keep",
        ))  # fmt: skip
        if not yes:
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
            written; None when the store cannot build its form (try
            the next one).
        """
        lookup = res.lookups.get(name)
        try:
            fields = list(writer.save_fields(res.domain, user, lookup))
        except StoreUnavailable as e:
            log.warning("%s: %s", name, e)
            return None
        except Exception as e:
            log.warning("%s failed: %s", name, type(e).__name__)
            return None
        deferrable = not cached and not works and res.policy.cached
        if deferrable:
            # Typed at a shell prompt, nothing else will show that it
            # worked: suggest saving at once.
            asker = self.asker
            first = (WHEN_NOW if asker is not None
                     and (asker.interactive or asker.unproved)
                     else WHEN_WORKS)  # fmt: skip
            fields.append(Field("when", "Save", first, kind=CHOICE,
                                choices=(WHEN_WORKS, WHEN_NOW)))  # fmt: skip
        what = ("cached" if cached else "just given to sesscred" if given
                else "you just typed")  # fmt: skip
        unproved = ""
        if not works and not cached and self.asker and self.asker.unproved:
            unproved = ("\nIt may be wrong: the program that asked does not "
                        "tell sesscred whether it worked.")  # fmt: skip
        values = self.ask(Form(
            title=TITLE,
            timeout=self.config.timeout,
            details=self._details(),
            message=f"Save the password {what} for "
            f"{display(user, 60) or '(no user)'} on "
            f"{display(res.domain, 120)} in {display(name, 60)}?{unproved}",
            fields=tuple(fields),
            accept="Save",
            reject="Don't save",
        ))  # fmt: skip
        if values is None:
            log.debug("%s: not saved (declined)", name)
            return _DECLINED
        when = values.pop("when", WHEN_NOW)
        if deferrable and when != WHEN_NOW:
            log.debug("%s: will be saved once the password works", name)
            return ("prompt", None, None, self._pending(name, values, res))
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
            stored), or DENIED for a requester that is denied.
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
        ruling = self._decide(res.policy, domain, user)
        if ruling.decision is Decision.DENY:
            return self._denied(ruling)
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
            self._put_entry(res, user, password, source, entry, ref, pending)
            return Result(Status.OK, source=source)

    def save(self, domain, user=None, *, to=None):
        """Save a cached credential in a store (F4), after its save
        form.

        Args:
            domain: The domain.
            user: The user, or None for the domain's cached entry.
            to: The store instance; default the policy's first
                ``save`` store.

        Returns:
            Result: OK with ``source`` set when saved (no credential);
            NOT_FOUND when nothing is cached or no store can save it;
            CANCELLED when the form was cancelled; DENIED for a requester
            that is denied; FAILED when the store refused.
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
        ruling = self._decide(res.policy, domain, res.user)
        if ruling.decision is Decision.DENY and not ruling.provisional:
            return self._denied(ruling)
        if res.waiting:
            return Result(Status.FAILED, message=not_approved(res.waiting))
        targets = (
            [to] if to else self._targets(res.policy.save or [ANY_WRITER])
        )
        with self.lock():
            hit = self.cache.get(domain, res.user)
            if hit is None:
                return Result(Status.NOT_FOUND, message="not in the cache")
            ruling = self._decide(res.policy, hit.domain, hit.user)
            if ruling.decision is Decision.DENY:
                return self._denied(ruling)
            if hit.pending and (not to or to == hit.pending.get("to")):
                source = self._commit(hit, explicit=bool(to))
                if source is None:
                    return Result(
                        Status.FAILED, message="the pending save failed"
                    )
                return Result(Status.OK, source=source)
            if not targets:
                return Result(
                    Status.NOT_FOUND, message="no store can save credentials"
                )
            if self.ui is None:
                return Result(
                    Status.CANCELLED, message="no dialog can be shown"
                )
            picked = self._choose(res, hit.user, targets, cached=True)
            if picked is None:
                return Result(
                    Status.CANCELLED, message="not saved (no store chosen)"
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

    def _pending(self, name, values, res):
        """A pending save of the current query's credential to ``name``.
        ``res`` is the request's resolution: the block it came from says,
        when the save is written, whether it still may be."""
        asker = self.asker
        return {
            "asked": res.user if res.user_origin == "request" else None,
            "to": name,
            "place": _place(self.config, name, res.lookups.get(name)),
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

    def _judge(self, entry):
        """:meth:`_verdict` on the pending save of a cache entry; None
        also if there is none that sudo or ssh decide."""
        pending = entry.pending if entry is not None else None
        if not pending or pending.get("kind") != "exit":
            return None
        verdict = self._verdict(pending, time.time())
        if verdict is None:
            log.debug(
                "pending save to %s for %s: waiting (%s)",
                pending.get("to"), entry.domain,
                "the process that asked is asking now"
                if self._same_asker(pending)
                else f"it is still running, less than {SETTLE}s",
            )  # fmt: skip
        return verdict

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
        for info in waiting:
            entry = self.cache.get(info.domain, info.user)
            if self._judge(entry) is None:
                continue
            with self.lock():
                # Judged again: another query may have settled it, or
                # cached another password with a pending save of its own.
                entry = self.cache.get(info.domain, info.user)
                verdict = self._judge(entry)
                if verdict:
                    log.debug("pending save: the password was accepted")
                    self._commit(entry)
                elif verdict is not None:
                    log.debug("pending save: discarded (attempts used up)")
                    self._restore(entry, entry.source, entry.entry,
                                  entry.ref)  # fmt: skip
        self.close()

    def _commit_same(self, hit):
        """:meth:`_commit` the pending save of ``hit``, unless it was
        written, forgotten or replaced since ``hit`` was read. Call
        under the lock."""
        current = self.cache.get(hit.domain, hit.user)
        if (
            current is None
            or current.password != hit.password
            or current.pending != hit.pending
        ):
            log.debug("pending save: settled by another query")
            return
        self._commit(current)

    def _commit(self, entry, explicit=False):
        """Write a pending save (the user approved it in the save form);
        record the outcome in the cache. Call under the lock.

        The configuration may have changed since the form, also while
        this query showed a dialog, so it is read again. While the file
        of the block is not approved, or the configuration cannot be
        read, the save waits. A store that the block does not name any
        more, or for which it names another entry, gets nothing: the user
        agreed to the place that the form was for.

        Args:
            explicit: The user named the store now (``save --to``): it
                need not be one of the policy's.

        Returns:
            str or None: The store written to, or None if none was.
        """
        pending = entry.pending
        name = pending.get("to")
        values = pending.get("values")
        values = values if isinstance(values, dict) else {}
        cfg = self._config_now()
        if cfg is None:
            return None
        # As the request was: with the user typed, another block may match.
        res = cfg.resolve(entry.domain, pending.get("asked", entry.user))
        if res.waiting:
            log.warning("the password for %s is not saved in %s yet: %s",
                        display(entry.domain, 120), display(name, 60),
                        not_approved(res.waiting))  # fmt: skip
            return None
        if (
            "asked" in pending  # not in those made by 0.12
            and not explicit
            and name not in cfg.writers(res.policy.save)
        ):
            log.warning("not saved in %s: the configuration does not allow "
                        "it any more", display(name, 60))  # fmt: skip
            self._restore(entry, entry.source, entry.entry, entry.ref)
            return None
        lookup = res.lookups.get(name)
        if "place" in pending and pending["place"] != _place(
            cfg, name, lookup
        ):
            log.warning(
                "the password for %s is not saved in %s: the configuration "
                "now names another entry or other settings of the store. To "
                "save it there: sesscred save %s",
                display(entry.domain, 120), display(name, 60),
                display(shlex.quote(entry.domain), 120),
            )  # fmt: skip
            self._restore(entry, entry.source, entry.entry, entry.ref)
            return None
        if _place(self.config, name, lookup) != _place(cfg, name, lookup):
            log.debug("pending save: the store's settings changed during "
                      "this query: left for the next one")  # fmt: skip
            return None
        writer = self._writer(name) if isinstance(name, str) else None
        saved = None
        if writer is not None:
            saved = self._write(
                name,
                "saved",
                lambda: writer.save(entry.domain, entry.user, entry.password,
                                    lookup, values),
            )  # fmt: skip
        if saved is None:
            self._restore(entry, entry.source, entry.entry, entry.ref)
            return None
        log.debug("%s: saved %s", name, saved.entry or "the item")
        self._restore(entry, name, saved.entry, saved.ref)
        return name

    def _config_now(self):
        """The configuration as its files are now; the one in use if it
        was not read from files; None, with a warning, if it cannot be
        read."""
        if self.config.rules.path is None:
            return self.config
        try:
            return load(self.config.path)
        except SesscredError as e:
            log.warning("nothing is saved yet: %s", e)
            return None

    def _restore(self, hit, source, entry, ref, pending=None):
        """Record in the cache where a cached credential is now stored
        (and its pending save, if any), keeping its expiry."""
        return self._rewrite(
            hit, source=source, entry=entry, ref=ref, pending=pending
        )

    @contextlib.contextmanager
    def _changing(self):
        """A short lock around each change of a cache entry, so that one
        that depends on what is there (:meth:`_rewrite`, :meth:`_drop`)
        is a single step. Held only for that, never during a dialog or a
        store's work: ``forget`` and ``refuse`` do not wait for those.
        If it cannot be had, the change is made without it."""
        lock = None
        try:
            lock = FileLock(
                runtime_dir() / "change.lock", CHANGE_WAIT, "cache change lock"
            ).acquire()
        except (SesscredError, OSError) as e:
            log.debug("changing the cache without its lock: %s", e)
        try:
            yield
        finally:
            if lock is not None:
                lock.release()

    def _drop(self, entry):
        """Forget ``entry``, but not another password cached since."""
        with self._changing():
            current = self.cache.get(entry.domain, entry.user)
            if current is not None and current.password == entry.password:
                self.cache.remove(entry.domain, entry.user)

    def _rewrite(self, hit, **changes):
        """Store ``hit`` with ``changes``, keeping its expiry; return the
        new entry. ``hit`` itself, and nothing stored, if it was forgotten
        or its password replaced meanwhile, or if the cache refused."""
        try:
            with self._changing():
                current = self.cache.get(hit.domain, hit.user)
                if current is None or current.password != hit.password:
                    log.debug("the cache entry changed meanwhile: left as is")
                    return hit
                ttl = None
                if current.expires is not None:
                    ttl = max(1, int(current.expires - time.time()))
                new = dataclasses.replace(current, **changes)
                self.cache.put(new, ttl)
        except BackendError as e:
            log.warning("could not update the cache entry: %s", e)
            return hit
        return new

    def _put_entry(self, res, user, password, source, entry, ref=None,
                   pending=None, allowed=()):  # fmt: skip
        """Cache a credential if the policy allows; a failure is only a
        warning, since the caller still gets the credential."""
        policy = res.policy
        if not policy.cached:
            log.debug("not cached (cache = false)")
            return
        try:
            new = make_entry(res.domain, user, password, source, entry,
                             policy.ttl, ref)  # fmt: skip
            if pending or allowed:
                new = dataclasses.replace(new, pending=pending,
                                          allowed=tuple(allowed))  # fmt: skip
            with self._changing():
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
        if not everything:
            domain, user = check_domain(domain), check_user(user)
        with self._changing():
            if everything:
                return self.cache.clear()
            return self.cache.remove(domain, user)

    def refuse(self, domain, user, password=None):
        """Remember and forget a cached credential a caller says failed.

        Args:
            password: The password that failed, if the caller says it:
                a cached one that differs is left alone.

        Returns:
            The cached :class:`~sesscred.cache.Entry` whose refusal was
            recorded, or None if nothing (or, with ``password``, another
            password) was cached. It is forgotten unless another query
            cached a new password meanwhile, which is kept.
        """
        domain = check_domain(domain)
        user = check_user(user) if user is not None else None
        # Like forget(): no session lock, which a dialog may hold.
        hit = self.cache.get(domain, user)
        if hit is None or (password is not None and hit.password != password):
            return None
        self._remember_refusal(hit.domain, hit.user, hit.password)
        self._drop(hit)
        return hit

    def remember_given(self):
        """Remember that the last query's credential was given to a
        program that will say if it fails (git), for
        :meth:`refuse_given`. A failure is only a warning."""
        entry = self._handout_entry
        if entry is None:
            return
        try:
            refusals.remember_given(
                entry.domain,
                entry.user,
                refusals.digest(self.cache, entry.password),
                (entry.source, entry.entry, entry.ref),
            )
        except Exception as e:  # bookkeeping must not fail the query
            log.warning(
                "could not record the credential given: %s", type(e).__name__
            )

    def refuse_given(self, domain, user, password):
        """:meth:`refuse` for a caller that says which password failed
        (git's ``erase``).

        Returns:
            ``(entry, ignore)``: the refused entry, from the cache or, if
            it is no longer there, as :meth:`remember_given` recorded it;
            and whether the signal means nothing here: another password
            is cached (after the refused one was given; it is left
            alone), or sesscred did not give this one.
        """
        domain = check_domain(domain)
        user = check_user(user) if user is not None else None
        hit = self.cache.get(domain, user)
        if hit is not None:
            if hit.password != password:
                return None, True
            return self.refuse(domain, hit.user, password), False
        if not refusals.any_given(domain):
            return None, True  # no key made just to check
        mark = refusals.digest(self.cache, password)
        given = refusals.given(domain, user, mark)
        if given is None:
            return None, True
        whose, (source, entry, ref) = given
        self._remember_refusal(domain, whose, mark=mark)
        return make_entry(domain, whose, "", source, entry, ref=ref), False

    def entries(self):
        """Return the cached entries (no passwords), sorted."""
        return self.cache.entries()
