# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""Remember a stored entry the user pointed to (DESIGN §7.1b).

When no store has a credential, the password dialog can be answered by
pointing to an entry already in a store ("Use a stored entry"). To find
it again, a ``[[credential]]`` block with that lookup is written to the
configuration file, for exactly the request's domain and user:

- If the block that matched the request is already exactly that (one
  literal domain, the same user), the lookup is set in it.
- Otherwise a new block goes just before it (or at the end, if none
  matched), with its settings and lookups; and with the store added to
  ``stores`` if the policy does not ask it.

A block with a ``user`` also applies to requests that name no user, and
one without applies to every user: the change can reach other requests
for the domain. Those are found by resolving them before and after
(:attr:`Remembering.affects`), and the dialog then does not tick
Remember at first.

Nothing is remembered for a domain with ``*`` (it would be a pattern),
or when the file changed since the request was resolved. Nothing is
written before :meth:`Remembering.save`, and only if the file is still
what was read.
"""

from dataclasses import dataclass, field
from typing import Optional

from .errors import SesscredError
from .values import display

#: The block keys that are not settings or lookups.
_PLACE = ("domain", "user")


@dataclass
class Remembering:
    """A planned change of the configuration file."""

    #: The file.
    path: object
    #: The block as it will read (for the dialog).
    block: str
    #: The changed file (:class:`~sesscred.editor.mainfile.MainFile`).
    edit: object
    #: The other requests it changes, in words ("requests for nas that
    #: name no user"); empty if none.
    affects: tuple = field(default=())
    #: The files of ``credentials.d`` when it was planned
    #: (:class:`~sesscred.config.CredentialFile`), and their approval.
    files: tuple = ()

    def save(self):
        """Write it, if the file is still what was read.

        Raises:
            sesscred.errors.SesscredError: It changed, or cannot be
                written; or a file of ``credentials.d`` was added, removed,
                changed, or approved since: the block comes before theirs,
                and could now override one that the user has not seen.
        """
        from .editor.files import Changed, Refused

        try:
            now = self.edit.config(self.path).credential_files
            changed = {f.name for f in {*now} ^ {*self.files}}
            if changed:
                names = display(", ".join(sorted(changed)), 300)
                raise Changed(f"{names} changed meanwhile")
            self.edit.save(self.path)
        except (Changed, Refused) as e:
            raise SesscredError(str(e)) from None


def plan(config, res, user, store, lookup) -> Optional[Remembering]:
    """The change that remembers ``lookup`` of ``store`` for a request,
    or None if it cannot be made (no file, no tomlkit, a file that
    cannot be changed): the entry is then used once.

    Args:
        config: The :class:`~sesscred.config.Config`.
        res: The request's :class:`~sesscred.config.Resolution`.
        user: The user the entry is for, or None.
        store: The store instance name.
        lookup: The lookup as written in the file (a TOML value).
    """
    from .editor.files import Refused
    from .editor.mainfile import MainFile, toml_table

    path = config.path
    if path is None or "*" in res.domain:
        return None
    try:
        try:
            text = path.read_bytes().decode("utf-8")
        except FileNotFoundError:
            text = ""
        edit = MainFile(text)
        before = edit.config(path)
        b = res.block
        if not _same_block(before, b, res):
            return None  # the file changed since the request was resolved
        # The stores asked as the file is now: it may have changed while
        # the dialog was open.
        requested = res.user if res.user_origin == "request" else None
        asked = list(before.resolve(res.domain, requested).policy.stores)
        own, place = None, None
        if b is not None and b.file is not None:
            # Of credentials.d, which is not changed here: a copy at the
            # end of the main file, whose blocks come first. Only of an
            # approved file, and as it is now.
            source = next(
                f for f in before.credential_files if f.name == b.file
            )
            if source not in config.credential_files or not source.approved:
                return None
            own = dict(b.raw)
        elif b is not None:
            place = b.index - 1
            own = dict(edit.data.get("credential", [])[place])
        if (
            place is not None
            and own.get("domain") in (res.domain, [res.domain])
            and own.get("user") == user
        ):
            edit.set(("credential", place), store, lookup)
            table = dict(own, **{store: lookup})
            if store not in asked:
                stores = [*asked, store]
                edit.set(("credential", place), "stores", stores)
                table["stores"] = stores
        else:
            table = {"domain": res.domain}
            if user is not None:
                table["user"] = user
            for key, value in (own or {}).items():
                if key not in _PLACE:
                    table[key] = value
            table[store] = lookup
            if store not in asked:
                table["stores"] = [*asked, store]
            edit.add_block(table, place)
        after = edit.config(path)  # still valid
    except (Refused, OSError, UnicodeDecodeError, LookupError, TypeError):
        return None
    affects = _affects(before, after, res.domain, user, requested)
    return Remembering(path, toml_table(("credential", 0), table), edit,
                       affects, before.credential_files)  # fmt: skip


def _same_block(cfg, block, res):
    """True if ``cfg`` (the file as it is now) resolves the request to
    the same block as when it was asked."""
    requested = res.user if res.user_origin == "request" else None
    now = cfg.resolve(res.domain, requested).block
    if block is None or now is None:
        return block is None and now is None
    return (now.file, now.index, now.domains, now.user) == (
        block.file, block.index, block.domains, block.user,
    )  # fmt: skip


#: A user no block names, for "the other users".
_SOMEONE = "\0someone else"


def _affects(before, after, domain, user, requested):
    """The requests for ``domain``, other than the one remembered (for
    ``user``, asked as ``requested``), that resolve differently
    ``after``, in words. A request that names no user and would now take
    the block's user, and so its password, counts."""
    users = {b.user for b in before.blocks if b.user is not None}
    users |= {b.user for b in after.blocks if b.user is not None}
    asked = [None, _SOMEONE, *sorted(users - {user})]
    out = []
    for other in asked:
        if other == user or other == requested:
            continue  # the request remembered
        old, new = before.resolve(domain, other), after.resolve(domain, other)
        if (old.policy, old.lookups, old.user) != (
            new.policy, new.lookups, new.user,
        ):  # fmt: skip
            if other is None:
                out.append(f"requests for {domain} that name no user")
            elif other == _SOMEONE:
                out.append(f"requests for {domain} as other users")
            else:
                out.append(f"requests for {domain} as {other}")
    return tuple(out)
