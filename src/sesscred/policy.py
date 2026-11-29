# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The release decision (DESIGN §7).

Whether a credential may be handed to the current requester depends on
the resolved :class:`~sesscred.config.Policy` and on which requester
definitions match. The decision is taken for every release, including
releases from the cache.
"""

import enum


class Decision(enum.Enum):
    """Outcome of :func:`decide`."""

    #: Release without asking.
    ALLOW = "allow"
    #: Release only after an explicit "yes" in a dialog.
    ASK = "ask"
    #: Refuse without asking.
    DENY = "deny"


def decide(policy, requester_names, typed=False):
    """Decide whether a credential may be released to a requester.

    In order: a requester listed in ``blocked`` is denied; a credential
    the user just typed is allowed (the dialog showed the requester);
    with ``confirm`` set, a requester not listed in ``trusted`` needs a
    "yes"; otherwise the release is allowed.

    Args:
        policy: The resolved :class:`~sesscred.config.Policy`.
        requester_names: Names of the requester definitions matching the
            current requester.
        typed: True when the user has just typed the credential.

    Returns:
        Decision: What to do. The caller must treat a failed or
        unanswered :attr:`Decision.ASK` as a denial.
    """
    names = set(requester_names)
    if names & set(policy.blocked):
        return Decision.DENY
    if typed:
        return Decision.ALLOW
    if policy.confirm and not names & set(policy.trusted):
        return Decision.ASK
    return Decision.ALLOW
