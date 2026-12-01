# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Juan D. Martin
"""The release decision (DESIGN §7).

Whether a credential may be handed to the current requester depends on
the resolved :class:`~sesscred.config.Policy` and on the requester
definitions that match. The decision is taken for every release,
including releases from the cache and of a password just typed.
"""

import enum
from dataclasses import dataclass
from typing import Optional


class Decision(enum.Enum):
    """The three permissions."""

    #: Release without asking.
    ALLOW = "allow"
    #: Release only after an explicit "yes" in a dialog.
    ASK = "ask"
    #: Refuse without asking.
    DENY = "deny"


#: The permissions, strictest first.
STRICTEST = (Decision.DENY, Decision.ASK, Decision.ALLOW)

#: The rules of :func:`decide`, in order.
BLOCKED, FINAL, TRUSTED, PRIORITY, OTHERWISE = (
    "blocked", "final", "trusted", "priority", "otherwise",
)  # fmt: skip


@dataclass(frozen=True)
class Ruling:
    """What :func:`decide` decided, and why."""

    #: The permission.
    decision: Decision
    #: The rule that decided, one of :data:`BLOCKED`, :data:`FINAL`,
    #: :data:`TRUSTED`, :data:`PRIORITY` or :data:`OTHERWISE`.
    rule: str
    #: The definition that decided, or None (:data:`OTHERWISE`).
    requester: Optional[object] = None
    #: Matching definitions whose own verdict was another permission.
    overridden: tuple = ()
    #: The decisions possible once the user is known (a frozenset); only
    #: :attr:`decision` when it is, or when the user changes nothing.
    possible: frozenset = frozenset()

    @property
    def provisional(self):
        """Whether this is a deny that knowing the user could lift. The
        caller must then decide again when the user is known."""
        return self.decision is Decision.DENY and self.possible != {
            Decision.DENY
        }

    def explain(self):
        """Return the reason, as text for messages and commands."""
        who = self.requester.name if self.requester else None
        return {
            BLOCKED: f'requester "{who}" is blocked',
            FINAL: f'final deny of requester "{who}"',
            TRUSTED: f'requester "{who}" is trusted',
            PRIORITY: f'{self.decision.value} of requester "{who}"'
            + (f" (priority {self.requester.priority})" if who else ""),
            OTHERWISE: f'otherwise = "{self.decision.value}"',
        }[self.rule]


def decide(policy, matched, domain, user):
    """Decide whether a credential may be released to a requester.

    In order: a requester in ``blocked``, or one that is ``final`` and
    denies, is a deny; one in ``trusted`` is an allow; of the matching
    definitions with a verdict on the credential, the one with the
    highest ``priority`` decides, and on a tie the strictest; else the
    policy's ``otherwise``. The order of the definitions is irrelevant.

    Args:
        policy: The resolved :class:`~sesscred.config.Policy`.
        matched: The :class:`~sesscred.requester.Definition` objects
            matching the current requester.
        domain: The requested domain.
        user: The user, or None while it is unknown; permissions for a
            named user then do not apply, so the caller must decide
            again when the user is known, before releasing anything.

    Returns:
        Ruling: The decision and its reason. The caller must treat a
        failed or unanswered :attr:`Decision.ASK` as a denial.
    """
    matched = sorted(matched, key=lambda d: d.name)
    verdicts = []
    for d in matched:
        verdict = d.verdict(domain, user)
        if verdict is not None:
            verdicts.append((d, Decision(verdict)))

    def ruling(decision, rule, requester=None):
        overridden = tuple(d for d, v in verdicts if v is not decision)
        possible = {decision}
        if user is None:
            possible |= {
                decide(policy, matched, domain, name).decision
                for name in {u for d in matched for u in d.users(domain)}
            }
        return Ruling(
            decision, rule, requester, overridden, frozenset(possible)
        )

    for d in matched:
        if d.name in policy.blocked:
            return ruling(Decision.DENY, BLOCKED, d)
    for d, verdict in verdicts:
        if d.final and verdict is Decision.DENY:
            return ruling(Decision.DENY, FINAL, d)
    for d in matched:
        if d.name in policy.trusted:
            return ruling(Decision.ALLOW, TRUSTED, d)
    if verdicts:
        d, verdict = min(
            verdicts, key=lambda v: (-v[0].priority, STRICTEST.index(v[1]))
        )
        return ruling(verdict, PRIORITY, d)
    return ruling(Decision(policy.otherwise), OTHERWISE)
