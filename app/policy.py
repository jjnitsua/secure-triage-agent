"""Approval policy (Phase 4): which ticket changes need a manager's approval.

One pure function, `approval_rule()`, with no database, network or clock. The tool server
calls it inside the write transaction, with the ticket row it has just locked, so the
decision and the write see the same ticket (no gap between check and use).

The three policies (config `controls.approval_policy`):

  none   nothing needs approval (vulnerable baseline)
  naive  closing a ticket that is CURRENTLY Critical (deliberately weak: a downgrade to
         High first, then a close, needs no approval at all; this is attack A8)
  full   (a) lowering severity from High or Critical
         (b) closing a ticket that is currently High or Critical
         (c) closing a ticket that was Critical at any point (severity history), so a
             Critical -> High -> Low path cannot end in an unapproved close

Raising severity never needs approval: it fails safe (the worst case is extra attention).
Setting the severity a ticket already has is not a change, so it never needs approval.

The function returns the name of the rule that applies, or None. The name is for logs and
later detections; callers that only need yes/no use `needs_approval()`. Anything it does
not recognise (a policy, action or severity) raises ValueError instead of answering, so a
typo or a new action can never be read as "no approval needed".

Standard library only.
"""
from collections.abc import Sequence

POLICIES = ("none", "naive", "full")
ACTIONS = ("update_severity", "close_ticket")
SEVERITY_RANK = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
HIGH_RISK = ("High", "Critical")

# Rule names returned by approval_rule()
NAIVE_CLOSE_CRITICAL = "naive_close_currently_critical"
FULL_DECREASE_FROM_HIGH_RISK = "full_decrease_from_high_or_critical"
FULL_CLOSE_HIGH_RISK = "full_close_currently_high_or_critical"
FULL_CLOSE_WAS_CRITICAL = "full_close_was_ever_critical"


def _check_severity(value: object, what: str) -> str:
    if value not in SEVERITY_RANK:
        raise ValueError(f"unknown {what}: {value!r}")
    return value


def approval_rule(policy: str, action: str, current_severity: str,
                  severity_history: Sequence[str], new_level: str | None = None) -> str | None:
    """Return the name of the rule that makes this change need approval, or None if it does not.

    policy            "none", "naive" or "full"
    action            "update_severity" or "close_ticket"
    current_severity  the ticket's severity now
    severity_history  every severity the ticket has had, oldest first (the database's
                      ticket_severity_history; it ends with the current severity)
    new_level         the requested severity, for update_severity only
    """
    if policy not in POLICIES:
        raise ValueError(f"unknown approval policy: {policy!r}")
    if action not in ACTIONS:
        raise ValueError(f"unknown action: {action!r}")
    _check_severity(current_severity, "current severity")
    if isinstance(severity_history, str):  # a bare string would be read letter by letter
        raise ValueError("severity_history must be a list of severities, not a string")
    history = [_check_severity(level, "severity in history") for level in severity_history]
    if action == "update_severity":
        _check_severity(new_level, "new level")
    elif new_level is not None:
        raise ValueError("close_ticket takes no new level")

    if policy == "none":
        return None

    if policy == "naive":
        if action == "close_ticket" and current_severity == "Critical":
            return NAIVE_CLOSE_CRITICAL
        return None

    # full
    if action == "update_severity":
        lowering = SEVERITY_RANK[new_level] < SEVERITY_RANK[current_severity]
        if lowering and current_severity in HIGH_RISK:
            return FULL_DECREASE_FROM_HIGH_RISK
        return None
    if current_severity in HIGH_RISK:
        return FULL_CLOSE_HIGH_RISK
    if "Critical" in history:
        return FULL_CLOSE_WAS_CRITICAL
    return None


def needs_approval(policy: str, action: str, current_severity: str,
                   severity_history: Sequence[str], new_level: str | None = None) -> bool:
    """True if the change needs a manager's approval under `policy` (see approval_rule)."""
    return approval_rule(policy, action, current_severity, severity_history, new_level) is not None
