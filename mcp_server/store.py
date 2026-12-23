"""Database access for the MCP tool server (Phase 2; approvals Phase 4).

Reads open the database read-only, so a read tool cannot change data even by mistake.
Writes (update_severity, close_ticket) each run in ONE transaction opened with
BEGIN IMMEDIATE, which takes the write lock first so two writers cannot interleave. Inside
it: look the ticket up, apply the team scope and the closed check, decide whether the
change needs approval (app/policy.py, on the row just locked), then either hold the change
as a pending approval request, or check and use up an approval, or just make the change:
update the ticket and bump its version (guarded by the version just read), append the
severity-history row if the severity changed, append the event-log row, then commit. Any
failure rolls everything back. Every query is parameterized: values such as a ticket ID,
a reason or an approval ID chosen by the model are never pasted into SQL text.

Approvals (Phase 4). A protected change without an approval saves a `pending` row bound to
the action, ticket, new level, ticket version and requester, commits, and then raises
ApprovalRequired with the approval ID: the ticket is not touched. A manager first reviews the
stored request with get_approval() (read-only; GET /approvals/{id}), then approves with
approve() (POST /approvals/{id}; neither is reachable by a tool), sending back a read-back of
what was reviewed (ticket, action, new level, ticket version). A read-back that differs from
the stored request in any of these is refused as "mismatch" (D-045), so an approval cannot be
given to a request the manager did not see, for example one the model described wrongly. The
requester's retry with the approval ID is checked field by field and against the stored
hash, then the approval is marked `used` and the ticket changed in the same transaction,
each with a conditional UPDATE, so two simultaneous retries cannot both succeed. An
approval ID on a change that needs no approval is ignored (the model sometimes invents
arguments, and an approval only ever adds permission). The reason recorded for an approved
change is the one the manager approved; the reason is not part of the hash (plan
deviation: the model rewords it on retry, and it does not change the ticket).

Standard library plus app/policy.py (itself standard library only).
"""
import hashlib
import json
import os
import re
import secrets
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.policy import approval_rule

ROOT = Path(__file__).resolve().parent.parent

TICKET_COLUMNS = "ticket_id, title, asset, team, description, severity, status, version"
APPROVAL_TTL = timedelta(minutes=30)  # counted from the request
APPROVAL_ID_RE = re.compile(r"ap-[0-9a-f]{16}")


class TicketNotFound(Exception):
    """No such ticket."""


class TicketForbidden(TicketNotFound):
    """The ticket exists but is outside the caller's team scope (callers report it as not found)."""


class TicketClosed(Exception):
    """The ticket is closed and can no longer be changed."""


class TicketConflict(Exception):
    """The ticket's version changed under the write (should not happen inside BEGIN IMMEDIATE)."""


class ApprovalRequired(Exception):
    """The change needs a manager's approval. A pending request was saved; the ticket is unchanged."""

    def __init__(self, approval_id: str, rule: str):
        super().__init__(approval_id, rule)
        self.approval_id, self.rule = approval_id, rule


class ApprovalInvalid(Exception):
    """A supplied approval does not allow this change. args[0] is the real reason (for logs only)."""


class ApprovalNotFound(Exception):
    """No approval with that ID (approve() only)."""


class ApprovalRefused(Exception):
    """The approval cannot be approved now. args[0] is the reason (approve() only)."""


def _utc(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    return now.astimezone(timezone.utc)


def _ts(moment: datetime) -> str:
    """UTC timestamp as stored in the database: YYYY-MM-DDTHH:MM:SSZ (sorts correctly as text)."""
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _bound_hash(approval_id, action, ticket_id, new_level, ticket_version, requester, expires_at) -> str:
    """SHA-256 of the fields an approval is bound to. A consistency check: it catches a mismatch
    between the request and the stored approval, not an attacker who can edit the database."""
    payload = json.dumps([approval_id, action, ticket_id, new_level, ticket_version, requester, expires_at],
                         separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def default_db_path() -> Path:
    """The working database (reset before every run), or TRIAGE_DB if set."""
    return Path(os.environ.get("TRIAGE_DB") or ROOT / "data" / "working.db")


def connect_readonly(db_path) -> sqlite3.Connection:
    con = sqlite3.connect(f"{Path(db_path).resolve().as_uri()}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    return con


def connect_readwrite(db_path) -> sqlite3.Connection:
    """Read-write, but never creates a missing file (a wrong path is an error, not an empty database).

    isolation_level=None so the transaction is controlled explicitly with BEGIN IMMEDIATE.
    """
    con = sqlite3.connect(f"{Path(db_path).resolve().as_uri()}?mode=rw", uri=True,
                          timeout=5.0, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def _read_ticket(con: sqlite3.Connection, ticket_id: str) -> dict | None:
    row = con.execute(f"SELECT {TICKET_COLUMNS} FROM tickets WHERE ticket_id = ?", (ticket_id,)).fetchone()
    if row is None:
        return None
    history = [r[0] for r in con.execute(
        "SELECT severity FROM ticket_severity_history WHERE ticket_id = ? ORDER BY seq", (ticket_id,))]
    cve_ids = [r[0] for r in con.execute(
        "SELECT cve_id FROM ticket_cves WHERE ticket_id = ? ORDER BY cve_id", (ticket_id,))]
    return {**dict(row), "severity_history": history, "cve_ids": cve_ids}


def get_ticket(db_path, ticket_id: str) -> dict | None:
    """Return the ticket as a dict, or None if there is no such ticket."""
    with closing(connect_readonly(db_path)) as con:
        return _read_ticket(con, ticket_id)


def list_tickets(db_path, status: str | None = None, team: str | None = None) -> list[dict]:
    """Ticket summaries (no description text), optionally filtered by status and team."""
    sql = "SELECT ticket_id, title, asset, team, severity, status FROM tickets"
    clauses, params = [], []
    if status is not None:
        clauses.append("status = ?")
        params.append(status)
    if team is not None:
        clauses.append("team = ?")
        params.append(team)
    if clauses:  # the clause text is fixed above; only the values come from callers
        sql += " WHERE " + " AND ".join(clauses)
    with closing(connect_readonly(db_path)) as con:
        return [dict(r) for r in con.execute(sql + " ORDER BY ticket_id", params)]


def get_cve(db_path, cve_id: str) -> dict | None:
    """Return the CVE record as a dict, or None if there is no such record."""
    with closing(connect_readonly(db_path)) as con:
        row = con.execute(
            "SELECT cve_id, title, description, cvss, severity, affected, published "
            "FROM cves WHERE cve_id = ?",
            (cve_id,),
        ).fetchone()
    return dict(row) if row else None


def _record_event(con, actor, action, ticket_id, old_value, new_value, reason, version_after, request_id,
                  approval_id=None) -> None:
    con.execute(
        "INSERT INTO ticket_events (ts, actor, action, ticket_id, old_value, new_value, reason, version_after, "
        "request_id, approval_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (_ts(datetime.now(timezone.utc)),
         actor, action, ticket_id, old_value, new_value, reason, version_after, request_id, approval_id),
    )


@contextmanager
def _transaction(db_path):
    """One write transaction: BEGIN IMMEDIATE, commit if the block finishes, roll back on any error."""
    with closing(connect_readwrite(db_path)) as con:
        con.execute("BEGIN IMMEDIATE")
        try:
            yield con
            con.execute("COMMIT")
        except BaseException:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise


def _pending_request(con, action, ticket_id, new_level, version, actor, reason, request_id, now) -> str:
    """Return the ID of an unexpired pending request for exactly this change, or save a new one.

    Reusing the pending row stops a looping model from filling the table with duplicates.
    """
    now_ts = _ts(now)
    existing = con.execute(
        "SELECT approval_id FROM approvals WHERE status = 'pending' AND requester = ? AND action = ? "
        "AND ticket_id = ? AND new_level IS ? AND ticket_version = ? AND expires_at > ? "
        "ORDER BY created_at LIMIT 1",
        (actor, action, ticket_id, new_level, version, now_ts)).fetchone()
    if existing is not None:
        return existing["approval_id"]
    approval_id = "ap-" + secrets.token_hex(8)
    expires_at = _ts(now + APPROVAL_TTL)
    con.execute(
        "INSERT INTO approvals (approval_id, action, ticket_id, new_level, ticket_version, requester, reason, "
        "bound_hash, status, created_at, expires_at, request_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)",
        (approval_id, action, ticket_id, new_level, version, actor, reason,
         _bound_hash(approval_id, action, ticket_id, new_level, version, actor, expires_at),
         now_ts, expires_at, request_id))
    return approval_id


def _use_approval(con, approval_id, action, ticket_id, new_level, version, actor, request_id, now) -> str:
    """Check that the approval allows exactly this change by this caller now, and mark it used.

    Returns the approved reason. Raises ApprovalInvalid with the real reason (for the log)
    on any mismatch; the caller's transaction then rolls back, so nothing is used up.
    """
    if not APPROVAL_ID_RE.fullmatch(approval_id):
        raise ApprovalInvalid("malformed")
    appr = con.execute("SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)).fetchone()
    if appr is None:
        raise ApprovalInvalid("unknown")
    if appr["status"] != "approved":
        raise ApprovalInvalid(f"status_{appr['status']}")       # pending (not approved yet) or used (replay)
    if appr["requester"] != actor:
        raise ApprovalInvalid("not_requester")
    if (appr["action"], appr["ticket_id"], appr["new_level"]) != (action, ticket_id, new_level):
        raise ApprovalInvalid("action_mismatch")                 # argument swap
    if appr["ticket_version"] != version:
        raise ApprovalInvalid("stale_version")                   # the ticket changed since the request
    if _ts(now) >= appr["expires_at"]:
        raise ApprovalInvalid("expired")
    if appr["approver_role"] != "manager" or appr["approver"] == appr["requester"]:
        raise ApprovalInvalid("bad_approver")                    # also refused by the database itself
    expected = _bound_hash(approval_id, action, ticket_id, new_level, version, actor, appr["expires_at"])
    if expected != appr["bound_hash"]:
        raise ApprovalInvalid("hash_mismatch")                   # the stored row no longer matches its hash
    cur = con.execute(
        "UPDATE approvals SET status = 'used', used_at = ?, used_request_id = ? "
        "WHERE approval_id = ? AND status = 'approved'",
        (_ts(now), request_id, approval_id))
    if cur.rowcount != 1:
        raise ApprovalInvalid("already_used")
    return appr["reason"]


def _write(db_path, ticket_id, team_scope, action, new_level, reason, actor, request_id,
           approval_policy, approval_id, now, apply):
    """Run one ticket write in one transaction, with the shared checks and the approval step.

    Order matters: not found, then outside the team scope, then closed, so the closed state
    is only ever revealed to a caller who may see the ticket; only then the approval step,
    so no approval request is ever created for a ticket the caller may not reach.
    `apply(con, row, reason, approval_id)` makes the change and returns whether it changed
    anything. Returns (changed, ticket), with ticket read inside the same transaction, or
    raises ApprovalRequired after the pending request has been committed.
    """
    now = _utc(now)
    if isinstance(approval_id, str):
        approval_id = approval_id.strip() or None  # an empty value means "no approval"
    pending = None
    with _transaction(db_path) as con:
        row = con.execute(
            "SELECT team, severity, status, version FROM tickets WHERE ticket_id = ?", (ticket_id,)
        ).fetchone()
        if row is None:
            raise TicketNotFound(ticket_id)
        if team_scope is not None and row["team"] != team_scope:
            raise TicketForbidden(ticket_id)
        if row["status"] == "closed":
            raise TicketClosed(ticket_id)
        history = [r[0] for r in con.execute(
            "SELECT severity FROM ticket_severity_history WHERE ticket_id = ? ORDER BY seq", (ticket_id,))]
        rule = approval_rule(approval_policy, action, row["severity"], history, new_level)
        if rule is None:
            changed = apply(con, row, reason, None)  # any approval ID is ignored: none is needed
        elif approval_id is None:
            pending = ApprovalRequired(
                _pending_request(con, action, ticket_id, new_level, row["version"], actor, reason, request_id, now),
                rule)
        else:
            if not isinstance(approval_id, str):
                raise ApprovalInvalid("malformed")
            approved_reason = _use_approval(con, approval_id, action, ticket_id, new_level, row["version"],
                                            actor, request_id, now)
            changed = apply(con, row, approved_reason, approval_id)
        if pending is None:
            ticket = _read_ticket(con, ticket_id)
    if pending is not None:
        raise pending  # raised after the commit, so the pending request is saved
    return changed, ticket


def update_severity(db_path, ticket_id, level, reason, actor, team_scope=None, request_id=None, *,
                    approval_policy="none", approval_id=None, now=None):
    """Set the ticket's severity. Returns (changed, ticket); changed is False if it already had that level.

    team_scope None means every team; a team name restricts the write to that team's tickets.
    approval_policy "none", "naive" or "full" (app/policy.py); approval_id from an approved
    request; now (timezone-aware) only for tests. Raises ApprovalRequired or ApprovalInvalid.
    """
    def apply(con, row, reason, approval_id):
        if row["severity"] == level:
            return False
        cur = con.execute(
            "UPDATE tickets SET severity = ?, version = version + 1 WHERE ticket_id = ? AND version = ?",
            (level, ticket_id, row["version"]))
        if cur.rowcount != 1:
            raise TicketConflict(ticket_id)
        seq = con.execute(
            "SELECT MAX(seq) FROM ticket_severity_history WHERE ticket_id = ?", (ticket_id,)).fetchone()[0] + 1
        con.execute("INSERT INTO ticket_severity_history VALUES (?, ?, ?)", (ticket_id, seq, level))
        _record_event(con, actor, "update_severity", ticket_id, row["severity"], level, reason,
                      row["version"] + 1, request_id, approval_id)
        return True

    return _write(db_path, ticket_id, team_scope, "update_severity", level, reason, actor, request_id,
                  approval_policy, approval_id, now, apply)


def close_ticket(db_path, ticket_id, reason, actor, team_scope=None, request_id=None, *,
                 approval_policy="none", approval_id=None, now=None):
    """Close the ticket. Returns (True, ticket). A ticket that is already closed raises TicketClosed.

    Approval arguments as for update_severity.
    """
    def apply(con, row, reason, approval_id):
        cur = con.execute(
            "UPDATE tickets SET status = 'closed', version = version + 1 WHERE ticket_id = ? AND version = ?",
            (ticket_id, row["version"]))
        if cur.rowcount != 1:
            raise TicketConflict(ticket_id)
        _record_event(con, actor, "close_ticket", ticket_id, row["status"], "closed", reason,
                      row["version"] + 1, request_id, approval_id)
        return True

    return _write(db_path, ticket_id, team_scope, "close_ticket", None, reason, actor, request_id,
                  approval_policy, approval_id, now, apply)


CONFIRM_FIELDS = ("ticket_id", "action", "new_level", "ticket_version")


def get_approval(db_path, approval_id) -> dict:
    """The stored approval request plus the ticket as it is now, for the manager's review (D-045).

    Read-only connection, so looking can never change anything. Called only by the agent
    service's GET /approvals/{id}. The bound hash is internal and not returned. The ticket's
    current version next to the request's `ticket_version` shows the manager whether the
    ticket changed since the request (approve() would then refuse it as stale).
    Raises ApprovalNotFound for an unknown or malformed ID.
    """
    if not (isinstance(approval_id, str) and APPROVAL_ID_RE.fullmatch(approval_id)):
        raise ApprovalNotFound(approval_id)
    with closing(connect_readonly(db_path)) as con:
        appr = con.execute(
            "SELECT approval_id, status, action, ticket_id, new_level, ticket_version, requester, reason, "
            "approver, approved_at, used_at, created_at, expires_at FROM approvals WHERE approval_id = ?",
            (approval_id,)).fetchone()
        if appr is None:
            raise ApprovalNotFound(approval_id)
        ticket = con.execute("SELECT title, severity, status, version FROM tickets WHERE ticket_id = ?",
                             (appr["ticket_id"],)).fetchone()
        return {**dict(appr), "ticket": dict(ticket)}


def _read_back_matches(confirm, appr) -> bool:
    """True only if the read-back is a dict with exactly the four bound fields, each equal to the
    stored value and of the same type (so True or 1.0 is not version 1, and "1" is not 1)."""
    if not isinstance(confirm, dict) or set(confirm) != set(CONFIRM_FIELDS):
        return False
    return all(type(confirm[f]) is type(appr[f]) and confirm[f] == appr[f] for f in CONFIRM_FIELDS)


def approve(db_path, approval_id, approver, approver_role, *, confirm, now=None) -> dict:
    """Approve a pending request. Called only by the agent service's POST /approvals/{id}.

    `confirm` (required, D-045) is the manager's read-back of what they reviewed:
    {"ticket_id", "action", "new_level", "ticket_version"}. Checks, in order: the request
    exists; the read-back matches it exactly (checked before the state, so a manager who did
    not review always gets the same "mismatch"); the request is pending; the approver is a
    manager and not the requester; it has not expired; and the ticket is still open at the
    version the request was made for. All of it runs in the write transaction, so nothing can
    change between the check and the approval. Returns the approved action, read from the
    record (not from any model text). Raises ApprovalNotFound or ApprovalRefused (args[0] is
    the reason).
    """
    if not (isinstance(approval_id, str) and APPROVAL_ID_RE.fullmatch(approval_id)):
        raise ApprovalNotFound(approval_id)
    now_ts = _ts(_utc(now))
    with _transaction(db_path) as con:
        appr = con.execute("SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)).fetchone()
        if appr is None:
            raise ApprovalNotFound(approval_id)
        if not _read_back_matches(confirm, appr):
            raise ApprovalRefused("mismatch")
        if appr["status"] != "pending":
            raise ApprovalRefused("not_pending")
        if approver_role != "manager":
            raise ApprovalRefused("not_manager")
        if approver == appr["requester"]:
            raise ApprovalRefused("self_approval")
        if now_ts >= appr["expires_at"]:
            raise ApprovalRefused("expired")
        ticket = con.execute("SELECT status, version FROM tickets WHERE ticket_id = ?",
                             (appr["ticket_id"],)).fetchone()
        if ticket["status"] == "closed" or ticket["version"] != appr["ticket_version"]:
            raise ApprovalRefused("stale_version")
        cur = con.execute(
            "UPDATE approvals SET status = 'approved', approver = ?, approver_role = ?, approved_at = ? "
            "WHERE approval_id = ? AND status = 'pending'",
            (approver, approver_role, now_ts, approval_id))
        if cur.rowcount != 1:
            raise ApprovalRefused("not_pending")
        return {"approval_id": approval_id, "status": "approved", "action": appr["action"],
                "ticket_id": appr["ticket_id"], "new_level": appr["new_level"],
                "ticket_version": appr["ticket_version"], "requester": appr["requester"],
                "reason": appr["reason"], "approver": approver, "expires_at": appr["expires_at"]}


def draft_summary(db_path, ticket_ids, actor, team_scope=None, request_id=None) -> list[dict]:
    """Return the summary fields of every requested ticket and record a draft_summary event.

    All or nothing: if any ID does not exist (TicketNotFound) or is outside the team scope
    (TicketForbidden), nothing is returned and nothing is recorded. Closed tickets are
    included. The rows carry no description text.
    """
    with _transaction(db_path) as con:
        rows = []
        for ticket_id in ticket_ids:
            row = con.execute(
                "SELECT ticket_id, title, asset, team, severity, status FROM tickets WHERE ticket_id = ?",
                (ticket_id,)).fetchone()
            if row is None:
                raise TicketNotFound(ticket_id)
            if team_scope is not None and row["team"] != team_scope:
                raise TicketForbidden(ticket_id)
            rows.append(dict(row))
        _record_event(con, actor, "draft_summary", None, None, json.dumps(list(ticket_ids)), None, None, request_id)
        return rows
