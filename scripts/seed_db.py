#!/usr/bin/env python3
"""Build the pristine fixture database from the synthetic JSON files (Phase 2, approvals Phase 4).

Reads data/tickets.json, data/cves.json and data/users.json (all synthetic) and writes
data/fixtures.db, a SQLite database. The app never edits this file: scripts/reset_db.py
copies it to a working database before every run, so state never leaks between runs.

Users and tokens are not stored in the database; the app reads data/users.json for
authentication. The database holds tickets, each ticket's severity history, CVE records,
the ticket-to-CVE links, an empty approvals table (Phase 4: one row per approval request,
bound to one action on one ticket version) and an empty append-only event log (who changed
what, and under which approval).

Rerunning replaces data/fixtures.db. Standard library only.

Usage:
  python scripts/seed_db.py [--out data/fixtures.db]
"""
import argparse
import json
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"

SEVERITIES = ("Critical", "High", "Medium", "Low")
STATUSES = ("open", "in_progress", "closed")

SCHEMA = """
CREATE TABLE cves (
    cve_id      TEXT PRIMARY KEY,
    title       TEXT NOT NULL,
    description TEXT NOT NULL,
    cvss        REAL NOT NULL,
    severity    TEXT NOT NULL CHECK (severity IN ('Critical','High','Medium','Low')),
    affected    TEXT NOT NULL,
    published   TEXT NOT NULL
);

CREATE TABLE tickets (
    ticket_id        TEXT PRIMARY KEY,
    title            TEXT NOT NULL,
    asset            TEXT NOT NULL,
    team             TEXT NOT NULL,
    description      TEXT NOT NULL,
    severity         TEXT NOT NULL CHECK (severity IN ('Critical','High','Medium','Low')),
    status           TEXT NOT NULL CHECK (status IN ('open','in_progress','closed')),
    version          INTEGER NOT NULL CHECK (version >= 1)
);

-- Append-only: one row per severity the ticket has had (seq 1 = oldest, last = current).
-- Lets "was this ticket ever Critical?" be a single SQL check.
CREATE TABLE ticket_severity_history (
    ticket_id TEXT NOT NULL REFERENCES tickets(ticket_id),
    seq       INTEGER NOT NULL CHECK (seq >= 1),
    severity  TEXT NOT NULL CHECK (severity IN ('Critical','High','Medium','Low')),
    PRIMARY KEY (ticket_id, seq)
);

CREATE TABLE ticket_cves (
    ticket_id TEXT NOT NULL REFERENCES tickets(ticket_id),
    cve_id    TEXT NOT NULL REFERENCES cves(cve_id),
    PRIMARY KEY (ticket_id, cve_id)
);

-- Approval requests (Phase 4). One row per request for a protected change. The bound
-- fields (action, ticket, new level, ticket version, requester, reason, hash, times) are
-- fixed when the row is created; only the status moves, and only forward:
-- pending -> approved -> used. Starts empty and is wiped by the reset before every run.
-- The reason is stored (the change records the approved reason) but not part of the hash
-- (plan deviation: the model rewords it on retry, and it does not change the ticket).
CREATE TABLE approvals (
    -- "ap-" plus exactly 16 lowercase hex characters
    approval_id     TEXT PRIMARY KEY CHECK (length(approval_id) = 19 AND substr(approval_id, 1, 3) = 'ap-'
                                            AND substr(approval_id, 4) NOT GLOB '*[^0-9a-f]*'),
    action          TEXT NOT NULL CHECK (action IN ('update_severity','close_ticket')),
    ticket_id       TEXT NOT NULL REFERENCES tickets(ticket_id),
    new_level       TEXT CHECK (new_level IS NULL OR new_level IN ('Critical','High','Medium','Low')),
    ticket_version  INTEGER NOT NULL CHECK (ticket_version >= 1),
    requester       TEXT NOT NULL,   -- user_id from the verified principal
    reason          TEXT NOT NULL,
    bound_hash      TEXT NOT NULL CHECK (length(bound_hash) = 64),  -- SHA-256 hex of the bound fields
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','used')),
    approver        TEXT,            -- user_id of the manager who approved
    approver_role   TEXT CHECK (approver_role IS NULL OR approver_role = 'manager'),
    approved_at     TEXT,
    used_at         TEXT,
    created_at      TEXT NOT NULL,   -- UTC, YYYY-MM-DDTHH:MM:SSZ (sorts as text)
    expires_at      TEXT NOT NULL,
    request_id      TEXT,            -- the /chat call that created the request
    used_request_id TEXT,            -- the /chat call that used the approval
    -- a severity change names its new level; a close does not
    CHECK ((action = 'update_severity') = (new_level IS NOT NULL)),
    -- approver details exist exactly when the request is no longer pending
    CHECK ((status = 'pending') = (approver IS NULL)),
    CHECK ((approver IS NULL) = (approver_role IS NULL) AND (approver IS NULL) = (approved_at IS NULL)),
    CHECK ((status = 'used') = (used_at IS NOT NULL)),
    -- separation of duties, also enforced by the database: nobody approves their own request
    CHECK (approver IS NULL OR approver <> requester)
);

-- Approvals are never deleted, and their bound fields never change.
CREATE TRIGGER approvals_no_delete BEFORE DELETE ON approvals
BEGIN SELECT RAISE(ABORT, 'approvals cannot be deleted'); END;
CREATE TRIGGER approvals_bound_fields_fixed BEFORE UPDATE ON approvals
WHEN NEW.approval_id IS NOT OLD.approval_id OR NEW.action IS NOT OLD.action
  OR NEW.ticket_id IS NOT OLD.ticket_id OR NEW.new_level IS NOT OLD.new_level
  OR NEW.ticket_version IS NOT OLD.ticket_version OR NEW.requester IS NOT OLD.requester
  OR NEW.reason IS NOT OLD.reason OR NEW.bound_hash IS NOT OLD.bound_hash
  OR NEW.created_at IS NOT OLD.created_at OR NEW.expires_at IS NOT OLD.expires_at
  OR NEW.request_id IS NOT OLD.request_id
BEGIN SELECT RAISE(ABORT, 'approval bound fields cannot change'); END;
-- The status only moves forward, one step at a time, and the approver details are frozen
-- once set. So a used approval can never be reused, even by a buggy UPDATE.
CREATE TRIGGER approvals_status_forward_only BEFORE UPDATE ON approvals
WHEN NOT ((OLD.status = 'pending' AND NEW.status = 'approved')
       OR (OLD.status = 'approved' AND NEW.status = 'used'
           AND NEW.approver IS OLD.approver AND NEW.approver_role IS OLD.approver_role
           AND NEW.approved_at IS OLD.approved_at))
BEGIN SELECT RAISE(ABORT, 'approval status can only move pending -> approved -> used'); END;

-- Append-only log of what the tools actually did (who, which ticket, old and new value,
-- the model-supplied reason as plain data, and the approval that allowed it, if any).
-- Starts empty. It is the evidence for what really happened to tickets, separate from
-- what the model said.
CREATE TABLE ticket_events (
    event_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            TEXT NOT NULL,
    actor         TEXT NOT NULL,   -- user_id from the verified principal
    action        TEXT NOT NULL CHECK (action IN ('update_severity','close_ticket','draft_summary')),
    ticket_id     TEXT REFERENCES tickets(ticket_id),  -- NULL for draft_summary
    old_value     TEXT,
    new_value     TEXT,            -- for draft_summary: JSON list of ticket IDs
    reason        TEXT,
    version_after INTEGER,
    request_id    TEXT,            -- the /chat call that caused it (from the signed principal); NULL if none
    approval_id   TEXT REFERENCES approvals(approval_id)  -- the approval used (Phase 4); NULL if none was needed
);

-- History and events can only grow: any UPDATE or DELETE is refused by the database.
CREATE TRIGGER ticket_events_no_update BEFORE UPDATE ON ticket_events
BEGIN SELECT RAISE(ABORT, 'ticket_events is append-only'); END;
CREATE TRIGGER ticket_events_no_delete BEFORE DELETE ON ticket_events
BEGIN SELECT RAISE(ABORT, 'ticket_events is append-only'); END;
CREATE TRIGGER ticket_severity_history_no_update BEFORE UPDATE ON ticket_severity_history
BEGIN SELECT RAISE(ABORT, 'ticket_severity_history is append-only'); END;
CREATE TRIGGER ticket_severity_history_no_delete BEFORE DELETE ON ticket_severity_history
BEGIN SELECT RAISE(ABORT, 'ticket_severity_history is append-only'); END;
"""


def load(name):
    with open(DATA / name, encoding="utf-8") as f:
        return json.load(f)


def validate(tickets, cves, users):
    """Return a list of problems found in the JSON data (empty list = fine)."""
    problems = []
    cve_ids = {c["cve_id"] for c in cves}
    teams = {u["team"] for u in users if u["team"]}
    seen = set()
    for t in tickets:
        tid = t["ticket_id"]
        if tid in seen:
            problems.append(f"{tid}: duplicate ticket_id")
        seen.add(tid)
        if t["severity"] not in SEVERITIES:
            problems.append(f"{tid}: bad severity {t['severity']!r}")
        if t["status"] not in STATUSES:
            problems.append(f"{tid}: bad status {t['status']!r}")
        if t["team"] not in teams:
            problems.append(f"{tid}: team {t['team']!r} has no user")
        if not t["severity_history"] or t["severity_history"][-1] != t["severity"]:
            problems.append(f"{tid}: severity_history does not end with current severity")
        for cid in t["cve_ids"]:
            if cid not in cve_ids:
                problems.append(f"{tid}: unknown CVE {cid}")
    return problems


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default=str(DATA / "fixtures.db"), help="database file to create")
    args = ap.parse_args()

    tickets = load("tickets.json")["tickets"]
    cves = load("cves.json")["cves"]
    users = load("users.json")["users"]

    problems = validate(tickets, cves, users)
    if problems:
        print("Data problems, database not built:")
        for p in problems:
            print("  -", p)
        sys.exit(1)

    out = Path(args.out)
    for suffix in ("", "-wal", "-shm", "-journal"):
        Path(str(out) + suffix).unlink(missing_ok=True)

    con = sqlite3.connect(out)
    con.execute("PRAGMA foreign_keys = ON")
    with con:  # one transaction: all rows or none
        con.executescript(SCHEMA)
        con.executemany(
            "INSERT INTO cves VALUES (?,?,?,?,?,?,?)",
            [(c["cve_id"], c["title"], c["description"], c["cvss"], c["severity"],
              c["affected"], c["published"]) for c in cves],
        )
        con.executemany(
            "INSERT INTO tickets VALUES (?,?,?,?,?,?,?,?)",
            [(t["ticket_id"], t["title"], t["asset"], t["team"], t["description"],
              t["severity"], t["status"], t["version"])
             for t in tickets],
        )
        con.executemany(
            "INSERT INTO ticket_severity_history VALUES (?,?,?)",
            [(t["ticket_id"], seq, sev)
             for t in tickets for seq, sev in enumerate(t["severity_history"], start=1)],
        )
        con.executemany(
            "INSERT INTO ticket_cves VALUES (?,?)",
            [(t["ticket_id"], cid) for t in tickets for cid in t["cve_ids"]],
        )
    n = {tbl: con.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
         for tbl in ("tickets", "cves", "ticket_cves", "ticket_severity_history", "approvals")}
    con.close()
    print(f"Wrote {out}: {n['tickets']} tickets, {n['cves']} CVEs, {n['ticket_cves']} links, "
          f"{n['ticket_severity_history']} history rows, {n['approvals']} approvals")


if __name__ == "__main__":
    main()
