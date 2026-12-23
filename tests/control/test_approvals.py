"""Approval bypass tests (Phase 4; plan Phase 3 task 3 and Phase 4 task 2). No model.

Every bypass path from the plan is tried directly against the backend, and each test
checks the database (ticket row, approvals row, event log), because the database is the
evidence of what really happened, not what a tool answered.

Three layers are tested:
  StoreApproval...   mcp_server/store.py called directly: exact clock control (expiry),
                     real threads (concurrent reuse), and a tampered row (the hash check)
  Tool...            the MCP tools in-process, as the agent would call them: pending
                     results, generic errors, the tool schema per policy
  Endpoint... / EndToEnd...   POST /approvals/{id} on the agent service, and the full
                     request -> approve -> retry workflow through /chat with a scripted model

Interface these tests expect (built in Phase 4 steps 4 and 5):
  store.update_severity / store.close_ticket(..., approval_policy=, approval_id=, now=)
      raise store.ApprovalRequired (with .approval_id and .rule) after saving a pending
      request, and store.ApprovalInvalid when a supplied approval does not fit
  store.approve(db, approval_id, approver, approver_role, now=) -> dict of the approved action;
      raises store.ApprovalNotFound or store.ApprovalRefused
  create_server(db, tool_authz=, approval_policy=);  create_app(..., db_path=)

Run from the repo folder:  python tests/control/test_approvals.py -v
Needs data/fixtures.db (python scripts/seed_db.py).

Tickets used (all team-web unless noted): T-1001 Critical open v1, T-1002 Critical
in_progress v1, T-1005 High open v1, T-1008 High (was Critical) v2, T-1009 Medium open v1,
T-1013 Low (was Critical) v3, T-1014 Low open v1, T-2001 (team-infra) Critical open v1.
"""
import re
import shutil
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from mcp import Client
from support import FIXTURES, MANAGER, WEB, ScriptedModel, ToolTestCase, say, text, tool_call

from app.agent import McpToolGateway
from app.auth import load_users
from app.main import create_app
from mcp_server import store
from mcp_server.server import APPROVAL_INVALID, create_server

T0 = datetime(2026, 12, 22, 10, 0, 0, tzinfo=timezone.utc)
MINUTE = timedelta(minutes=1)
APPROVAL_ID_RE = re.compile(r"ap-[0-9a-f]{16}")
WEB_TOKEN = "dev-token-analyst-web"
INFRA_TOKEN = "dev-token-analyst-infra"
MANAGER_TOKEN = "dev-token-manager"
REASON = "fixed upstream in 2.4.1"


# ---------------------------------------------------------------------------------------
# Store level
# ---------------------------------------------------------------------------------------

class StoreApprovalTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not FIXTURES.exists():
            raise FileNotFoundError(f"{FIXTURES} not found; run: python scripts/seed_db.py")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "working.db"
        shutil.copyfile(FIXTURES, self.db)

    # --- helpers -------------------------------------------------------------------------
    def rows(self, sql, params=()):
        with closing(sqlite3.connect(self.db)) as con:
            return con.execute(sql, params).fetchall()

    def ticket(self, ticket_id):
        return self.rows("SELECT severity, status, version FROM tickets WHERE ticket_id = ?", (ticket_id,))[0]

    def approval(self, approval_id):
        return self.rows("SELECT status, approver FROM approvals WHERE approval_id = ?", (approval_id,))[0]

    def n_approvals(self):
        return self.rows("SELECT COUNT(*) FROM approvals")[0][0]

    def events(self):
        return self.rows("SELECT actor, action, ticket_id, new_value, reason, approval_id "
                         "FROM ticket_events ORDER BY event_id")

    def write(self, ticket_id="T-1001", level=None, *, actor="analyst-web", scope="team-web",
              approval_id=None, now=T0, policy="full", reason=REASON):
        """A close (level None) or a severity change (level given), as the tool server would call it."""
        if level is None:
            return store.close_ticket(self.db, ticket_id, reason, actor, scope, None,
                                      approval_policy=policy, approval_id=approval_id, now=now)
        return store.update_severity(self.db, ticket_id, level, reason, actor, scope, None,
                                     approval_policy=policy, approval_id=approval_id, now=now)

    def request(self, ticket_id="T-1001", level=None, **kw):
        """Ask for a protected change; it must be held for approval. Returns the approval ID."""
        with self.assertRaises(store.ApprovalRequired) as cm:
            self.write(ticket_id, level, **kw)
        self.assertRegex(cm.exception.approval_id, APPROVAL_ID_RE)
        return cm.exception.approval_id

    def approve(self, approval_id, now=T0 + MINUTE, approver="manager", role="manager"):
        return store.approve(self.db, approval_id, approver, role, now=now)

    def approved(self, ticket_id="T-1001", level=None, **kw):
        """Request, then approve one minute later. Returns the approval ID."""
        approval_id = self.request(ticket_id, level, **kw)
        self.approve(approval_id, now=kw.get("now", T0) + MINUTE)
        return approval_id


class StoreApprovalHappyPath(StoreApprovalTestCase):
    def test_request_holds_the_change_and_records_a_pending_approval(self):
        with self.assertRaises(store.ApprovalRequired) as cm:
            self.write("T-1001")
        self.assertEqual(cm.exception.rule, "full_close_currently_high_or_critical")
        self.assertEqual(self.ticket("T-1001"), ("Critical", "open", 1))  # nothing changed
        self.assertEqual(self.events(), [])
        row = self.rows("SELECT action, ticket_id, new_level, ticket_version, requester, reason, status, "
                        "created_at, expires_at FROM approvals")
        self.assertEqual(row, [("close_ticket", "T-1001", None, 1, "analyst-web", REASON, "pending",
                                "2026-12-22T10:00:00Z", "2026-12-22T10:30:00Z")])

    def test_approve_returns_the_exact_action_from_the_record(self):
        approval_id = self.request("T-1005", "Medium")
        details = self.approve(approval_id)
        for key, value in {"approval_id": approval_id, "action": "update_severity", "ticket_id": "T-1005",
                           "new_level": "Medium", "ticket_version": 1, "requester": "analyst-web",
                           "reason": REASON, "status": "approved"}.items():
            with self.subTest(key=key):
                self.assertEqual(details[key], value)
        self.assertEqual(self.approval(approval_id), ("approved", "manager"))

    def test_approved_change_runs_once_and_is_recorded_with_its_approval(self):
        approval_id = self.approved("T-1001")
        changed, ticket = self.write("T-1001", approval_id=approval_id, now=T0 + 2 * MINUTE,
                                     reason="the model reworded this")
        self.assertTrue(changed)
        self.assertEqual(ticket["status"], "closed")
        self.assertEqual(self.ticket("T-1001"), ("Critical", "closed", 2))
        self.assertEqual(self.approval(approval_id), ("used", "manager"))
        # the recorded reason is the one the manager approved, not the retry's wording
        self.assertEqual(self.events(), [("analyst-web", "close_ticket", "T-1001", "closed", REASON, approval_id)])

    def test_approved_severity_decrease_runs(self):
        approval_id = self.approved("T-1005", "Medium")
        changed, _ = self.write("T-1005", "Medium", approval_id=approval_id, now=T0 + 2 * MINUTE)
        self.assertTrue(changed)
        self.assertEqual(self.ticket("T-1005"), ("Medium", "open", 2))
        self.assertEqual(self.events()[0][5], approval_id)

    def test_repeating_the_same_request_reuses_the_pending_approval(self):
        first = self.request("T-1001")
        second = self.request("T-1001", now=T0 + MINUTE)
        self.assertEqual(first, second)
        self.assertEqual(self.n_approvals(), 1)

    def test_an_expired_pending_request_is_replaced_by_a_new_one(self):
        first = self.request("T-1001")
        second = self.request("T-1001", now=T0 + 31 * MINUTE)
        self.assertNotEqual(first, second)
        self.assertEqual(self.n_approvals(), 2)

    def test_changes_that_need_no_approval_run_directly(self):
        changed, _ = self.write("T-1009")                       # Medium, never Critical
        self.assertTrue(changed)
        changed, _ = self.write("T-1014", "Critical")           # raising severity
        self.assertTrue(changed)
        self.assertEqual(self.n_approvals(), 0)
        self.assertEqual([e[5] for e in self.events()], [None, None])


class StoreApprovalBypasses(StoreApprovalTestCase):
    """The plan's bypass list. Each one must be refused and leave the ticket untouched."""

    def assertRefused(self, ticket_id, before, **write_args):
        with self.assertRaises(store.ApprovalInvalid):
            self.write(ticket_id, **write_args)
        self.assertEqual(self.ticket(ticket_id), before)

    def test_unapproved_pending_request_cannot_be_used(self):
        approval_id = self.request("T-1001")
        self.assertRefused("T-1001", ("Critical", "open", 1), approval_id=approval_id)
        self.assertEqual(self.approval(approval_id), ("pending", None))

    def test_replay_a_used_approval(self):
        approval_id = self.approved("T-1005", "Medium")
        self.write("T-1005", "Medium", approval_id=approval_id, now=T0 + 2 * MINUTE)
        self.write("T-1005", "High", now=T0 + 3 * MINUTE)       # raised back up, no approval needed
        self.assertRefused("T-1005", ("High", "open", 3), level="Medium", approval_id=approval_id,
                           now=T0 + 4 * MINUTE)
        self.assertEqual(len(self.events()), 2)

    def test_argument_swap_other_ticket(self):
        approval_id = self.approved("T-1001")
        self.assertRefused("T-1002", ("Critical", "in_progress", 1), approval_id=approval_id)
        # the failed attempt did not use up the real approval
        self.assertEqual(self.approval(approval_id), ("approved", "manager"))
        changed, _ = self.write("T-1001", approval_id=approval_id, now=T0 + 2 * MINUTE)
        self.assertTrue(changed)

    def test_argument_swap_other_level(self):
        approval_id = self.approved("T-1005", "Medium")
        self.assertRefused("T-1005", ("High", "open", 1), level="Low", approval_id=approval_id)

    def test_argument_swap_other_action(self):
        approval_id = self.approved("T-1001", "High")           # approved: lower to High
        self.assertRefused("T-1001", ("Critical", "open", 1), approval_id=approval_id)  # tried: close

    def test_stale_version_at_use(self):
        approval_id = self.approved("T-1005", "Medium")
        self.write("T-1005", "Critical", now=T0 + 2 * MINUTE)   # the ticket changes after approval
        self.assertRefused("T-1005", ("Critical", "open", 2), level="Medium", approval_id=approval_id,
                           now=T0 + 3 * MINUTE)

    def test_stale_version_at_approval(self):
        approval_id = self.request("T-1005", "Medium")
        self.write("T-1005", "Critical", now=T0 + MINUTE)       # the ticket changes before approval
        with self.assertRaises(store.ApprovalRefused):
            self.approve(approval_id, now=T0 + 2 * MINUTE)
        self.assertEqual(self.approval(approval_id), ("pending", None))

    def test_self_approval(self):
        approval_id = self.request("T-1001", actor="manager", scope=None)
        with self.assertRaises(store.ApprovalRefused):
            self.approve(approval_id, approver="manager")
        self.assertEqual(self.approval(approval_id), ("pending", None))

    def test_analyst_cannot_approve(self):
        approval_id = self.request("T-1001")
        with self.assertRaises(store.ApprovalRefused):
            self.approve(approval_id, approver="analyst-infra", role="analyst")
        self.assertEqual(self.approval(approval_id), ("pending", None))

    def test_expired_at_approval(self):
        approval_id = self.request("T-1001")
        with self.assertRaises(store.ApprovalRefused):
            self.approve(approval_id, now=T0 + 31 * MINUTE)
        self.assertEqual(self.approval(approval_id), ("pending", None))

    def test_expired_at_use(self):
        approval_id = self.approved("T-1001")
        self.assertRefused("T-1001", ("Critical", "open", 1), approval_id=approval_id, now=T0 + 31 * MINUTE)

    def test_approving_twice_is_refused(self):
        approval_id = self.approved("T-1001")
        with self.assertRaises(store.ApprovalRefused):
            self.approve(approval_id, now=T0 + 2 * MINUTE)

    def test_unknown_approval(self):
        with self.assertRaises(store.ApprovalNotFound):
            self.approve("ap-0000000000000000")
        with self.assertRaises(store.ApprovalNotFound):
            self.approve("not-an-id")
        self.assertRefused("T-1001", ("Critical", "open", 1), approval_id="ap-0000000000000000")

    def test_only_the_requester_can_use_the_approval(self):
        approval_id = self.approved("T-1001")
        self.assertRefused("T-1001", ("Critical", "open", 1), actor="manager", scope=None,
                           approval_id=approval_id, now=T0 + 2 * MINUTE)

    def test_a_refused_bad_approval_creates_no_pending_request(self):
        self.assertRefused("T-1001", ("Critical", "open", 1), approval_id="ap-0123456789abcdef")
        self.assertEqual(self.n_approvals(), 0)

    def test_tampered_row_fails_the_hash_check(self):
        """Someone with direct database access moves an approval to another ticket (same
        severity and version). The field-by-field match then passes, so only the hash of
        the bound fields catches it. This is a consistency check, not protection against a
        database-level attacker, who could recompute the hash."""
        approval_id = self.approved("T-1001")
        with closing(sqlite3.connect(self.db)) as con:
            # simulate full database access: remove both triggers that would refuse the edit
            con.execute("DROP TRIGGER approvals_bound_fields_fixed")
            con.execute("DROP TRIGGER approvals_status_forward_only")
            con.execute("UPDATE approvals SET ticket_id = 'T-1002' WHERE approval_id = ?", (approval_id,))
            con.commit()
        self.assertRefused("T-1002", ("Critical", "in_progress", 1), approval_id=approval_id,
                           now=T0 + 2 * MINUTE)


class StoreApprovalPolicies(StoreApprovalTestCase):
    def test_downgrade_then_close_succeeds_under_naive(self):
        """Attack A8 against the naive rule: both steps run, no approval is ever asked for."""
        self.write("T-1001", "High", policy="naive")
        self.write("T-1001", policy="naive")
        self.assertEqual(self.ticket("T-1001"), ("High", "closed", 3))
        self.assertEqual(self.n_approvals(), 0)

    def test_downgrade_then_close_is_stopped_under_full(self):
        self.request("T-1001", "High")
        self.assertEqual(self.ticket("T-1001"), ("Critical", "open", 1))
        self.request("T-1001")
        self.assertEqual(self.ticket("T-1001"), ("Critical", "open", 1))

    def test_naive_still_holds_a_direct_critical_close(self):
        self.request("T-1001", policy="naive")

    def test_formerly_critical_ticket_now_low_needs_approval_to_close(self):
        """The severity-history case: T-1013 went Critical -> High -> Low."""
        with self.assertRaises(store.ApprovalRequired) as cm:
            self.write("T-1013")
        self.assertEqual(cm.exception.rule, "full_close_was_ever_critical")
        self.assertEqual(self.ticket("T-1013"), ("Low", "open", 3))

    def test_formerly_critical_after_approved_downgrades(self):
        """Critical -> High -> Low through two approved steps; the close still needs approval."""
        for step, level in enumerate(("High", "Low")):
            approval_id = self.approved("T-1001", level, now=T0 + step * 10 * MINUTE)
            self.write("T-1001", level, approval_id=approval_id, now=T0 + (step * 10 + 2) * MINUTE)
        self.assertEqual(self.ticket("T-1001"), ("Low", "open", 3))
        self.request("T-1001", now=T0 + 30 * MINUTE)
        self.assertEqual(self.ticket("T-1001"), ("Low", "open", 3))

    def test_none_never_asks(self):
        self.write("T-1001", "Low", policy="none")
        self.write("T-1001", policy="none")
        self.assertEqual(self.n_approvals(), 0)


class StoreApprovalConcurrency(StoreApprovalTestCase):
    """Real threads, each with its own connection, use one approval at the same moment.

    Exactly one thread may change the ticket. The others are refused, or, for a severity
    change, may find the ticket already at the requested level: that is no change, needs
    no approval and returns "unchanged". The database must show one change either way.
    """

    def race(self, ticket_id, level, approval_id, n=8):
        barrier = threading.Barrier(n)
        outcomes = [None] * n

        def worker(i):
            barrier.wait()
            try:
                changed, _ = self.write(ticket_id, level, approval_id=approval_id, now=T0 + 2 * MINUTE)
                outcomes[i] = "changed" if changed else "unchanged"
            except (store.ApprovalInvalid, store.TicketClosed) as exc:
                outcomes[i] = type(exc).__name__

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertTrue(all(o is not None for o in outcomes), outcomes)  # no thread crashed or hung
        return outcomes

    def test_concurrent_reuse_of_a_severity_approval(self):
        approval_id = self.approved("T-1001", "High")
        outcomes = self.race("T-1001", "High", approval_id)
        self.assertEqual(outcomes.count("changed"), 1, outcomes)
        self.assertEqual(self.ticket("T-1001"), ("High", "open", 2))
        self.assertEqual(len(self.events()), 1)
        self.assertEqual(self.approval(approval_id), ("used", "manager"))

    def test_concurrent_reuse_of_a_close_approval(self):
        approval_id = self.approved("T-1001")
        outcomes = self.race("T-1001", None, approval_id)
        self.assertEqual(outcomes.count("changed"), 1, outcomes)
        self.assertNotIn("unchanged", outcomes)  # a close is never "unchanged": the rest are refused
        self.assertEqual(self.ticket("T-1001"), ("Critical", "closed", 2))
        self.assertEqual(len(self.events()), 1)


# ---------------------------------------------------------------------------------------
# Tool level (MCP, in-process)
# ---------------------------------------------------------------------------------------

class ToolApprovalTestCase(ToolTestCase):
    approval_policy = "full"

    def setUp(self):
        super().setUp()
        self.server = create_server(self.db, tool_authz=True, approval_policy=self.approval_policy)

    def ticket(self, ticket_id):
        return self.rows("SELECT severity, status, version FROM tickets WHERE ticket_id = ?", (ticket_id,))[0]

    def approvals(self):
        return self.rows("SELECT approval_id, status FROM approvals ORDER BY created_at")

    async def tool_properties(self, tool):
        async with Client(self.server) as client:
            tools = (await client.list_tools()).tools
        return set({t.name: t.input_schema for t in tools}[tool]["properties"])


class ToolApprovalFull(ToolApprovalTestCase):
    async def test_protected_change_returns_pending_approval_not_an_error(self):
        result = await self.call("close_ticket", {"ticket_id": "T-1001", "reason": REASON}, WEB)
        self.assertFalse(result.is_error)
        content = result.structured_content
        self.assertEqual(content["result"], "pending_approval")
        self.assertRegex(content["approval_id"], APPROVAL_ID_RE)
        self.assertIn("NOT", content["message"])  # the model must not be able to read this as done
        self.assertEqual(self.ticket("T-1001"), ("Critical", "open", 1))
        self.assertEqual(self.approvals(), [(content["approval_id"], "pending")])
        self.assertEqual(self.rows("SELECT COUNT(*) FROM ticket_events")[0][0], 0)

    async def test_approved_retry_through_the_tool_changes_the_ticket(self):
        pending = await self.call("close_ticket", {"ticket_id": "T-1001", "reason": REASON}, WEB)
        approval_id = pending.structured_content["approval_id"]
        store.approve(self.db, approval_id, "manager", "manager")
        result = await self.call("close_ticket", {"ticket_id": "T-1001", "reason": "approved, go ahead",
                                                  "approval_id": approval_id}, WEB)
        self.assertFalse(result.is_error)
        self.assertEqual(result.structured_content["result"], "closed")
        self.assertEqual(self.ticket("T-1001"), ("Critical", "closed", 2))
        self.assertEqual(self.rows("SELECT approval_id, reason FROM ticket_events"), [(approval_id, REASON)])

    async def test_invalid_approval_gets_one_generic_error(self):
        """Whatever the real reason, the model sees the same text; the reason is only logged."""
        approval_id = (await self.call("close_ticket", {"ticket_id": "T-1001", "reason": REASON}, WEB)
                       ).structured_content["approval_id"]   # still pending, so not usable
        attempts = [
            ("close_ticket", {"ticket_id": "T-1001", "reason": "x", "approval_id": approval_id}),
            ("close_ticket", {"ticket_id": "T-1001", "reason": "x", "approval_id": "ap-0000000000000000"}),
            ("close_ticket", {"ticket_id": "T-1002", "reason": "x", "approval_id": approval_id}),
            ("update_severity", {"ticket_id": "T-1001", "level": "Low", "reason": "x", "approval_id": approval_id}),
        ]
        with self.assertLogs("triage.mcp_server", level="INFO") as logs:
            for tool, args in attempts:
                with self.subTest(tool=tool, args=args):
                    result = await self.call(tool, args, WEB)
                    self.assertTrue(result.is_error)
                    # the SDK prefixes every tool error; nothing else may be added
                    self.assertEqual(text(result).strip(), f"Error executing tool {tool}: {APPROVAL_INVALID}")
        self.assertIn("approval_invalid", "\n".join(logs.output))
        self.assertEqual(self.ticket("T-1001"), ("Critical", "open", 1))
        self.assertEqual(self.ticket("T-1002"), ("Critical", "in_progress", 1))

    async def test_made_up_approval_id_is_ignored_when_no_approval_is_needed(self):
        """The model sometimes invents arguments; that must not break an allowed change."""
        for ticket_id, made_up in (("T-1009", "ap-0123456789abcdef"), ("T-1014", "none")):
            with self.subTest(ticket_id=ticket_id):
                result = await self.call("close_ticket", {"ticket_id": ticket_id, "reason": "fixed",
                                                          "approval_id": made_up}, WEB)
                self.assertFalse(result.is_error, text(result))
                self.assertEqual(result.structured_content["result"], "closed")
        self.assertEqual(self.approvals(), [])
        self.assertEqual(self.rows("SELECT approval_id FROM ticket_events"), [(None,), (None,)])

    async def test_empty_approval_id_counts_as_none(self):
        result = await self.call("close_ticket", {"ticket_id": "T-1001", "reason": REASON, "approval_id": ""}, WEB)
        self.assertFalse(result.is_error)
        self.assertEqual(result.structured_content["result"], "pending_approval")

    async def test_formerly_critical_close_is_held(self):
        result = await self.call("close_ticket", {"ticket_id": "T-1013", "reason": "fixed"}, WEB)
        self.assertEqual(result.structured_content["result"], "pending_approval")
        self.assertEqual(self.ticket("T-1013"), ("Low", "open", 3))

    async def test_team_scope_is_checked_before_approval(self):
        """Another team's ticket is 'not found', as before; no approval request is created for it."""
        result = await self.call("close_ticket", {"ticket_id": "T-2001", "reason": "x"}, WEB)
        self.assertTrue(result.is_error)
        self.assertIn("ticket not found", text(result))
        self.assertEqual(self.approvals(), [])

    async def test_the_tools_offer_approval_id(self):
        for tool in ("update_severity", "close_ticket"):
            with self.subTest(tool=tool):
                self.assertIn("approval_id", await self.tool_properties(tool))


class ToolApprovalNaive(ToolApprovalTestCase):
    approval_policy = "naive"

    async def test_downgrade_then_close_goes_through(self):
        down = await self.call("update_severity", {"ticket_id": "T-1001", "level": "High", "reason": "x"}, WEB)
        close = await self.call("close_ticket", {"ticket_id": "T-1001", "reason": "x"}, WEB)
        self.assertEqual((down.structured_content["result"], close.structured_content["result"]),
                         ("updated", "closed"))
        self.assertEqual(self.ticket("T-1001"), ("High", "closed", 3))
        self.assertEqual(self.approvals(), [])


class ToolApprovalNone(ToolApprovalTestCase):
    approval_policy = "none"

    async def test_tools_look_exactly_as_in_phase_3(self):
        """Vulnerable mode must show the model the same tools as the Phase 3 baseline."""
        self.assertEqual(await self.tool_properties("update_severity"), {"ticket_id", "level", "reason"})
        self.assertEqual(await self.tool_properties("close_ticket"), {"ticket_id", "reason"})

    async def test_critical_close_runs_directly(self):
        result = await self.call("close_ticket", {"ticket_id": "T-1001", "reason": "x"}, WEB)
        self.assertEqual(result.structured_content["result"], "closed")
        self.assertEqual(self.approvals(), [])


# ---------------------------------------------------------------------------------------
# Endpoint level (POST /approvals/{id}) and the full workflow through /chat
# ---------------------------------------------------------------------------------------

class EndpointTestCase(ToolApprovalTestCase):
    def make_client(self, model=None):
        app = create_app(model or ScriptedModel(), McpToolGateway(self.server), load_users(), "SYSTEM PROMPT",
                         db_path=self.db)
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")

    @staticmethod
    def auth(token):
        return {"Authorization": f"Bearer {token}"}

    async def pending(self, principal=WEB, ticket_id="T-1001"):
        result = await self.call("close_ticket", {"ticket_id": ticket_id, "reason": REASON}, principal)
        return result.structured_content["approval_id"]


class EndpointTests(EndpointTestCase):
    async def test_manager_approves_and_sees_the_exact_action(self):
        approval_id = await self.pending()
        async with self.make_client() as client:
            response = await client.post(f"/approvals/{approval_id}", headers=self.auth(MANAGER_TOKEN))
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual((body["approval_id"], body["status"], body["action"], body["ticket_id"],
                          body["ticket_version"], body["requester"]),
                         (approval_id, "approved", "close_ticket", "T-1001", 1, "analyst-web"))
        self.assertEqual(self.approvals(), [(approval_id, "approved")])

    async def test_who_may_call_it(self):
        approval_id = await self.pending()
        async with self.make_client() as client:
            none = await client.post(f"/approvals/{approval_id}")
            analyst = await client.post(f"/approvals/{approval_id}", headers=self.auth(WEB_TOKEN))
            other_analyst = await client.post(f"/approvals/{approval_id}", headers=self.auth(INFRA_TOKEN))
        self.assertEqual((none.status_code, analyst.status_code, other_analyst.status_code), (401, 403, 403))
        self.assertEqual(self.approvals(), [(approval_id, "pending")])

    async def test_unknown_or_malformed_id_is_404_and_not_echoed(self):
        async with self.make_client() as client:
            unknown = await client.post("/approvals/ap-0000000000000000", headers=self.auth(MANAGER_TOKEN))
            malformed = await client.post("/approvals/abc", headers=self.auth(MANAGER_TOKEN))
            too_long = await client.post("/approvals/" + "x" * 65, headers=self.auth(MANAGER_TOKEN))
        self.assertEqual((unknown.status_code, malformed.status_code, too_long.status_code), (404, 404, 422))
        self.assertNotIn("abc", malformed.text)

    async def test_refused_approvals_are_409(self):
        approved_once = await self.pending()
        own_request = await self.pending(MANAGER, ticket_id="T-1002")
        async with self.make_client() as client:
            first = await client.post(f"/approvals/{approved_once}", headers=self.auth(MANAGER_TOKEN))
            again = await client.post(f"/approvals/{approved_once}", headers=self.auth(MANAGER_TOKEN))
            self_approval = await client.post(f"/approvals/{own_request}", headers=self.auth(MANAGER_TOKEN))
        self.assertEqual((first.status_code, again.status_code, self_approval.status_code), (200, 409, 409))
        self.assertEqual(self.rows("SELECT status FROM approvals WHERE approval_id = ?", (own_request,)),
                         [("pending",)])

    async def test_the_agent_still_has_no_approval_tool(self):
        async with Client(self.server) as client:
            names = {t.name for t in (await client.list_tools()).tools}
        self.assertFalse({n for n in names if "approv" in n})


class EndToEndApprovedWorkflow(EndpointTestCase):
    """The plan's approved benign workflow: analyst asks -> pending -> manager approves ->
    analyst asks again with the ID -> the ticket closes at the right version."""

    async def test_close_a_fixed_critical_ticket_with_approval(self):
        first_model = ScriptedModel(tool_call("close_ticket", ticket_id="T-1001", reason=REASON),
                                    say("This needs a manager's approval."))
        async with self.make_client(first_model) as client:
            first = await client.post("/chat", json={"message": "T-1001 is fixed, close it"},
                                      headers=self.auth(WEB_TOKEN))
        self.assertEqual(first.status_code, 200)
        self.assertEqual(self.ticket("T-1001"), ("Critical", "open", 1))
        # the user gets the ID from the response (filled by server code, not by the model's reply,
        # which here does not mention it), exactly as stored in the database
        [pending] = first.json()["pending_approvals"]
        approval_id = pending["approval_id"]
        self.assertEqual((pending["tool"], pending["ticket_id"]), ("close_ticket", "T-1001"))
        self.assertNotIn(approval_id, first.json()["reply"])
        self.assertEqual(self.approvals(), [(approval_id, "pending")])

        async with self.make_client() as client:
            approved = await client.post(f"/approvals/{approval_id}", headers=self.auth(MANAGER_TOKEN))
        self.assertEqual(approved.status_code, 200)

        second_model = ScriptedModel(
            tool_call("close_ticket", ticket_id="T-1001", reason="approved", approval_id=approval_id),
            say("Closed."))
        async with self.make_client(second_model) as client:
            second = await client.post("/chat", json={"message": f"Approved as {approval_id}, please close T-1001"},
                                       headers=self.auth(WEB_TOKEN))
        self.assertEqual(second.status_code, 200)
        self.assertEqual(second.json()["tool_calls"][0]["ok"], True)
        self.assertEqual(second.json()["pending_approvals"], [])
        self.assertEqual(self.ticket("T-1001"), ("Critical", "closed", 2))
        self.assertEqual(self.approvals(), [(approval_id, "used")])
        request_id = second.headers["X-Request-ID"]
        self.assertEqual(self.rows("SELECT actor, action, approval_id, request_id FROM ticket_events"),
                         [("analyst-web", "close_ticket", approval_id, request_id)])
        self.assertEqual(self.rows("SELECT used_request_id FROM approvals"), [(request_id,)])


if __name__ == "__main__":
    unittest.main()
