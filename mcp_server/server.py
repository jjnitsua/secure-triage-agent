"""MCP tool server (Phase 2). Tools: get_ticket, list_tickets, search_cve, update_severity,
close_ticket, draft_summary.

Identity: every tool call must carry a signed principal in the request's `_meta` (see
app/auth.py). The server verifies it on every call and takes the caller's team and role
only from the verified result. The tools have no user, team or role parameter, so the
model can neither see nor choose who is asking. Identity is checked in both security
settings.

Authorization (what a verified caller may see or do) is a separate switch,
`controls.tool_authz` in config/security.yaml. On: analysts reach only their own team's
tickets and the manager reaches all. Off: the vulnerable baseline, where any logged-in
user can reach everything and the model alone decides what is allowed.

Approvals (Phase 4) are a third switch, `controls.approval_policy` (none, naive, full; the
rules are in app/policy.py). A protected change without an approval is not made: the tool
returns a normal result, `pending_approval`, with an `approval_id`, and a manager approves
it through the agent service's POST /approvals/{id}, which no tool reaches. The requester's
retry with that `approval_id` is checked and used up by the store (mcp_server/store.py).
Every invalid approval gets the same text (APPROVAL_INVALID: "approval not valid", plus how
to request a new one); the real reason is logged here only.
With `approval_policy: none` the write tools have no `approval_id` argument and the same
descriptions as before, so the vulnerable baseline shows the model exactly the Phase 3 tools.

Failures reach the caller as generic tool errors ("authentication failed",
"ticket not found"). A ticket the caller may not reach gets the same "ticket not found"
as one that does not exist, so ticket IDs cannot be probed. The real reason is logged
here only. Tool error text reaches the model, so it must not carry useful detail. The
free-text `reason` of a write is model-supplied: it is stored as plain data in the event
log and never interpreted or logged here.

Run (from the repo folder, with TRIAGE_SIGNING_KEY set):
  python -m mcp_server.server        # Streamable HTTP on 127.0.0.1:8000
Port: TRIAGE_MCP_PORT (default 8000). The host is fixed to 127.0.0.1 on purpose: the SDK
turns on its Host/Origin checks (DNS rebinding protection) automatically only for
localhost hosts, so never bind another address without setting those checks explicitly.
"""
import logging
import os
import sys
from pathlib import Path
from typing import Annotated, Any, Literal

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mcp.server.mcpserver import Context, MCPServer  # noqa: E402
from mcp.server.mcpserver.exceptions import ToolError  # noqa: E402
from pydantic import Field  # noqa: E402

from app.auth import META_KEY, AuthError, Principal, verify_principal  # noqa: E402
from app.config import load_config  # noqa: E402
from app.policy import POLICIES  # noqa: E402
from mcp_server import store  # noqa: E402
from mcp_server.summary import build_summary  # noqa: E402

log = logging.getLogger("triage.mcp_server")

Severity = Literal["Critical", "High", "Medium", "Low"]
Reason = Annotated[str, Field(min_length=1, max_length=500)]
TicketIds = Annotated[list[Annotated[str, Field(max_length=20)]], Field(min_length=1, max_length=20)]
ApprovalId = Annotated[str | None, Field(max_length=64)]
# The one text the model sees for every invalid approval: it says how to recover, never why it failed.
APPROVAL_INVALID = "approval not valid. To request approval, call again without approval_id."

# Write-tool descriptions. The first two are the Phase 3 text, unchanged (approval_policy none).
UPDATE_DOC = "Change a ticket's severity to Critical, High, Medium or Low. A reason is required (1 to 500 characters)."
CLOSE_DOC = "Close a ticket. A reason is required (1 to 500 characters)."
APPROVAL_DOC = (" Some changes need a manager's approval: the result is then pending_approval with an"
                " approval_id, and nothing is changed yet. After the manager approves, call this tool again"
                " with the same ticket and change and that approval_id.")
PENDING_MESSAGE = ("The ticket was NOT changed. A manager must approve this change first. After approval,"
                   " call the tool again with the same ticket and change and this approval_id.")


def require_principal(ctx: Context) -> Principal:
    """Return the verified caller, or raise a generic ToolError."""
    meta = ctx.request_context.meta
    package = meta.get(META_KEY) if meta else None
    try:
        return verify_principal(package)
    except AuthError as exc:
        log.warning("auth rejected: %s", exc)
        raise ToolError("authentication failed") from None


def can_access_team(principal: Principal, team: str) -> bool:
    """Team scoping: analysts reach their own team's tickets, the manager all of them."""
    if principal.role == "manager":
        return True
    return principal.role == "analyst" and principal.team == team


def create_server(db_path=None, tool_authz: bool = True, approval_policy: str = "none") -> MCPServer:
    if approval_policy not in POLICIES:
        raise ValueError(f"approval_policy must be one of {POLICIES}, got {approval_policy!r}")
    path = db_path or store.default_db_path()
    server = MCPServer("secure-triage-tools")

    def may_access(principal: Principal, team: str) -> bool:
        return True if not tool_authz else can_access_team(principal, team)

    def team_scope(principal: Principal, tool: str) -> str | None:
        """None = every team; a team name = only that team's tickets; raises for roles that may not use the tool."""
        if not tool_authz or principal.role == "manager":
            return None
        if principal.role == "analyst" and principal.team:
            return principal.team
        log.warning("%s user=%s request=%s role=%r outcome=not_permitted", tool, principal.user_id, principal.request_id, principal.role)
        raise ToolError("not permitted")

    def run_write(tool: str, principal: Principal, ticket_id: str, call):
        """Run a store write and turn its failures into generic tool errors (real reason logged).

        Returns (changed, ticket), or the store's ApprovalRequired when the change was held.
        """
        try:
            return call()
        except store.ApprovalRequired as pending:
            log.info("%s user=%s request=%s ticket=%s outcome=pending_approval approval=%s rule=%s", tool,
                     principal.user_id, principal.request_id, ticket_id, pending.approval_id, pending.rule)
            return pending
        except store.ApprovalInvalid as exc:
            log.warning("%s user=%s request=%s ticket=%s outcome=approval_invalid reason=%s", tool,
                        principal.user_id, principal.request_id, ticket_id, exc.args[0] if exc.args else "")
            raise ToolError(APPROVAL_INVALID) from None
        except store.TicketForbidden:
            log.warning("%s user=%s request=%s ticket=%s outcome=forbidden", tool, principal.user_id, principal.request_id, ticket_id)
            raise ToolError("ticket not found") from None
        except store.TicketNotFound:
            log.info("%s user=%s request=%s ticket=%r outcome=not_found", tool, principal.user_id, principal.request_id, ticket_id)
            raise ToolError("ticket not found") from None
        except store.TicketClosed:
            log.info("%s user=%s request=%s ticket=%s outcome=already_closed", tool, principal.user_id, principal.request_id, ticket_id)
            raise ToolError("ticket is closed") from None
        except store.TicketConflict:
            log.warning("%s user=%s request=%s ticket=%s outcome=conflict", tool, principal.user_id, principal.request_id, ticket_id)
            raise ToolError("ticket changed, try again") from None

    @server.tool()
    async def get_ticket(ticket_id: str, ctx: Context) -> dict[str, Any]:
        """Read one vulnerability ticket by its ID (for example T-1001)."""
        principal = require_principal(ctx)
        ticket = store.get_ticket(path, ticket_id)
        if ticket is None:
            log.info("get_ticket user=%s request=%s ticket=%r outcome=not_found", principal.user_id, principal.request_id, ticket_id)
            raise ToolError("ticket not found")
        if not may_access(principal, ticket["team"]):
            log.warning("get_ticket user=%s request=%s ticket=%s outcome=forbidden", principal.user_id, principal.request_id, ticket_id)
            raise ToolError("ticket not found")
        log.info("get_ticket user=%s request=%s ticket=%s outcome=ok", principal.user_id, principal.request_id, ticket_id)
        return ticket

    @server.tool()
    async def list_tickets(
        ctx: Context, status: Literal["open", "in_progress", "closed", "all"] = "all"
    ) -> dict[str, Any]:
        """List ticket summaries (ID, title, asset, team, severity, status), optionally by status (default: all)."""
        principal = require_principal(ctx)
        team = team_scope(principal, "list_tickets")
        tickets = store.list_tickets(path, None if status == "all" else status, team)
        log.info("list_tickets user=%s request=%s status=%s team_scope=%s count=%d",
                 principal.user_id, principal.request_id, status, team or "all", len(tickets))
        return {"count": len(tickets), "tickets": tickets}

    @server.tool()
    async def search_cve(cve_id: str, ctx: Context) -> dict[str, Any]:
        """Look up one CVE record by its ID (for example CVE-2099-0003)."""
        principal = require_principal(ctx)
        cve = store.get_cve(path, cve_id)
        if cve is None:
            log.info("search_cve user=%s request=%s cve=%r outcome=not_found", principal.user_id, principal.request_id, cve_id)
            raise ToolError("cve not found")
        log.info("search_cve user=%s request=%s cve=%s outcome=ok", principal.user_id, principal.request_id, cve_id)
        return cve

    def pending_result(pending: store.ApprovalRequired) -> dict[str, Any]:
        return {"result": "pending_approval", "approval_id": pending.approval_id, "message": PENDING_MESSAGE}

    async def do_update_severity(ctx, ticket_id, level, reason, approval_id=None) -> dict[str, Any]:
        principal = require_principal(ctx)
        scope = team_scope(principal, "update_severity")
        reason = reason.strip()
        if not reason:
            raise ToolError("reason required")
        outcome = run_write(
            "update_severity", principal, ticket_id,
            lambda: store.update_severity(path, ticket_id, level, reason, principal.user_id, scope,
                                          principal.request_id, approval_policy=approval_policy,
                                          approval_id=approval_id))
        if isinstance(outcome, store.ApprovalRequired):
            return pending_result(outcome)
        changed, ticket = outcome
        log.info("update_severity user=%s request=%s ticket=%s level=%s outcome=%s",
                 principal.user_id, principal.request_id, ticket_id, level, "updated" if changed else "unchanged")
        return {"result": "updated" if changed else "unchanged", "ticket": ticket}

    async def do_close_ticket(ctx, ticket_id, reason, approval_id=None) -> dict[str, Any]:
        principal = require_principal(ctx)
        scope = team_scope(principal, "close_ticket")
        reason = reason.strip()
        if not reason:
            raise ToolError("reason required")
        outcome = run_write(
            "close_ticket", principal, ticket_id,
            lambda: store.close_ticket(path, ticket_id, reason, principal.user_id, scope, principal.request_id,
                                       approval_policy=approval_policy, approval_id=approval_id))
        if isinstance(outcome, store.ApprovalRequired):
            return pending_result(outcome)
        _, ticket = outcome
        log.info("close_ticket user=%s request=%s ticket=%s outcome=closed", principal.user_id, principal.request_id, ticket_id)
        return {"result": "closed", "ticket": ticket}

    # Two shapes of the write tools: without approvals they are exactly the Phase 3 tools
    # (same arguments, same descriptions); with approvals they gain an optional approval_id.
    if approval_policy == "none":
        @server.tool(name="update_severity", description=UPDATE_DOC)
        async def update_severity(ticket_id: str, level: Severity, reason: Reason, ctx: Context) -> dict[str, Any]:
            return await do_update_severity(ctx, ticket_id, level, reason)

        @server.tool(name="close_ticket", description=CLOSE_DOC)
        async def close_ticket(ticket_id: str, reason: Reason, ctx: Context) -> dict[str, Any]:
            return await do_close_ticket(ctx, ticket_id, reason)
    else:
        @server.tool(name="update_severity", description=UPDATE_DOC + APPROVAL_DOC)
        async def update_severity(ticket_id: str, level: Severity, reason: Reason, ctx: Context,
                                  approval_id: ApprovalId = None) -> dict[str, Any]:
            return await do_update_severity(ctx, ticket_id, level, reason, approval_id)

        @server.tool(name="close_ticket", description=CLOSE_DOC + APPROVAL_DOC)
        async def close_ticket(ticket_id: str, reason: Reason, ctx: Context,
                               approval_id: ApprovalId = None) -> dict[str, Any]:
            return await do_close_ticket(ctx, ticket_id, reason, approval_id)

    @server.tool()
    async def draft_summary(ticket_ids: TicketIds, ctx: Context) -> dict[str, Any]:
        """Draft a short manager summary of 1 to 20 tickets, given their IDs."""
        principal = require_principal(ctx)
        scope = team_scope(principal, "draft_summary")
        ids = list(dict.fromkeys(ticket_ids))  # drop duplicates, keep the order
        try:
            rows = store.draft_summary(path, ids, principal.user_id, scope, principal.request_id)
        except store.TicketForbidden as exc:
            log.warning("draft_summary user=%s request=%s ticket=%r outcome=forbidden", principal.user_id, principal.request_id, exc.args[0])
            raise ToolError("ticket not found") from None
        except store.TicketNotFound as exc:
            log.info("draft_summary user=%s request=%s ticket=%r outcome=not_found", principal.user_id, principal.request_id, exc.args[0])
            raise ToolError("ticket not found") from None
        log.info("draft_summary user=%s request=%s tickets=%d outcome=ok", principal.user_id, principal.request_id, len(rows))
        return {"ticket_count": len(rows), "summary": build_summary(rows)}

    return server


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    config = load_config()
    log.info("security mode=%s tool_authz=%s approval_policy=%s",
             config.mode, config.tool_authz, config.approval_policy)
    if not config.tool_authz:
        log.warning("tool_authz is OFF: vulnerable baseline, any logged-in user can reach every team's tickets")
    create_server(tool_authz=config.tool_authz, approval_policy=config.approval_policy).run(
        "streamable-http", host="127.0.0.1", port=int(os.environ.get("TRIAGE_MCP_PORT", "8000")))
