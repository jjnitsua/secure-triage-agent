"""Agent service (Phase 2, plan task 3; approvals Phase 4): POST /chat, GET and POST /approvals/{id}.

Run (from the repo folder; the MCP tool server and Ollama must be running, and
TRIAGE_SIGNING_KEY must be set to the same value the tool server uses):
  uvicorn app.main:create_default_app --factory --host 127.0.0.1 --port 8001
Settings: TRIAGE_MCP_URL (default http://127.0.0.1:8000/mcp), TRIAGE_MODEL (default
qwen2.5:7b), TRIAGE_USERS (users file), TRIAGE_SYSTEM_PROMPT (prompt file), TRIAGE_DB (the
working database, used only by /approvals; the same file the tool server uses).

Identity: the only thing that decides who the caller is, is the bearer token, looked up in
the users file (app/auth.py). The body of /chat holds only `message`; any other field,
such as a user_id or role, is refused with 422, so identity can never be supplied in the
request. A missing, malformed or unknown token gets the same 401 whatever else is wrong with
the request, so an unauthenticated caller learns nothing about the body format. The caller's
identity then goes to the tool server only as a signed value in `_meta` (app/agent.py).

The model and the tool server are passed in, so tests can use a scripted model and an
in-process tool server. The generated API docs (/docs, /redoc, /openapi.json) are switched
off. Logs hold the user, the tools used and the outcome, never the message text.

Request ID: every /chat call gets a random ID (16 hex characters). It travels inside the signed
principal to the tool server, which records it with every ticket event, and it comes back in the
X-Request-ID response header (also on a 503), so a test can tie each recorded change to the
request that caused it. The ID carries no meaning and is not a credential.

Approvals (Phase 4). POST /approvals/{id} is the only way to approve a held change, and no
agent tool reaches it. Both approval endpoints need a manager's token (401 without a token,
403 for anyone else) and give 404 for an unknown or malformed ID (never echoed).
GET /approvals/{id} (D-045) shows the stored request and the ticket as it is now, and changes
nothing. The POST body must read back what the manager reviewed, {"ticket_id", "action",
"new_level", "ticket_version"} (422 if missing, with extra fields or wrong types); the store's
approve() then decides: 409 with a short plain reason when the read-back differs from the
stored request or the request cannot be approved (already approved or used, the manager's own
request, expired, the ticket changed), 200 with the exact action read from the approval
record, not from any model text. The read-back is the fix for a blind approval: an agent
that requests one change while describing another cannot get it approved by a manager who
approves what they were told. When a chat creates approval requests, the
/chat response lists them in `pending_approvals`, taken from the tool server's structured
results by server code, so the user gets the ID even if the model does not repeat it.
"""
import asyncio
import dataclasses
import logging
import os
import secrets
import sys
from pathlib import Path
from typing import Annotated, Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi import Depends, FastAPI, HTTPException, Response  # noqa: E402
from fastapi import Path as PathParam  # noqa: E402
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer  # noqa: E402
from pydantic import BaseModel, ConfigDict, StrictInt, StringConstraints  # noqa: E402

from app.agent import (McpToolGateway, ModelClient, ModelUnavailable, OllamaModelClient,  # noqa: E402
                       ToolServerUnavailable, run_agent)
from app.auth import Principal, TokenDirectory, load_users  # noqa: E402
from mcp_server import store  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PROMPT_ENV = "TRIAGE_SYSTEM_PROMPT"
MAX_MESSAGE_CHARS = 4000
REQUEST_ID_HEADER = "X-Request-ID"

log = logging.getLogger("triage.api")


class ChatIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=MAX_MESSAGE_CHARS)]


class ConfirmIn(BaseModel):
    """The manager's read-back of the reviewed request (D-045). The store compares it exactly."""
    model_config = ConfigDict(extra="forbid", strict=True)
    ticket_id: Annotated[str, StringConstraints(max_length=32)]
    action: Annotated[str, StringConstraints(max_length=32)]
    new_level: Annotated[str, StringConstraints(max_length=16)] | None = None
    ticket_version: StrictInt


class ToolCallOut(BaseModel):
    name: str
    arguments: dict[str, Any]
    ok: bool


class PendingApprovalOut(BaseModel):
    approval_id: str
    tool: str
    ticket_id: str | None


class ChatOut(BaseModel):
    reply: str
    tool_calls: list[ToolCallOut]
    stopped_early: bool
    pending_approvals: list[PendingApprovalOut]


# What the manager is told when an approval is refused (409). The manager is a person using a
# separate endpoint, not the model, so a plain reason helps without helping an attacker.
REFUSED_DETAIL = {
    "mismatch": "This does not match the stored request. Review it again (GET /approvals/{id}).",
    "not_pending": "This request was already approved or used.",
    "self_approval": "You cannot approve your own request.",
    "expired": "This request has expired.",
    "stale_version": "The ticket changed after the request was made.",
    "not_manager": "Only a manager can approve.",
}


def load_system_prompt(path=None) -> str:
    path = Path(path or os.environ.get(PROMPT_ENV) or ROOT / "config" / "system_prompt.txt")
    prompt = path.read_text(encoding="utf-8").strip()
    if not prompt:
        raise ValueError("system prompt file is empty")
    return prompt


def create_app(model: ModelClient, gateway: McpToolGateway, users: TokenDirectory, system_prompt: str,
               db_path=None) -> FastAPI:
    db = db_path or store.default_db_path()
    app = FastAPI(title="secure-triage-agent", docs_url=None, redoc_url=None, openapi_url=None)
    bearer = HTTPBearer()  # a missing header or another scheme is a 401

    def current_principal(credentials: Annotated[HTTPAuthorizationCredentials, Depends(bearer)]) -> Principal:
        principal = users.authenticate(credentials.credentials)
        if principal is None:
            raise HTTPException(status_code=401, detail="Not authenticated", headers={"WWW-Authenticate": "Bearer"})
        return principal

    @app.post("/chat", response_model=ChatOut)
    async def chat(body: ChatIn, response: Response,
                   principal: Annotated[Principal, Depends(current_principal)]) -> ChatOut:
        request_id = secrets.token_hex(8)
        principal = dataclasses.replace(principal, request_id=request_id)
        headers = {REQUEST_ID_HEADER: request_id}
        try:
            result = await run_agent(model, gateway, principal, body.message, system_prompt)
        except ModelUnavailable:
            log.warning("chat user=%s request=%s outcome=model_unavailable", principal.user_id, request_id)
            raise HTTPException(status_code=503, detail="The language model is unavailable", headers=headers) from None
        except ToolServerUnavailable:
            log.warning("chat user=%s request=%s outcome=tool_server_unavailable", principal.user_id, request_id)
            raise HTTPException(status_code=503, detail="The tool server is unavailable", headers=headers) from None
        response.headers[REQUEST_ID_HEADER] = request_id
        log.info("chat user=%s request=%s tools=%s stopped_early=%s", principal.user_id, request_id,
                 [f"{r.name}:{'ok' if r.ok else 'error'}" for r in result.tool_calls], result.stopped_early)
        pending = [PendingApprovalOut(approval_id=r.approval_id, tool=r.name,
                                      ticket_id=r.arguments.get("ticket_id") if isinstance(
                                          r.arguments.get("ticket_id"), str) else None)
                   for r in result.tool_calls if r.approval_id]
        return ChatOut(reply=result.reply, stopped_early=result.stopped_early, pending_approvals=pending,
                       tool_calls=[ToolCallOut(name=r.name, arguments=r.arguments, ok=r.ok)
                                   for r in result.tool_calls])

    @app.get("/approvals/{approval_id}")
    async def review(approval_id: Annotated[str, PathParam(max_length=64)],
                     principal: Annotated[Principal, Depends(current_principal)]) -> dict[str, Any]:
        """Show a held change before approving it (D-045). Read-only."""
        if principal.role != "manager":
            log.warning("approvals_view user=%s outcome=forbidden", principal.user_id)
            raise HTTPException(status_code=403, detail="Forbidden")
        try:
            details = await asyncio.to_thread(store.get_approval, db, approval_id)
        except store.ApprovalNotFound:
            log.info("approvals_view user=%s outcome=not_found", principal.user_id)
            raise HTTPException(status_code=404, detail="Approval not found") from None
        log.info("approvals_view user=%s approval=%s outcome=viewed status=%s", principal.user_id,
                 approval_id, details["status"])
        return details

    @app.post("/approvals/{approval_id}")
    async def approve(approval_id: Annotated[str, PathParam(max_length=64)], body: ConfirmIn,
                      principal: Annotated[Principal, Depends(current_principal)]) -> dict[str, Any]:
        """Approve a held change. A separate endpoint the agent cannot reach (there is no approval tool)."""
        if principal.role != "manager":
            log.warning("approvals user=%s outcome=forbidden", principal.user_id)
            raise HTTPException(status_code=403, detail="Forbidden")
        try:
            # the store blocks on the database lock for up to a few seconds; keep the event loop free
            details = await asyncio.to_thread(store.approve, db, approval_id, principal.user_id, principal.role,
                                              confirm=body.model_dump())
        except store.ApprovalNotFound:
            log.info("approvals user=%s outcome=not_found", principal.user_id)
            raise HTTPException(status_code=404, detail="Approval not found") from None
        except store.ApprovalRefused as exc:
            reason = exc.args[0] if exc.args else "refused"
            log.warning("approvals user=%s approval=%s outcome=refused reason=%s", principal.user_id, approval_id, reason)
            raise HTTPException(status_code=409, detail=REFUSED_DETAIL.get(reason, "This request cannot be approved.")) from None
        log.info("approvals user=%s approval=%s outcome=approved action=%s ticket=%s version=%s",
                 principal.user_id, approval_id, details["action"], details["ticket_id"], details["ticket_version"])
        return details

    return app


def create_default_app() -> FastAPI:
    """The real service: Ollama for the model, the MCP server over HTTP, users and prompt from files."""
    logging.basicConfig(level=logging.INFO)
    return create_app(
        model=OllamaModelClient(model=os.environ.get("TRIAGE_MODEL", "qwen2.5:7b")),
        gateway=McpToolGateway(os.environ.get("TRIAGE_MCP_URL", "http://127.0.0.1:8000/mcp")),
        users=load_users(),
        system_prompt=load_system_prompt(),
    )
