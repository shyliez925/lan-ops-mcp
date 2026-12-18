"""FastAPI entry point for Ops-MCP Hub."""

from __future__ import annotations

import asyncio
import hmac
import secrets
import ssl
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, WebSocket
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

try:
    from .agent_manager import AgentManager, HostOfflineError
    from .audit import AuditStore
    from .capability import CapabilitySigner
    from .config import ApiKeyEntry, HubConfig, load_config
    from .mcp_server import MCPServer
    from .self_hosted_diag import SelfHostedDiagRunner
    from .runbook_engine import (
        InvalidProposalStateError,
        ProposalNotFoundError,
        RunbookEngine,
        RunbookValidationError,
        UserApprovalRequiredError,
    )
except ImportError:
    from agent_manager import AgentManager, HostOfflineError
    from audit import AuditStore
    from capability import CapabilitySigner
    from config import ApiKeyEntry, HubConfig, load_config
    from mcp_server import MCPServer
    from self_hosted_diag import SelfHostedDiagRunner
    from runbook_engine import (
        InvalidProposalStateError,
        ProposalNotFoundError,
        RunbookEngine,
        RunbookValidationError,
        UserApprovalRequiredError,
    )

SESSION_COOKIE_NAME = "ops_session"
SESSION_TTL_HOURS = 8
SECURITY_CSP = "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'"


@dataclass
class ConsoleSession:
    """Server-side authenticated console session with CSRF token."""

    session_id: str
    name: str
    role: str
    csrf_token: str
    expires_at: datetime


class LoginRequest(BaseModel):
    api_key: str = Field(..., min_length=1)


class DemoAuthorizeRequest(BaseModel):
    minutes: Optional[int] = Field(default=None, ge=1, le=240)
    user: str = Field(default="demo-user")


class ApproveProposalRequest(BaseModel):
    approved_by: Optional[str] = Field(default=None)
    approver: Optional[str] = Field(default=None)
    user_approved: bool = Field(default=False)


class RejectProposalRequest(BaseModel):
    rejected_by: Optional[str] = Field(default=None)
    reason: str = Field(default="")


class TriggerDiagRequest(BaseModel):
    host_id: str = Field(..., min_length=1, max_length=64)
    symptom: str = Field(default="IT 控制台主动发起自托管诊断", max_length=2000)
    reporter: Optional[str] = Field(default=None, max_length=128)


def create_app(config: Optional[HubConfig] = None) -> FastAPI:
    """Build and wire the Ops-MCP Hub FastAPI application."""
    cfg = config if config is not None else load_config()
    # Re-run security defaults check in case config was mutated after construction
    cfg.enforce_security_defaults()

    audit_store = AuditStore(cfg.db_path)
    capability_signer = CapabilitySigner.from_config(cfg)
    agent_manager = AgentManager(cfg, audit_store)
    runbook_engine = RunbookEngine(
        cfg, audit_store, agent_manager, capability_signer=capability_signer
    )
    mcp_server = MCPServer(
        cfg, audit_store, agent_manager, runbook_engine, capability_signer=capability_signer
    )
    diag_runner = SelfHostedDiagRunner(
        cfg, audit_store, agent_manager, mcp_server, capability_signer=capability_signer
    )
    agent_manager.set_diag_trigger(diag_runner.trigger)
    console_sessions: Dict[str, ConsoleSession] = {}

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        agent_manager.start_cleanup_loop()
        try:
            yield
        finally:
            await diag_runner.shutdown()
            await agent_manager.stop_cleanup_loop()
            audit_store.close()

    app = FastAPI(
        title="Ops-MCP Hub",
        version="2.0.0",
        description="LAN Private-Model AI Operations Gateway & MCP Server",
        lifespan=lifespan,
    )

    # Expose core components on app.state for inspection & testing
    app.state.config = cfg
    app.state.audit = audit_store
    app.state.capability_signer = capability_signer
    app.state.agent_manager = agent_manager
    app.state.runbook_engine = runbook_engine
    app.state.mcp_server = mcp_server
    app.state.diag_runner = diag_runner
    app.state.console_sessions = console_sessions

    # ------------------------------------------------------------------
    # Global Security Response Headers Middleware
    # ------------------------------------------------------------------
    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = SECURITY_CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    def _extract_token(
        x_api_key: Optional[str], authorization: Optional[str]
    ) -> Optional[str]:
        if x_api_key:
            return x_api_key.strip()
        if authorization:
            parts = authorization.strip().split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                return parts[1].strip()
        return None

    def _lookup_session(cookie_val: Optional[str]) -> Optional[ConsoleSession]:
        if not cookie_val:
            return None
        now = datetime.now(timezone.utc)
        matched: Optional[ConsoleSession] = None
        expired_ids = []
        for sid, sess in list(console_sessions.items()):
            if sess.expires_at <= now:
                expired_ids.append(sid)
                continue
            if hmac.compare_digest(sid, cookie_val):
                matched = sess
        for sid in expired_ids:
            console_sessions.pop(sid, None)
        return matched

    def require_auth(
        allowed_roles: Optional[set[str]] = None,
    ):
        async def _dep(
            request: Request,
            x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
            authorization: Optional[str] = Header(default=None, alias="Authorization"),
            x_csrf_token: Optional[str] = Header(default=None, alias="X-CSRF-Token"),
        ) -> ApiKeyEntry:
            # 1. API Key or Bearer Token (constant-time comparison)
            token = _extract_token(x_api_key, authorization)
            if token:
                entry = cfg.verify_api_key(token)
                if not entry:
                    raise HTTPException(
                        status_code=401,
                        detail={"error_code": "INVALID_API_KEY", "message": "Invalid API key or Bearer token."},
                    )
                if allowed_roles and entry.role not in allowed_roles:
                    raise HTTPException(
                        status_code=403,
                        detail={"error_code": "FORBIDDEN", "message": "Insufficient RBAC role."},
                    )
                return entry

            # 2. Console HttpOnly session cookie (+ mandatory CSRF check on state-changing methods)
            session_cookie = request.cookies.get(SESSION_COOKIE_NAME)
            if session_cookie:
                sess = _lookup_session(session_cookie)
                if not sess:
                    raise HTTPException(
                        status_code=401,
                        detail={"error_code": "INVALID_SESSION", "message": "Session expired or invalid."},
                    )
                if request.method.upper() in {"POST", "PUT", "DELETE"}:
                    if not x_csrf_token or not hmac.compare_digest(x_csrf_token, sess.csrf_token):
                        raise HTTPException(
                            status_code=403,
                            detail={"error_code": "CSRF_INVALID", "message": "Missing or invalid X-CSRF-Token."},
                        )
                entry = ApiKeyEntry(name=sess.name, role=sess.role)
                if allowed_roles and entry.role not in allowed_roles:
                    raise HTTPException(
                        status_code=403,
                        detail={"error_code": "FORBIDDEN", "message": "Insufficient RBAC role."},
                    )
                return entry

            # 3. dev_mode anonymous fallback: strictly read-only auditor, NEVER it_admin
            if cfg.dev_mode:
                anon = ApiKeyEntry(name="dev-anonymous", role="auditor")
                if allowed_roles and anon.role not in allowed_roles:
                    raise HTTPException(
                        status_code=403,
                        detail={
                            "error_code": "FORBIDDEN",
                            "message": "Anonymous dev_mode access is restricted to read-only auditor.",
                        },
                    )
                return anon

            raise HTTPException(
                status_code=401,
                detail={"error_code": "UNAUTHORIZED", "message": "Authentication required."},
            )

        return _dep

    # ------------------------------------------------------------------
    # Console Authentication & Session Endpoints
    # ------------------------------------------------------------------
    @app.post("/api/auth/login")
    async def api_auth_login(body: LoginRequest, response: Response) -> Dict[str, Any]:
        entry = cfg.verify_api_key(body.api_key.strip())
        if not entry:
            raise HTTPException(
                status_code=401,
                detail={"error_code": "INVALID_API_KEY", "message": "Invalid API key."},
            )

        session_id = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        expires_at = datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS)
        console_sessions[session_id] = ConsoleSession(
            session_id=session_id,
            name=entry.name,
            role=entry.role,
            csrf_token=csrf_token,
            expires_at=expires_at,
        )

        secure_cookie = bool(cfg.mtls_enabled or cfg.ssl_certfile)
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=session_id,
            httponly=True,
            samesite="strict",
            secure=secure_cookie,
            path="/",
            max_age=SESSION_TTL_HOURS * 3600,
        )
        await asyncio.to_thread(
            audit_store.log_event,
            actor=entry.name,
            action="console_login",
            status="OK",
            details={"role": entry.role},
        )
        return {
            "ok": True,
            "name": entry.name,
            "role": entry.role,
            "csrf_token": csrf_token,
            "dev_mode": cfg.dev_mode,
        }

    @app.post("/api/auth/logout")
    async def api_auth_logout(
        request: Request,
        response: Response,
        x_csrf_token: Optional[str] = Header(default=None, alias="X-CSRF-Token"),
    ) -> Dict[str, Any]:
        session_cookie = request.cookies.get(SESSION_COOKIE_NAME)
        if session_cookie:
            sess = _lookup_session(session_cookie)
            if sess is not None:
                if not x_csrf_token or not hmac.compare_digest(x_csrf_token, sess.csrf_token):
                    raise HTTPException(
                        status_code=403,
                        detail={"error_code": "CSRF_INVALID", "message": "Missing or invalid X-CSRF-Token."},
                    )
                console_sessions.pop(sess.session_id, None)
                await asyncio.to_thread(
                    audit_store.log_event,
                    actor=sess.name,
                    action="console_logout",
                    status="OK",
                )
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/", samesite="strict")
        return {"ok": True}

    @app.get("/api/auth/me")
    async def api_auth_me(
        request: Request,
        x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
        authorization: Optional[str] = Header(default=None, alias="Authorization"),
    ) -> Dict[str, Any]:
        token = _extract_token(x_api_key, authorization)
        if token:
            entry = cfg.verify_api_key(token)
            if not entry:
                raise HTTPException(
                    status_code=401,
                    detail={"error_code": "INVALID_API_KEY", "message": "Invalid API key or Bearer token."},
                )
            return {
                "authenticated": True,
                "name": entry.name,
                "role": entry.role,
                "csrf_token": None,
                "dev_mode": cfg.dev_mode,
            }

        session_cookie = request.cookies.get(SESSION_COOKIE_NAME)
        if session_cookie:
            sess = _lookup_session(session_cookie)
            if not sess:
                raise HTTPException(
                    status_code=401,
                    detail={"error_code": "INVALID_SESSION", "message": "Session expired or invalid."},
                )
            return {
                "authenticated": True,
                "name": sess.name,
                "role": sess.role,
                "csrf_token": sess.csrf_token,
                "dev_mode": cfg.dev_mode,
            }

        if cfg.dev_mode:
            return {
                "authenticated": False,
                "name": "dev-anonymous",
                "role": "auditor",
                "csrf_token": None,
                "dev_mode": True,
            }

        raise HTTPException(
            status_code=401,
            detail={"error_code": "UNAUTHORIZED", "message": "Authentication required."},
        )

    # ------------------------------------------------------------------
    # Reverse WebSocket for Endpoint Agents
    # ------------------------------------------------------------------
    @app.websocket("/ws/agent")
    async def ws_agent(websocket: WebSocket) -> None:
        await agent_manager.handle_websocket(websocket)

    # ------------------------------------------------------------------
    # MCP JSON-RPC 2.0 Endpoint
    # ------------------------------------------------------------------
    @app.post("/mcp")
    async def mcp_endpoint(
        request: Request,
        caller: ApiKeyEntry = Depends(require_auth({"mcp_client", "it_admin"})),
    ) -> Response:
        try:
            payload = await request.json()
        except Exception:
            return JSONResponse(
                status_code=400,
                content={
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                },
            )

        body, status_code = await mcp_server.handle_jsonrpc(payload, actor=caller.name)
        if body is None:
            return Response(status_code=status_code)
        return JSONResponse(status_code=status_code, content=body)

    # ------------------------------------------------------------------
    # IT Console REST API
    # ------------------------------------------------------------------
    @app.get("/api/health")
    async def api_health() -> Dict[str, Any]:
        # Minimal liveness response without exposing deployment metadata
        return {"status": "ok"}

    @app.get("/api/hosts")
    async def api_hosts(
        _caller: ApiKeyEntry = Depends(require_auth({"it_admin", "auditor"})),
    ) -> Dict[str, Any]:
        hosts = agent_manager.list_hosts()
        return {"hosts": hosts, "total": len(hosts)}

    @app.post("/api/hosts/{host_id}/demo-authorize")
    async def api_demo_authorize(
        host_id: str,
        body: Optional[DemoAuthorizeRequest] = None,
        caller: ApiKeyEntry = Depends(require_auth({"it_admin"})),
    ) -> Dict[str, Any]:
        if not cfg.dev_mode:
            raise HTTPException(
                status_code=403,
                detail={
                    "error_code": "DEMO_AUTHORIZE_DISABLED",
                    "message": "demo-authorize is only available when dev_mode=True.",
                },
            )
        req = body or DemoAuthorizeRequest()
        try:
            session = await asyncio.to_thread(
                agent_manager.demo_authorize,
                host_id,
                minutes=req.minutes,
                user=req.user,
                actor=caller.name,
            )
        except HostOfflineError as exc:
            raise HTTPException(
                status_code=409,
                detail={
                    "error_code": "HOST_OFFLINE",
                    "message": "Host is offline and cannot be pre-authorized.",
                },
            ) from exc
        return {"ok": True, "session": session}

    @app.get("/api/proposals")
    async def api_list_proposals(
        status: Optional[str] = Query(default=None),
        host_id: Optional[str] = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
        _caller: ApiKeyEntry = Depends(require_auth({"it_admin", "auditor"})),
    ) -> Dict[str, Any]:
        items = await asyncio.to_thread(
            audit_store.list_proposals, status=status, host_id=host_id, limit=limit
        )
        return {"proposals": items, "total": len(items)}

    @app.post("/api/proposals/{proposal_id}/approve")
    async def api_approve_proposal(
        proposal_id: str,
        body: Optional[ApproveProposalRequest] = None,
        caller: ApiKeyEntry = Depends(require_auth({"it_admin"})),
    ) -> Dict[str, Any]:
        req = body or ApproveProposalRequest()
        # Always derive approver from authenticated caller identity; ignore body fields
        approver = caller.name
        try:
            proposal = await runbook_engine.approve_and_execute(
                proposal_id,
                it_approved_by=approver,
                user_approved=req.user_approved,
            )
        except ProposalNotFoundError as exc:
            raise HTTPException(
                status_code=404,
                detail={"error_code": "PROPOSAL_NOT_FOUND", "message": "Proposal not found."},
            ) from exc
        except InvalidProposalStateError as exc:
            raise HTTPException(
                status_code=409,
                detail={
                    "error_code": "PROPOSAL_STATE_CONFLICT",
                    "message": "Proposal is not in PENDING state.",
                },
            ) from exc
        except UserApprovalRequiredError as exc:
            raise HTTPException(
                status_code=403,
                detail={
                    "error_code": "USER_APPROVAL_REQUIRED",
                    "message": "Endpoint user approval is required for this runbook.",
                },
            ) from exc
        except RunbookValidationError as exc:
            raise HTTPException(
                status_code=400,
                detail={
                    "error_code": "INVALID_PARAMETERS",
                    "message": "Runbook parameter validation failed.",
                },
            ) from exc

        return {"ok": proposal["status"] == "COMPLETED", "proposal": proposal}

    @app.post("/api/proposals/{proposal_id}/reject")
    async def api_reject_proposal(
        proposal_id: str,
        body: Optional[RejectProposalRequest] = None,
        caller: ApiKeyEntry = Depends(require_auth({"it_admin"})),
    ) -> Dict[str, Any]:
        req = body or RejectProposalRequest()
        # Always derive rejector from authenticated caller identity; ignore body fields
        rejector = caller.name
        try:
            proposal = await asyncio.to_thread(
                runbook_engine.reject_proposal,
                proposal_id,
                rejected_by=rejector,
                reject_reason=req.reason,
            )
        except ProposalNotFoundError as exc:
            raise HTTPException(
                status_code=404,
                detail={"error_code": "PROPOSAL_NOT_FOUND", "message": "Proposal not found."},
            ) from exc
        except InvalidProposalStateError as exc:
            raise HTTPException(
                status_code=409,
                detail={
                    "error_code": "PROPOSAL_STATE_CONFLICT",
                    "message": "Proposal is not in PENDING state.",
                },
            ) from exc

        return {"ok": True, "proposal": proposal}


    # ------------------------------------------------------------------
    # Self-Hosted AI Diagnostics Endpoints (Mode 1)
    # ------------------------------------------------------------------
    @app.get("/api/diag/tickets")
    async def api_list_diag_tickets(
        limit: int = Query(default=50, ge=1, le=200),
        host_id: Optional[str] = Query(default=None),
        status: Optional[str] = Query(default=None),
        _caller: ApiKeyEntry = Depends(require_auth({"it_admin", "auditor"})),
    ) -> Dict[str, Any]:
        items = await asyncio.to_thread(
            audit_store.list_diag_tickets,
            limit=limit,
            host_id=host_id,
            status=status,
        )
        return {"tickets": items, "total": len(items)}

    @app.get("/api/diag/tickets/{ticket_id}")
    async def api_get_diag_ticket(
        ticket_id: str,
        _caller: ApiKeyEntry = Depends(require_auth({"it_admin", "auditor"})),
    ) -> Dict[str, Any]:
        ticket = await asyncio.to_thread(audit_store.get_diag_ticket, ticket_id)
        if not ticket:
            raise HTTPException(
                status_code=404,
                detail={"error_code": "TICKET_NOT_FOUND", "message": "Diagnostic ticket not found."},
            )
        return {"ticket": ticket}

    @app.post("/api/diag/trigger")
    async def api_trigger_diag(
        body: TriggerDiagRequest,
        caller: ApiKeyEntry = Depends(require_auth({"it_admin"})),
    ) -> Dict[str, Any]:
        host_id = body.host_id.strip()
        if not agent_manager.get_agent(host_id):
            raise HTTPException(
                status_code=409,
                detail={
                    "error_code": "HOST_OFFLINE",
                    "message": "Target host is offline and cannot be diagnosed.",
                },
            )
        reporter = (body.reporter or "").strip() or caller.name
        ticket = diag_runner.trigger(
            host_id=host_id,
            symptom=body.symptom,
            reporter=reporter,
        )
        return {
            "ok": True,
            "ticket_id": ticket["ticket_id"],
            "status": ticket["status"],
            "mode": ticket["mode"],
            "ticket": ticket,
        }

    @app.get("/api/audit")
    async def api_list_audit(
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=50, ge=1, le=200),
        host_id: Optional[str] = Query(default=None),
        action: Optional[str] = Query(default=None),
        _caller: ApiKeyEntry = Depends(require_auth({"it_admin", "auditor"})),
    ) -> Dict[str, Any]:
        return await asyncio.to_thread(
            audit_store.list_audit_logs,
            page=page,
            page_size=page_size,
            host_id=host_id,
            action=action,
        )

    @app.get("/api/audit/verify")
    async def api_verify_audit(
        expected_anchor_hash: Optional[str] = Query(default=None),
        _caller: ApiKeyEntry = Depends(require_auth({"it_admin", "auditor"})),
    ) -> Dict[str, Any]:
        return await asyncio.to_thread(
            audit_store.verify_chain, expected_anchor_hash=expected_anchor_hash
        )

    @app.get("/api/audit/anchor")
    async def api_export_audit_anchor(
        _caller: ApiKeyEntry = Depends(require_auth({"it_admin", "auditor"})),
    ) -> Dict[str, Any]:
        return await asyncio.to_thread(audit_store.export_anchor)

    # Mount static IT console at `/` if `../console` exists
    console_dir = Path(__file__).resolve().parent.parent / "console"
    if console_dir.is_dir():
        app.mount("/", StaticFiles(directory=str(console_dir), html=True), name="console")

    return app


def __getattr__(name: str) -> Any:
    if name == "app":
        return create_app()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


if __name__ == "__main__":
    cfg = load_config()
    application = create_app(cfg)
    uvicorn_kwargs: Dict[str, Any] = {
        "host": cfg.host,
        "port": cfg.port,
    }
    if cfg.mtls_enabled:
        uvicorn_kwargs.update(
            {
                "ssl_certfile": cfg.ssl_certfile,
                "ssl_keyfile": cfg.ssl_keyfile,
                "ssl_ca_certs": cfg.ssl_ca_certs,
                "ssl_cert_reqs": ssl.CERT_REQUIRED,
            }
        )
    uvicorn.run(application, **uvicorn_kwargs)
