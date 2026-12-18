"""FastAPI entry point for Ops-MCP Hub."""

from __future__ import annotations

import ssl
from pathlib import Path
from typing import Any, Dict, Optional

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, WebSocket
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

try:
    from .agent_manager import AgentManager
    from .audit import AuditStore
    from .config import ApiKeyEntry, HubConfig, load_config
    from .mcp_server import MCPServer
    from .runbook_engine import (
        InvalidProposalStateError,
        ProposalNotFoundError,
        RunbookEngine,
        RunbookValidationError,
    )
except ImportError:
    from agent_manager import AgentManager
    from audit import AuditStore
    from config import ApiKeyEntry, HubConfig, load_config
    from mcp_server import MCPServer
    from runbook_engine import (
        InvalidProposalStateError,
        ProposalNotFoundError,
        RunbookEngine,
        RunbookValidationError,
    )


class DemoAuthorizeRequest(BaseModel):
    minutes: Optional[int] = Field(default=None, ge=1, le=240)
    user: str = Field(default="demo-user")


class ApproveProposalRequest(BaseModel):
    approved_by: Optional[str] = Field(default=None)
    user_approved: bool = Field(default=False)


class RejectProposalRequest(BaseModel):
    rejected_by: Optional[str] = Field(default=None)
    reason: str = Field(default="")


def create_app(config: Optional[HubConfig] = None) -> FastAPI:
    """Build and wire the Ops-MCP Hub FastAPI application."""
    cfg = config or load_config()
    audit_store = AuditStore(cfg.db_path)
    agent_manager = AgentManager(cfg, audit_store)
    runbook_engine = RunbookEngine(cfg, audit_store, agent_manager)
    mcp_server = MCPServer(cfg, audit_store, agent_manager, runbook_engine)

    app = FastAPI(
        title="Ops-MCP Hub",
        version="1.0.0",
        description="LAN Private-Model AI Operations Gateway & MCP Server",
    )

    # Expose core components on app.state for inspection & testing
    app.state.config = cfg
    app.state.audit = audit_store
    app.state.agent_manager = agent_manager
    app.state.runbook_engine = runbook_engine
    app.state.mcp_server = mcp_server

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

    def require_auth(
        allowed_roles: Optional[set[str]] = None,
    ):
        async def _dep(
            x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
            authorization: Optional[str] = Header(default=None, alias="Authorization"),
        ) -> ApiKeyEntry:
            token = _extract_token(x_api_key, authorization)
            if token:
                entry = cfg.api_keys.get(token)
                if not entry:
                    raise HTTPException(status_code=401, detail="Invalid API key or Bearer token")
                if allowed_roles and entry.role not in allowed_roles:
                    raise HTTPException(status_code=403, detail="Insufficient RBAC role")
                return entry

            if cfg.dev_mode:
                return ApiKeyEntry(name="dev-anonymous", role="it_admin")

            raise HTTPException(status_code=401, detail="Missing X-API-Key or Authorization Bearer token")

        return _dep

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
        return {
            "status": "ok",
            "service": "ops-mcp-hub",
            "dev_mode": cfg.dev_mode,
            "mtls_enabled": cfg.mtls_enabled,
            "online_hosts": len(agent_manager.list_hosts()),
            "authorized_hosts": len(agent_manager.list_authorized_hosts()),
        }

    @app.get("/api/hosts")
    async def api_hosts(
        _caller: ApiKeyEntry = Depends(require_auth({"it_admin", "auditor", "mcp_client"})),
    ) -> Dict[str, Any]:
        hosts = agent_manager.list_hosts()
        return {"hosts": hosts, "total": len(hosts)}

    @app.post("/api/hosts/{host_id}/demo-authorize")
    async def api_demo_authorize(
        host_id: str,
        body: Optional[DemoAuthorizeRequest] = None,
        caller: ApiKeyEntry = Depends(require_auth({"it_admin"})),
    ) -> Dict[str, Any]:
        req = body or DemoAuthorizeRequest()
        session = agent_manager.demo_authorize(
            host_id,
            minutes=req.minutes,
            user=req.user,
            actor=caller.name,
        )
        return {"ok": True, "session": session}

    @app.get("/api/proposals")
    async def api_list_proposals(
        status: Optional[str] = Query(default=None),
        host_id: Optional[str] = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
        _caller: ApiKeyEntry = Depends(require_auth({"it_admin", "auditor"})),
    ) -> Dict[str, Any]:
        items = audit_store.list_proposals(status=status, host_id=host_id, limit=limit)
        return {"proposals": items, "total": len(items)}

    @app.post("/api/proposals/{proposal_id}/approve")
    async def api_approve_proposal(
        proposal_id: str,
        body: Optional[ApproveProposalRequest] = None,
        caller: ApiKeyEntry = Depends(require_auth({"it_admin"})),
    ) -> Dict[str, Any]:
        req = body or ApproveProposalRequest()
        approver = req.approved_by or caller.name
        try:
            proposal = await runbook_engine.approve_and_execute(
                proposal_id,
                it_approved_by=approver,
                user_approved=req.user_approved,
            )
        except ProposalNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except InvalidProposalStateError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except RunbookValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return {"ok": proposal["status"] == "COMPLETED", "proposal": proposal}

    @app.post("/api/proposals/{proposal_id}/reject")
    async def api_reject_proposal(
        proposal_id: str,
        body: Optional[RejectProposalRequest] = None,
        caller: ApiKeyEntry = Depends(require_auth({"it_admin"})),
    ) -> Dict[str, Any]:
        req = body or RejectProposalRequest()
        rejector = req.rejected_by or caller.name
        try:
            proposal = runbook_engine.reject_proposal(
                proposal_id,
                rejected_by=rejector,
                reject_reason=req.reason,
            )
        except ProposalNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except InvalidProposalStateError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

        return {"ok": True, "proposal": proposal}

    @app.get("/api/audit")
    async def api_list_audit(
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=50, ge=1, le=200),
        host_id: Optional[str] = Query(default=None),
        action: Optional[str] = Query(default=None),
        _caller: ApiKeyEntry = Depends(require_auth({"it_admin", "auditor"})),
    ) -> Dict[str, Any]:
        return audit_store.list_audit_logs(
            page=page, page_size=page_size, host_id=host_id, action=action
        )

    @app.get("/api/audit/verify")
    async def api_verify_audit(
        _caller: ApiKeyEntry = Depends(require_auth({"it_admin", "auditor"})),
    ) -> Dict[str, Any]:
        return audit_store.verify_chain()

    # Mount static IT console at `/` if `../console` exists
    console_dir = Path(__file__).resolve().parent.parent / "console"
    if console_dir.is_dir():
        app.mount("/", StaticFiles(directory=str(console_dir), html=True), name="console")

    return app


app = create_app()


if __name__ == "__main__":
    cfg = load_config()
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
    uvicorn.run(app, **uvicorn_kwargs)
