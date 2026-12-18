"""Reverse WebSocket connection and RPC manager for endpoint Agents."""

from __future__ import annotations

import asyncio
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import WebSocket, WebSocketDisconnect

try:
    from .audit import AuditStore, parse_iso_datetime, utc_now_iso
    from .config import HubConfig
except ImportError:
    from audit import AuditStore, parse_iso_datetime, utc_now_iso
    from config import HubConfig


class AgentError(Exception):
    """Base error for endpoint agent operations."""


class HostOfflineError(AgentError):
    """Raised when the target host is not currently connected."""


class UnauthorizedHostError(AgentError):
    """Raised when the target host does not have an active authorization session."""


class AgentTimeoutError(AgentError):
    """Raised when an Agent RPC call times out."""


class AgentRPCError(AgentError):
    """Raised when an Agent RPC returns an error."""


@dataclass
class ConnectedAgent:
    """In-memory state of a connected endpoint Agent."""

    host_id: str
    hostname: str
    dept: str
    os: str
    agent_version: str
    websocket: WebSocket
    connected_at: str = field(default_factory=utc_now_iso)
    last_heartbeat: str = field(default_factory=utc_now_iso)
    authorized: bool = False
    session_token: Optional[str] = None
    expires_at: Optional[str] = None
    session_user: Optional[str] = None
    session_source: Optional[str] = None

    def is_currently_authorized(self) -> bool:
        if not self.authorized or not self.session_token or not self.expires_at:
            return False
        try:
            exp = parse_iso_datetime(self.expires_at)
        except Exception:
            return False
        if exp <= datetime.now(timezone.utc):
            self.authorized = False
            return False
        return True

    def to_public_dict(self) -> Dict[str, Any]:
        active = self.is_currently_authorized()
        return {
            "host_id": self.host_id,
            "hostname": self.hostname,
            "dept": self.dept,
            "os": self.os,
            "agent_version": self.agent_version,
            "online": True,
            "authorized": active,
            "session_user": self.session_user if active else None,
            "expires_at": self.expires_at if active else None,
            "connected_at": self.connected_at,
            "last_heartbeat": self.last_heartbeat,
        }


class AgentManager:
    """Manages reverse WebSocket connections, session authorization, and RPC calls."""

    def __init__(self, config: HubConfig, audit: AuditStore) -> None:
        self.config = config
        self.audit = audit
        self._agents: Dict[str, ConnectedAgent] = {}
        self._pending_rpcs: Dict[str, asyncio.Future[Dict[str, Any]]] = {}
        self._rpc_host_map: Dict[str, str] = {}
        self._send_locks: Dict[str, asyncio.Lock] = {}

    def get_agent(self, host_id: str) -> Optional[ConnectedAgent]:
        return self._agents.get(host_id)

    def list_hosts(self) -> List[Dict[str, Any]]:
        return [agent.to_public_dict() for agent in self._agents.values()]

    def list_authorized_hosts(self) -> List[Dict[str, Any]]:
        return [
            agent.to_public_dict()
            for agent in self._agents.values()
            if agent.is_currently_authorized()
        ]

    def is_host_authorized(self, host_id: str) -> bool:
        agent = self._agents.get(host_id)
        if not agent:
            return False
        return agent.is_currently_authorized()

    def demo_authorize(
        self,
        host_id: str,
        *,
        minutes: Optional[int] = None,
        user: str = "demo-user",
        actor: str = "it_console",
    ) -> Dict[str, Any]:
        """Grant a temporary authorization session for demo/testing without a tray UI."""
        duration = minutes or self.config.demo_authorize_minutes
        expires_at = (datetime.now(timezone.utc) + timedelta(minutes=duration)).isoformat()
        session_token = f"demo-{secrets.token_urlsafe(24)}"

        record = self.audit.record_session_grant(
            host_id=host_id,
            session_token=session_token,
            expires_at=expires_at,
            user_name=user,
            source="demo_api",
        )

        agent = self._agents.get(host_id)
        if agent is not None:
            agent.authorized = True
            agent.session_token = session_token
            agent.expires_at = expires_at
            agent.session_user = user
            agent.session_source = "demo_api"

        self.audit.log_event(
            actor=actor,
            action="session_demo_grant",
            host_id=host_id,
            status="OK",
            details={
                "user": user,
                "duration_minutes": duration,
                "expires_at": expires_at,
                "host_online": agent is not None,
            },
        )
        return record

    async def handle_websocket(self, websocket: WebSocket) -> None:
        """Accept and serve a reverse WebSocket connection from an endpoint Agent."""
        await websocket.accept()
        registered_host_id: Optional[str] = None
        try:
            while True:
                msg = await websocket.receive_json()
                if not isinstance(msg, dict):
                    await websocket.send_json({"type": "error", "error": "Invalid JSON object"})
                    continue

                msg_type = msg.get("type")
                if msg_type == "register":
                    registered_host_id = await self._handle_register(websocket, msg)
                elif msg_type == "heartbeat":
                    await self._handle_heartbeat(websocket, msg, registered_host_id)
                elif msg_type == "session_update":
                    await self._handle_session_update(websocket, msg, registered_host_id)
                elif msg_type == "rpc_response":
                    self._handle_rpc_response(msg)
                else:
                    await websocket.send_json(
                        {"type": "error", "error": f"Unknown message type: {msg_type}"}
                    )
        except WebSocketDisconnect:
            pass
        finally:
            if registered_host_id:
                current = self._agents.get(registered_host_id)
                if current is not None and current.websocket is websocket:
                    del self._agents[registered_host_id]
                    self._send_locks.pop(registered_host_id, None)
                    self._fail_pending_rpcs(registered_host_id, "Agent disconnected")
                    self.audit.log_event(
                        actor=f"agent:{registered_host_id}",
                        action="agent_disconnect",
                        host_id=registered_host_id,
                        status="OK",
                    )

    async def _handle_register(self, websocket: WebSocket, msg: Dict[str, Any]) -> str:
        host_id = str(msg.get("host_id") or "").strip()
        if not host_id:
            await websocket.send_json({"type": "register_ack", "ok": False, "error": "Missing host_id"})
            return ""

        agent = ConnectedAgent(
            host_id=host_id,
            hostname=str(msg.get("hostname") or host_id),
            dept=str(msg.get("dept") or "unknown"),
            os=str(msg.get("os") or "unknown"),
            agent_version=str(msg.get("agent_version") or "0.0.0"),
            websocket=websocket,
        )

        # Restore any active non-expired session persisted in SQLite
        active_sess = self.audit.get_active_session(host_id)
        if active_sess:
            agent.authorized = True
            agent.session_token = active_sess["session_token"]
            agent.expires_at = active_sess["expires_at"]
            agent.session_user = active_sess.get("user_name")
            agent.session_source = active_sess.get("source")

        self._agents[host_id] = agent
        self._send_locks[host_id] = asyncio.Lock()

        self.audit.log_event(
            actor=f"agent:{host_id}",
            action="agent_register",
            host_id=host_id,
            status="OK",
            details={
                "hostname": agent.hostname,
                "dept": agent.dept,
                "os": agent.os,
                "agent_version": agent.agent_version,
            },
        )
        await websocket.send_json({"type": "register_ack", "ok": True, "host_id": host_id})
        return host_id

    async def _handle_heartbeat(
        self,
        websocket: WebSocket,
        msg: Dict[str, Any],
        registered_host_id: Optional[str],
    ) -> None:
        host_id = str(msg.get("host_id") or registered_host_id or "").strip()
        agent = self._agents.get(host_id)
        if not agent:
            await websocket.send_json(
                {"type": "heartbeat_ack", "ok": False, "error": "Agent not registered"}
            )
            return

        agent.last_heartbeat = utc_now_iso()
        if "authorized" in msg:
            hb_auth = bool(msg.get("authorized"))
            hb_token = msg.get("session_token")
            hb_expires = msg.get("expires_at")
            if hb_auth and hb_token and hb_expires:
                agent.authorized = True
                agent.session_token = str(hb_token)
                agent.expires_at = str(hb_expires)
                agent.session_source = agent.session_source or "agent_tray"
                self.audit.record_session_grant(
                    host_id=host_id,
                    session_token=str(hb_token),
                    expires_at=str(hb_expires),
                    user_name=agent.session_user,
                    source=agent.session_source,
                )
            elif not hb_auth and agent.session_source != "demo_api":
                agent.authorized = False
                agent.session_token = None
                agent.expires_at = None

        await websocket.send_json({"type": "heartbeat_ack", "ok": True, "host_id": host_id})

    async def _handle_session_update(
        self,
        websocket: WebSocket,
        msg: Dict[str, Any],
        registered_host_id: Optional[str],
    ) -> None:
        host_id = str(msg.get("host_id") or registered_host_id or "").strip()
        action = str(msg.get("action") or "").strip().lower()
        session_token = msg.get("session_token")
        expires_at = msg.get("expires_at")
        user_name = msg.get("user")

        agent = self._agents.get(host_id)
        if action == "grant":
            if not session_token or not expires_at:
                await websocket.send_json(
                    {
                        "type": "session_update_ack",
                        "ok": False,
                        "error": "grant requires session_token and expires_at",
                    }
                )
                return
            self.audit.record_session_grant(
                host_id=host_id,
                session_token=str(session_token),
                expires_at=str(expires_at),
                user_name=str(user_name) if user_name else None,
                source="agent_tray",
            )
            if agent:
                agent.authorized = True
                agent.session_token = str(session_token)
                agent.expires_at = str(expires_at)
                agent.session_user = str(user_name) if user_name else None
                agent.session_source = "agent_tray"
            self.audit.log_event(
                actor=f"user:{user_name or 'endpoint_user'}",
                action="session_grant",
                host_id=host_id,
                status="OK",
                details={"expires_at": str(expires_at)},
            )
            await websocket.send_json({"type": "session_update_ack", "ok": True, "action": "grant"})
        elif action == "revoke":
            self.audit.record_session_revoke(
                host_id=host_id,
                session_token=str(session_token) if session_token else None,
            )
            if agent:
                agent.authorized = False
                agent.session_token = None
                agent.expires_at = None
                agent.session_user = None
                agent.session_source = None
            self.audit.log_event(
                actor=f"user:{user_name or 'endpoint_user'}",
                action="session_revoke",
                host_id=host_id,
                status="OK",
            )
            await websocket.send_json({"type": "session_update_ack", "ok": True, "action": "revoke"})
        else:
            await websocket.send_json(
                {
                    "type": "session_update_ack",
                    "ok": False,
                    "error": f"Unsupported action: {action}",
                }
            )

    def _handle_rpc_response(self, msg: Dict[str, Any]) -> None:
        req_id = str(msg.get("req_id") or "")
        fut = self._pending_rpcs.get(req_id)
        if fut is not None and not fut.done():
            fut.set_result(msg)

    def _fail_pending_rpcs(self, host_id: str, reason: str) -> None:
        to_fail = [rid for rid, hid in self._rpc_host_map.items() if hid == host_id]
        for rid in to_fail:
            fut = self._pending_rpcs.get(rid)
            if fut is not None and not fut.done():
                fut.set_exception(HostOfflineError(reason))

    async def call_agent(
        self,
        host_id: str,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        timeout: Optional[float] = None,
        require_auth: bool = True,
    ) -> Dict[str, Any]:
        """Dispatch an RPC request to a connected endpoint Agent and await its response."""
        agent = self._agents.get(host_id)
        if not agent:
            raise HostOfflineError(f"Host '{host_id}' is not connected.")

        if require_auth and not agent.is_currently_authorized():
            raise UnauthorizedHostError(
                f"Host '{host_id}' does not have an active user authorization session."
            )

        req_id = str(uuid.uuid4())
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Dict[str, Any]] = loop.create_future()
        self._pending_rpcs[req_id] = fut
        self._rpc_host_map[req_id] = host_id

        payload = {
            "type": "rpc_request",
            "req_id": req_id,
            "method": method,
            "params": params or {},
            "session_token": agent.session_token,
        }

        lock = self._send_locks.setdefault(host_id, asyncio.Lock())
        try:
            async with lock:
                await agent.websocket.send_json(payload)
            effective_timeout = timeout if timeout is not None else self.config.rpc_timeout_seconds
            resp = await asyncio.wait_for(fut, timeout=effective_timeout)
        except asyncio.TimeoutError as exc:
            raise AgentTimeoutError(
                f"RPC '{method}' to host '{host_id}' timed out after {timeout or self.config.rpc_timeout_seconds}s"
            ) from exc
        finally:
            self._pending_rpcs.pop(req_id, None)
            self._rpc_host_map.pop(req_id, None)

        if not resp.get("ok", False):
            raise AgentRPCError(str(resp.get("error") or "Agent returned error"))

        return {
            "ok": True,
            "req_id": req_id,
            "data": resp.get("data", {}),
        }
