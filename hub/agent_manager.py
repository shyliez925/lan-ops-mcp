"""Reverse WebSocket connection and RPC manager for endpoint Agents."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

from fastapi import WebSocket, WebSocketDisconnect

try:
    from .audit import AuditStore, parse_iso_datetime, utc_now_iso
    from .config import HubConfig
except ImportError:
    from audit import AuditStore, parse_iso_datetime, utc_now_iso
    from config import HubConfig

MAX_SESSION_MINUTES = 240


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
    """In-memory state of a connected endpoint Agent (managed upon install & auth)."""

    host_id: str
    hostname: str
    dept: str
    os: str
    agent_version: str
    websocket: WebSocket
    connected_at: str = field(default_factory=utc_now_iso)
    last_heartbeat: str = field(default_factory=utc_now_iso)
    managed: bool = True
    authorized: bool = True
    # Hub-side authorization model governing this host: "managed" | "local_consent".
    auth_mode: str = "managed"
    session_token: Optional[str] = None
    session_id: Optional[str] = None
    expires_at: Optional[str] = None
    session_user: Optional[str] = None
    session_source: Optional[str] = None

    def is_currently_authorized(self) -> bool:
        """Managed hosts are authorized on registration; local-consent hosts need a session."""
        if self.expires_at:
            try:
                exp = parse_iso_datetime(self.expires_at)
                if exp <= datetime.now(timezone.utc):
                    self.session_token = None
                    self.session_id = None
                    self.expires_at = None
                    self.session_user = None
                    self.session_source = None
            except Exception:
                pass
        if self.auth_mode == "local_consent":
            # Every RPC requires a live employee-granted window.
            return bool(
                self.managed and self.authorized and self.session_id and self.expires_at
            )
        return bool(self.managed and self.authorized)

    def to_public_dict(self) -> Dict[str, Any]:
        """Return public host status without exposing plaintext session_token."""
        active = self.is_currently_authorized()
        return {
            "host_id": self.host_id,
            "hostname": self.hostname,
            "dept": self.dept,
            "os": self.os,
            "agent_version": self.agent_version,
            "online": True,
            "managed": self.managed,
            "authorized": active,
            "session_id": self.session_id if active else None,
            "session_user": self.session_user if active else None,
            "expires_at": self.expires_at if active else None,
            "connected_at": self.connected_at,
            "last_heartbeat": self.last_heartbeat,
        }


def _extract_ws_agent_token(websocket: WebSocket) -> Optional[str]:
    direct = websocket.headers.get("x-agent-token")
    if direct and direct.strip():
        return direct.strip()
    auth = websocket.headers.get("authorization")
    if auth:
        parts = auth.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1].strip()
    return None


def _extract_mtls_client_cn(websocket: WebSocket) -> Optional[str]:
    """Extract client certificate CN from ASGI scope/TLS extension when mTLS is active."""
    scope = websocket.scope
    # Standard ASGI TLS extension (uvicorn / hypercorn)
    tls_ext = scope.get("extensions", {}).get("tls")
    if isinstance(tls_ext, dict):
        client_cert_name = tls_ext.get("client_cert_name")
        if isinstance(client_cert_name, str) and client_cert_name:
            for part in client_cert_name.split(","):
                part = part.strip()
                if part.upper().startswith("CN="):
                    return part[3:].strip()

    # Optional explicit scope override (reverse proxy / unit testing)
    explicit_cn = scope.get("client_cert_cn")
    if isinstance(explicit_cn, str) and explicit_cn.strip():
        return explicit_cn.strip()

    # Fallback: inspect transport SSL peercert if present
    transport = scope.get("transport")
    if transport is not None and hasattr(transport, "get_extra_info"):
        peercert = transport.get_extra_info("peercert")
        if isinstance(peercert, dict):
            for rdn in peercert.get("subject", ()):
                for attr_name, attr_val in rdn:
                    if attr_name == "commonName" and isinstance(attr_val, str):
                        return attr_val.strip()
    return None


class AgentManager:
    """Manages reverse WebSocket connections, managed host state, and signed RPC calls."""

    def __init__(self, config: HubConfig, audit: AuditStore) -> None:
        self.config = config
        self.audit = audit
        self._agents: Dict[str, ConnectedAgent] = {}
        self._pending_rpcs: Dict[str, asyncio.Future[Dict[str, Any]]] = {}
        self._rpc_host_map: Dict[str, str] = {}
        self._send_locks: Dict[str, asyncio.Lock] = {}
        self._cleanup_task: Optional[asyncio.Task[None]] = None
        self._diag_trigger: Optional[Callable[[str, str, str], Dict[str, Any]]] = None

    def _auth_mode(self) -> str:
        """Return the configured authorization model ("managed" | "local_consent")."""
        return getattr(self.config, "authorization_mode", "managed")

    def set_diag_trigger(
        self, handler: Optional[Callable[[str, str, str], Dict[str, Any]]]
    ) -> None:
        self._diag_trigger = handler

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

    def start_cleanup_loop(self) -> None:
        """Start background task that evicts agents exceeding heartbeat_timeout_seconds."""
        if self._cleanup_task is not None and not self._cleanup_task.done():
            return
        self._cleanup_task = asyncio.create_task(self._cleanup_loop())

    async def stop_cleanup_loop(self) -> None:
        """Stop the background heartbeat timeout cleanup task."""
        if self._cleanup_task is not None:
            self._cleanup_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._cleanup_task
            self._cleanup_task = None

    async def _cleanup_loop(self) -> None:
        interval = max(0.5, min(self.config.heartbeat_timeout_seconds / 2.0, 30.0))
        while True:
            await asyncio.sleep(interval)
            await self.cleanup_stale_agents()

    async def cleanup_stale_agents(self) -> List[str]:
        """Evict connected agents whose last_heartbeat exceeded heartbeat_timeout_seconds."""
        now = datetime.now(timezone.utc)
        timeout_delta = timedelta(seconds=self.config.heartbeat_timeout_seconds)
        evicted: List[str] = []

        for host_id, agent in list(self._agents.items()):
            try:
                last_hb = parse_iso_datetime(agent.last_heartbeat)
            except Exception:
                last_hb = datetime.fromtimestamp(0, tz=timezone.utc)
            if now - last_hb > timeout_delta:
                current = self._agents.get(host_id)
                if current is agent:
                    del self._agents[host_id]
                    self._send_locks.pop(host_id, None)
                    self._fail_pending_rpcs(host_id, "Agent heartbeat timed out")
                    evicted.append(host_id)
                    with contextlib.suppress(Exception):
                        await agent.websocket.close(code=1001, reason="Heartbeat timeout")
                    await asyncio.to_thread(
                        self.audit.log_event,
                        actor=f"agent:{host_id}",
                        action="agent_heartbeat_timeout",
                        host_id=host_id,
                        status="TIMEOUT",
                        details={"last_heartbeat": agent.last_heartbeat},
                    )
        return evicted

    def demo_authorize(
        self,
        host_id: str,
        *,
        minutes: Optional[int] = None,
        user: str = "demo-user",
        actor: str = "it_console",
    ) -> Dict[str, Any]:
        """Grant a temporary session label for an online host in dev_mode (legacy compat)."""
        agent = self._agents.get(host_id)
        if agent is None:
            raise HostOfflineError(
                f"Host '{host_id}' is offline and cannot be pre-authorized."
            )

        duration = minutes or self.config.demo_authorize_minutes
        duration = max(1, min(int(duration), MAX_SESSION_MINUTES))
        expires_at = (datetime.now(timezone.utc) + timedelta(minutes=duration)).isoformat()
        session_token = f"demo-{secrets.token_urlsafe(24)}"
        session_id = f"sess-{secrets.token_hex(12)}"

        record = self.audit.record_session_grant(
            host_id=host_id,
            session_token=session_token,
            expires_at=expires_at,
            user_name=user,
            source="demo_api",
        )

        agent.managed = True
        agent.authorized = True
        agent.session_token = session_token
        agent.session_id = session_id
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
                "session_id": session_id,
            },
        )
        # Never return plaintext session_token
        return {
            "session_id": session_id,
            "host_id": record["host_id"],
            "user_name": record["user_name"],
            "status": record["status"],
            "granted_at": record["granted_at"],
            "expires_at": record["expires_at"],
            "source": record["source"],
        }

    def _authenticate_websocket(self, websocket: WebSocket) -> Optional[str]:
        """Authenticate WebSocket handshake via per-host token or mTLS client cert CN."""
        host_id = (websocket.headers.get("x-host-id") or "").strip()
        if not host_id:
            return None

        # Option 1: mTLS client certificate CN must match X-Host-Id
        if self.config.mtls_enabled:
            cert_cn = _extract_mtls_client_cn(websocket)
            if cert_cn and hmac.compare_digest(cert_cn, host_id):
                return host_id

        # Option 2: X-Agent-Token or Authorization: Bearer token verified in constant time
        token = _extract_ws_agent_token(websocket)
        if token and self.config.verify_agent_token(host_id, token):
            return host_id

        return None

    async def handle_websocket(self, websocket: WebSocket) -> None:
        """Authenticate, accept, and serve a reverse WebSocket connection from an endpoint Agent."""
        bound_host_id = self._authenticate_websocket(websocket)
        if not bound_host_id:
            attempted_host = (websocket.headers.get("x-host-id") or "").strip() or None
            await asyncio.to_thread(
                self.audit.log_event,
                actor=f"agent:{attempted_host or 'unknown'}",
                action="agent_auth_failed",
                host_id=attempted_host,
                status="DENIED",
                details={"reason": "invalid_or_missing_credentials"},
            )
            await websocket.close(code=1008, reason="Authentication failed")
            return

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
                    registered_host_id = await self._handle_register(
                        websocket, msg, bound_host_id, registered_host_id
                    )
                elif msg_type == "heartbeat":
                    await self._handle_heartbeat(websocket, msg, bound_host_id, registered_host_id)
                elif msg_type == "session_update":
                    await self._handle_session_update(
                        websocket, msg, bound_host_id, registered_host_id
                    )
                elif msg_type == "diag_request":
                    await self._handle_diag_request(
                        websocket, msg, bound_host_id, registered_host_id
                    )
                elif msg_type == "rpc_response":
                    self._handle_rpc_response(msg, bound_host_id)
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
                    await asyncio.to_thread(
                        self.audit.log_event,
                        actor=f"agent:{registered_host_id}",
                        action="agent_disconnect",
                        host_id=registered_host_id,
                        status="OK",
                    )

    async def _handle_register(
        self,
        websocket: WebSocket,
        msg: Dict[str, Any],
        bound_host_id: str,
        registered_host_id: Optional[str],
    ) -> Optional[str]:
        host_id = str(msg.get("host_id") or "").strip()
        if not host_id:
            await websocket.send_json(
                {"type": "register_ack", "ok": False, "error": "Missing host_id"}
            )
            return registered_host_id

        # Enforce strict identity binding: cannot register any host_id other than bound_host_id
        if not hmac.compare_digest(host_id, bound_host_id):
            await asyncio.to_thread(
                self.audit.log_event,
                actor=f"agent:{bound_host_id}",
                action="agent_impersonation_blocked",
                host_id=host_id,
                status="DENIED",
                details={"bound_host_id": bound_host_id, "attempted_host_id": host_id, "msg_type": "register"},
            )
            await websocket.send_json(
                {
                    "type": "register_ack",
                    "ok": False,
                    "error": "host_id mismatch with authenticated identity",
                }
            )
            return registered_host_id

        # Prevent registering a second host_id on the same connection
        if registered_host_id is not None:
            if not hmac.compare_digest(host_id, registered_host_id):
                await websocket.send_json(
                    {
                        "type": "register_ack",
                        "ok": False,
                        "error": "Connection already bound to a different host_id",
                    }
                )
                return registered_host_id
            # Re-registering same bound_host_id on the same connection: update metadata in-place
            existing = self._agents.get(bound_host_id)
            if existing is not None and existing.websocket is websocket:
                existing.hostname = str(msg.get("hostname") or bound_host_id)
                existing.dept = str(msg.get("dept") or existing.dept)
                existing.os = str(msg.get("os") or existing.os)
                existing.agent_version = str(msg.get("agent_version") or existing.agent_version)
                existing.auth_mode = self._auth_mode()
                existing.managed = True
                # In local-consent mode a re-registering agent starts unauthorized again.
                existing.authorized = existing.auth_mode == "managed"
                existing.last_heartbeat = utc_now_iso()
                await websocket.send_json(
                    {
                        "type": "register_ack",
                        "ok": True,
                        "host_id": bound_host_id,
                        "managed": True,
                        "auth_mode": existing.auth_mode,
                    }
                )
                return bound_host_id

        # If a previous connection for the same authenticated host_id exists, fail its pending RPCs
        previous = self._agents.get(bound_host_id)
        if previous is not None and previous.websocket is not websocket:
            self._fail_pending_rpcs(bound_host_id, "Agent reconnected")

        auth_mode = self._auth_mode()
        # Managed mode authorizes on install; local-consent mode waits for an employee grant.
        agent = ConnectedAgent(
            host_id=bound_host_id,
            hostname=str(msg.get("hostname") or bound_host_id),
            dept=str(msg.get("dept") or "unknown"),
            os=str(msg.get("os") or "unknown"),
            agent_version=str(msg.get("agent_version") or "0.0.0"),
            websocket=websocket,
            managed=True,
            authorized=(auth_mode == "managed"),
            auth_mode=auth_mode,
            session_token=None,
            session_id=None,
            expires_at=None,
        )

        self._agents[bound_host_id] = agent
        self._send_locks[bound_host_id] = asyncio.Lock()

        await asyncio.to_thread(
            self.audit.log_event,
            actor=f"agent:{bound_host_id}",
            action="agent_register",
            host_id=bound_host_id,
            status="OK",
            details={
                "hostname": agent.hostname,
                "dept": agent.dept,
                "os": agent.os,
                "agent_version": agent.agent_version,
                "managed": True,
            },
        )
        await websocket.send_json(
            {
                "type": "register_ack",
                "ok": True,
                "host_id": bound_host_id,
                "managed": True,
                "auth_mode": auth_mode,
            }
        )
        return bound_host_id

    async def _handle_heartbeat(
        self,
        websocket: WebSocket,
        msg: Dict[str, Any],
        bound_host_id: str,
        registered_host_id: Optional[str],
    ) -> None:
        raw_host_id = msg.get("host_id")
        host_id = str(raw_host_id).strip() if raw_host_id is not None else bound_host_id
        if not hmac.compare_digest(host_id, bound_host_id):
            await asyncio.to_thread(
                self.audit.log_event,
                actor=f"agent:{bound_host_id}",
                action="agent_impersonation_blocked",
                host_id=host_id,
                status="DENIED",
                details={"bound_host_id": bound_host_id, "attempted_host_id": host_id, "msg_type": "heartbeat"},
            )
            await websocket.send_json(
                {"type": "heartbeat_ack", "ok": False, "error": "host_id mismatch"}
            )
            return

        agent = self._agents.get(bound_host_id)
        if not registered_host_id or not agent or agent.websocket is not websocket:
            await websocket.send_json(
                {"type": "heartbeat_ack", "ok": False, "error": "Agent not registered"}
            )
            return

        # Heartbeat ONLY refreshes last_heartbeat and online liveness; never overwrites session/auth state
        agent.last_heartbeat = utc_now_iso()
        await websocket.send_json({"type": "heartbeat_ack", "ok": True, "host_id": bound_host_id})

    async def _handle_session_update(
        self,
        websocket: WebSocket,
        msg: Dict[str, Any],
        bound_host_id: str,
        registered_host_id: Optional[str],
    ) -> None:
        raw_host_id = msg.get("host_id")
        host_id = str(raw_host_id).strip() if raw_host_id is not None else bound_host_id
        if not hmac.compare_digest(host_id, bound_host_id):
            await asyncio.to_thread(
                self.audit.log_event,
                actor=f"agent:{bound_host_id}",
                action="agent_impersonation_blocked",
                host_id=host_id,
                status="DENIED",
                details={
                    "bound_host_id": bound_host_id,
                    "attempted_host_id": host_id,
                    "msg_type": "session_update",
                },
            )
            await websocket.send_json(
                {"type": "session_update_ack", "ok": False, "error": "host_id mismatch"}
            )
            return

        agent = self._agents.get(bound_host_id)
        if not registered_host_id or not agent or agent.websocket is not websocket:
            await websocket.send_json(
                {"type": "session_update_ack", "ok": False, "error": "Agent not registered"}
            )
            return

        action = str(msg.get("action") or "").strip().lower()
        incoming_session_id = msg.get("session_id")
        session_token = incoming_session_id or msg.get("session_token")
        expires_at = msg.get("expires_at")
        user_name = msg.get("user")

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
            try:
                parsed_exp = parse_iso_datetime(str(expires_at))
            except Exception:
                await websocket.send_json(
                    {
                        "type": "session_update_ack",
                        "ok": False,
                        "error": "Invalid expires_at timestamp",
                    }
                )
                return

            now = datetime.now(timezone.utc)
            if parsed_exp <= now:
                await websocket.send_json(
                    {
                        "type": "session_update_ack",
                        "ok": False,
                        "error": "expires_at must be in the future",
                    }
                )
                return

            # Clamp expires_at server-side to at most 240 minutes
            max_exp = now + timedelta(minutes=MAX_SESSION_MINUTES)
            clamped_exp = min(parsed_exp, max_exp)
            clamped_exp_iso = clamped_exp.isoformat()
            session_id = str(incoming_session_id).strip() if incoming_session_id else f"sess-{secrets.token_hex(12)}"

            await asyncio.to_thread(
                self.audit.record_session_grant,
                host_id=bound_host_id,
                session_token=str(session_token),
                expires_at=clamped_exp_iso,
                user_name=str(user_name) if user_name else None,
                source="agent_tray",
            )
            agent.authorized = True
            agent.session_token = str(session_token)
            agent.session_id = session_id
            agent.expires_at = clamped_exp_iso
            agent.session_user = str(user_name) if user_name else None
            agent.session_source = "agent_tray"

            await asyncio.to_thread(
                self.audit.log_event,
                actor=f"user:{user_name or 'endpoint_user'}",
                action="session_grant",
                host_id=bound_host_id,
                status="OK",
                details={"expires_at": clamped_exp_iso, "session_id": session_id},
            )
            await websocket.send_json(
                {
                    "type": "session_update_ack",
                    "ok": True,
                    "action": "grant",
                    "session_id": session_id,
                    "expires_at": clamped_exp_iso,
                }
            )
        elif action == "revoke":
            await asyncio.to_thread(
                self.audit.record_session_revoke,
                host_id=bound_host_id,
                session_token=str(session_token) if session_token else None,
            )
            agent.session_token = None
            agent.session_id = None
            agent.expires_at = None
            agent.session_user = None
            agent.session_source = None
            # An employee pressing "紧急中止" must stop hub-side RPCs in local-consent mode.
            if agent.auth_mode == "local_consent":
                agent.authorized = False

            await asyncio.to_thread(
                self.audit.log_event,
                actor=f"user:{user_name or 'endpoint_user'}",
                action="session_revoke",
                host_id=bound_host_id,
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


    async def _handle_diag_request(
        self,
        websocket: WebSocket,
        msg: Dict[str, Any],
        bound_host_id: str,
        registered_host_id: Optional[str],
    ) -> None:
        raw_host_id = msg.get("host_id")
        host_id = str(raw_host_id).strip() if raw_host_id is not None else bound_host_id
        if not hmac.compare_digest(host_id, bound_host_id):
            await asyncio.to_thread(
                self.audit.log_event,
                actor=f"agent:{bound_host_id}",
                action="agent_impersonation_blocked",
                host_id=host_id,
                status="DENIED",
                details={
                    "bound_host_id": bound_host_id,
                    "attempted_host_id": host_id,
                    "msg_type": "diag_request",
                },
            )
            await websocket.send_json(
                {"type": "diag_request_ack", "ok": False, "error": "host_id mismatch"}
            )
            return

        agent = self._agents.get(bound_host_id)
        if not registered_host_id or not agent or agent.websocket is not websocket:
            await websocket.send_json(
                {"type": "diag_request_ack", "ok": False, "error": "Agent not registered"}
            )
            return

        if self._diag_trigger is None:
            await websocket.send_json(
                {
                    "type": "diag_request_ack",
                    "ok": False,
                    "error": "Self-hosted diagnostics runner is not configured",
                }
            )
            return

        symptom = str(msg.get("symptom") or "").strip()
        reporter = str(msg.get("reporter") or agent.session_user or "endpoint_user").strip()
        ticket = self._diag_trigger(bound_host_id, symptom, reporter)

        lock = self._send_locks.setdefault(bound_host_id, asyncio.Lock())
        async with lock:
            await websocket.send_json(
                {
                    "type": "diag_request_ack",
                    "ok": True,
                    "ticket_id": ticket["ticket_id"],
                    "status": ticket["status"],
                    "mode": ticket["mode"],
                }
            )

    def _handle_rpc_response(self, msg: Dict[str, Any], bound_host_id: str) -> None:
        req_id = str(msg.get("req_id") or "")
        expected_host = self._rpc_host_map.get(req_id)
        if expected_host is None or not hmac.compare_digest(expected_host, bound_host_id):
            return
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
        capability_token: Optional[str] = None,
        *,
        timeout: Optional[float] = None,
        require_auth: bool = True,
    ) -> Dict[str, Any]:
        """Dispatch an RPC request (with optional Ed25519 capability_token) to a connected Agent."""
        agent = self._agents.get(host_id)
        if not agent:
            raise HostOfflineError(f"Host '{host_id}' is not connected.")

        if require_auth and not agent.is_currently_authorized():
            raise UnauthorizedHostError(
                f"Host '{host_id}' is not authorized for operations."
            )

        req_id = str(uuid.uuid4())
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Dict[str, Any]] = loop.create_future()
        self._pending_rpcs[req_id] = fut
        self._rpc_host_map[req_id] = host_id

        payload: Dict[str, Any] = {
            "type": "rpc_request",
            "req_id": req_id,
            "method": method,
            "params": params or {},
            "session_id": agent.session_id,
            "capability_token": capability_token,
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
