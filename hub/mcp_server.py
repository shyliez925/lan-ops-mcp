"""MCP JSON-RPC 2.0 Server implementation exposing exactly 12 Ops tools."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

try:
    from .agent_manager import AgentError, AgentManager, HostOfflineError, UnauthorizedHostError
    from .audit import AuditStore
    from .config import HubConfig
    from .redactor import redact_data, redact_text, wrap_untrusted
    from .runbook_engine import RunbookEngine, RunbookValidationError
except ImportError:
    from agent_manager import AgentError, AgentManager, HostOfflineError, UnauthorizedHostError
    from audit import AuditStore
    from config import HubConfig
    from redactor import redact_data, redact_text, wrap_untrusted
    from runbook_engine import RunbookEngine, RunbookValidationError


MCP_PROTOCOL_VERSION = "2024-11-05"

READ_ONLY_TOOLS = (
    "list_authorized_hosts",
    "get_host_health",
    "check_network_reachability",
    "inspect_processes_services",
    "tail_app_logs",
    "query_windows_events",
    "read_app_config",
    "capture_error_window_ocr",
)

PROPOSAL_TOOL_TO_RUNBOOK = {
    "propose_restart_service": "restart_service",
    "propose_network_repair": "network_repair",
    "propose_clear_client_cache": "clear_client_cache",
    "propose_collect_diag_bundle": "collect_diag_bundle",
}


class MCPServer:
    """Handles MCP JSON-RPC 2.0 protocol requests over HTTP POST /mcp."""

    def __init__(
        self,
        config: HubConfig,
        audit: AuditStore,
        agent_manager: AgentManager,
        runbook_engine: RunbookEngine,
    ) -> None:
        self.config = config
        self.audit = audit
        self.agent_manager = agent_manager
        self.runbook_engine = runbook_engine

    def get_tool_definitions(self) -> List[Dict[str, Any]]:
        """Return exact 12 MCP tool definitions (8 read-only + 4 proposal)."""
        return [
            # --- 8 Read-only Tools ---
            {
                "name": "list_authorized_hosts",
                "description": "List online endpoint hosts that currently have an active user authorization session.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
            },
            {
                "name": "get_host_health",
                "description": "Read CPU, memory, disk usage, and uptime metrics from an authorized host.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host_id": {"type": "string", "description": "Target authorized host ID"},
                    },
                    "required": ["host_id"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "check_network_reachability",
                "description": "Test DNS resolution and TCP/HTTP reachability from an authorized host to LAN targets.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host_id": {"type": "string"},
                        "targets": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Hostnames or host:port targets to probe",
                        },
                    },
                    "required": ["host_id", "targets"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "inspect_processes_services",
                "description": "Inspect running processes and enterprise client service statuses on an authorized host.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host_id": {"type": "string"},
                        "filter_name": {"type": "string", "description": "Optional process/service name filter"},
                    },
                    "required": ["host_id"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "tail_app_logs",
                "description": "Read the last N lines of a whitelisted enterprise client application log.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host_id": {"type": "string"},
                        "app_id": {"type": "string", "description": "Application identifier (e.g., erp, mes, oa)"},
                        "lines": {"type": "integer", "minimum": 1, "maximum": 500, "default": 100},
                    },
                    "required": ["host_id", "app_id"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "query_windows_events",
                "description": "Query recent Windows Event Log entries (Application/System) on an authorized host.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host_id": {"type": "string"},
                        "log_name": {"type": "string", "enum": ["Application", "System"], "default": "Application"},
                        "level": {"type": "string", "enum": ["Error", "Warning", "Information"], "default": "Error"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                    },
                    "required": ["host_id"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "read_app_config",
                "description": "Read sanitized configuration files for a whitelisted enterprise client app.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host_id": {"type": "string"},
                        "app_id": {"type": "string"},
                    },
                    "required": ["host_id", "app_id"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "capture_error_window_ocr",
                "description": "Capture OCR text from the active error dialog window on an authorized host.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host_id": {"type": "string"},
                        "window_title_hint": {"type": "string"},
                    },
                    "required": ["host_id"],
                    "additionalProperties": False,
                },
            },
            # --- 4 Whitelist Proposal Tools (NEVER execute directly) ---
            {
                "name": "propose_restart_service",
                "description": "Create a PENDING proposal to restart a whitelisted service. Requires IT approval before execution.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host_id": {"type": "string"},
                        "service_id": {"type": "string", "enum": self.config.allowed_services},
                        "graceful": {"type": "boolean", "default": True},
                        "reason": {"type": "string"},
                    },
                    "required": ["host_id", "service_id", "reason"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "propose_network_repair",
                "description": "Create a PENDING proposal for a safe LAN network repair action. Requires IT approval.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host_id": {"type": "string"},
                        "action": {"type": "string", "enum": self.config.allowed_network_actions},
                        "share_path": {"type": "string"},
                        "reason": {"type": "string"},
                    },
                    "required": ["host_id", "action", "reason"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "propose_clear_client_cache",
                "description": "Create a PENDING proposal to clear cache for a whitelisted client app. Requires IT approval.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host_id": {"type": "string"},
                        "app_id": {"type": "string", "enum": self.config.allowed_cache_apps},
                        "preserve_login": {"type": "boolean", "default": True},
                        "reason": {"type": "string"},
                    },
                    "required": ["host_id", "app_id", "reason"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "propose_collect_diag_bundle",
                "description": "Create a PENDING proposal to collect a diagnostic archive bundle. Requires IT approval.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host_id": {"type": "string"},
                        "scope": {"type": "string", "enum": self.config.allowed_diag_scopes, "default": "basic"},
                        "max_age_hours": {"type": "integer", "minimum": 1, "maximum": 168, "default": 24},
                        "reason": {"type": "string"},
                    },
                    "required": ["host_id", "reason"],
                    "additionalProperties": False,
                },
            },
        ]

    async def handle_jsonrpc(
        self, payload: Any, *, actor: str = "mcp_client"
    ) -> Tuple[Optional[Dict[str, Any]], int]:
        """Process a JSON-RPC 2.0 payload. Returns (response_body_or_None, http_status)."""
        if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
            return (
                {
                    "jsonrpc": "2.0",
                    "id": payload.get("id") if isinstance(payload, dict) else None,
                    "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 Request"},
                },
                400,
            )

        req_id = payload.get("id")
        method = payload.get("method")
        params = payload.get("params") or {}

        if not isinstance(method, str):
            return (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32600, "message": "Missing or invalid method"},
                },
                400,
            )

        if method == "initialize":
            return (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": "ops-mcp-hub", "version": "1.0.0"},
                    },
                },
                200,
            )

        if method == "notifications/initialized":
            if req_id is None:
                return None, 202
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}, 200

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}, 200

        if method == "tools/list":
            return (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"tools": self.get_tool_definitions()},
                },
                200,
            )

        if method == "tools/call":
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                return (
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "tools/call requires 'name' string"},
                    },
                    200,
                )
            tool_name = params["name"]
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                return (
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "'arguments' must be an object"},
                    },
                    200,
                )
            result = await self._dispatch_tool_call(tool_name, arguments, actor=actor)
            return {"jsonrpc": "2.0", "id": req_id, "result": result}, 200

        return (
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            },
            200,
        )

    async def _dispatch_tool_call(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        *,
        actor: str,
    ) -> Dict[str, Any]:
        # 1. list_authorized_hosts (no target host authorization required)
        if tool_name == "list_authorized_hosts":
            hosts = self.agent_manager.list_authorized_hosts()
            self.audit.log_event(
                actor=actor,
                action="mcp_tool_call",
                tool_or_runbook=tool_name,
                status="OK",
                details={"authorized_count": len(hosts)},
            )
            return {
                "content": [
                    {"type": "text", "text": json.dumps({"hosts": hosts}, ensure_ascii=False)}
                ],
                "isError": False,
            }

        # 2. Other 7 read-only tools -> enforce active authorization, redact & wrap untrusted
        if tool_name in READ_ONLY_TOOLS:
            host_id = str(arguments.get("host_id") or "").strip()
            if not host_id:
                self.audit.log_event(
                    actor=actor,
                    action="mcp_tool_call",
                    tool_or_runbook=tool_name,
                    status="DENIED",
                    details={"error": "Missing host_id"},
                )
                return {
                    "content": [{"type": "text", "text": "Error: 'host_id' is required."}],
                    "isError": True,
                }

            rpc_params = {k: v for k, v in arguments.items() if k != "host_id"}
            try:
                rpc_resp = await self.agent_manager.call_agent(
                    host_id,
                    method=tool_name,
                    params=rpc_params,
                    require_auth=True,
                )
            except UnauthorizedHostError as exc:
                self.audit.log_event(
                    actor=actor,
                    action="mcp_tool_denied",
                    host_id=host_id,
                    tool_or_runbook=tool_name,
                    status="UNAUTHORIZED",
                    details={"error": str(exc)},
                )
                return {
                    "content": [{"type": "text", "text": f"Unauthorized: {exc}"}],
                    "isError": True,
                }
            except HostOfflineError as exc:
                self.audit.log_event(
                    actor=actor,
                    action="mcp_tool_error",
                    host_id=host_id,
                    tool_or_runbook=tool_name,
                    status="OFFLINE",
                    details={"error": str(exc)},
                )
                return {
                    "content": [{"type": "text", "text": f"Host offline: {exc}"}],
                    "isError": True,
                }
            except AgentError as exc:
                self.audit.log_event(
                    actor=actor,
                    action="mcp_tool_error",
                    host_id=host_id,
                    tool_or_runbook=tool_name,
                    status="ERROR",
                    details={"error": str(exc)},
                )
                return {
                    "content": [{"type": "text", "text": f"Agent error: {exc}"}],
                    "isError": True,
                }

            raw_data = rpc_resp.get("data", {})
            redacted_obj, count_obj = redact_data(raw_data)
            serialized = (
                redacted_obj
                if isinstance(redacted_obj, str)
                else json.dumps(redacted_obj, ensure_ascii=False)
            )
            # Second-pass text redaction to catch any cross-field or raw text patterns
            second_pass = redact_text(serialized)
            total_redactions = count_obj + second_pass.redaction_count
            wrapped = wrap_untrusted(f"{host_id}:{tool_name}", second_pass.text)

            self.audit.log_event(
                actor=actor,
                action="mcp_tool_call",
                host_id=host_id,
                tool_or_runbook=tool_name,
                status="OK",
                redaction_count=total_redactions,
                details={"params": rpc_params},
            )
            return {
                "content": [{"type": "text", "text": wrapped}],
                "isError": False,
            }

        # 3. 4 whitelist proposal tools -> ONLY create PENDING proposal, NEVER execute
        if tool_name in PROPOSAL_TOOL_TO_RUNBOOK:
            runbook_id = PROPOSAL_TOOL_TO_RUNBOOK[tool_name]
            host_id = str(arguments.get("host_id") or "").strip()
            reason = str(arguments.get("reason") or "").strip()
            runbook_params = {
                k: v for k, v in arguments.items() if k not in {"host_id", "reason"}
            }
            try:
                proposal = self.runbook_engine.create_proposal(
                    host_id=host_id,
                    runbook_id=runbook_id,
                    params=runbook_params,
                    reason=reason,
                    requested_by=actor,
                )
            except RunbookValidationError as exc:
                self.audit.log_event(
                    actor=actor,
                    action="proposal_rejected_validation",
                    host_id=host_id or None,
                    tool_or_runbook=runbook_id,
                    status="DENIED",
                    details={"error": str(exc), "params": runbook_params},
                )
                return {
                    "content": [{"type": "text", "text": f"Validation error: {exc}"}],
                    "isError": True,
                }

            payload = {
                "proposal_id": proposal["proposal_id"],
                "status": proposal["status"],
                "host_id": proposal["host_id"],
                "runbook_id": proposal["runbook_id"],
                "params": proposal["params"],
                "high_risk": proposal["high_risk"],
                "message": "Proposal created in PENDING state. Waiting for IT admin approval before execution.",
            }
            return {
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                "isError": False,
            }

        # Unknown tool
        self.audit.log_event(
            actor=actor,
            action="mcp_tool_unknown",
            tool_or_runbook=tool_name,
            status="DENIED",
        )
        return {
            "content": [{"type": "text", "text": f"Unknown tool: {tool_name}"}],
            "isError": True,
        }
