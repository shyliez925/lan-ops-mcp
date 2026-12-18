"""MCP JSON-RPC 2.0 Server implementation exposing exactly 12 Ops tools."""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any, Dict, List, Literal, Optional, Tuple, Type

from pydantic import BaseModel, ConfigDict, Field, StrictInt, ValidationError, field_validator

try:
    from .agent_manager import (
        AgentError,
        AgentManager,
        AgentTimeoutError,
        HostOfflineError,
        UnauthorizedHostError,
    )
    from .audit import AuditStore
    from .config import HubConfig
    from .redactor import redact_data, redact_text, wrap_untrusted
    from .runbook_engine import RunbookEngine, RunbookValidationError
except ImportError:
    from agent_manager import (
        AgentError,
        AgentManager,
        AgentTimeoutError,
        HostOfflineError,
        UnauthorizedHostError,
    )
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

_SAFE_HOST_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
_SAFE_APP_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
_SAFE_CONFIG_KEY_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
_SAFE_FILTER_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")
_SAFE_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")


def _validate_safe_host_id(value: str) -> str:
    v = value.strip()
    if not v or ".." in v or not _SAFE_HOST_ID_RE.fullmatch(v):
        raise ValueError("Invalid host_id")
    return v


def _validate_safe_app_id(value: str) -> str:
    v = value.strip()
    if not v or ".." in v or "/" in v or "\\" in v or not _SAFE_APP_ID_RE.fullmatch(v):
        raise ValueError("Invalid app_id")
    return v


def _validate_network_target(raw: str) -> str:
    target = raw.strip()
    if not target or len(target) > 255 or ".." in target or any(ch.isspace() for ch in target):
        raise ValueError("Invalid network target")
    if any(ch in target for ch in ";|&$`'\"<>\\"):
        raise ValueError("Forbidden characters in target")

    host_part = target
    port_part: Optional[str] = None
    if ":" in target:
        parts = target.rsplit(":", 1)
        host_part, port_part = parts[0], parts[1]
        if not port_part.isdigit():
            raise ValueError("Invalid port number")
        port_num = int(port_part)
        if port_num < 1 or port_num > 65535:
            raise ValueError("Port out of range (1-65535)")

    if not _SAFE_HOSTNAME_RE.fullmatch(host_part):
        raise ValueError("Invalid hostname or IP in target")
    return target


# ----------------------------------------------------------------------
# Strict Pydantic v2 Input Models for All 8 Read-Only MCP Tools
# ----------------------------------------------------------------------
class ListAuthorizedHostsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")


class GetHostHealthArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_id: str

    @field_validator("host_id")
    @classmethod
    def check_host_id(cls, v: str) -> str:
        return _validate_safe_host_id(v)


class CheckNetworkReachabilityArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_id: str
    targets: List[str] = Field(..., min_length=1, max_length=20)

    @field_validator("host_id")
    @classmethod
    def check_host_id(cls, v: str) -> str:
        return _validate_safe_host_id(v)

    @field_validator("targets")
    @classmethod
    def check_targets(cls, v: List[str]) -> List[str]:
        return [_validate_network_target(item) for item in v]


class InspectProcessesServicesArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_id: str
    filter_name: Optional[str] = None

    @field_validator("host_id")
    @classmethod
    def check_host_id(cls, v: str) -> str:
        return _validate_safe_host_id(v)

    @field_validator("filter_name")
    @classmethod
    def check_filter_name(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned or ".." in cleaned or not _SAFE_FILTER_RE.fullmatch(cleaned):
            raise ValueError("Invalid filter_name")
        return cleaned


class TailAppLogsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_id: str
    app_id: str
    lines: StrictInt = Field(default=100, ge=1, le=500)

    @field_validator("host_id")
    @classmethod
    def check_host_id(cls, v: str) -> str:
        return _validate_safe_host_id(v)

    @field_validator("app_id")
    @classmethod
    def check_app_id(cls, v: str) -> str:
        return _validate_safe_app_id(v)


class QueryWindowsEventsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_id: str
    log_name: Literal["Application", "System"] = "Application"
    level: Literal["Error", "Warning", "Information"] = "Error"
    limit: StrictInt = Field(default=50, ge=1, le=200)

    @field_validator("host_id")
    @classmethod
    def check_host_id(cls, v: str) -> str:
        return _validate_safe_host_id(v)


class ReadAppConfigArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_id: str
    app_id: str
    config_key: Optional[str] = None

    @field_validator("host_id")
    @classmethod
    def check_host_id(cls, v: str) -> str:
        return _validate_safe_host_id(v)

    @field_validator("app_id")
    @classmethod
    def check_app_id(cls, v: str) -> str:
        return _validate_safe_app_id(v)

    @field_validator("config_key")
    @classmethod
    def check_config_key(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        if (
            not cleaned
            or ".." in cleaned
            or "/" in cleaned
            or "\\" in cleaned
            or not _SAFE_CONFIG_KEY_RE.fullmatch(cleaned)
        ):
            raise ValueError("Invalid config_key")
        return cleaned


class CaptureErrorWindowOcrArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_id: str
    window_title_hint: Optional[str] = Field(default=None, max_length=128)

    @field_validator("host_id")
    @classmethod
    def check_host_id(cls, v: str) -> str:
        return _validate_safe_host_id(v)

    @field_validator("window_title_hint")
    @classmethod
    def check_hint(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        if any(ch in v for ch in "\r\n\x00") or ".." in v:
            raise ValueError("Invalid window_title_hint")
        return v.strip()


READ_ONLY_ARG_MODELS: Dict[str, Type[BaseModel]] = {
    "list_authorized_hosts": ListAuthorizedHostsArgs,
    "get_host_health": GetHostHealthArgs,
    "check_network_reachability": CheckNetworkReachabilityArgs,
    "inspect_processes_services": InspectProcessesServicesArgs,
    "tail_app_logs": TailAppLogsArgs,
    "query_windows_events": QueryWindowsEventsArgs,
    "read_app_config": ReadAppConfigArgs,
    "capture_error_window_ocr": CaptureErrorWindowOcrArgs,
}


def _tool_error_result(error_code: str, message: str) -> Dict[str, Any]:
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(
                    {"error_code": error_code, "message": message}, ensure_ascii=False
                ),
            }
        ],
        "isError": True,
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
                        "config_key": {"type": "string", "description": "Optional configuration key"},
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
        # 1 & 2. All 8 read-only tools -> strict Pydantic validation (extra="forbid") first
        if tool_name in READ_ONLY_TOOLS:
            model_cls = READ_ONLY_ARG_MODELS[tool_name]
            try:
                validated = model_cls(**arguments)
            except ValidationError as exc:
                raw_host = arguments.get("host_id") if isinstance(arguments, dict) else None
                await asyncio.to_thread(
                    self.audit.log_event,
                    actor=actor,
                    action="mcp_tool_validation_failed",
                    host_id=str(raw_host) if isinstance(raw_host, str) and raw_host.strip() else None,
                    tool_or_runbook=tool_name,
                    status="DENIED",
                    details={"error": str(exc)},
                )
                return _tool_error_result("INVALID_PARAMETERS", "Tool argument validation failed.")

            cleaned_args = validated.model_dump(exclude_none=True)

            if tool_name == "list_authorized_hosts":
                hosts = self.agent_manager.list_authorized_hosts()
                await asyncio.to_thread(
                    self.audit.log_event,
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

            host_id = cleaned_args["host_id"]
            rpc_params = {k: v for k, v in cleaned_args.items() if k != "host_id"}
            try:
                rpc_resp = await self.agent_manager.call_agent(
                    host_id,
                    method=tool_name,
                    params=rpc_params,
                    require_auth=True,
                )
            except UnauthorizedHostError as exc:
                await asyncio.to_thread(
                    self.audit.log_event,
                    actor=actor,
                    action="mcp_tool_denied",
                    host_id=host_id,
                    tool_or_runbook=tool_name,
                    status="UNAUTHORIZED",
                    details={"error": str(exc)},
                )
                return _tool_error_result(
                    "HOST_UNAUTHORIZED",
                    "Unauthorized: target host does not have an active authorization session.",
                )
            except HostOfflineError as exc:
                await asyncio.to_thread(
                    self.audit.log_event,
                    actor=actor,
                    action="mcp_tool_error",
                    host_id=host_id,
                    tool_or_runbook=tool_name,
                    status="OFFLINE",
                    details={"error": str(exc)},
                )
                return _tool_error_result("HOST_OFFLINE", "Target host is offline.")
            except AgentTimeoutError as exc:
                await asyncio.to_thread(
                    self.audit.log_event,
                    actor=actor,
                    action="mcp_tool_error",
                    host_id=host_id,
                    tool_or_runbook=tool_name,
                    status="TIMEOUT",
                    details={"error": str(exc)},
                )
                return _tool_error_result("AGENT_TIMEOUT", "Endpoint RPC timed out.")
            except AgentError as exc:
                await asyncio.to_thread(
                    self.audit.log_event,
                    actor=actor,
                    action="mcp_tool_error",
                    host_id=host_id,
                    tool_or_runbook=tool_name,
                    status="ERROR",
                    details={"error": str(exc)},
                )
                return _tool_error_result("AGENT_RPC_ERROR", "Endpoint RPC execution failed.")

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

            await asyncio.to_thread(
                self.audit.log_event,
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
                proposal = await asyncio.to_thread(
                    self.runbook_engine.create_proposal,
                    host_id=host_id,
                    runbook_id=runbook_id,
                    params=runbook_params,
                    reason=reason,
                    requested_by=actor,
                )
            except RunbookValidationError as exc:
                await asyncio.to_thread(
                    self.audit.log_event,
                    actor=actor,
                    action="proposal_rejected_validation",
                    host_id=host_id or None,
                    tool_or_runbook=runbook_id,
                    status="DENIED",
                    details={"error": str(exc), "params": runbook_params},
                )
                # Normalized error without leaking internal whitelist or Pydantic internals
                return _tool_error_result(
                    "INVALID_PARAMETERS",
                    "Runbook parameter validation failed.",
                )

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
        await asyncio.to_thread(
            self.audit.log_event,
            actor=actor,
            action="mcp_tool_unknown",
            tool_or_runbook=tool_name,
            status="DENIED",
        )
        return _tool_error_result("UNKNOWN_TOOL", "Unknown tool requested.")
