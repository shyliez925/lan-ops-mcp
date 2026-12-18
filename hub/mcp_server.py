"""MCP JSON-RPC 2.0 Server implementation with Ed25519 capability tokens, Shell L1/L2/L3, and ImageContent."""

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
    from .capability import CapabilitySigner
    from .config import HubConfig
    from .redactor import redact_data, redact_text, wrap_untrusted
    from .runbook_engine import RunbookEngine, RunbookValidationError
    from .shell_policy import MAX_COMMAND_LENGTH, check_hard_blocked, validate_readonly_command
except ImportError:
    from agent_manager import (
        AgentError,
        AgentManager,
        AgentTimeoutError,
        HostOfflineError,
        UnauthorizedHostError,
    )
    from audit import AuditStore
    from capability import CapabilitySigner
    from config import HubConfig
    from redactor import redact_data, redact_text, wrap_untrusted
    from runbook_engine import RunbookEngine, RunbookValidationError
    from shell_policy import MAX_COMMAND_LENGTH, check_hard_blocked, validate_readonly_command


MCP_PROTOCOL_VERSION = "2024-11-05"

# Upper bound on a screenshot's base64 payload (~1.5 MiB decoded). Beyond this the hub
# rejects the capture instead of forwarding it and blowing out the model's context window.
MAX_IMAGE_B64_CHARS = 2 * 1024 * 1024

READ_ONLY_TOOLS = (
    "list_authorized_hosts",
    "get_host_health",
    "check_network_reachability",
    "inspect_processes_services",
    "tail_app_logs",
    "query_windows_events",
    "read_app_config",
    "capture_screen",
    "capture_error_window_ocr",
    "exec_readonly_shell",
)

PROPOSAL_TOOL_TO_RUNBOOK = {
    "propose_restart_service": "restart_service",
    "propose_network_repair": "network_repair",
    "propose_clear_client_cache": "clear_client_cache",
    "propose_collect_diag_bundle": "collect_diag_bundle",
    "propose_shell_command": "exec_shell",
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
# Strict Pydantic v2 Input Models for All Read-Only MCP Tools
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


class CaptureScreenArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_id: str
    mode: Literal["active_window", "full_screen"] = "active_window"
    max_width: StrictInt = Field(default=1280, ge=320, le=2560)
    quality: StrictInt = Field(default=75, ge=30, le=95)

    @field_validator("host_id")
    @classmethod
    def check_host_id(cls, v: str) -> str:
        return _validate_safe_host_id(v)


class CaptureErrorWindowOcrArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_id: str
    window_title_hint: Optional[str] = Field(default=None, max_length=128)
    mode: Optional[Literal["active_window", "full_screen"]] = None
    max_width: Optional[StrictInt] = Field(default=None, ge=320, le=2560)
    quality: Optional[StrictInt] = Field(default=None, ge=30, le=95)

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


class ExecReadonlyShellArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_id: str
    shell: Literal["cmd", "powershell", "sh"]
    command: str = Field(..., min_length=1, max_length=MAX_COMMAND_LENGTH)
    timeout_sec: StrictInt = Field(default=15, ge=1, le=30)

    @field_validator("host_id")
    @classmethod
    def check_host_id(cls, v: str) -> str:
        return _validate_safe_host_id(v)


READ_ONLY_ARG_MODELS: Dict[str, Type[BaseModel]] = {
    "list_authorized_hosts": ListAuthorizedHostsArgs,
    "get_host_health": GetHostHealthArgs,
    "check_network_reachability": CheckNetworkReachabilityArgs,
    "inspect_processes_services": InspectProcessesServicesArgs,
    "tail_app_logs": TailAppLogsArgs,
    "query_windows_events": QueryWindowsEventsArgs,
    "read_app_config": ReadAppConfigArgs,
    "capture_screen": CaptureScreenArgs,
    "capture_error_window_ocr": CaptureErrorWindowOcrArgs,
    "exec_readonly_shell": ExecReadonlyShellArgs,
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
        capability_signer: Optional[CapabilitySigner] = None,
    ) -> None:
        self.config = config
        self.audit = audit
        self.agent_manager = agent_manager
        self.runbook_engine = runbook_engine
        self.capability_signer = (
            capability_signer
            if capability_signer is not None
            else runbook_engine.capability_signer
        )

    def get_tool_definitions(self) -> List[Dict[str, Any]]:
        """Return MCP tool definitions (read-only + L1 shell + screenshot + L2 proposals)."""
        return [
            # --- Read-only Tools ---
            {
                "name": "list_authorized_hosts",
                "description": "List online managed endpoint hosts available for operations.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
            },
            {
                "name": "get_host_health",
                "description": "Read CPU, memory, disk usage, and uptime metrics from a managed host.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host_id": {"type": "string", "description": "Target managed host ID"},
                    },
                    "required": ["host_id"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "check_network_reachability",
                "description": "Test DNS resolution and TCP/HTTP reachability from a managed host to LAN targets.",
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
                "description": "Inspect running processes and enterprise client service statuses on a managed host.",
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
                "description": "Query recent Windows Event Log entries (Application/System) on a managed host.",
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
                "name": "capture_screen",
                "description": "Capture the active window or full screen as an image (MCP ImageContent) from a managed host.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host_id": {"type": "string"},
                        "mode": {
                            "type": "string",
                            "enum": ["active_window", "full_screen"],
                            "default": "active_window",
                        },
                        "max_width": {"type": "integer", "minimum": 320, "maximum": 2560, "default": 1280},
                        "quality": {"type": "integer", "minimum": 30, "maximum": 95, "default": 75},
                    },
                    "required": ["host_id"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "capture_error_window_ocr",
                "description": "Legacy compatible alias for capturing the active error window / screenshot on a managed host.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host_id": {"type": "string"},
                        "window_title_hint": {"type": "string"},
                        "mode": {"type": "string", "enum": ["active_window", "full_screen"]},
                        "max_width": {"type": "integer", "minimum": 320, "maximum": 2560},
                        "quality": {"type": "integer", "minimum": 30, "maximum": 95},
                    },
                    "required": ["host_id"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "exec_readonly_shell",
                "description": "Execute a strictly whitelisted L1 read-only diagnostic shell command on a managed host.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host_id": {"type": "string"},
                        "shell": {"type": "string", "enum": ["cmd", "powershell", "sh"]},
                        "command": {"type": "string", "description": "Read-only diagnostic command"},
                        "timeout_sec": {"type": "integer", "minimum": 1, "maximum": 30, "default": 15},
                    },
                    "required": ["host_id", "shell", "command"],
                    "additionalProperties": False,
                },
            },
            # --- Proposal Tools (NEVER execute directly; require IT admin approval) ---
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
            {
                "name": "propose_shell_command",
                "description": "Create a PENDING L2 shell command proposal (blocked by L3 redline). Executes only after IT admin approval with a signed Ed25519 token.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "host_id": {"type": "string"},
                        "shell": {"type": "string", "enum": ["cmd", "powershell", "sh"]},
                        "command": {"type": "string", "description": "Shell command to propose for IT admin approval"},
                        "reason": {"type": "string"},
                        "timeout_sec": {"type": "integer", "minimum": 1, "maximum": 120, "default": 30},
                    },
                    "required": ["host_id", "shell", "command", "reason"],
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
                        "serverInfo": {"name": "ops-mcp-hub", "version": "2.0.0"},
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

    async def call_tool(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        *,
        actor: str = "self_hosted_diag",
    ) -> Dict[str, Any]:
        """Invoke an MCP tool directly in-process with full validation, signing, redaction, and audit."""
        return await self._dispatch_tool_call(tool_name, arguments, actor=actor)

    async def _dispatch_tool_call(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        *,
        actor: str,
    ) -> Dict[str, Any]:
        # 1. Read-only tools -> strict Pydantic validation (extra="forbid") first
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

            # L1 + L3 policy check for exec_readonly_shell
            if tool_name == "exec_readonly_shell":
                allowed, policy_reason = validate_readonly_command(
                    cleaned_args["shell"], cleaned_args["command"]
                )
                if not allowed:
                    await asyncio.to_thread(
                        self.audit.log_event,
                        actor=actor,
                        action="mcp_shell_policy_denied",
                        host_id=host_id,
                        tool_or_runbook=tool_name,
                        status="DENIED",
                        details={
                            "shell": cleaned_args["shell"],
                            "command": cleaned_args["command"],
                            "reason": policy_reason,
                        },
                    )
                    return _tool_error_result("SHELL_POLICY_DENIED", policy_reason)

            rpc_params = {k: v for k, v in cleaned_args.items() if k != "host_id"}
            # Contract fixes: the agent-side JSON field names differ from the MCP schema.
            # inspect_processes_services: MCP uses filter_name, the agent decodes `name`.
            if tool_name == "inspect_processes_services" and "filter_name" in rpc_params:
                rpc_params["name"] = rpc_params.pop("filter_name")
            # check_network_reachability: MCP takes a list of host:port targets while the
            # agent accepts one {host, port, timeout_ms} per call, so fan out and aggregate.
            network_targets = None
            if tool_name == "check_network_reachability":
                network_targets = rpc_params.pop("targets", None)

            cap_token = self.capability_signer.issue_token(
                host_id=host_id,
                scope="read_only",
                method=tool_name,
                operator=actor,
                cmd_sha256="",
            )

            try:
                if network_targets is not None:
                    probe_results = []
                    for target in network_targets:
                        host_part, _, port_part = target.rpartition(":")
                        if not port_part.isdigit():
                            host_part, port_part = target, "80"
                        per_token = self.capability_signer.issue_token(
                            host_id=host_id,
                            scope="read_only",
                            method=tool_name,
                            operator=actor,
                            cmd_sha256="",
                        )
                        per_resp = await self.agent_manager.call_agent(
                            host_id,
                            method=tool_name,
                            params={"host": host_part, "port": int(port_part), "timeout_ms": 3000},
                            capability_token=per_token,
                            require_auth=True,
                        )
                        data = dict(per_resp.get("data", {}))
                        data["target"] = target
                        probe_results.append(data)
                    rpc_resp = {"data": {"results": probe_results}}
                else:
                    rpc_resp = await self.agent_manager.call_agent(
                        host_id,
                        method=tool_name,
                        params=rpc_params,
                        capability_token=cap_token,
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
                    "Unauthorized: target host is not authorized.",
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

            # Upgrade 3: Multimodal ImageContent for screenshot responses
            if (
                tool_name in {"capture_screen", "capture_error_window_ocr"}
                and isinstance(raw_data, dict)
                and isinstance(raw_data.get("image_base64"), str)
                and raw_data["image_base64"].strip()
            ):
                image_b64 = raw_data["image_base64"].strip()
                mime_type = str(raw_data.get("mime_type") or "image/jpeg").strip()
                # Cap the payload before it reaches the model: an unbounded screenshot can
                # blow out the LLM context window. 2 MiB of base64 ≈ 1.5 MiB of JPEG.
                if len(image_b64) > MAX_IMAGE_B64_CHARS:
                    await asyncio.to_thread(
                        self.audit.log_event,
                        actor=actor,
                        action="mcp_tool_error",
                        host_id=host_id,
                        tool_or_runbook=tool_name,
                        status="ERROR",
                        details={"error": "image_too_large", "image_bytes_b64": len(image_b64)},
                    )
                    return _tool_error_result(
                        "IMAGE_TOO_LARGE",
                        "Screenshot exceeds the hub size limit; retry with a smaller max_width or quality.",
                    )
                meta_obj = {k: v for k, v in raw_data.items() if k != "image_base64"}
                redacted_meta, count_obj = redact_data(meta_obj)
                serialized_meta = json.dumps(redacted_meta, ensure_ascii=False)
                second_pass = redact_text(serialized_meta)
                total_redactions = count_obj + second_pass.redaction_count
                wrapped_meta = wrap_untrusted("capture_screen", second_pass.text)

                await asyncio.to_thread(
                    self.audit.log_event,
                    actor=actor,
                    action="mcp_tool_call",
                    host_id=host_id,
                    tool_or_runbook=tool_name,
                    status="OK",
                    redaction_count=total_redactions,
                    details={"params": rpc_params, "mime_type": mime_type, "image_bytes_b64": len(image_b64)},
                )
                return {
                    "content": [
                        {"type": "text", "text": wrapped_meta},
                        {"type": "image", "data": image_b64, "mimeType": mime_type},
                    ],
                    "isError": False,
                }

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

        # 2. Proposal tools -> ONLY create PENDING proposal, NEVER execute directly
        if tool_name in PROPOSAL_TOOL_TO_RUNBOOK:
            runbook_id = PROPOSAL_TOOL_TO_RUNBOOK[tool_name]
            host_id = str(arguments.get("host_id") or "").strip()
            reason = str(arguments.get("reason") or "").strip()
            runbook_params = {
                k: v for k, v in arguments.items() if k not in {"host_id", "reason"}
            }

            # L3 redline hard-block check before creating exec_shell proposal
            if tool_name == "propose_shell_command":
                raw_cmd = runbook_params.get("command")
                if isinstance(raw_cmd, str):
                    blocked_reason = check_hard_blocked(raw_cmd)
                    if blocked_reason is not None:
                        await asyncio.to_thread(
                            self.audit.log_event,
                            actor=actor,
                            action="proposal_hard_blocked",
                            host_id=host_id or None,
                            tool_or_runbook=runbook_id,
                            status="DENIED",
                            details={"reason": blocked_reason, "command": raw_cmd},
                        )
                        return _tool_error_result("SHELL_HARD_BLOCKED", blocked_reason)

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
