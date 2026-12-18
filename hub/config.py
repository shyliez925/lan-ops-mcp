"""Configuration management for Ops-MCP Hub."""

from __future__ import annotations

import hmac
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
from pydantic import BaseModel, Field, model_validator

logger = logging.getLogger("ops_hub.config")

FORBIDDEN_DEFAULT_API_KEYS = frozenset(
    {
        "dev-mcp-key",
        "dev-admin-key",
        "dev-auditor-key",
    }
)


class ApiKeyEntry(BaseModel):
    """RBAC API Key definition."""

    name: str
    role: str = Field(default="it_admin", pattern=r"^(mcp_client|it_admin|auditor)$")


class RunbookPolicy(BaseModel):
    """Whitelist runbook policy definition."""

    runbook_id: str
    description: str
    high_risk: bool = False
    requires_user_approval: bool = False
    allowed_params: Dict[str, Any] = Field(default_factory=dict)


def default_runbook_policies() -> Dict[str, RunbookPolicy]:
    """Return the default whitelisted runbook definitions (IT-admin approved via Ed25519 tokens)."""
    return {
        "restart_service": RunbookPolicy(
            runbook_id="restart_service",
            description="Restart a whitelisted enterprise client service on the endpoint.",
            high_risk=True,
            requires_user_approval=False,
            allowed_params={
                "service_id": [
                    "erp-client-svc",
                    "mes-agent",
                    "oa-sync",
                    "print-spooler",
                    "chrome-updater",
                    "kingdee-client",
                    "sap-gui-svc",
                    "lan-print-svc",
                ],
                "graceful": [True, False],
            },
        ),
        "network_repair": RunbookPolicy(
            runbook_id="network_repair",
            description="Execute a safe, predefined LAN network repair action.",
            high_risk=False,
            requires_user_approval=False,
            allowed_params={
                "action": ["flush_dns", "reset_proxy", "remap_share"],
            },
        ),
        "clear_client_cache": RunbookPolicy(
            runbook_id="clear_client_cache",
            description="Clear local cache for a whitelisted enterprise desktop application.",
            high_risk=False,
            requires_user_approval=False,
            allowed_params={
                "app_id": ["erp", "mes", "oa", "chrome_webview"],
                "preserve_login": [True, False],
            },
        ),
        "collect_diag_bundle": RunbookPolicy(
            runbook_id="collect_diag_bundle",
            description="Collect a read-only diagnostic archive bundle for offline troubleshooting.",
            high_risk=False,
            requires_user_approval=False,
            allowed_params={
                "scope": ["basic", "network", "logs", "full"],
                "max_age_hours": {"min": 1, "max": 168},
            },
        ),
        "exec_shell": RunbookPolicy(
            runbook_id="exec_shell",
            description="Execute an IT-admin-approved shell command on the endpoint with a one-time signed Ed25519 token.",
            high_risk=True,
            requires_user_approval=False,
            allowed_params={
                "shell": ["cmd", "powershell", "sh"],
                "timeout_sec": {"min": 1, "max": 120},
            },
        ),
    }


class HubConfig(BaseModel):
    """Main configuration model for Ops-MCP Hub."""

    host: str = Field(default="127.0.0.1")
    port: int = Field(default=8443, ge=1, le=65535)
    dev_mode: bool = Field(
        default=False,
        description="When True, anonymous requests are permitted only with read-only auditor privileges.",
    )

    # mTLS settings
    mtls_enabled: bool = Field(default=False)
    ssl_certfile: Optional[str] = Field(default=None)
    ssl_keyfile: Optional[str] = Field(default=None)
    ssl_ca_certs: Optional[str] = Field(default=None)

    # Hub Ed25519 capability token signing key settings
    ed25519_private_key_path: Optional[str] = Field(default=None)
    ed25519_private_key_b64: Optional[str] = Field(default=None)

    # Authorization model for agents.
    #  - "managed"       : install-as-managed. Registered hosts are trusted for RPCs and
    #                      Ed25519 capability tokens are the per-call control.
    #  - "local_consent" : the endpoint employee must grant a session window before any
    #                      RPC is allowed (agents running legacy local authorization).
    authorization_mode: str = Field(default="managed")

    # RBAC API keys (no hardcoded defaults)
    api_keys: Dict[str, ApiKeyEntry] = Field(default_factory=dict)

    # Per-host WebSocket Agent shared secrets (host_id -> secret)
    agent_tokens: Dict[str, str] = Field(default_factory=dict)

    # Persistence
    db_path: str = Field(default="./data/ops_hub.db")

    # Operational parameters
    rpc_timeout_seconds: float = Field(default=30.0, gt=0)
    demo_authorize_minutes: int = Field(default=15, ge=1, le=240)
    heartbeat_timeout_seconds: float = Field(default=120.0, gt=0)

    # Self-hosted AI diagnostics LLM settings (optional; falls back to baseline_triage when unset)
    self_hosted_llm_base_url: Optional[str] = Field(default=None)
    self_hosted_llm_model: Optional[str] = Field(default=None)
    self_hosted_llm_api_key: Optional[str] = Field(default=None)

    # Whitelist runbook policies
    runbooks: Dict[str, RunbookPolicy] = Field(default_factory=default_runbook_policies)

    @model_validator(mode="after")
    def enforce_security_defaults(self) -> "HubConfig":
        """Enforce safe bind address in dev_mode and strict API key presence in production."""
        if self.authorization_mode not in ("managed", "local_consent"):
            raise ValueError(
                f"authorization_mode must be 'managed' or 'local_consent', got {self.authorization_mode!r}"
            )
        if self.dev_mode and self.host == "0.0.0.0":
            logger.warning(
                "\033[1;33m[SECURITY WARNING] dev_mode=True with host=0.0.0.0 is prohibited; "
                "forcing bind host back to 127.0.0.1.\033[0m"
            )
            self.host = "127.0.0.1"

        if not self.dev_mode:
            if not self.api_keys:
                raise ValueError(
                    "Startup refused: api_keys cannot be empty when dev_mode=False. "
                    "Provide strong keys via YAML config or OPS_HUB_API_KEYS."
                )
            for key in self.api_keys:
                if any(hmac.compare_digest(key, forbidden) for forbidden in FORBIDDEN_DEFAULT_API_KEYS):
                    raise ValueError(
                        "Startup refused: default development API keys are prohibited when dev_mode=False."
                    )
        return self

    def verify_api_key(self, token: str) -> Optional[ApiKeyEntry]:
        """Constant-time lookup of an API key across all configured keys."""
        if not token:
            return None
        matched_entry: Optional[ApiKeyEntry] = None
        for configured_key, entry in self.api_keys.items():
            if hmac.compare_digest(configured_key, token):
                matched_entry = entry
        return matched_entry

    def verify_agent_token(self, host_id: str, token: str) -> bool:
        """Constant-time verification of an endpoint Agent's (host_id, token) pair."""
        if not host_id or not token:
            return False
        matched = False
        for configured_host, configured_secret in self.agent_tokens.items():
            host_ok = hmac.compare_digest(configured_host, host_id)
            secret_ok = hmac.compare_digest(configured_secret, token)
            if host_ok and secret_ok:
                matched = True
        return matched

    @property
    def allowed_services(self) -> List[str]:
        policy = self.runbooks.get("restart_service")
        if not policy:
            return []
        return list(policy.allowed_params.get("service_id", []))

    @property
    def allowed_network_actions(self) -> List[str]:
        policy = self.runbooks.get("network_repair")
        if not policy:
            return []
        return list(policy.allowed_params.get("action", []))

    @property
    def allowed_cache_apps(self) -> List[str]:
        policy = self.runbooks.get("clear_client_cache")
        if not policy:
            return []
        return list(policy.allowed_params.get("app_id", []))

    @property
    def allowed_diag_scopes(self) -> List[str]:
        policy = self.runbooks.get("collect_diag_bundle")
        if not policy:
            return []
        return list(policy.allowed_params.get("scope", []))


def _parse_bool(val: str) -> bool:
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _parse_json_dict(raw: str, env_name: str) -> Dict[str, Any]:
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in environment variable {env_name}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"Environment variable {env_name} must be a JSON object")
    return parsed


def load_config(config_path: Optional[str] = None) -> HubConfig:
    """Load HubConfig from optional YAML file and environment variable overrides."""
    data: Dict[str, Any] = {}

    file_path = config_path or os.environ.get("OPS_HUB_CONFIG")
    if file_path:
        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"Hub configuration file not found: {file_path}")
        with path.open("r", encoding="utf-8") as fh:
            loaded = yaml.safe_load(fh) or {}
            if not isinstance(loaded, dict):
                raise ValueError(f"Hub configuration file must contain a YAML mapping: {file_path}")
            data.update(loaded)

    # Environment variable overrides
    env_map = {
        "OPS_HUB_HOST": ("host", str),
        "OPS_HUB_PORT": ("port", int),
        "OPS_HUB_DEV_MODE": ("dev_mode", _parse_bool),
        "OPS_HUB_MTLS_ENABLED": ("mtls_enabled", _parse_bool),
        "OPS_HUB_SSL_CERTFILE": ("ssl_certfile", str),
        "OPS_HUB_SSL_KEYFILE": ("ssl_keyfile", str),
        "OPS_HUB_SSL_CA_CERTS": ("ssl_ca_certs", str),
        "OPS_HUB_ED25519_PRIVATE_KEY_PATH": ("ed25519_private_key_path", str),
        "OPS_HUB_ED25519_PRIVATE_KEY_B64": ("ed25519_private_key_b64", str),
        "OPS_HUB_AUTHORIZATION_MODE": ("authorization_mode", str),
        "OPS_HUB_DB_PATH": ("db_path", str),
        "OPS_HUB_RPC_TIMEOUT": ("rpc_timeout_seconds", float),
        "OPS_HUB_HEARTBEAT_TIMEOUT": ("heartbeat_timeout_seconds", float),
        "OPS_HUB_LLM_BASE_URL": ("self_hosted_llm_base_url", str),
        "OPS_HUB_LLM_MODEL": ("self_hosted_llm_model", str),
        "OPS_HUB_LLM_API_KEY": ("self_hosted_llm_api_key", str),
    }
    for env_key, (field_name, caster) in env_map.items():
        raw = os.environ.get(env_key)
        if raw is not None and raw != "":
            data[field_name] = caster(raw)

    raw_api_keys = os.environ.get("OPS_HUB_API_KEYS")
    if raw_api_keys is not None and raw_api_keys.strip() != "":
        data["api_keys"] = _parse_json_dict(raw_api_keys, "OPS_HUB_API_KEYS")

    raw_agent_tokens = os.environ.get("OPS_HUB_AGENT_TOKENS")
    if raw_agent_tokens is not None and raw_agent_tokens.strip() != "":
        data["agent_tokens"] = _parse_json_dict(raw_agent_tokens, "OPS_HUB_AGENT_TOKENS")

    return HubConfig(**data)
