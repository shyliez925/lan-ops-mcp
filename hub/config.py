"""Configuration management for Ops-MCP Hub."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
from pydantic import BaseModel, Field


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
    """Return the 4 strictly whitelisted runbook definitions."""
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
    }


def default_api_keys() -> Dict[str, ApiKeyEntry]:
    """Default development/demo RBAC API keys."""
    return {
        "dev-mcp-key": ApiKeyEntry(name="local-llm-mcp-client", role="mcp_client"),
        "dev-admin-key": ApiKeyEntry(name="it-ops-admin", role="it_admin"),
        "dev-auditor-key": ApiKeyEntry(name="security-auditor", role="auditor"),
    }


class HubConfig(BaseModel):
    """Main configuration model for Ops-MCP Hub."""

    host: str = Field(default="0.0.0.0")
    port: int = Field(default=8443, ge=1, le=65535)
    dev_mode: bool = Field(
        default=True,
        description="When True, unauthenticated requests are permitted for local dev/testing.",
    )

    # mTLS settings
    mtls_enabled: bool = Field(default=False)
    ssl_certfile: Optional[str] = Field(default=None)
    ssl_keyfile: Optional[str] = Field(default=None)
    ssl_ca_certs: Optional[str] = Field(default=None)

    # RBAC API keys
    api_keys: Dict[str, ApiKeyEntry] = Field(default_factory=default_api_keys)

    # Persistence
    db_path: str = Field(default="./data/ops_hub.db")

    # Operational parameters
    rpc_timeout_seconds: float = Field(default=30.0, gt=0)
    demo_authorize_minutes: int = Field(default=15, ge=1, le=240)
    heartbeat_timeout_seconds: int = Field(default=120, ge=10)

    # Whitelist runbook policies
    runbooks: Dict[str, RunbookPolicy] = Field(default_factory=default_runbook_policies)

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


def load_config(config_path: Optional[str] = None) -> HubConfig:
    """Load HubConfig from optional YAML file and environment variable overrides."""
    data: Dict[str, Any] = {}

    file_path = config_path or os.environ.get("OPS_HUB_CONFIG")
    if file_path:
        path = Path(file_path)
        if path.is_file():
            with path.open("r", encoding="utf-8") as fh:
                loaded = yaml.safe_load(fh) or {}
                if isinstance(loaded, dict):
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
        "OPS_HUB_DB_PATH": ("db_path", str),
        "OPS_HUB_RPC_TIMEOUT": ("rpc_timeout_seconds", float),
    }
    for env_key, (field_name, caster) in env_map.items():
        raw = os.environ.get(env_key)
        if raw is not None and raw != "":
            data[field_name] = caster(raw)

    return HubConfig(**data)
