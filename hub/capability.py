"""Hub Ed25519 capability token signing, verification, and canonical command hashing."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets
import time
from pathlib import Path
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

logger = logging.getLogger("ops_hub.capability")

DEFAULT_TOKEN_TTL_SECONDS = 900  # 15 minutes
VALID_SCOPES = frozenset({"read_only", "exec_approved"})


class CapabilityTokenError(ValueError):
    """Raised when an Ed25519 capability token is malformed, expired, or fails verification."""


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    if not data or any(ch.isspace() for ch in data):
        raise CapabilityTokenError("Invalid base64url segment")
    padding = "=" * (-len(data) % 4)
    try:
        return base64.urlsafe_b64decode(data + padding)
    except Exception as exc:
        raise CapabilityTokenError("Failed to decode base64url segment") from exc


def compute_cmd_sha256(runbook_id: str, params: Dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest for a runbook invocation (must match Agent)."""
    if not isinstance(params, dict):
        raise ValueError("params must be a dict")

    if runbook_id == "exec_shell":
        shell = str(params["shell"]).lower()
        command = str(params["command"])
        canonical = f"exec_shell|{shell}|{command}"
    elif runbook_id == "restart_service":
        service = params.get("service_id") or params.get("service_name")
        if not service:
            raise ValueError("restart_service requires service_id or service_name")
        canonical = f"restart_service|{service}"
    elif runbook_id == "network_repair":
        action = params["action"]
        canonical = f"network_repair|{action}"
    elif runbook_id == "clear_client_cache":
        app = params.get("app_id") or params.get("cache_key")
        if not app:
            raise ValueError("clear_client_cache requires app_id or cache_key")
        canonical = f"clear_client_cache|{app}"
    elif runbook_id == "collect_diag_bundle":
        ticket_id = params.get("ticket_id", "")
        canonical = f"collect_diag_bundle|{ticket_id}"
    else:
        raise ValueError(f"Unsupported runbook_id for cmd_sha256: {runbook_id!r}")

    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_capability_token(
    token: str,
    public_key_b64: str,
    *,
    expected_host_id: Optional[str] = None,
    expected_scope: Optional[str] = None,
    expected_method: Optional[str] = None,
    expected_cmd_sha256: Optional[str] = None,
    now: Optional[int] = None,
) -> Dict[str, Any]:
    """Verify an Ed25519 capability token against a base64 raw 32-byte public key."""
    if not isinstance(token, str) or "." not in token:
        raise CapabilityTokenError("Malformed capability token format")

    parts = token.split(".")
    if len(parts) != 2:
        raise CapabilityTokenError("Capability token must have exactly two segments")

    payload_b64, sig_b64 = parts
    sig_bytes = _b64url_decode(sig_b64)
    if len(sig_bytes) != 64:
        raise CapabilityTokenError("Invalid Ed25519 signature length")

    try:
        pub_raw = base64.b64decode(public_key_b64.strip())
        pub_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_raw)
    except Exception as exc:
        raise CapabilityTokenError("Invalid Ed25519 public key") from exc

    try:
        pub_key.verify(sig_bytes, payload_b64.encode("ascii"))
    except InvalidSignature as exc:
        raise CapabilityTokenError("Invalid Ed25519 signature") from exc

    payload_raw = _b64url_decode(payload_b64)
    try:
        payload = json.loads(payload_raw.decode("utf-8"))
    except Exception as exc:
        raise CapabilityTokenError("Invalid payload JSON") from exc

    if not isinstance(payload, dict):
        raise CapabilityTokenError("Payload must be a JSON object")

    required_fields = ("jti", "host_id", "scope", "method", "cmd_sha256", "operator", "iat", "exp")
    for field in required_fields:
        if field not in payload:
            raise CapabilityTokenError(f"Missing required payload field: {field}")

    if payload["scope"] not in VALID_SCOPES:
        raise CapabilityTokenError(f"Unsupported scope: {payload['scope']!r}")

    if payload["scope"] == "exec_approved" and not payload["cmd_sha256"]:
        raise CapabilityTokenError("exec_approved token requires non-empty cmd_sha256")

    current_ts = int(time.time()) if now is None else int(now)
    if not isinstance(payload["exp"], int) or not isinstance(payload["iat"], int):
        raise CapabilityTokenError("iat and exp must be integers")
    if payload["exp"] <= current_ts:
        raise CapabilityTokenError("Capability token has expired")

    if expected_host_id is not None and not hmac.compare_digest(
        str(payload["host_id"]), expected_host_id
    ):
        raise CapabilityTokenError("Token host_id mismatch")
    if expected_scope is not None and not hmac.compare_digest(
        str(payload["scope"]), expected_scope
    ):
        raise CapabilityTokenError("Token scope mismatch")
    if expected_method is not None and not hmac.compare_digest(
        str(payload["method"]), expected_method
    ):
        raise CapabilityTokenError("Token method mismatch")
    if expected_cmd_sha256 is not None and not hmac.compare_digest(
        str(payload["cmd_sha256"]), expected_cmd_sha256
    ):
        raise CapabilityTokenError("Token cmd_sha256 mismatch")

    return payload


class CapabilitySigner:
    """Signs and verifies short-lived Hub Ed25519 capability tokens."""

    def __init__(
        self,
        *,
        private_key_path: Optional[str] = None,
        private_key_b64: Optional[str] = None,
    ) -> None:
        self._ephemeral = False
        if private_key_path:
            pem_bytes = Path(private_key_path).read_bytes()
            loaded = serialization.load_pem_private_key(pem_bytes, password=None)
            if not isinstance(loaded, ed25519.Ed25519PrivateKey):
                raise ValueError("Loaded PEM key is not an Ed25519 private key")
            self._private_key = loaded
        elif private_key_b64:
            raw = base64.b64decode(private_key_b64.strip())
            if len(raw) != 32:
                raise ValueError("Ed25519 raw private key must be exactly 32 bytes")
            self._private_key = ed25519.Ed25519PrivateKey.from_private_bytes(raw)
        else:
            self._private_key = ed25519.Ed25519PrivateKey.generate()
            self._ephemeral = True
            logger.info(
                "No Ed25519 private key configured; generated ephemeral in-memory keypair."
            )

    @classmethod
    def from_config(cls, config: Any) -> "CapabilitySigner":
        signer = cls(
            private_key_path=getattr(config, "ed25519_private_key_path", None),
            private_key_b64=getattr(config, "ed25519_private_key_b64", None),
        )
        # In production a fresh ephemeral key breaks every agent that pinned the previous
        # public key: all managed RPCs start failing with capability_invalid_signature after
        # a restart, with no obvious cause. Refuse to start instead.
        if signer.is_ephemeral and not getattr(config, "dev_mode", False):
            raise ValueError(
                "No persistent Ed25519 signing key configured (ed25519_private_key_path or "
                "ed25519_private_key_b64). An ephemeral key would invalidate every agent's "
                "pinned hub public key on restart. Set dev_mode=True to allow it."
            )
        return signer

    @property
    def is_ephemeral(self) -> bool:
        return self._ephemeral

    def public_key_b64(self) -> str:
        """Return the raw 32-byte Ed25519 public key encoded in standard base64."""
        raw_pub = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return base64.b64encode(raw_pub).decode("ascii")

    def issue_token(
        self,
        *,
        host_id: str,
        scope: str,
        method: str,
        operator: str,
        cmd_sha256: str = "",
        ttl_seconds: int = DEFAULT_TOKEN_TTL_SECONDS,
    ) -> str:
        """Issue a signed `<b64url(payload_json)>.<b64url(ed25519_sig)>` capability token."""
        if scope not in VALID_SCOPES:
            raise ValueError(f"Invalid capability scope: {scope!r}")
        if not host_id or not host_id.strip():
            raise ValueError("host_id is required")
        if not method or not method.strip():
            raise ValueError("method is required")
        if not operator or not operator.strip():
            raise ValueError("operator is required")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")

        if scope == "exec_approved":
            if not cmd_sha256 or not cmd_sha256.strip():
                raise ValueError("cmd_sha256 is required for exec_approved tokens")
            effective_hash = cmd_sha256.strip()
        else:
            effective_hash = ""

        iat = int(time.time())
        exp = iat + int(ttl_seconds)
        payload = {
            "jti": f"cap-{secrets.token_hex(12)}",
            "host_id": host_id.strip(),
            "scope": scope,
            "method": method.strip(),
            "cmd_sha256": effective_hash,
            "operator": operator.strip(),
            "iat": iat,
            "exp": exp,
        }
        payload_bytes = json.dumps(
            payload, separators=(",", ":"), sort_keys=True, ensure_ascii=False
        ).encode("utf-8")
        payload_b64 = _b64url_encode(payload_bytes)
        sig_bytes = self._private_key.sign(payload_b64.encode("ascii"))
        sig_b64 = _b64url_encode(sig_bytes)
        return f"{payload_b64}.{sig_b64}"

    def verify_token(
        self,
        token: str,
        *,
        expected_host_id: Optional[str] = None,
        expected_scope: Optional[str] = None,
        expected_method: Optional[str] = None,
        expected_cmd_sha256: Optional[str] = None,
        now: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Verify a token signed by this signer."""
        return verify_capability_token(
            token,
            self.public_key_b64(),
            expected_host_id=expected_host_id,
            expected_scope=expected_scope,
            expected_method=expected_method,
            expected_cmd_sha256=expected_cmd_sha256,
            now=now,
        )
