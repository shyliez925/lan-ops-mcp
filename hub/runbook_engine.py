"""Strict runbook whitelist + L2 approved shell engine with Ed25519 capability tokens."""

from __future__ import annotations

import asyncio
import re
import uuid
from typing import Any, Dict, Literal, Optional, Type

from pydantic import BaseModel, ConfigDict, Field, StrictInt, ValidationError, field_validator, model_validator

try:
    from .agent_manager import (
        AgentError,
        AgentManager,
        AgentRPCError,
        AgentTimeoutError,
        HostOfflineError,
        UnauthorizedHostError,
    )
    from .audit import AuditStore
    from .capability import CapabilitySigner, compute_cmd_sha256
    from .config import HubConfig
    from .redactor import redact_data
    from .shell_policy import MAX_COMMAND_LENGTH, check_hard_blocked
except ImportError:
    from agent_manager import (
        AgentError,
        AgentManager,
        AgentRPCError,
        AgentTimeoutError,
        HostOfflineError,
        UnauthorizedHostError,
    )
    from audit import AuditStore
    from capability import CapabilitySigner, compute_cmd_sha256
    from config import HubConfig
    from redactor import redact_data
    from shell_policy import MAX_COMMAND_LENGTH, check_hard_blocked


ALLOWED_RUNBOOKS = (
    "restart_service",
    "network_repair",
    "clear_client_cache",
    "collect_diag_bundle",
    "exec_shell",
)

SERVICE_ID_REGEX = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,63}$")
UNC_PATH_REGEX = re.compile(r"^\\\\[a-zA-Z0-9._-]+\\[a-zA-Z0-9._$-]+$")


class RunbookError(Exception):
    """Base error for runbook engine."""


class RunbookValidationError(RunbookError):
    """Raised when a runbook ID or its parameters fail strict whitelist validation."""


class ProposalNotFoundError(RunbookError):
    """Raised when a proposal ID does not exist."""


class InvalidProposalStateError(RunbookError):
    """Raised on illegal proposal state machine transitions."""


class UserApprovalRequiredError(RunbookError):
    """Raised when a runbook explicitly requires user_approved=True and it is not set."""


class RestartServiceParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    service_id: str = Field(..., description="Whitelisted enterprise service identifier")
    graceful: bool = Field(default=True, description="Attempt graceful stop before start")

    @field_validator("service_id")
    @classmethod
    def validate_service_format(cls, v: str) -> str:
        if not SERVICE_ID_REGEX.fullmatch(v):
            raise ValueError(f"Invalid service_id format: {v!r}")
        return v


class NetworkRepairParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["flush_dns", "reset_proxy", "remap_share"]
    share_path: Optional[str] = Field(
        default=None,
        description="Optional UNC share path, only valid when action is 'remap_share'",
    )

    @model_validator(mode="after")
    def validate_share_path(self) -> "NetworkRepairParams":
        if self.share_path is not None:
            if self.action != "remap_share":
                raise ValueError("share_path is only permitted when action='remap_share'")
            if not UNC_PATH_REGEX.fullmatch(self.share_path):
                raise ValueError(f"Invalid UNC share_path format: {self.share_path!r}")
        return self


class ClearClientCacheParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    app_id: Literal["erp", "mes", "oa", "chrome_webview"]
    preserve_login: bool = Field(default=True)


class CollectDiagBundleParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope: Literal["basic", "network", "logs", "full"] = Field(default="basic")
    max_age_hours: int = Field(default=24, ge=1, le=168)


class ExecShellParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    shell: Literal["cmd", "powershell", "sh"]
    command: str = Field(..., min_length=1, max_length=MAX_COMMAND_LENGTH)
    timeout_sec: StrictInt = Field(default=30, ge=1, le=120)

    @field_validator("command")
    @classmethod
    def validate_command_not_blocked(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("command cannot be empty")
        blocked = check_hard_blocked(cleaned)
        if blocked is not None:
            raise ValueError(blocked)
        return cleaned


_PARAM_MODELS: Dict[str, Type[BaseModel]] = {
    "restart_service": RestartServiceParams,
    "network_repair": NetworkRepairParams,
    "clear_client_cache": ClearClientCacheParams,
    "collect_diag_bundle": CollectDiagBundleParams,
    "exec_shell": ExecShellParams,
}


class RunbookEngine:
    """Manages strict parameter validation, atomic proposals, and signed Ed25519 write execution."""

    def __init__(
        self,
        config: HubConfig,
        audit: AuditStore,
        agent_manager: AgentManager,
        capability_signer: Optional[CapabilitySigner] = None,
    ) -> None:
        self.config = config
        self.audit = audit
        self.agent_manager = agent_manager
        self.capability_signer = (
            capability_signer
            if capability_signer is not None
            else CapabilitySigner.from_config(config)
        )

    def validate_runbook_params(
        self, runbook_id: str, params: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Validate runbook_id and params strictly against whitelist schemas and policy."""
        if runbook_id not in ALLOWED_RUNBOOKS or runbook_id not in self.config.runbooks:
            raise RunbookValidationError(f"Runbook '{runbook_id}' is not permitted.")

        if not isinstance(params, dict):
            raise RunbookValidationError("Runbook params must be a JSON object.")

        model_cls = _PARAM_MODELS[runbook_id]
        try:
            validated = model_cls(**params)
        except ValidationError as exc:
            raise RunbookValidationError(f"Parameter validation failed: {exc}") from exc

        cleaned = validated.model_dump(exclude_none=True)

        # Enforce dynamic config whitelist checks
        if runbook_id == "restart_service":
            allowed = self.config.allowed_services
            if cleaned["service_id"] not in allowed:
                raise RunbookValidationError(
                    f"service_id '{cleaned['service_id']}' is not in allowed whitelist"
                )
        elif runbook_id == "network_repair":
            allowed = self.config.allowed_network_actions
            if cleaned["action"] not in allowed:
                raise RunbookValidationError(
                    f"action '{cleaned['action']}' is not in allowed whitelist"
                )
        elif runbook_id == "clear_client_cache":
            allowed = self.config.allowed_cache_apps
            if cleaned["app_id"] not in allowed:
                raise RunbookValidationError(
                    f"app_id '{cleaned['app_id']}' is not in allowed whitelist"
                )
        elif runbook_id == "collect_diag_bundle":
            allowed = self.config.allowed_diag_scopes
            if cleaned["scope"] not in allowed:
                raise RunbookValidationError(
                    f"scope '{cleaned['scope']}' is not in allowed whitelist"
                )
        elif runbook_id == "exec_shell":
            policy = self.config.runbooks.get("exec_shell")
            allowed_shells = policy.allowed_params.get("shell", ["cmd", "powershell", "sh"]) if policy else ["cmd", "powershell", "sh"]
            if cleaned["shell"] not in allowed_shells:
                raise RunbookValidationError(
                    f"shell '{cleaned['shell']}' is not in allowed whitelist"
                )

        return cleaned

    def create_proposal(
        self,
        *,
        host_id: str,
        runbook_id: str,
        params: Dict[str, Any],
        reason: str,
        requested_by: str = "mcp_llm",
    ) -> Dict[str, Any]:
        """Validate and create a PENDING runbook proposal without executing it."""
        if not host_id or not str(host_id).strip():
            raise RunbookValidationError("host_id is required.")
        if not reason or not str(reason).strip():
            raise RunbookValidationError("reason is required.")

        validated_params = self.validate_runbook_params(runbook_id, params)
        policy = self.config.runbooks[runbook_id]
        proposal_id = f"prop-{uuid.uuid4().hex[:12]}"

        proposal = self.audit.create_proposal(
            proposal_id=proposal_id,
            host_id=host_id.strip(),
            runbook_id=runbook_id,
            params=validated_params,
            reason=reason.strip(),
            high_risk=policy.high_risk,
            requested_by=requested_by,
        )

        self.audit.log_event(
            actor=requested_by,
            action="proposal_created",
            host_id=host_id.strip(),
            tool_or_runbook=runbook_id,
            proposal_id=proposal_id,
            status="PENDING",
            details={
                "params": validated_params,
                "reason": reason.strip(),
                "high_risk": policy.high_risk,
                "requires_user_approval": policy.requires_user_approval,
            },
        )
        return proposal

    async def approve_and_execute(
        self,
        proposal_id: str,
        *,
        it_approved_by: str,
        user_approved: bool = False,
    ) -> Dict[str, Any]:
        """Atomically transition PENDING -> APPROVED -> EXECUTING -> COMPLETED/FAILED and invoke Agent."""
        proposal = await asyncio.to_thread(self.audit.get_proposal, proposal_id)
        if not proposal:
            raise ProposalNotFoundError(f"Proposal '{proposal_id}' not found.")

        if proposal["status"] != "PENDING":
            raise InvalidProposalStateError(
                f"Proposal '{proposal_id}' is in state '{proposal['status']}', expected 'PENDING'."
            )

        # Enforce requires_user_approval ONLY when explicitly configured on the runbook policy
        policy = self.config.runbooks.get(proposal["runbook_id"])
        is_high_risk = bool(proposal.get("high_risk")) or bool(policy and policy.high_risk)
        req_user_approval = bool(policy and policy.requires_user_approval)
        if req_user_approval and not user_approved:
            await asyncio.to_thread(
                self.audit.log_event,
                actor=it_approved_by,
                action="proposal_approval_denied",
                host_id=proposal["host_id"],
                tool_or_runbook=proposal["runbook_id"],
                proposal_id=proposal_id,
                status="DENIED",
                details={
                    "reason": "user_approval_required",
                    "high_risk": is_high_risk,
                    "requires_user_approval": req_user_approval,
                },
            )
            raise UserApprovalRequiredError(
                "Endpoint user approval (user_approved=true) is required for this runbook."
            )

        # Re-validate params before execution (defense in depth, including L3 check for exec_shell)
        validated_params = self.validate_runbook_params(
            proposal["runbook_id"], proposal["params"]
        )

        # Compute canonical command hash and issue one-time Ed25519 exec_approved token
        method = f"runbook.{proposal['runbook_id']}"
        cmd_sha256 = compute_cmd_sha256(proposal["runbook_id"], validated_params)
        cap_token = self.capability_signer.issue_token(
            host_id=proposal["host_id"],
            scope="exec_approved",
            method=method,
            operator=it_approved_by,
            cmd_sha256=cmd_sha256,
        )

        # Atomic PENDING -> APPROVED
        approved = await asyncio.to_thread(
            self.audit.update_proposal,
            proposal_id,
            status="APPROVED",
            expected_status="PENDING",
            it_approved_by=it_approved_by,
            user_approved=user_approved,
        )
        if approved is None:
            raise InvalidProposalStateError(
                f"Proposal '{proposal_id}' could not transition from PENDING (concurrent modification)."
            )

        await asyncio.to_thread(
            self.audit.log_event,
            actor=it_approved_by,
            action="proposal_approved",
            host_id=proposal["host_id"],
            tool_or_runbook=proposal["runbook_id"],
            proposal_id=proposal_id,
            status="APPROVED",
            details={
                "user_approved": user_approved,
                "high_risk": is_high_risk,
                "cmd_sha256": cmd_sha256,
            },
        )

        # Atomic APPROVED -> EXECUTING
        executing = await asyncio.to_thread(
            self.audit.update_proposal,
            proposal_id,
            status="EXECUTING",
            expected_status="APPROVED",
        )
        if executing is None:
            raise InvalidProposalStateError(
                f"Proposal '{proposal_id}' could not transition from APPROVED to EXECUTING."
            )

        await asyncio.to_thread(
            self.audit.log_event,
            actor=it_approved_by,
            action="proposal_executing",
            host_id=proposal["host_id"],
            tool_or_runbook=proposal["runbook_id"],
            proposal_id=proposal_id,
            status="EXECUTING",
            details={"params": validated_params, "cmd_sha256": cmd_sha256},
        )

        try:
            rpc_result = await self.agent_manager.call_agent(
                proposal["host_id"],
                method=method,
                params=validated_params,
                capability_token=cap_token,
                require_auth=True,
            )
            redacted_data, redaction_count = redact_data(rpc_result.get("data", {}))
            updated = await asyncio.to_thread(
                self.audit.update_proposal,
                proposal_id,
                status="COMPLETED",
                expected_status="EXECUTING",
                result=redacted_data,
            )
            await asyncio.to_thread(
                self.audit.log_event,
                actor=it_approved_by,
                action="proposal_completed",
                host_id=proposal["host_id"],
                tool_or_runbook=proposal["runbook_id"],
                proposal_id=proposal_id,
                status="COMPLETED",
                redaction_count=redaction_count,
                details={"result": redacted_data},
            )
            return updated  # type: ignore[return-value]
        except AgentError as exc:
            if isinstance(exc, HostOfflineError):
                public_err = "HOST_OFFLINE: Target host is offline."
            elif isinstance(exc, UnauthorizedHostError):
                public_err = "HOST_UNAUTHORIZED: Target host is not authorized."
            elif isinstance(exc, AgentTimeoutError):
                public_err = "AGENT_TIMEOUT: Endpoint RPC timed out."
            elif isinstance(exc, AgentRPCError):
                public_err = "AGENT_RPC_ERROR: Endpoint execution failed."
            else:
                public_err = "AGENT_ERROR: Endpoint communication failed."

            updated = await asyncio.to_thread(
                self.audit.update_proposal,
                proposal_id,
                status="FAILED",
                expected_status="EXECUTING",
                error_message=public_err,
            )
            await asyncio.to_thread(
                self.audit.log_event,
                actor=it_approved_by,
                action="proposal_failed",
                host_id=proposal["host_id"],
                tool_or_runbook=proposal["runbook_id"],
                proposal_id=proposal_id,
                status="FAILED",
                details={"error_code": public_err.split(":", 1)[0], "raw_error": str(exc)},
            )
            return updated  # type: ignore[return-value]
        except Exception as exc:
            public_err = "INTERNAL_ERROR: Unexpected execution failure."
            updated = await asyncio.to_thread(
                self.audit.update_proposal,
                proposal_id,
                status="FAILED",
                expected_status="EXECUTING",
                error_message=public_err,
            )
            await asyncio.to_thread(
                self.audit.log_event,
                actor=it_approved_by,
                action="proposal_failed",
                host_id=proposal["host_id"],
                tool_or_runbook=proposal["runbook_id"],
                proposal_id=proposal_id,
                status="FAILED",
                details={"error_code": "INTERNAL_ERROR", "raw_error": str(exc)},
            )
            return updated  # type: ignore[return-value]

    def reject_proposal(
        self,
        proposal_id: str,
        *,
        rejected_by: str,
        reject_reason: str = "",
    ) -> Dict[str, Any]:
        """Atomically transition PENDING -> REJECTED."""
        proposal = self.audit.get_proposal(proposal_id)
        if not proposal:
            raise ProposalNotFoundError(f"Proposal '{proposal_id}' not found.")

        if proposal["status"] != "PENDING":
            raise InvalidProposalStateError(
                f"Proposal '{proposal_id}' is in state '{proposal['status']}', expected 'PENDING'."
            )

        updated = self.audit.update_proposal(
            proposal_id,
            status="REJECTED",
            expected_status="PENDING",
            rejected_by=rejected_by,
            reject_reason=reject_reason,
        )
        if updated is None:
            raise InvalidProposalStateError(
                f"Proposal '{proposal_id}' could not transition from PENDING (concurrent modification)."
            )

        self.audit.log_event(
            actor=rejected_by,
            action="proposal_rejected",
            host_id=proposal["host_id"],
            tool_or_runbook=proposal["runbook_id"],
            proposal_id=proposal_id,
            status="REJECTED",
            details={"reject_reason": reject_reason},
        )
        return updated
