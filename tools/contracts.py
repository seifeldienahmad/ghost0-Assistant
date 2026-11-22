from __future__ import annotations

from collections.abc import Awaitable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any, Protocol
from uuid import uuid4


class ToolRisk(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class PermissionDecision(StrEnum):
    AUTHORIZED = "authorized"
    APPROVAL_REQUIRED = "approval_required"
    DENIED = "denied"
    INVALID = "invalid"
    CLARIFICATION_REQUIRED = "clarification_required"


class ExecutionStatus(StrEnum):
    RUNNING = "running"
    PENDING_APPROVAL = "pending_approval"
    SUCCEEDED = "succeeded"
    DENIED = "denied"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"
    INVALID = "invalid"
    CLARIFICATION_REQUIRED = "clarification_required"


@dataclass(frozen=True, slots=True)
class AuthorizationRequirements:
    target_parameter: str | None = "target"


@dataclass(frozen=True, slots=True)
class ToolContract:
    name: str
    description: str
    action: str
    input_schema: Mapping[str, Any]
    output_schema: Mapping[str, Any]
    risk: ToolRisk
    authorization: AuthorizationRequirements
    reason: str
    expected_impact: str
    reversible: bool
    limitations: tuple[str, ...] = ()
    sensitive_parameters: tuple[str, ...] = ()
    sensitive_output_fields: tuple[str, ...] = ()
    timeout_seconds: float = 10.0


class Tool(Protocol):
    @property
    def contract(self) -> ToolContract: ...

    def execute(
        self,
        arguments: Mapping[str, Any],
    ) -> Awaitable[Mapping[str, Any]]: ...


@dataclass(frozen=True, slots=True)
class ToolRequest:
    name: str
    arguments: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class EngagementScope:
    scope_id: str
    targets: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AuthorizationGrant:
    operation_fingerprint: str
    scope_id: str | None
    session_id: str | None
    grant_id: str = field(default_factory=lambda: uuid4().hex)


@dataclass(frozen=True, slots=True)
class ExecutionContext:
    engagement_scope: EngagementScope | None = None
    authorizations: tuple[AuthorizationGrant, ...] = ()
    session_id: str | None = None


@dataclass(frozen=True, slots=True)
class ApprovalRequest:
    approval_id: str
    execution_id: str
    tool_name: str
    action: str
    target: str | None
    scope_id: str | None
    scope_targets: tuple[str, ...]
    reason: str
    expected_impact: str
    risk: ToolRisk
    reversible: bool
    limitations: tuple[str, ...]
    parameters: Mapping[str, Any]
    parameter_fingerprint: str
    created_at: datetime


@dataclass(frozen=True, slots=True)
class ExecutionRecord:
    execution_id: str
    session_id: str | None
    tool_name: str
    action: str | None
    target: str | None
    scope_id: str | None
    permission_decision: PermissionDecision
    approval_reference: str | None
    status: ExecutionStatus
    started_at: datetime
    completed_at: datetime | None
    output: Mapping[str, Any] | None
    error: str | None
    provenance: str | None
    parameter_fingerprint: str | None
    scope_targets: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ToolExecutionResult:
    record: ExecutionRecord
    approval_request: ApprovalRequest | None = None
    clarification: str | None = None
