from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import math
import os
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any
from uuid import uuid4

from .audit import ExecutionAuditLog
from .audit_metadata import validate_audit_metadata
from .contracts import (
    ApprovalRequest,
    EngagementScope,
    ExecutionContext,
    ExecutionRecord,
    ExecutionStatus,
    PermissionDecision,
    ToolExecutionResult,
    ToolRequest,
)
from .errors import UnknownToolError
from .permissions import (
    PermissionEvaluation,
    PermissionEvaluator,
    _is_missing_target,
    operation_fingerprint,
)
from .registry import ToolRegistration, ToolRegistry


@dataclass(slots=True)
class _PendingExecution:
    approval_request: ApprovalRequest
    registration: ToolRegistration
    arguments: dict[str, Any]
    original_context: ExecutionContext
    record: ExecutionRecord


class ToolExecutor:
    def __init__(
        self,
        registry: ToolRegistry,
        audit_log: ExecutionAuditLog | None = None,
        permission_evaluator: PermissionEvaluator | None = None,
        store: object | None = None,
        hmac_key: str | bytes | None = None,
        approval_ttl_seconds: float = 300.0,
        pending_approval_limit: int = 100,
    ) -> None:
        self._registry = registry
        self.audit_log = audit_log or ExecutionAuditLog()
        self._permissions = permission_evaluator or PermissionEvaluator()
        self._pending: dict[str, _PendingExecution] = {}
        self._consumed_grants: set[str] = set()
        self._store = store
        self._approval_ttl_seconds = approval_ttl_seconds
        self._pending_approval_limit = pending_approval_limit
        self._approval_lock = asyncio.Lock()
        if store is not None:
            store.invalidate_pending_approvals_on_restart(datetime.now(UTC))
        if hmac_key is None:
            hmac_key = os.environ.get("GHOST0_APPROVAL_HMAC_KEY")
        if hmac_key is None:
            if store is not None:
                raise ValueError(
                    "A durable approval store requires GHOST0_APPROVAL_HMAC_KEY "
                    "to contain at least 32 bytes."
                )
            existing_key = getattr(
                operation_fingerprint,
                "_ephemeral_key",
                None,
            )
            hmac_key = existing_key if existing_key is not None else os.urandom(32)
            operation_fingerprint._ephemeral_key = hmac_key  # type: ignore[attr-defined]
        if isinstance(hmac_key, str):
            hmac_key = hmac_key.encode("utf-8")
        if len(hmac_key) < 32:
            raise ValueError("Approval HMAC key must contain at least 32 bytes.")
        self._hmac_key = hmac_key

    def fingerprint(
        self,
        request: ToolRequest,
        context: ExecutionContext,
    ) -> str:
        if not isinstance(request, ToolRequest) or not isinstance(
            context, ExecutionContext
        ):
            raise TypeError("Tool request or execution context is invalid.")
        registration = self._registry.get(request.name)
        arguments = _copy_json_value(request.arguments)
        if not isinstance(arguments, dict) or next(
            registration.input_validator.iter_errors(arguments), None
        ):
            raise ValueError("Tool arguments do not match the registered schema.")
        return operation_fingerprint(
            registration.contract,
            arguments,
            context,
            hmac_key=self._hmac_key,
        )

    async def execute(
        self,
        request: ToolRequest,
        context: ExecutionContext,
    ) -> ToolExecutionResult:
        started_at = datetime.now(UTC)
        name = request.name if isinstance(request, ToolRequest) else "<invalid>"
        if (
            not isinstance(name, str)
            or not isinstance(context, ExecutionContext)
            or (
                context.session_id is not None
                and (
                    not isinstance(context.session_id, str)
                    or not context.session_id.strip()
                )
            )
        ):
            return self._record_immediate(
                execution_id=uuid4().hex,
                session_id=getattr(context, "session_id", None),
                tool_name=name if isinstance(name, str) else "<invalid>",
                action=None,
                target=None,
                scope_id=None,
                decision=PermissionDecision.INVALID,
                status=ExecutionStatus.INVALID,
                started_at=started_at,
                error="Invalid tool request or execution context.",
            )

        try:
            registration = self._registry.get(name)
        except UnknownToolError:
            return self._record_immediate(
                execution_id=uuid4().hex,
                session_id=context.session_id,
                tool_name=name,
                action=None,
                target=self._target_from_request(request),
                scope_id=self._scope_id(context),
                scope_targets=self._scope_targets(context),
                decision=PermissionDecision.INVALID,
                status=ExecutionStatus.INVALID,
                started_at=started_at,
                error="Unknown tool name.",
            )

        contract = registration.contract
        execution_id = uuid4().hex
        target_parameter = contract.authorization.target_parameter
        try:
            audit_metadata = validate_audit_metadata(request.audit_metadata)
        except (TypeError, ValueError, RecursionError):
            return self._record_immediate(
                execution_id=execution_id,
                session_id=context.session_id,
                tool_name=name,
                action=contract.action,
                target=self._target_from_request(request),
                scope_id=self._scope_id(context),
                scope_targets=self._scope_targets(context),
                decision=PermissionDecision.INVALID,
                status=ExecutionStatus.INVALID,
                started_at=started_at,
                error="Audit metadata is invalid or contains sensitive material.",
            )
        try:
            arguments = _copy_json_value(request.arguments)
        except (TypeError, ValueError, RecursionError):
            return self._record_immediate(
                execution_id=execution_id,
                session_id=context.session_id,
                tool_name=name,
                action=contract.action,
                target=self._target_from_request(request),
                scope_id=self._scope_id(context),
                scope_targets=self._scope_targets(context),
                decision=PermissionDecision.INVALID,
                status=ExecutionStatus.INVALID,
                started_at=started_at,
                error="Tool arguments must contain only JSON values.",
            )

        if not isinstance(arguments, dict):
            return self._record_immediate(
                execution_id=execution_id,
                session_id=context.session_id,
                tool_name=name,
                action=contract.action,
                target=None,
                scope_id=self._scope_id(context),
                scope_targets=self._scope_targets(context),
                decision=PermissionDecision.INVALID,
                status=ExecutionStatus.INVALID,
                started_at=started_at,
                error="Tool arguments must be a JSON object.",
            )

        if target_parameter is not None and _is_missing_target(
            arguments, target_parameter
        ):
            return self._record_immediate(
                execution_id=execution_id,
                session_id=context.session_id,
                tool_name=name,
                action=contract.action,
                target=None,
                scope_id=self._scope_id(context),
                scope_targets=self._scope_targets(context),
                decision=PermissionDecision.CLARIFICATION_REQUIRED,
                status=ExecutionStatus.CLARIFICATION_REQUIRED,
                started_at=started_at,
                error=None,
                clarification="Specify one exact target from the engagement scope.",
            )

        if next(registration.input_validator.iter_errors(arguments), None):
            return self._record_immediate(
                execution_id=execution_id,
                session_id=context.session_id,
                tool_name=name,
                action=contract.action,
                target=self._target_from_arguments(contract, arguments),
                scope_id=self._scope_id(context),
                scope_targets=self._scope_targets(context),
                decision=PermissionDecision.INVALID,
                status=ExecutionStatus.INVALID,
                started_at=started_at,
                error="Tool arguments do not match the registered input schema.",
            )

        evaluation = self._permissions.evaluate(
            contract,
            arguments,
            context,
            frozenset(self._consumed_grants) if self._store is None else frozenset(),
            hmac_key=self._hmac_key,
        )
        target = evaluation.target or self._target_from_arguments(contract, arguments)
        if evaluation.decision is PermissionDecision.INVALID:
            return self._record_immediate(
                execution_id=execution_id,
                session_id=context.session_id,
                tool_name=name,
                action=contract.action,
                target=target,
                scope_id=evaluation.scope_id,
                scope_targets=evaluation.scope_targets,
                decision=evaluation.decision,
                status=ExecutionStatus.INVALID,
                started_at=started_at,
                error=evaluation.reason,
            )
        if evaluation.decision is PermissionDecision.CLARIFICATION_REQUIRED:
            return self._record_immediate(
                execution_id=execution_id,
                session_id=context.session_id,
                tool_name=name,
                action=contract.action,
                target=target,
                scope_id=evaluation.scope_id,
                scope_targets=evaluation.scope_targets,
                decision=evaluation.decision,
                status=ExecutionStatus.CLARIFICATION_REQUIRED,
                started_at=started_at,
                error=None,
                clarification=evaluation.reason,
            )

        if evaluation.decision is PermissionDecision.APPROVAL_REQUIRED:
            if len(self._pending) >= self._pending_approval_limit:
                return self._record_immediate(
                    execution_id=execution_id,
                    session_id=context.session_id,
                    tool_name=name,
                    action=contract.action,
                    target=target,
                    scope_id=evaluation.scope_id,
                    scope_targets=evaluation.scope_targets,
                    decision=PermissionDecision.DENIED,
                    status=ExecutionStatus.DENIED,
                    started_at=started_at,
                    error="Pending approval limit exceeded.",
                )
            approval_request = self._approval_request(
                execution_id,
                registration,
                arguments,
                evaluation,
            )
            record = ExecutionRecord(
                execution_id=execution_id,
                session_id=context.session_id,
                tool_name=name,
                action=contract.action,
                target=target,
                scope_id=evaluation.scope_id,
                permission_decision=PermissionDecision.APPROVAL_REQUIRED,
                approval_reference=approval_request.approval_id,
                status=ExecutionStatus.PENDING_APPROVAL,
                started_at=started_at,
                completed_at=None,
                output=None,
                error=None,
                provenance=f"registered-tool:{name}",
                parameter_fingerprint=evaluation.operation_fingerprint,
                scope_targets=evaluation.scope_targets,
                audit_metadata=audit_metadata,
            )
            self.audit_log.append(record)
            self._pending[approval_request.approval_id] = _PendingExecution(
                approval_request=approval_request,
                registration=registration,
                arguments=arguments,
                original_context=context,
                record=record,
            )
            if self._store is not None:
                try:
                    self._store.create_pending_approval(
                        approval_id=approval_request.approval_id,
                        execution_id=execution_id,
                        session_id=context.session_id,
                        tool_name=name,
                        action=contract.action,
                        target=target,
                        scope_id=evaluation.scope_id,
                        operation_fingerprint=(evaluation.operation_fingerprint or ""),
                        arguments_digest=self._arguments_digest(arguments),
                        created_at=approval_request.created_at,
                        expires_at=approval_request.expires_at,
                        limit=self._pending_approval_limit,
                    )
                except Exception:  # noqa: BLE001 - fail closed if durable approval recording fails
                    del self._pending[approval_request.approval_id]
                    record = self.audit_log.update(
                        execution_id,
                        permission_decision=PermissionDecision.DENIED,
                        status=ExecutionStatus.DENIED,
                        completed_at=datetime.now(UTC),
                        error="Approval could not be durably recorded.",
                    )
                    return ToolExecutionResult(record=record)
            return ToolExecutionResult(
                record=self.audit_log.get(execution_id),
                approval_request=approval_request,
            )

        record = ExecutionRecord(
            execution_id=execution_id,
            session_id=context.session_id,
            tool_name=name,
            action=contract.action,
            target=target,
            scope_id=evaluation.scope_id,
            permission_decision=PermissionDecision.AUTHORIZED,
            approval_reference=None,
            status=ExecutionStatus.RUNNING,
            started_at=started_at,
            completed_at=None,
            output=None,
            error=None,
            provenance=f"registered-tool:{name}",
            parameter_fingerprint=evaluation.operation_fingerprint,
            scope_targets=evaluation.scope_targets,
            audit_metadata=audit_metadata,
        )
        if evaluation.authorization_grant_id is not None:
            if self._store is not None:
                return self._record_immediate(
                    execution_id=execution_id,
                    session_id=context.session_id,
                    tool_name=name,
                    action=contract.action,
                    target=target,
                    scope_id=evaluation.scope_id,
                    scope_targets=evaluation.scope_targets,
                    decision=PermissionDecision.DENIED,
                    status=ExecutionStatus.DENIED,
                    started_at=started_at,
                    error="Caller supplied grants cannot authorize durable execution.",
                )
            self._consumed_grants.add(evaluation.authorization_grant_id)
        self.audit_log.append(record)
        return await self._run(registration, arguments, record)

    async def resolve_approval(
        self,
        approval_id: str,
        approved: bool,
        context: ExecutionContext,
    ) -> ToolExecutionResult:
        async with self._approval_lock:
            if not isinstance(approval_id, str) or not isinstance(
                context,
                ExecutionContext,
            ):
                return self._invalid_approval_result(context)
            pending = self._pending.get(approval_id)
            if pending is None:
                return self._invalid_approval_result(context)
            if context.session_id != pending.original_context.session_id:
                return self._invalid_approval_result(context)
            if not isinstance(approved, bool):
                return self._invalid_approval_result(context)

            now = datetime.now(UTC)
            if now >= pending.approval_request.expires_at:
                del self._pending[approval_id]
                record = self.audit_log.update(
                    pending.record.execution_id,
                    permission_decision=PermissionDecision.DENIED,
                    status=ExecutionStatus.DENIED,
                    completed_at=now,
                    error="Approval has expired.",
                )
                return ToolExecutionResult(record=record)

            del self._pending[approval_id]
            if not approved:
                record = self.audit_log.update(
                    pending.record.execution_id,
                    permission_decision=PermissionDecision.DENIED,
                    status=ExecutionStatus.DENIED,
                    completed_at=now,
                    error="The user denied this operation.",
                )
                return ToolExecutionResult(record=record)

            contract = pending.registration.contract
            evaluation = self._permissions.evaluate(
                contract,
                pending.arguments,
                context,
                frozenset(self._consumed_grants)
                if self._store is None
                else frozenset(),
                hmac_key=self._hmac_key,
            )
            if evaluation.decision in {
                PermissionDecision.INVALID,
                PermissionDecision.CLARIFICATION_REQUIRED,
            }:
                status = (
                    ExecutionStatus.INVALID
                    if evaluation.decision is PermissionDecision.INVALID
                    else ExecutionStatus.CLARIFICATION_REQUIRED
                )
                record = self.audit_log.update(
                    pending.record.execution_id,
                    permission_decision=evaluation.decision,
                    status=status,
                    completed_at=now,
                    error=(
                        evaluation.reason if status is ExecutionStatus.INVALID else None
                    ),
                )
                return ToolExecutionResult(
                    record=record,
                    clarification=(
                        evaluation.reason
                        if status is ExecutionStatus.CLARIFICATION_REQUIRED
                        else None
                    ),
                )

            if (
                evaluation.operation_fingerprint
                != pending.approval_request.parameter_fingerprint
            ):
                record = self.audit_log.update(
                    pending.record.execution_id,
                    permission_decision=PermissionDecision.INVALID,
                    status=ExecutionStatus.INVALID,
                    completed_at=now,
                    error="The authorized scope changed after the approval request.",
                )
                return ToolExecutionResult(record=record)

            arguments_digest = self._arguments_digest(pending.arguments)
            if self._store is not None:
                consumed = self._store.consume_pending_approval(
                    approval_id=approval_id,
                    session_id=context.session_id,
                    operation_fingerprint=(
                        pending.approval_request.parameter_fingerprint
                    ),
                    arguments_digest=arguments_digest,
                    now=now,
                    ttl_seconds=self._approval_ttl_seconds,
                )
                if not consumed:
                    record = self.audit_log.update(
                        pending.record.execution_id,
                        permission_decision=PermissionDecision.DENIED,
                        status=ExecutionStatus.DENIED,
                        completed_at=now,
                        error="Approval could not be consumed.",
                    )
                    return ToolExecutionResult(record=record)

            record = self.audit_log.update(
                pending.record.execution_id,
                permission_decision=PermissionDecision.AUTHORIZED,
                status=ExecutionStatus.RUNNING,
            )
            if evaluation.authorization_grant_id is not None and self._store is None:
                self._consumed_grants.add(evaluation.authorization_grant_id)
            return await self._run(
                pending.registration,
                pending.arguments,
                record,
                approval_id,
            )

    async def _run(
        self,
        registration: ToolRegistration,
        arguments: dict[str, Any],
        record: ExecutionRecord,
        approval_id: str | None = None,
    ) -> ToolExecutionResult:
        contract = registration.contract
        try:
            raw_output = await asyncio.wait_for(
                registration.handler(deepcopy(arguments)),
                timeout=contract.timeout_seconds,
            )
        except asyncio.CancelledError:
            self.audit_log.update(
                record.execution_id,
                status=ExecutionStatus.CANCELLED,
                completed_at=datetime.now(UTC),
                error="Tool execution was cancelled.",
            )
            raise
        except TimeoutError:
            updated = self.audit_log.update(
                record.execution_id,
                status=ExecutionStatus.TIMED_OUT,
                completed_at=datetime.now(UTC),
                error="Tool execution exceeded its configured timeout.",
            )
            return ToolExecutionResult(record=updated)
        except Exception as error:  # noqa: BLE001 - audit ordinary handler failures
            updated = self.audit_log.update(
                record.execution_id,
                status=ExecutionStatus.FAILED,
                completed_at=datetime.now(UTC),
                error=f"Tool execution failed ({type(error).__name__}).",
            )
            return ToolExecutionResult(record=updated)

        try:
            output = _copy_json_value(raw_output)
        except (TypeError, ValueError, RecursionError):
            output = None
        if not isinstance(output, dict) or next(
            registration.output_validator.iter_errors(output), None
        ):
            updated = self.audit_log.update(
                record.execution_id,
                status=ExecutionStatus.FAILED,
                completed_at=datetime.now(UTC),
                error="Tool output does not match the registered output schema.",
            )
            return ToolExecutionResult(record=updated)

        redacted_output = _redact(
            output,
            set(contract.sensitive_output_fields),
        )
        timed_out = output.get("timed_out") is True
        cancelled = output.get("cancelled") is True
        updated = self.audit_log.update(
            record.execution_id,
            status=(
                ExecutionStatus.TIMED_OUT
                if timed_out
                else ExecutionStatus.CANCELLED
                if cancelled
                else ExecutionStatus.SUCCEEDED
            ),
            completed_at=datetime.now(UTC),
            output=redacted_output,
            approval_reference=approval_id,
            error=(
                "Tool execution exceeded its configured timeout."
                if timed_out
                else "Tool execution was cancelled."
                if cancelled
                else None
            ),
        )
        return ToolExecutionResult(record=updated)

    def _approval_request(
        self,
        execution_id: str,
        registration: ToolRegistration,
        arguments: dict[str, Any],
        evaluation: PermissionEvaluation,
    ) -> ApprovalRequest:
        contract = registration.contract
        approval_id = uuid4().hex
        created_at = datetime.now(UTC)
        parameters = {
            name: ("[REDACTED]" if name in contract.sensitive_parameters else value)
            for name, value in arguments.items()
        }
        immutable_parameters = _freeze_json_value(parameters)
        return ApprovalRequest(
            approval_id=approval_id,
            execution_id=execution_id,
            tool_name=contract.name,
            action=contract.action,
            target=evaluation.target,
            scope_id=evaluation.scope_id,
            scope_targets=evaluation.scope_targets,
            reason=contract.reason,
            expected_impact=contract.expected_impact,
            risk=contract.risk,
            reversible=contract.reversible,
            limitations=contract.limitations,
            parameters=immutable_parameters,
            parameter_fingerprint=evaluation.operation_fingerprint or "",
            created_at=created_at,
            expires_at=datetime.fromtimestamp(
                created_at.timestamp() + self._approval_ttl_seconds,
                tz=UTC,
            ),
        )

    def _arguments_digest(self, arguments: Mapping[str, Any]) -> str:
        encoded = json.dumps(
            arguments,
            ensure_ascii=True,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(
            self._hmac_key,
            encoded,
            hashlib.sha256,
        ).hexdigest()

    def _record_immediate(
        self,
        *,
        execution_id: str,
        session_id: str | None,
        tool_name: str,
        action: str | None,
        target: str | None,
        scope_id: str | None,
        scope_targets: tuple[str, ...] = (),
        decision: PermissionDecision,
        status: ExecutionStatus,
        started_at: datetime,
        error: str | None,
        clarification: str | None = None,
    ) -> ToolExecutionResult:
        record = ExecutionRecord(
            execution_id=execution_id,
            session_id=session_id,
            tool_name=tool_name,
            action=action,
            target=target,
            scope_id=scope_id,
            permission_decision=decision,
            approval_reference=None,
            status=status,
            started_at=started_at,
            completed_at=datetime.now(UTC),
            output=None,
            error=error,
            provenance=f"tool-request:{tool_name}",
            parameter_fingerprint=None,
            scope_targets=scope_targets,
        )
        self.audit_log.append(record)
        return ToolExecutionResult(
            record=self.audit_log.get(execution_id),
            clarification=clarification,
        )

    def _invalid_approval_result(
        self,
        context: ExecutionContext,
    ) -> ToolExecutionResult:
        now = datetime.now(UTC)
        record = ExecutionRecord(
            execution_id=uuid4().hex,
            session_id=(
                context.session_id
                if isinstance(context, ExecutionContext)
                and isinstance(context.session_id, str)
                else None
            ),
            tool_name="<approval>",
            action=None,
            target=None,
            scope_id=None,
            permission_decision=PermissionDecision.INVALID,
            approval_reference=None,
            status=ExecutionStatus.INVALID,
            started_at=now,
            completed_at=now,
            output=None,
            error="Approval request is unknown, resolved, or belongs to another session.",
            provenance="approval-workflow",
            parameter_fingerprint=None,
        )
        self.audit_log.append(record)
        return ToolExecutionResult(record=self.audit_log.get(record.execution_id))

    @staticmethod
    def _target_from_arguments(
        contract,
        arguments: Mapping[str, Any],
    ) -> str | None:
        parameter = contract.authorization.target_parameter
        target = arguments.get(parameter) if parameter else None
        return target if isinstance(target, str) else None

    @staticmethod
    def _target_from_request(request: ToolRequest) -> str | None:
        arguments = request.arguments
        if not isinstance(arguments, dict):
            return None
        target = dict.get(arguments, "target")
        return target if isinstance(target, str) else None

    @staticmethod
    def _scope_id(context: ExecutionContext) -> str | None:
        scope = context.engagement_scope
        return (
            scope.scope_id
            if isinstance(scope, EngagementScope) and isinstance(scope.scope_id, str)
            else None
        )

    @staticmethod
    def _scope_targets(context: ExecutionContext) -> tuple[str, ...]:
        scope = context.engagement_scope
        if isinstance(scope, EngagementScope) and isinstance(scope.targets, tuple):
            return tuple(target for target in scope.targets if isinstance(target, str))
        return ()


def _copy_json_value(value: Any, depth: int = 0) -> Any:
    if depth > 64:
        raise ValueError("JSON value exceeds the maximum nesting depth.")
    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise TypeError("JSON object keys must be strings.")
        return {key: _copy_json_value(item, depth + 1) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_copy_json_value(item, depth + 1) for item in value]
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    raise TypeError("Value is not JSON-compatible.")


def _freeze_json_value(value: Any) -> Any:
    if isinstance(value, dict):
        return MappingProxyType(
            {key: _freeze_json_value(item) for key, item in value.items()}
        )
    if isinstance(value, list):
        return tuple(_freeze_json_value(item) for item in value)
    return value


def _redact(value: Any, sensitive_fields: set[str]) -> Any:
    if isinstance(value, dict):
        return {
            key: (
                "[REDACTED]"
                if key in sensitive_fields
                else _redact(item, sensitive_fields)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact(item, sensitive_fields) for item in value]
    return value
