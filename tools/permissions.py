from __future__ import annotations

import hashlib
import hmac
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .contracts import (
    AuthorizationGrant,
    ExecutionContext,
    EngagementScope,
    PermissionDecision,
    ToolContract,
)


@dataclass(frozen=True, slots=True)
class PermissionEvaluation:
    decision: PermissionDecision
    target: str | None
    scope_id: str | None
    scope_targets: tuple[str, ...]
    operation_fingerprint: str | None
    reason: str
    authorization_grant_id: str | None = None


def _is_missing_target(arguments: Mapping[str, Any], target_parameter: str) -> bool:
    target = arguments.get(target_parameter)
    return not isinstance(target, str) or not target.strip()


def operation_fingerprint(
    contract: ToolContract,
    arguments: dict[str, Any],
    context: ExecutionContext,
    hmac_key: bytes | str | None = None,
) -> str:
    target_parameter = contract.authorization.target_parameter
    scope = context.engagement_scope if target_parameter else None
    payload = {
        "tool": contract.name,
        "action": contract.action,
        "arguments": arguments,
        "scope_id": scope.scope_id if scope else None,
        "scope_targets": sorted(scope.targets) if scope else [],
    }
    encoded = json.dumps(
        payload,
        ensure_ascii=True,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    key: bytes
    if hmac_key is None:
        key = os.environ.get("GHOST0_APPROVAL_HMAC_KEY", "").encode("utf-8")
        if not key:
            key = getattr(operation_fingerprint, "_ephemeral_key", None)
            if key is None:
                key = os.urandom(32)
                operation_fingerprint._ephemeral_key = key  # type: ignore[attr-defined]
    elif isinstance(hmac_key, str):
        key = hmac_key.encode("utf-8")
    else:
        key = hmac_key
    if len(key) < 32:
        raise ValueError("Approval HMAC key must contain at least 32 bytes.")
    return hmac.new(key, encoded, hashlib.sha256).hexdigest()


class PermissionEvaluator:
    def evaluate(
        self,
        contract: ToolContract,
        arguments: dict[str, Any],
        context: ExecutionContext,
        consumed_grant_ids: frozenset[str] = frozenset(),
        hmac_key: bytes | str | None = None,
    ) -> PermissionEvaluation:
        if not isinstance(context, ExecutionContext):
            return PermissionEvaluation(
                PermissionDecision.INVALID,
                None,
                None,
                (),
                None,
                "The execution context is invalid.",
            )
        target_parameter = contract.authorization.target_parameter
        scope_id: str | None = None
        scope_targets: tuple[str, ...] = ()
        target: str | None = None

        if target_parameter is not None:
            scope = context.engagement_scope
            if scope is None:
                return PermissionEvaluation(
                    PermissionDecision.CLARIFICATION_REQUIRED,
                    None,
                    None,
                    (),
                    None,
                    "Clarify the engagement scope and exact authorized targets.",
                )
            if (
                not isinstance(scope, EngagementScope)
                or not isinstance(scope.scope_id, str)
                or not isinstance(scope.targets, tuple)
            ):
                return PermissionEvaluation(
                    PermissionDecision.CLARIFICATION_REQUIRED,
                    None,
                    None,
                    (),
                    None,
                    "Clarify the engagement scope as a list of exact targets.",
                )
            if (
                not scope.scope_id.strip()
                or not scope.targets
                or any(
                    not isinstance(item, str)
                    or not item.strip()
                    or item.strip() != item
                    or "*" in item
                    or "?" in item
                    for item in scope.targets
                )
                or len(set(scope.targets)) != len(scope.targets)
            ):
                return PermissionEvaluation(
                    PermissionDecision.CLARIFICATION_REQUIRED,
                    None,
                    scope.scope_id if isinstance(scope.scope_id, str) else None,
                    (),
                    None,
                    "Clarify the engagement scope as a list of exact targets.",
                )

            scope_id = scope.scope_id
            scope_targets = scope.targets
            if _is_missing_target(arguments, target_parameter):
                return PermissionEvaluation(
                    PermissionDecision.CLARIFICATION_REQUIRED,
                    None,
                    scope_id,
                    scope_targets,
                    None,
                    "Specify one exact target from the engagement scope.",
                )
            requested_target = arguments.get(target_parameter)
            if (
                requested_target.strip() != requested_target
                or "*" in requested_target
                or "?" in requested_target
                or "," in requested_target
            ):
                return PermissionEvaluation(
                    PermissionDecision.CLARIFICATION_REQUIRED,
                    None,
                    scope_id,
                    scope_targets,
                    None,
                    "Specify one exact target from the engagement scope.",
                )

            target = requested_target
            if target not in scope_targets:
                return PermissionEvaluation(
                    PermissionDecision.INVALID,
                    target,
                    scope_id,
                    scope_targets,
                    None,
                    "The requested target is outside the declared scope.",
                )

        if not isinstance(context.authorizations, tuple) or any(
            not isinstance(grant, AuthorizationGrant)
            or not isinstance(grant.grant_id, str)
            or not grant.grant_id
            for grant in context.authorizations
        ):
            return PermissionEvaluation(
                PermissionDecision.INVALID,
                target,
                scope_id,
                scope_targets,
                None,
                "The authorization context is invalid.",
            )

        fingerprint = operation_fingerprint(
            contract,
            arguments,
            context,
            hmac_key=hmac_key,
        )
        arguments_encoded = json.dumps(
            arguments,
            ensure_ascii=True,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        if hmac_key is None:
            key = os.environ.get("GHOST0_APPROVAL_HMAC_KEY", "").encode("utf-8")
        elif isinstance(hmac_key, str):
            key = hmac_key.encode("utf-8")
        else:
            key = hmac_key
        arguments_digest = hmac.new(
            key,
            arguments_encoded,
            hashlib.sha256,
        ).hexdigest() if len(key) >= 32 else None
        for grant in context.authorizations:
            if (
                grant.operation_fingerprint == fingerprint
                and grant.scope_id == scope_id
                and grant.session_id == context.session_id
                and grant.grant_id not in consumed_grant_ids
                and grant.status == "active"
                and (
                    grant.expires_at is None
                    or grant.expires_at > datetime.now(UTC)
                )
                and (
                    grant.tool_name is None
                    or grant.tool_name == contract.name
                )
                and (
                    grant.action is None
                    or grant.action == contract.action
                )
                and (
                    grant.target is None
                    or grant.target == target
                )
                and (
                    grant.arguments_digest is None
                    or arguments_digest is not None
                    and grant.arguments_digest == arguments_digest
                )
            ):
                return PermissionEvaluation(
                    PermissionDecision.AUTHORIZED,
                    target,
                    scope_id,
                    scope_targets,
                    fingerprint,
                    "A matching exact-operation authorization exists.",
                    grant.grant_id,
                )

        return PermissionEvaluation(
            PermissionDecision.APPROVAL_REQUIRED,
            target,
            scope_id,
            scope_targets,
            fingerprint,
            "Explicit user approval is required for this operation.",
        )
