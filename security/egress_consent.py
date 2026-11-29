"""Trusted-host approval API for exact, one-time Level 2 egress."""
from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from security.classification import DataClassification
from security.execution_trust import (
    ExecutionLocation,
    ProviderTrustMetadata,
    canonical_payload_digest,
)


@dataclass(frozen=True, slots=True)
class EgressConsentPreview:
    preview_id: str
    session_id: str
    provider_id: str
    destination: str
    operation: str
    classification: DataClassification
    payload_digest: str
    payload_preview: str
    sanitized: bool
    expires_at: datetime


_OPERATOR_TOKEN = object()


@dataclass(frozen=True, slots=True, init=False)
class OperatorApprovalEvidence:
    preview_id: str
    session_id: str
    provider_id: str
    destination: str
    operation: str
    payload_digest: str
    approved_at: datetime
    _token: object

    def __init__(self, *, preview: EgressConsentPreview, _token: object) -> None:
        if _token is not _OPERATOR_TOKEN:
            raise ValueError("Operator approval evidence is host-issued only.")
        object.__setattr__(self, "preview_id", preview.preview_id)
        object.__setattr__(self, "session_id", preview.session_id)
        object.__setattr__(self, "provider_id", preview.provider_id)
        object.__setattr__(self, "destination", preview.destination)
        object.__setattr__(self, "operation", preview.operation)
        object.__setattr__(self, "payload_digest", preview.payload_digest)
        object.__setattr__(self, "approved_at", datetime.now(UTC))
        object.__setattr__(self, "_token", _OPERATOR_TOKEN)


def validate_operator_approval(approval: object, *, session_id: str,
                               provider_id: str, destination: str,
                               operation: str, payload_digest: str) -> bool:
    return (
        isinstance(approval, OperatorApprovalEvidence)
        and approval._token is _OPERATOR_TOKEN
        and approval.session_id == session_id
        and approval.provider_id == provider_id
        and approval.destination == destination
        and approval.operation == operation
        and approval.payload_digest == payload_digest
    )


class EgressConsentService:
    """Approval callback is supplied by the trusted host; absence means deny."""

    def __init__(
        self,
        store: object,
        approval_callback: Callable[[EgressConsentPreview], bool] | None = None,
        ttl_seconds: int = 300,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("Consent TTL must be positive.")
        self._store = store
        self._approval_callback = approval_callback
        self._ttl = ttl_seconds

    def preview(
        self,
        *,
        session_id: str,
        provider: ProviderTrustMetadata,
        operation: str,
        payload: object,
        classification: DataClassification,
        sanitized: bool = False,
    ) -> EgressConsentPreview:
        if (
            not session_id.strip()
            or not provider.valid
            or provider.execution_location is not ExecutionLocation.REMOTE
            or classification is not DataClassification.LEVEL_2
            or not operation.strip()
        ):
            raise ValueError("Only valid remote Level 2 requests can be previewed for consent.")
        now = datetime.now(UTC)
        canonical_payload = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            allow_nan=False,
        )
        return EgressConsentPreview(
            preview_id=uuid4().hex,
            session_id=session_id,
            provider_id=provider.provider_id,
            destination=provider.destination,
            operation=operation,
            classification=classification,
            payload_digest=canonical_payload_digest(payload),
            payload_preview=canonical_payload,
            sanitized=sanitized,
            expires_at=now + timedelta(seconds=self._ttl),
        )

    def approve(self, preview: EgressConsentPreview) -> str | None:
        if self._approval_callback is None or datetime.now(UTC) >= preview.expires_at:
            return None
        if canonical_payload_digest(json.loads(preview.payload_preview)) != preview.payload_digest:
            return None
        if self._approval_callback(preview) is not True:
            return None
        approval = OperatorApprovalEvidence(preview=preview, _token=_OPERATOR_TOKEN)
        consent_id = uuid4().hex
        self._store.issue_egress_consent(
            consent_id=consent_id,
            session_id=preview.session_id,
            provider_id=preview.provider_id,
            destination=preview.destination,
            operation=preview.operation,
            payload_digest=preview.payload_digest,
            expires_at=preview.expires_at,
            sanitized=preview.sanitized,
            operator_approval=approval,
        )
        return consent_id
