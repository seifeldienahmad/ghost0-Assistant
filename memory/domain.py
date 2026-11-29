from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4
from security.classification import DataClassification, deserialize_classification


class MemoryCategory(StrEnum):
    EPISODIC = "episodic"
    SEMANTIC = "semantic"
    PROCEDURAL = "procedural"


class MemoryLifecycle(StrEnum):
    CANDIDATE = "candidate"
    PENDING_REVIEW = "pending_review"
    APPROVED = "approved"
    REJECTED = "rejected"
    SUPERSEDED = "superseded"
    EXPIRED = "expired"


class VerificationStatus(StrEnum):
    UNVERIFIED = "unverified"
    CORROBORATED = "corroborated"
    VERIFIED = "verified"
    CONTRADICTED = "contradicted"


@dataclass(frozen=True, slots=True)
class ProvenanceReference:
    source_type: str
    source_id: str
    session_id: str | None = None
    evidence_id: str | None = None
    execution_id: str | None = None
    original_timestamp: datetime | None = None


@dataclass(slots=True)
class MemoryRecord:
    memory_id: str
    category: MemoryCategory
    status: MemoryLifecycle
    payload: dict[str, Any]
    provenance: tuple[ProvenanceReference, ...] = ()
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    confidence: float = 0.0
    applicable_context: dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime | None = None
    superseded_by: str | None = None
    embedding_model: str | None = None
    embedding_dimension: int | None = None
    vector_indexed: bool = False
    content_version: int = 1
    content_digest: str | None = None
    customer_id: str | None = None
    engagement_id: str | None = None
    updated_by: str | None = None
    classification: DataClassification = DataClassification.UNKNOWN

    def __post_init__(self) -> None:
        self.classification = deserialize_classification(self.classification)


@dataclass(frozen=True, slots=True)
class MemoryFeedback:
    feedback_id: str = field(default_factory=lambda: uuid4().hex)
    memory_id: str = ""
    retrieval_event_id: str | None = None
    session_id: str | None = None
    feedback_type: str = ""
    explanation: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
