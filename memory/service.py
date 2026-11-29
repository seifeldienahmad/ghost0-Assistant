from __future__ import annotations

import logging
import hashlib
import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from core.models import Conversation
from security.classification import ClassificationEngine
from tools.contracts import ExecutionRecord

from .candidates import evidence_candidate, execution_candidate, session_candidate
from .domain import (
    MemoryCategory,
    MemoryFeedback,
    MemoryLifecycle,
    MemoryRecord,
    ProvenanceReference,
    VerificationStatus,
)
from .exceptions import (
    InvalidMemoryTransitionError,
    MemoryError,
    MemoryNotFoundError,
)
from .interfaces import EmbeddingProvider, MemoryRepository, VectorStore

logger = logging.getLogger(__name__)


class MemoryService:
    def __init__(
        self,
        repository: MemoryRepository,
        embedding: EmbeddingProvider | None = None,
        vector_store: VectorStore | None = None,
        default_limit: int = 5,
    ) -> None:
        if default_limit <= 0:
            raise ValueError("Memory retrieval limit must be positive.")
        self.repository = repository
        self.embedding = embedding
        self.vector_store = vector_store
        self.default_limit = default_limit

    def create_candidate(
        self,
        source: Conversation | object,
        session_id: str,
    ) -> MemoryRecord:
        if isinstance(source, Conversation):
            memory = session_candidate(source, session_id)
        elif hasattr(source, "evidence_id"):
            memory = evidence_candidate(source, session_id)
        elif isinstance(source, ExecutionRecord):
            memory = execution_candidate(source)
        else:
            raise MemoryError(
                "Candidate source must be a Session conversation, Evidence, "
                "or Tool Execution record."
            )
        self._validate_safe_payload(memory.payload)
        self._validate_safe_payload(
            {
                "applicable_context": memory.applicable_context,
                "provenance": [
                    {
                        "source_type": item.source_type,
                        "source_id": item.source_id,
                        "session_id": item.session_id,
                        "evidence_id": item.evidence_id,
                        "execution_id": item.execution_id,
                    }
                    for item in memory.provenance
                ],
            }
        )
        memory.memory_id = uuid4().hex
        memory.status = MemoryLifecycle.CANDIDATE
        self._apply_context_fields(memory)
        self.repository.create(memory)
        return memory

    def classify_candidate(
        self,
        memory_id: str,
        category: MemoryCategory,
        payload: Mapping[str, object] | None = None,
        applicable_context: Mapping[str, object] | None = None,
        expected_content_version: int | None = None,
    ) -> MemoryRecord:
        if expected_content_version is None:
            raise MemoryError("An expected content version is required.")
        memory = self._required(memory_id)
        if expected_content_version != memory.content_version:
            raise MemoryError("Memory changed concurrently; reload and retry.")
        if memory.status not in {
            MemoryLifecycle.CANDIDATE,
            MemoryLifecycle.PENDING_REVIEW,
        }:
            raise InvalidMemoryTransitionError(
                "Only candidates and pending-review memories can be classified."
            )
        previous_category = memory.category
        previous_payload = dict(memory.payload)
        previous_context = dict(memory.applicable_context)
        previous_status = memory.status
        material_change = category is not previous_category
        memory.category = category
        if payload is not None:
            new_payload = dict(payload)
            self._validate_safe_payload(new_payload)
            new_digest = self._content_digest(new_payload)
            if memory.content_digest is not None and (
                memory.content_digest != new_digest
            ):
                material_change = True
                memory.status = MemoryLifecycle.PENDING_REVIEW
                memory.verification_status = VerificationStatus.UNVERIFIED
                memory.confidence = 0.0
            elif memory.content_digest is None and new_payload != memory.payload:
                material_change = True
                memory.status = MemoryLifecycle.PENDING_REVIEW
                memory.verification_status = VerificationStatus.UNVERIFIED
                memory.confidence = 0.0
            memory.payload = new_payload
            memory.content_digest = new_digest
        if applicable_context is not None:
            memory.applicable_context = dict(applicable_context)
            self._validate_context(memory.applicable_context)
            self._apply_context_fields(memory)
            if memory.applicable_context != previous_context:
                material_change = True
                memory.verification_status = VerificationStatus.UNVERIFIED
                memory.confidence = 0.0
        memory.status = MemoryLifecycle.PENDING_REVIEW
        memory.updated_at = datetime.now(UTC)
        if material_change:
            memory.content_version = expected_content_version + 1
            memory.status = MemoryLifecycle.PENDING_REVIEW
            memory.verification_status = VerificationStatus.UNVERIFIED
            memory.confidence = 0.0
        if not hasattr(self.repository, "update_if_current"):
            raise MemoryError("Memory repository lacks atomic version updates.")
        with self.repository.transaction():
            self.repository.update_if_current(memory, expected_content_version)
            if material_change:
                self.repository.record_revision(
                    memory_id=memory.memory_id,
                    content_version=memory.content_version,
                    previous_status=previous_status,
                    new_status=memory.status,
                    previous_payload=previous_payload,
                    new_payload=memory.payload,
                    previous_context=previous_context,
                    new_context=memory.applicable_context,
                    change_reason="candidate classification",
                    changed_by=None,
                    classification=memory.classification,
                )
                self.repository.add_outbox(
                    memory, "delete", self._search_text(memory)
                )
        return memory

    def approve_memory(
        self,
        memory_id: str,
        confidence: float = 0.0,
    ) -> MemoryRecord:
        memory = self._required(memory_id)
        if memory.status not in {
            MemoryLifecycle.CANDIDATE,
            MemoryLifecycle.PENDING_REVIEW,
        }:
            raise InvalidMemoryTransitionError(
                "Only candidates or pending-review memories can be approved."
            )
        if not isinstance(confidence, (int, float)) or not 0 <= confidence <= 1:
            raise ValueError("Memory confidence must be between 0 and 1.")
        self._validate_context(memory.applicable_context)
        self._apply_context_fields(memory)
        memory.status = MemoryLifecycle.APPROVED
        memory.verification_status = VerificationStatus.UNVERIFIED
        memory.confidence = float(confidence)
        memory.updated_at = datetime.now(UTC)
        with self.repository.transaction():
            self.repository.update(memory)
        self._index_memory(memory, allow_model_change=True)
        return memory

    def verify_memory(
        self,
        memory_id: str,
        evidence_ids: tuple[str, ...] = (),
        confidence: float = 0.0,
    ) -> MemoryRecord:
        memory = self._required(memory_id)
        expected_version = memory.content_version
        previous_status = memory.status
        previous_payload = dict(memory.payload)
        previous_context = dict(memory.applicable_context)
        if memory.status is not MemoryLifecycle.APPROVED:
            raise InvalidMemoryTransitionError(
                "Only approved memories can receive explicit verification."
            )
        if not evidence_ids:
            raise ValueError(
                "Independent verification requires at least one evidence ID."
            )
        if not 0 <= confidence <= 1:
            raise ValueError("Memory confidence must be between 0 and 1.")
        if hasattr(self.repository, "get_evidence"):
            for evidence_id in evidence_ids:
                evidence = self.repository.get_evidence(evidence_id)
                if evidence is None:
                    raise MemoryError(
                        "Verification evidence does not exist."
                    )
                evidence_metadata = evidence.get("metadata")
                evidence_provenance = evidence.get("provenance")
                evidence_context = {}
                if isinstance(evidence_metadata, Mapping):
                    evidence_context.update(evidence_metadata)
                if isinstance(evidence_provenance, Mapping):
                    evidence_context.update(evidence_provenance)
                if (
                    evidence_context.get("customer_id") != memory.customer_id
                    or evidence_context.get("engagement_id") != memory.engagement_id
                ):
                    raise MemoryError(
                        "Verification evidence belongs to a different context."
                    )
        else:
            raise MemoryError(
                "The memory repository cannot validate verification evidence."
            )
        memory.verification_status = VerificationStatus.VERIFIED
        memory.confidence = float(confidence)
        memory.updated_at = datetime.now(UTC)
        memory.content_version += 1
        for evidence_id in evidence_ids:
            memory.provenance += (
                ProvenanceReference(
                    source_type="verification_evidence",
                    source_id=evidence_id,
                ),
            )
        with self.repository.transaction():
            if not hasattr(self.repository, "update_if_current"):
                raise MemoryError("Memory repository lacks atomic version updates.")
            self.repository.update_if_current(memory, expected_version)
            self.repository.record_revision(
                memory_id=memory.memory_id,
                content_version=memory.content_version,
                previous_status=previous_status,
                new_status=memory.status,
                previous_payload=previous_payload,
                new_payload=memory.payload,
                previous_context=previous_context,
                new_context=memory.applicable_context,
                change_reason="factual verification",
                changed_by=None,
                classification=memory.classification,
            )
        self._index_memory(memory, allow_model_change=True)
        return memory

    def reject_memory(self, memory_id: str) -> MemoryRecord:
        memory = self._required(memory_id)
        if memory.status not in {
            MemoryLifecycle.CANDIDATE,
            MemoryLifecycle.PENDING_REVIEW,
            MemoryLifecycle.APPROVED,
        }:
            raise InvalidMemoryTransitionError(
                "This memory lifecycle state cannot be rejected."
            )
        memory.status = MemoryLifecycle.REJECTED
        memory.updated_at = datetime.now(UTC)
        with self.repository.transaction():
            self.repository.update(memory)
        self._remove_vector(memory.memory_id)
        return memory

    def update_memory(
        self,
        memory_id: str,
        payload: Mapping[str, object] | None = None,
        applicable_context: Mapping[str, object] | None = None,
        verification_status: VerificationStatus | None = None,
        confidence: float | None = None,
        expected_content_version: int | None = None,
        changed_by: str | None = None,
        change_reason: str | None = None,
    ) -> MemoryRecord:
        if expected_content_version is None:
            raise MemoryError("An expected content version is required.")
        memory = self._required(memory_id)
        if memory.status in {
            MemoryLifecycle.REJECTED,
            MemoryLifecycle.EXPIRED,
            MemoryLifecycle.SUPERSEDED,
        }:
            raise InvalidMemoryTransitionError(
                "Rejected or expired memories cannot be edited."
            )
        if (
            expected_content_version != memory.content_version
        ):
            raise MemoryError(
                "Memory changed concurrently; reload and retry."
            )
        previous_payload = dict(memory.payload)
        previous_context = dict(memory.applicable_context)
        previous_status = memory.status
        material_change = False
        if payload is not None:
            new_payload = dict(payload)
            self._validate_safe_payload(new_payload)
            old_digest = self._content_digest(memory.payload)
            new_digest = self._content_digest(new_payload)
            if old_digest != new_digest:
                memory.payload = new_payload
                memory.content_version += 1
                memory.content_digest = new_digest
                memory.status = MemoryLifecycle.PENDING_REVIEW
                memory.verification_status = VerificationStatus.UNVERIFIED
                memory.confidence = 0.0
                material_change = True
            else:
                memory.payload = new_payload
        if applicable_context is not None:
            new_context = dict(applicable_context)
            self._validate_context(new_context)
            if new_context != memory.applicable_context:
                memory.applicable_context = new_context
                self._apply_context_fields(memory)
                memory.content_version += 1
                memory.status = MemoryLifecycle.PENDING_REVIEW
                memory.verification_status = VerificationStatus.UNVERIFIED
                memory.confidence = 0.0
                material_change = True
        if verification_status is not None:
            raise InvalidMemoryTransitionError(
                "Use verify_memory to change factual verification state."
            )
        if confidence is not None:
            if not 0 <= confidence <= 1:
                raise ValueError("Memory confidence must be between 0 and 1.")
            memory.confidence = float(confidence)
        memory.updated_at = datetime.now(UTC)
        memory.vector_indexed = False
        memory.updated_by = changed_by
        if not hasattr(self.repository, "update_if_current"):
            raise MemoryError("Memory repository lacks atomic version updates.")
        with self.repository.transaction():
            self.repository.update_if_current(memory, expected_content_version)
            if material_change:
                self.repository.record_revision(
                    memory_id=memory.memory_id,
                    content_version=memory.content_version,
                    previous_status=previous_status,
                    new_status=memory.status,
                    previous_payload=previous_payload,
                    new_payload=memory.payload,
                    previous_context=previous_context,
                    new_context=memory.applicable_context,
                    change_reason=change_reason,
                    changed_by=changed_by,
                    classification=memory.classification,
                )
                if hasattr(self.repository, "add_outbox"):
                    self.repository.add_outbox(
                        memory,
                        "upsert" if memory.status is MemoryLifecycle.APPROVED else "delete",
                        self._search_text(memory),
                    )
        if memory.status is MemoryLifecycle.APPROVED:
            self._index_memory(memory)
        return memory

    def supersede_memory(
        self,
        memory_id: str,
        replacement_id: str,
    ) -> MemoryRecord:
        memory = self._required(memory_id)
        replacement = self._required(replacement_id)
        if replacement.status is not MemoryLifecycle.APPROVED:
            raise InvalidMemoryTransitionError(
                "A replacement memory must be approved before supersession."
            )
        if (
            memory.customer_id != replacement.customer_id
            or memory.engagement_id != replacement.engagement_id
        ):
            raise InvalidMemoryTransitionError(
                "A memory can only be superseded within the same engagement."
            )
        memory.status = MemoryLifecycle.SUPERSEDED
        memory.superseded_by = replacement_id
        memory.updated_at = datetime.now(UTC)
        with self.repository.transaction():
            self.repository.update(memory)
        self._remove_vector(memory.memory_id)
        return memory

    def expire_memory(self, memory_id: str) -> MemoryRecord:
        memory = self._required(memory_id)
        memory.status = MemoryLifecycle.EXPIRED
        memory.expires_at = datetime.now(UTC)
        memory.updated_at = memory.expires_at
        with self.repository.transaction():
            self.repository.update(memory)
        self._remove_vector(memory.memory_id)
        return memory

    def get_memory(self, memory_id: str) -> MemoryRecord:
        return self._required(memory_id)

    def retrieve_memories(
        self,
        query: str,
        category: MemoryCategory | None = None,
        statuses: tuple[MemoryLifecycle, ...] | None = None,
        context: Mapping[str, object] | None = None,
        include_unverified: bool = False,
        limit: int | None = None,
    ) -> tuple[dict[str, Any], ...]:
        limit = limit or self.default_limit
        if limit <= 0:
            raise ValueError("Memory retrieval limit must be positive.")
        if not context:
            raise MemoryError(
                "Memory retrieval requires an explicit engagement context."
            )
        self._validate_context(context)
        requested_statuses = statuses or (MemoryLifecycle.APPROVED,)

        if self.vector_store is not None and self.embedding is not None:
            try:
                embedding = self._embed_classified(
                    query, ClassificationEngine().classify(query).classification
                )
                filters: dict[str, object] = {
                    "status": requested_statuses[0].value
                    if len(requested_statuses) == 1
                    else MemoryLifecycle.APPROVED.value,
                }
                if category is not None:
                    filters["category"] = category.value
                filters.update(
                    {
                        f"context_{key}": str(value)
                        for key, value in context.items()
                    }
                )
                matches = self.vector_store.query(
                    embedding,
                    limit * 3,
                    filters,
                )
                results = []
                for memory_id, score in matches:
                    memory = self.repository.get(memory_id)
                    if memory is None:
                        self.vector_store.delete(memory_id)
                        continue
                    metadata_reader = getattr(self.vector_store, "get_metadata", None)
                    if not callable(metadata_reader):
                        # A vector without inspectable metadata cannot be trusted.
                        continue
                    vector_metadata = metadata_reader(memory_id)
                    expected_metadata = {
                        "classification": memory.classification.value,
                        "status": memory.status.value,
                        "verification_status": memory.verification_status.value,
                        **{
                            f"context_{key}": str(value)
                            for key, value in memory.applicable_context.items()
                        },
                    }
                    if any(vector_metadata.get(key) != value for key, value in expected_metadata.items()):
                        # SQLite is authoritative; remove stale or tampered vectors.
                        self.vector_store.delete(memory_id)
                        continue
                    if self._matches(
                        memory,
                        requested_statuses,
                        category,
                        context,
                        include_unverified,
                    ):
                        results.append(self._result(memory, score))
                    if len(results) >= limit:
                        break
                if results:
                    return tuple(results)
            except Exception:
                logger.warning(
                    "Semantic memory retrieval unavailable; using approved "
                    "SQLite metadata retrieval."
                )

        memories = self.repository.list(status=None)
        results = [
            self._result(memory, 0.0)
            for memory in memories
            if self._matches(
                memory,
                requested_statuses,
                category,
                context,
                include_unverified,
            )
        ]
        return tuple(results[:limit])

    def record_feedback(
        self,
        memory_id: str,
        feedback_type: str,
        session_id: str | None = None,
        retrieval_event_id: str | None = None,
        explanation: str | None = None,
    ) -> MemoryFeedback:
        if feedback_type not in {
            "useful",
            "not_useful",
            "incorrect",
            "outdated",
            "contradicted",
        }:
            raise ValueError("Unsupported memory feedback type.")
        self._validate_safe_payload(
            {
                "explanation": explanation,
                "session_id": session_id,
                "retrieval_event_id": retrieval_event_id,
            }
        )
        feedback = MemoryFeedback(
            memory_id=memory_id,
            session_id=session_id,
            retrieval_event_id=retrieval_event_id,
            feedback_type=feedback_type,
            explanation=explanation,
        )
        self.repository.record_feedback(feedback)
        return feedback

    def rebuild_vector_index(self) -> dict[str, int]:
        if self.vector_store is None or self.embedding is None:
            raise MemoryError(
                "Vector rebuild requires both embedding and vector components."
            )
        eligible = [
            memory
            for memory in self.repository.list(status=None)
            if memory.status is MemoryLifecycle.APPROVED
            and (
                memory.expires_at is None
                or memory.expires_at > datetime.now(UTC)
            )
        ]
        eligible_ids = {memory.memory_id for memory in eligible}
        vector_ids = self.vector_store.ids()
        removed = 0
        for memory_id in vector_ids - eligible_ids:
            self.vector_store.delete(memory_id)
            removed += 1

        rebuilt = 0
        failed = 0
        for memory in eligible:
            try:
                memory.vector_indexed = False
                self.repository.update(memory)
                self._index_memory(memory, allow_model_change=True)
                rebuilt += 1
            except Exception:
                failed += 1
        return {
            "eligible": len(eligible),
            "rebuilt": rebuilt,
            "removed": removed,
            "failed": failed,
        }

    def get_memory_statistics(self) -> dict[str, int]:
        memories = self.repository.list(status=None)
        stats = {
            "total": len(memories),
            "approved": 0,
            "candidate": 0,
            "pending_review": 0,
            "rejected": 0,
            "superseded": 0,
            "expired": 0,
            "vector_indexed": 0,
        }
        for memory in memories:
            stats[memory.status.value] = stats.get(memory.status.value, 0) + 1
            if memory.vector_indexed:
                stats["vector_indexed"] += 1
        return stats

    def process_outbox(self) -> dict[str, int]:
        if not hasattr(self.repository, "pending_outbox"):
            raise MemoryError(
                "The memory repository does not support vector synchronization."
            )
        if self.embedding is None or self.vector_store is None:
            raise MemoryError(
                "Vector synchronization requires embedding and vector components."
            )
        processed = 0
        failed = 0
        for entry in self.repository.pending_outbox():
            memory_id = str(entry["memory_id"])
            memory = self.repository.get(memory_id)
            if memory is None:
                self.vector_store.delete(memory_id)
                continue
            if (
                memory.status is not MemoryLifecycle.APPROVED
                or memory.expires_at is not None
                and memory.expires_at <= datetime.now(UTC)
            ):
                self._remove_vector(memory_id)
                continue
            try:
                self._index_memory(memory, allow_model_change=True)
                processed += 1
            except Exception as error:
                failed += 1
                if hasattr(self.repository, "record_outbox_failure"):
                    self.repository.record_outbox_failure(
                        memory_id,
                        type(error).__name__,
                    )
                logger.warning(
                    "Memory vector synchronization failed for %s.",
                    memory_id,
                )
        return {"processed": processed, "failed": failed}

    def _required(self, memory_id: str) -> MemoryRecord:
        memory = self.repository.get(memory_id)
        if memory is None:
            raise MemoryNotFoundError(
                f"Memory '{memory_id}' does not exist."
            )
        return memory

    def _index_memory(
        self,
        memory: MemoryRecord,
        allow_model_change: bool = False,
    ) -> None:
        if self.embedding is None or self.vector_store is None:
            return
        current = self.repository.get(memory.memory_id)
        if (
            current is None
            or current.status is not MemoryLifecycle.APPROVED
            or current.expires_at is not None
            and current.expires_at <= datetime.now(UTC)
        ):
            self._remove_vector(memory.memory_id)
            return
        memory = current
        self._validate_safe_payload(memory.payload)
        text = self._search_text(memory)
        with self.repository.transaction():
            memory.vector_indexed = False
            self.repository.update(memory)
            if hasattr(self.repository, "add_outbox"):
                self.repository.add_outbox(memory, "upsert", text)
        embedding = self._embed_classified(
            text, memory.classification,
            session_id=next((p.session_id for p in memory.provenance if p.session_id), None),
            provenance={
                "customer_id": memory.customer_id,
                "engagement_id": memory.engagement_id,
            },
        )
        dimension = len(embedding)
        if not allow_model_change and (
            memory.embedding_model not in (None, self.embedding.model_name)
            or memory.embedding_dimension not in (None, dimension)
        ):
            raise MemoryError(
                "Embedding model or dimension changed; rebuild the memory "
                "index with a compatible model."
            )
        memory.embedding_model = self.embedding.model_name
        memory.embedding_dimension = dimension
        self.vector_store.upsert(
            memory.memory_id,
            text,
            embedding,
            {
                "category": memory.category.value,
                "status": memory.status.value,
                "verification_status": memory.verification_status.value,
                "classification": memory.classification.value,
                **{
                    f"context_{key}": str(value)
                    for key, value in memory.applicable_context.items()
                },
            },
        )
        if hasattr(self.repository, "mark_indexed"):
            self.repository.mark_indexed(memory)
        else:
            memory.vector_indexed = True
            memory.updated_at = datetime.now(UTC)
            self.repository.update(memory)

    def _remove_vector(self, memory_id: str) -> None:
        if self.vector_store is not None:
            self.vector_store.delete(memory_id)
        memory = self.repository.get(memory_id)
        if memory is not None:
            memory.vector_indexed = False
            with self.repository.transaction():
                self.repository.update(memory)
                if hasattr(self.repository, "clear_outbox"):
                    self.repository.clear_outbox(memory_id)

    def _embed_classified(
        self, text: str, classification: object, *,
        session_id: str | None = None, provenance: object | None = None,
    ) -> list[float]:
        classified = getattr(self.embedding, "embed_classified", None)
        if callable(classified):
            return classified(
                text, classification=classification, session_id=session_id,
                provenance=provenance,
            )
        return self.embedding.embed(text)

    def _matches(
        self,
        memory: MemoryRecord,
        statuses: tuple[MemoryLifecycle, ...],
        category: MemoryCategory | None,
        context: Mapping[str, object] | None,
        include_unverified: bool,
    ) -> bool:
        if memory.status not in statuses:
            return False
        if (
            memory.expires_at is not None
            and memory.expires_at <= datetime.now(UTC)
        ):
            return False
        if category is not None and memory.category is not category:
            return False
        if (
            not include_unverified
            and memory.verification_status is VerificationStatus.UNVERIFIED
            and memory.status is MemoryLifecycle.APPROVED
        ):
            return False
        if context:
            if not isinstance(context, Mapping):
                return False
            for key, value in context.items():
                if memory.applicable_context.get(key) != value:
                    return False
        else:
            return False
        return True

    def _search_text(self, memory: MemoryRecord) -> str:
        import json

        return json.dumps(
            {
                "category": memory.category.value,
                "payload": memory.payload,
                "context": memory.applicable_context,
            },
            sort_keys=True,
            ensure_ascii=False,
        )

    def _validate_context(self, context: Mapping[str, object]) -> None:
        if not isinstance(context, Mapping):
            raise MemoryError("Memory context must be a mapping.")
        allowed = set(context)
        if "*" in allowed or any(
            value is None
            or (isinstance(value, str) and (
                not value.strip() or "*" in value or "?" in value
            ))
            for value in context.values()
        ):
            raise MemoryError("Memory context cannot contain null or wildcard values.")
        if "customer_id" not in context or "engagement_id" not in context:
            raise MemoryError(
                "Engagement memories require both customer_id and engagement_id."
            )
        customer_id = context["customer_id"]
        engagement_id = context["engagement_id"]
        if not isinstance(customer_id, str) or not isinstance(engagement_id, str):
            raise MemoryError("Customer and engagement identifiers must be strings.")

    def _apply_context_fields(self, memory: MemoryRecord) -> None:
        if not memory.applicable_context:
            return
        self._validate_context(memory.applicable_context)
        memory.customer_id = str(memory.applicable_context["customer_id"])
        memory.engagement_id = str(memory.applicable_context["engagement_id"])

    def _validate_safe_payload(self, payload: Mapping[str, object]) -> None:
        forbidden = (
            "api_key",
            "authorization",
            "credential",
            "password",
            "secret",
            "token",
        )
        secret_patterns = (
            re.compile(r"(?i)\b(?:sk|pk|rk)-[A-Za-z0-9_-]{12,}\b"),
            re.compile(r"(?i)\bAKIA[A-Z0-9]{16}\b"),
            re.compile(r"(?i)\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
            re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~-]{12,}\b"),
            re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
            re.compile(r"(?i)\b(?:master[_-]?key|gateway[_-]?key)\s*[:=]\s*\S+"),
            re.compile(r"(?i)\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
            re.compile(r"(?i)\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp)s?://[^/\s:@]+:[^@\s]+@[^\s]+"),
            re.compile(r"(?i)\b(?:xox[baprs]-|hf_[A-Za-z0-9]{20,}|AIza[A-Za-z0-9_-]{35})"),
            re.compile(r"(?i)\b(?:ssh-(?:rsa|ed25519))\s+[A-Za-z0-9+/]{20,}={0,2}\b"),
        )

        def inspect(value: object) -> None:
            if isinstance(value, Mapping):
                for key, child in value.items():
                    key_text = str(key).lower()
                    if any(marker in key_text for marker in forbidden):
                        raise MemoryError(
                            "Memory payload contains a sensitive field name."
                        )
                    inspect(child)
            elif isinstance(value, (list, tuple)):
                for child in value:
                    inspect(child)
            elif isinstance(value, str):
                if any(pattern.search(value) for pattern in secret_patterns):
                    raise MemoryError(
                        "Memory payload contains a recognizable secret value."
                    )

        inspect(payload)

    def _content_digest(self, payload: Mapping[str, object]) -> str:
        canonical = json.dumps(
            payload,
            sort_keys=True,
            ensure_ascii=True,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def _result(
        self,
        memory: MemoryRecord,
        relevance_distance: float,
    ) -> dict[str, Any]:
        return {
            "memory_id": memory.memory_id,
            "category": memory.category.value,
            "content": memory.payload,
            "relevance_distance": relevance_distance,
            "verification_status": memory.verification_status.value,
            "provenance": [
                {
                    "source_type": provenance.source_type,
                    "source_id": provenance.source_id,
                    "session_id": provenance.session_id,
                    "evidence_id": provenance.evidence_id,
                    "execution_id": provenance.execution_id,
                    "original_timestamp": provenance.original_timestamp,
                }
                for provenance in memory.provenance
            ],
            "applicable_context": memory.applicable_context,
            "updated_at": memory.updated_at,
            "_similarity_is_not_confidence": True,
        }
