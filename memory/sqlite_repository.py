from __future__ import annotations

import sqlite3
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime

from persistence.serializers import (
    datetime_from_text,
    datetime_to_text,
    json_from_text,
    json_to_text,
)
from security.secret_detection import contains_sensitive_material
from security.classification import DataClassification, serialize_classification

from .domain import (
    MemoryCategory,
    MemoryFeedback,
    MemoryLifecycle,
    MemoryRecord,
    ProvenanceReference,
    VerificationStatus,
)
from .exceptions import MemoryError


class SQLiteMemoryRepository:
    def __init__(self, store: object) -> None:
        self._connection: sqlite3.Connection = store._connection
        self._store = store

    def transaction(self):
        return self._store.transaction()

    def transaction(self):
        return self._store.transaction()

    def _reject_sensitive(self, value: object) -> None:
        if contains_sensitive_material(value):
            raise MemoryError(
                "Memory persistence contains recognizable sensitive material."
            )
        forbidden_names = (
            "password",
            "passwd",
            "secret",
            "token",
            "api_key",
            "authorization",
            "private_key",
            "master_key",
        )
        patterns = (
            r"(?i)-----BEGIN .*PRIVATE KEY-----",
            r"(?i)\b(?:AKIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,}|"
            r"sk-[A-Za-z0-9_-]{12,}|Bearer\s+[A-Za-z0-9._~-]{12,})",
            r"(?i)\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b",
            r"(?i)\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp)s?://"
            r"[^/\s:@]+:[^@\s]+@[^\s]+",
            r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*[^\s,;]+",
            r"(?i)\b(?:client_secret|secret_access_key|aws_secret_access_key)\s*[:=]\s*[^\s,;]+",
            r"(?i)\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|hf_[A-Za-z0-9]{20,}|AIza[A-Za-z0-9_-]{35})\b",
            r"(?i)\bssh-(?:rsa|ed25519)\s+[A-Za-z0-9+/]{20,}={0,2}",
        )

        def inspect(item: object) -> None:
            if isinstance(item, Mapping):
                for key, child in item.items():
                    key_text = str(key).lower()
                    if any(marker in key_text for marker in forbidden_names):
                        raise MemoryError(
                            "Memory persistence contains a sensitive field name."
                        )
                    inspect(child)
            elif isinstance(item, (list, tuple)):
                for child in item:
                    inspect(child)
            elif isinstance(item, str):
                if any(re.search(pattern, item) for pattern in patterns):
                    raise MemoryError(
                        "Memory persistence contains recognizable secret material."
                    )

        inspect(value)

    def create(self, memory: MemoryRecord) -> None:
        try:
            self._reject_sensitive(memory.payload)
            self._reject_sensitive(memory.applicable_context)
            self._reject_sensitive(
                {
                    "provenance": [
                        {
                            "source_type": p.source_type,
                            "source_id": p.source_id,
                            "session_id": p.session_id,
                            "evidence_id": p.evidence_id,
                            "execution_id": p.execution_id,
                        }
                        for p in memory.provenance
                    ]
                }
            )
            self._connection.execute(
                """
                INSERT INTO memories(
                    memory_id, category, status, verification_status,
                    payload_json, confidence, applicable_context_json,
                    embedding_model, embedding_dimension, vector_indexed,
                    created_at, updated_at, expires_at, superseded_by,
                    content_version, content_digest,
                    customer_id, engagement_id, updated_by, classification
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    memory.memory_id,
                    memory.category.value,
                    memory.status.value,
                    memory.verification_status.value,
                    json_to_text(memory.payload),
                    memory.confidence,
                    json_to_text(memory.applicable_context),
                    memory.embedding_model,
                    memory.embedding_dimension,
                    int(memory.vector_indexed),
                    datetime_to_text(memory.created_at),
                    datetime_to_text(memory.updated_at),
                    datetime_to_text(memory.expires_at) if memory.expires_at else None,
                    memory.superseded_by,
                    memory.content_version,
                    memory.content_digest,
                    memory.customer_id,
                    memory.engagement_id,
                    memory.updated_by,
                    memory.classification.value,
                ),
            )
            for provenance in memory.provenance:
                self._connection.execute(
                    """
                    INSERT INTO memory_provenance(
                        memory_id, source_type, source_id, session_id,
                        evidence_id, execution_id, original_timestamp, created_at
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        memory.memory_id,
                        provenance.source_type,
                        provenance.source_id,
                        provenance.session_id,
                        provenance.evidence_id,
                        provenance.execution_id,
                        datetime_to_text(provenance.original_timestamp)
                        if provenance.original_timestamp
                        else None,
                        datetime_to_text(memory.created_at),
                    ),
                )
        except sqlite3.Error as error:
            raise MemoryError(f"Could not persist memory: {error}") from None

    def get(self, memory_id: str) -> MemoryRecord | None:
        row = self._connection.execute(
            "SELECT * FROM memories WHERE memory_id = ?", (memory_id,)
        ).fetchone()
        return self._row_to_memory(row) if row is not None else None

    def get_evidence(self, evidence_id: str) -> dict[str, object] | None:
        row = self._connection.execute(
            "SELECT evidence_id, session_id, content, evidence_type, "
            "metadata_json, provenance_json, classification FROM evidence_records "
            "WHERE evidence_id = ?",
            (evidence_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "evidence_id": row["evidence_id"],
            "session_id": row["session_id"],
            "content": row["content"],
            "evidence_type": row["evidence_type"],
            "metadata": json_from_text(row["metadata_json"]),
            "provenance": json_from_text(row["provenance_json"]),
            "classification": row["classification"],
        }

    def update(self, memory: MemoryRecord) -> None:
        self._reject_sensitive(memory.payload)
        self._reject_sensitive(memory.applicable_context)
        self._reject_sensitive(self._provenance_payload(memory))
        cursor = self._connection.execute(
            """
            UPDATE memories SET
                category = ?, status = ?, verification_status = ?,
                payload_json = ?, confidence = ?, applicable_context_json = ?,
                embedding_model = ?, embedding_dimension = ?, vector_indexed = ?,
                created_at = ?, updated_at = ?, expires_at = ?, superseded_by = ?,
                content_version = ?, content_digest = ?,
                customer_id = ?, engagement_id = ?, updated_by = ?,
                classification = ?
            WHERE memory_id = ?
            """,
            (
                memory.category.value,
                memory.status.value,
                memory.verification_status.value,
                json_to_text(memory.payload),
                memory.confidence,
                json_to_text(memory.applicable_context),
                memory.embedding_model,
                memory.embedding_dimension,
                int(memory.vector_indexed),
                datetime_to_text(memory.created_at),
                datetime_to_text(memory.updated_at),
                datetime_to_text(memory.expires_at) if memory.expires_at else None,
                memory.superseded_by,
                memory.content_version,
                memory.content_digest,
                memory.customer_id,
                memory.engagement_id,
                memory.updated_by,
                memory.classification.value,
                memory.memory_id,
            ),
        )
        if cursor.rowcount != 1:
            raise MemoryError(f"Memory '{memory.memory_id}' does not exist.")
        for provenance in memory.provenance:
            self._connection.execute(
                """
                INSERT OR IGNORE INTO memory_provenance(
                    memory_id, source_type, source_id, session_id,
                    evidence_id, execution_id, original_timestamp, created_at
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    memory.memory_id,
                    provenance.source_type,
                    provenance.source_id,
                    provenance.session_id,
                    provenance.evidence_id,
                    provenance.execution_id,
                    datetime_to_text(provenance.original_timestamp)
                    if provenance.original_timestamp
                    else None,
                    datetime_to_text(memory.updated_at),
                ),
            )

    def update_if_current(
        self,
        memory: MemoryRecord,
        expected_content_version: int,
    ) -> None:
        self._reject_sensitive(memory.payload)
        self._reject_sensitive(memory.applicable_context)
        self._reject_sensitive(self._provenance_payload(memory))
        cursor = self._connection.execute(
            """
            UPDATE memories SET
                category = ?, status = ?, verification_status = ?,
                payload_json = ?, confidence = ?, applicable_context_json = ?,
                embedding_model = ?, embedding_dimension = ?, vector_indexed = ?,
                created_at = ?, updated_at = ?, expires_at = ?, superseded_by = ?,
                content_version = ?, content_digest = ?,
                customer_id = ?, engagement_id = ?, updated_by = ?,
                classification = ?
            WHERE memory_id = ? AND content_version = ?
            """,
            (
                memory.category.value,
                memory.status.value,
                memory.verification_status.value,
                json_to_text(memory.payload),
                memory.confidence,
                json_to_text(memory.applicable_context),
                memory.embedding_model,
                memory.embedding_dimension,
                int(memory.vector_indexed),
                datetime_to_text(memory.created_at),
                datetime_to_text(memory.updated_at),
                datetime_to_text(memory.expires_at) if memory.expires_at else None,
                memory.superseded_by,
                memory.content_version,
                memory.content_digest,
                memory.customer_id,
                memory.engagement_id,
                memory.updated_by,
                memory.classification.value,
                memory.memory_id,
                expected_content_version,
            ),
        )
        if cursor.rowcount != 1:
            row = self._connection.execute(
                "SELECT content_version FROM memories WHERE memory_id = ?",
                (memory.memory_id,),
            ).fetchone()
            if row is None:
                raise MemoryError(f"Memory '{memory.memory_id}' does not exist.")
            raise MemoryError("Memory changed concurrently; reload and retry.")
        for provenance in memory.provenance:
            self._connection.execute(
                """
                INSERT OR IGNORE INTO memory_provenance(
                    memory_id, source_type, source_id, session_id,
                    evidence_id, execution_id, original_timestamp, created_at
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    memory.memory_id,
                    provenance.source_type,
                    provenance.source_id,
                    provenance.session_id,
                    provenance.evidence_id,
                    provenance.execution_id,
                    datetime_to_text(provenance.original_timestamp)
                    if provenance.original_timestamp
                    else None,
                    datetime_to_text(memory.updated_at),
                ),
            )

    def record_revision(
        self,
        *,
        memory_id: str,
        content_version: int,
        previous_status: MemoryLifecycle,
        new_status: MemoryLifecycle,
        previous_payload: Mapping[str, object],
        new_payload: Mapping[str, object],
        previous_context: Mapping[str, object],
        new_context: Mapping[str, object],
        change_reason: str | None,
        changed_by: str | None,
        classification: DataClassification = DataClassification.UNKNOWN,
    ) -> None:
        for value in (previous_payload, new_payload, previous_context, new_context):
            self._reject_sensitive(value)
        self._reject_sensitive(
            {"change_reason": change_reason, "changed_by": changed_by}
        )
        row = self._connection.execute(
            "SELECT 1 FROM memories WHERE memory_id = ?", (memory_id,)
        ).fetchone()
        if row is None:
            raise MemoryError(f"Memory '{memory_id}' does not exist.")
        self._connection.execute(
            """
            INSERT INTO memory_versions(
                memory_id, content_version, previous_status, new_status,
                previous_payload_json, new_payload_json,
                previous_context_json, new_context_json,
                change_reason, changed_by, created_at, classification
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                memory_id,
                content_version,
                previous_status.value,
                new_status.value,
                json_to_text(dict(previous_payload)),
                json_to_text(dict(new_payload)),
                json_to_text(dict(previous_context)),
                json_to_text(dict(new_context)),
                change_reason,
                changed_by,
                datetime_to_text(datetime.now(UTC)),
                serialize_classification(classification),
            ),
        )

    def list(self, status: str | None = None) -> tuple[MemoryRecord, ...]:
        if status is None:
            rows = self._connection.execute(
                "SELECT * FROM memories ORDER BY created_at"
            ).fetchall()
        else:
            rows = self._connection.execute(
                "SELECT * FROM memories WHERE status = ? ORDER BY created_at",
                (status,),
            ).fetchall()
        return tuple(
            memory for row in rows if (memory := self._row_to_memory(row)) is not None
        )

    def record_feedback(self, feedback: MemoryFeedback) -> None:
        self._reject_sensitive(
            {
                "explanation": feedback.explanation,
                "session_id": feedback.session_id,
                "retrieval_event_id": feedback.retrieval_event_id,
            }
        )
        if self.get(feedback.memory_id) is None:
            raise MemoryError(f"Memory '{feedback.memory_id}' does not exist.")
        memory = self.get(feedback.memory_id)
        try:
            self._connection.execute(
                """
                INSERT INTO memory_feedback(
                    feedback_id, memory_id, retrieval_event_id, session_id,
                    feedback_type, explanation, created_at
                    , classification
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    feedback.feedback_id,
                    feedback.memory_id,
                    feedback.retrieval_event_id,
                    feedback.session_id,
                    feedback.feedback_type,
                    feedback.explanation,
                    datetime_to_text(feedback.created_at),
                    serialize_classification(memory.classification),
                ),
            )
        except sqlite3.Error as error:
            raise MemoryError(f"Could not persist memory feedback: {error}") from None

    def add_outbox(
        self,
        memory: MemoryRecord,
        operation: str,
        indexed_payload: str,
    ) -> None:
        self._reject_sensitive(indexed_payload)
        self._connection.execute(
            """
            INSERT INTO memory_outbox(
                memory_id, operation, indexed_payload, embedding_model,
                embedding_dimension, created_at, attempts, last_error,
                classification
            ) VALUES(?, ?, ?, ?, ?, ?, 0, NULL, ?)
            ON CONFLICT(memory_id) DO UPDATE SET
                operation = excluded.operation,
                indexed_payload = excluded.indexed_payload,
                embedding_model = excluded.embedding_model,
                embedding_dimension = excluded.embedding_dimension,
                classification = excluded.classification,
                attempts = 0,
                last_error = NULL
            """,
            (
                memory.memory_id,
                operation,
                indexed_payload,
                memory.embedding_model,
                memory.embedding_dimension,
                datetime_to_text(memory.updated_at),
                memory.classification.value,
            ),
        )

    def mark_indexed(self, memory: MemoryRecord) -> None:
        now = datetime.now(memory.updated_at.tzinfo)
        with self._store.transaction():
            cursor = self._connection.execute(
                """
            UPDATE memories SET
                vector_indexed = 1,
                embedding_model = ?,
                embedding_dimension = ?,
                updated_at = ?
            WHERE memory_id = ? AND content_version = ?
            """,
                (
                    memory.embedding_model,
                    memory.embedding_dimension,
                    datetime_to_text(now),
                    memory.memory_id,
                    memory.content_version,
                ),
            )
            if cursor.rowcount != 1:
                raise MemoryError("Memory changed during vector synchronization.")
            memory.vector_indexed = True
            memory.updated_at = now
            self._connection.execute(
                "DELETE FROM memory_outbox WHERE memory_id = ?",
                (memory.memory_id,),
            )

    def clear_outbox(self, memory_id: str) -> None:
        self._connection.execute(
            "DELETE FROM memory_outbox WHERE memory_id = ?", (memory_id,)
        )

    def pending_outbox(self) -> tuple[dict[str, object], ...]:
        rows = self._connection.execute(
            "SELECT * FROM memory_outbox ORDER BY created_at"
        ).fetchall()
        return tuple(dict(row) for row in rows)

    def record_outbox_failure(self, memory_id: str, error: str) -> None:
        self._reject_sensitive(error)
        self._connection.execute(
            """
            UPDATE memory_outbox SET
                attempts = attempts + 1,
                last_error = ?
            WHERE memory_id = ?
            """,
            (error[:1000], memory_id),
        )

    def _row_to_memory(self, row: sqlite3.Row) -> MemoryRecord:
        provenance_rows = self._connection.execute(
            """
            SELECT * FROM memory_provenance
            WHERE memory_id = ?
            """,
            (row["memory_id"],),
        ).fetchall()
        provenance = tuple(
            ProvenanceReference(
                source_type=source["source_type"],
                source_id=source["source_id"],
                session_id=source["session_id"],
                evidence_id=source["evidence_id"],
                execution_id=source["execution_id"],
                original_timestamp=datetime_from_text(source["original_timestamp"])
                if source["original_timestamp"]
                else None,
            )
            for source in provenance_rows
        )
        return MemoryRecord(
            memory_id=row["memory_id"],
            category=MemoryCategory(row["category"]),
            status=MemoryLifecycle(row["status"]),
            verification_status=VerificationStatus(row["verification_status"]),
            payload=json_from_text(row["payload_json"]),
            confidence=row["confidence"],
            applicable_context=json_from_text(row["applicable_context_json"]),
            embedding_model=row["embedding_model"],
            embedding_dimension=row["embedding_dimension"],
            vector_indexed=bool(row["vector_indexed"]),
            created_at=datetime_from_text(row["created_at"]),
            updated_at=datetime_from_text(row["updated_at"]),
            expires_at=datetime_from_text(row["expires_at"])
            if row["expires_at"]
            else None,
            superseded_by=row["superseded_by"],
            provenance=provenance,
            content_version=row["content_version"],
            content_digest=row["content_digest"],
            customer_id=row["customer_id"],
            engagement_id=row["engagement_id"],
            updated_by=row["updated_by"],
            classification=row["classification"],
        )

    @staticmethod
    def _provenance_payload(memory: MemoryRecord) -> dict[str, object]:
        return {
            "provenance": [
                {
                    "source_type": p.source_type,
                    "source_id": p.source_id,
                    "session_id": p.session_id,
                    "evidence_id": p.evidence_id,
                    "execution_id": p.execution_id,
                }
                for p in memory.provenance
            ]
        }
