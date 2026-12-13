from __future__ import annotations

import sqlite3
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from core.models import Conversation, EvidenceCollection, Message, Role
from persistence.exceptions import PersistenceError
from persistence.migration_runner import migrate
from persistence.serializers import (
    datetime_from_text,
    datetime_to_text,
    json_from_text,
    json_to_text,
)
from security.egress_consent import validate_operator_approval
from security.execution_trust import _authorization_after_consumption
from security.secret_detection import contains_sensitive_material
from tools.audit_metadata import MAX_AUDIT_METADATA_BYTES, validate_audit_metadata
from tools.contracts import (
    ExecutionRecord,
    ExecutionStatus,
    PermissionDecision,
)


class SQLiteStore:
    def __init__(
        self,
        path: str | Path,
        timeout: float = 30.0,
        enable_foreign_keys: bool = True,
    ) -> None:
        resolved = Path(path)
        if not resolved.is_absolute():
            resolved = Path(__file__).resolve().parent.parent / resolved
        resolved.parent.mkdir(parents=True, exist_ok=True)
        self._path = resolved
        self._connection = sqlite3.connect(
            resolved,
            timeout=timeout,
            isolation_level=None,
        )
        self._connection.row_factory = sqlite3.Row
        self._connection.execute(
            "PRAGMA foreign_keys = ON"
            if enable_foreign_keys
            else "PRAGMA foreign_keys = OFF"
        )
        try:
            with self._connection:
                migrate(self._connection)
        except sqlite3.Error as error:
            self._connection.close()
            raise PersistenceError(
                f"Could not initialize SQLite database: {error}"
            ) from None
        try:
            resolved.chmod(0o600)
        except OSError:
            pass

    @contextmanager
    def transaction(self) -> Iterator[SQLiteStore]:
        try:
            self._connection.execute("BEGIN")
            yield self
            self._connection.execute("COMMIT")
        except Exception:
            if self._connection.in_transaction:
                self._connection.execute("ROLLBACK")
            raise

    def close(self) -> None:
        self._connection.close()

    def issue_egress_consent(
        self,
        *,
        consent_id: str,
        session_id: str,
        provider_id: str,
        destination: str,
        operation: str,
        payload_digest: str,
        expires_at: datetime,
        sanitized: bool = False,
        operator_approval: object | None = None,
    ) -> None:
        """Persist exact-payload Level 2 authorization without storing content."""
        now = datetime.now(UTC)
        if (
            not all(
                isinstance(value, str) and value.strip()
                for value in (
                    consent_id,
                    session_id,
                    provider_id,
                    destination,
                    operation,
                )
            )
            or len(payload_digest) != 64
            or any(char not in "0123456789abcdef" for char in payload_digest.lower())
            or expires_at <= now
        ):
            raise PersistenceError("Scoped egress consent is invalid or expired.")
        if not validate_operator_approval(
            operator_approval,
            session_id=session_id,
            provider_id=provider_id,
            destination=destination,
            operation=operation,
            payload_digest=payload_digest,
        ):
            raise PersistenceError("A trusted operator approval is required.")
        try:
            with self._connection:
                self._connection.execute(
                    "INSERT INTO egress_consents(consent_id, session_id, provider_id, destination, operation, payload_digest, classification, sanitized, created_at, expires_at, status) VALUES(?, ?, ?, ?, ?, ?, 'level_2', ?, ?, ?, 'active')",
                    (
                        consent_id,
                        session_id,
                        provider_id,
                        destination,
                        operation,
                        payload_digest,
                        int(sanitized),
                        datetime_to_text(now),
                        datetime_to_text(expires_at),
                    ),
                )
                self._connection.execute(
                    "INSERT INTO egress_consent_audit(audit_id, consent_id, event, occurred_at) VALUES(?, ?, 'issued', ?)",
                    (uuid4().hex, consent_id, datetime_to_text(now)),
                )
        except sqlite3.Error:
            raise PersistenceError("Could not persist scoped egress consent.") from None

    def consume_egress_consent(
        self,
        *,
        consent_id: str,
        session_id: str,
        provider_id: str,
        destination: str,
        operation: str,
        payload_digest: str,
        now: datetime | None = None,
    ) -> object | None:
        now = now or datetime.now(UTC)
        try:
            with self._connection:
                cursor = self._connection.execute(
                    "UPDATE egress_consents SET status='consumed', consumed_at=? WHERE consent_id=? AND session_id=? AND provider_id=? AND destination=? AND operation=? AND payload_digest=? AND classification='level_2' AND status='active' AND expires_at>?",
                    (
                        datetime_to_text(now),
                        consent_id,
                        session_id,
                        provider_id,
                        destination,
                        operation,
                        payload_digest,
                        datetime_to_text(now),
                    ),
                )
                if cursor.rowcount == 1:
                    self._connection.execute(
                        "INSERT INTO egress_consent_audit(audit_id, consent_id, event, occurred_at) VALUES(?, ?, 'consumed', ?)",
                        (uuid4().hex, consent_id, datetime_to_text(now)),
                    )
                    return _authorization_after_consumption(
                        consent_id=consent_id,
                        session_id=session_id,
                        provider_id=provider_id,
                        destination=destination,
                        operation=operation,
                        payload_digest=payload_digest,
                    )
                return None
        except sqlite3.Error:
            raise PersistenceError(
                "Could not atomically consume egress consent."
            ) from None

    def consume_matching_egress_consent(
        self,
        *,
        session_id: str,
        provider_id: str,
        destination: str,
        operation: str,
        payload_digest: str,
        now: datetime | None = None,
    ) -> object | None:
        now = now or datetime.now(UTC)
        try:
            with self._connection:
                row = self._connection.execute(
                    "SELECT consent_id FROM egress_consents WHERE session_id=? AND provider_id=? AND destination=? AND operation=? AND payload_digest=? AND classification='level_2' AND status='active' AND expires_at>? ORDER BY created_at LIMIT 1",
                    (
                        session_id,
                        provider_id,
                        destination,
                        operation,
                        payload_digest,
                        datetime_to_text(now),
                    ),
                ).fetchone()
                if row is None:
                    self._connection.execute(
                        "UPDATE egress_consents SET status='expired', consumed_at=? WHERE status='active' AND expires_at<=?",
                        (datetime_to_text(now), datetime_to_text(now)),
                    )
                    return None
                cursor = self._connection.execute(
                    "UPDATE egress_consents SET status='consumed', consumed_at=? WHERE consent_id=? AND status='active' AND expires_at>?",
                    (datetime_to_text(now), row["consent_id"], datetime_to_text(now)),
                )
                if cursor.rowcount != 1:
                    return None
                consent_id = str(row["consent_id"])
                self._connection.execute(
                    "INSERT INTO egress_consent_audit(audit_id, consent_id, event, occurred_at) VALUES(?, ?, 'consumed', ?)",
                    (uuid4().hex, consent_id, datetime_to_text(now)),
                )
                return _authorization_after_consumption(
                    consent_id=consent_id,
                    session_id=session_id,
                    provider_id=provider_id,
                    destination=destination,
                    operation=operation,
                    payload_digest=payload_digest,
                )
        except sqlite3.Error:
            raise PersistenceError(
                "Could not atomically consume matching egress consent."
            ) from None

    def create_pending_approval(
        self,
        *,
        approval_id: str,
        execution_id: str,
        session_id: str | None,
        tool_name: str,
        action: str | None,
        target: str | None,
        scope_id: str | None,
        operation_fingerprint: str,
        arguments_digest: str,
        created_at: datetime,
        expires_at: datetime,
        limit: int,
    ) -> None:
        if limit <= 0:
            raise PersistenceError("Pending approval limit must be positive.")
        try:
            with self._connection:
                self._connection.execute(
                    """
                    UPDATE pending_approvals
                    SET status = 'expired', consumed_at = ?
                    WHERE status = 'pending' AND expires_at < ?
                    """,
                    (
                        datetime_to_text(created_at),
                        datetime_to_text(created_at),
                    ),
                )
                count = self._connection.execute(
                    """
                    SELECT COUNT(*) FROM pending_approvals
                    WHERE status = 'pending'
                    """
                ).fetchone()[0]
                if count >= limit:
                    raise PersistenceError("Pending approval limit exceeded.")
                self._connection.execute(
                    """
                    INSERT INTO pending_approvals(
                        approval_id, execution_id, session_id, tool_name,
                        action, target, scope_id, operation_fingerprint,
                        arguments_digest, created_at, expires_at, status
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')
                    """,
                    (
                        approval_id,
                        execution_id,
                        session_id,
                        tool_name,
                        action,
                        target,
                        scope_id,
                        operation_fingerprint,
                        arguments_digest,
                        datetime_to_text(created_at),
                        datetime_to_text(expires_at),
                    ),
                )
        except sqlite3.Error:
            raise PersistenceError("Could not persist pending approval.") from None

    def consume_pending_approval(
        self,
        *,
        approval_id: str,
        session_id: str | None,
        operation_fingerprint: str,
        arguments_digest: str,
        now: datetime,
        ttl_seconds: float,
    ) -> bool:
        try:
            with self._connection:
                cursor = self._connection.execute(
                    """
                    UPDATE pending_approvals
                    SET status = 'consumed', consumed_at = ?
                    WHERE approval_id = ?
                      AND session_id = ?
                      AND operation_fingerprint = ?
                      AND arguments_digest = ?
                      AND status = 'pending'
                      AND expires_at > ?
                    """,
                    (
                        datetime_to_text(now),
                        approval_id,
                        session_id,
                        operation_fingerprint,
                        arguments_digest,
                        datetime_to_text(now),
                    ),
                )
                if cursor.rowcount != 1:
                    return False
                row = self._connection.execute(
                    """
                    SELECT scope_id, tool_name
                    FROM pending_approvals
                    WHERE approval_id = ?
                    """,
                    (approval_id,),
                ).fetchone()
                grant_id = uuid4().hex
                self._connection.execute(
                    """
                    INSERT INTO approval_grants(
                        grant_id, approval_id, session_id,
                        operation_fingerprint, scope_id, arguments_digest,
                        created_at, expires_at, consumed_at, status
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 'consumed')
                    """,
                    (
                        grant_id,
                        approval_id,
                        session_id,
                        operation_fingerprint,
                        row["scope_id"] if row is not None else None,
                        arguments_digest,
                        datetime_to_text(now),
                        datetime_to_text(
                            now.fromtimestamp(
                                now.timestamp() + ttl_seconds,
                                tz=UTC,
                            )
                        ),
                        datetime_to_text(now),
                    ),
                )
                return True
        except sqlite3.Error:
            raise PersistenceError("Could not atomically consume approval.") from None

    def invalidate_pending_approvals_on_restart(
        self,
        now: datetime,
    ) -> int:
        try:
            cursor = self._connection.execute(
                """
                UPDATE pending_approvals
                SET status = 'invalidated', consumed_at = ?
                WHERE status = 'pending'
                """,
                (datetime_to_text(now),),
            )
            return cursor.rowcount
        except sqlite3.Error:
            raise PersistenceError("Could not invalidate pending approvals.") from None

    def create_session(
        self,
        session_id: str,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        if contains_sensitive_material(metadata or {}):
            raise PersistenceError("Session metadata contains sensitive material.")
        now = datetime_to_text(datetime.now(UTC))
        try:
            self._connection.execute(
                """
                INSERT INTO sessions(
                    session_id, created_at, updated_at, status, metadata_json
                ) VALUES(?, ?, ?, 'active', ?)
                """,
                (
                    session_id,
                    now,
                    now,
                    json_to_text(dict(metadata or {})),
                ),
            )
        except sqlite3.Error as error:
            raise PersistenceError(
                f"Could not create persistent session: {error}"
            ) from None

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        row = self._connection.execute(
            """
            SELECT session_id, created_at, updated_at, status, metadata_json
            FROM sessions WHERE session_id = ?
            """,
            (session_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "session_id": row["session_id"],
            "created_at": datetime_from_text(row["created_at"]),
            "updated_at": datetime_from_text(row["updated_at"]),
            "status": row["status"],
            "metadata": json_from_text(row["metadata_json"]),
        }

    def restore_conversation(self, session_id: str) -> Conversation:
        if self.get_session(session_id) is None:
            raise PersistenceError(f"Persistent session '{session_id}' does not exist.")
        rows = self._connection.execute(
            """
            SELECT message_id, role, content, position, created_at, metadata_json,
                   classification
            FROM messages
            WHERE session_id = ?
            ORDER BY position ASC
            """,
            (session_id,),
        ).fetchall()
        conversation = Conversation()
        for row in rows:
            conversation.add(
                Message(
                    message_id=row["message_id"],
                    role=Role(row["role"]),
                    content=row["content"],
                    created_at=datetime_from_text(row["created_at"]),
                    metadata=json_from_text(row["metadata_json"]),
                    classification=row["classification"],
                )
            )
        return conversation

    def persist_message(self, session_id: str, message: Message) -> None:
        if self.get_session(session_id) is None:
            raise PersistenceError(
                f"Cannot persist message for missing session '{session_id}'."
            )
        position_row = self._connection.execute(
            """
            SELECT COALESCE(MAX(position) + 1, 0)
            FROM messages WHERE session_id = ?
            """,
            (session_id,),
        ).fetchone()
        position = position_row[0]
        try:
            self._connection.execute(
                """
                INSERT INTO messages(
                    message_id, session_id, role, content, position,
                    created_at, metadata_json, classification
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    message.message_id,
                    session_id,
                    message.role.value,
                    message.content,
                    position,
                    datetime_to_text(message.created_at),
                    json_to_text(message.metadata),
                    message.classification.value,
                ),
            )
            self._touch_session(session_id)
        except sqlite3.Error as error:
            raise PersistenceError(
                f"Could not persist conversation message: {error}"
            ) from None

    def persist_turn(
        self,
        session_id: str,
        user_message: Message,
        assistant_message: Message,
    ) -> None:
        self.persist_message(session_id, user_message)
        self.persist_message(session_id, assistant_message)

    def persist_evidence(
        self,
        session_id: str,
        evidence_collection: EvidenceCollection,
    ) -> None:
        if self.get_session(session_id) is None:
            raise PersistenceError(
                f"Cannot persist evidence for missing session '{session_id}'."
            )
        for evidence in evidence_collection:
            if contains_sensitive_material(
                {
                    "content": evidence.content,
                    "source": evidence.source,
                    "title": evidence.title,
                    "metadata": evidence.metadata,
                    "provenance": evidence.provenance,
                }
            ):
                raise PersistenceError("Evidence contains sensitive material.")
            try:
                self._connection.execute(
                    """
                    INSERT OR IGNORE INTO evidence_records(
                        evidence_id, session_id, source, title, content,
                        collected_at, evidence_type, metadata_json,
                        provenance_json, classification, status
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        evidence.evidence_id,
                        session_id,
                        evidence.source,
                        evidence.title,
                        evidence.content,
                        datetime_to_text(evidence.created_at),
                        evidence.evidence_type,
                        json_to_text(evidence.metadata),
                        json_to_text(evidence.provenance),
                        evidence.classification.value,
                        evidence.status.value,
                    ),
                )
            except sqlite3.Error as error:
                raise PersistenceError(
                    f"Could not persist evidence record: {error}"
                ) from None
        self._touch_session(session_id)

    def persist_audit_record(self, record: ExecutionRecord) -> None:
        try:
            audit_metadata = validate_audit_metadata(record.audit_metadata)
        except (TypeError, ValueError, RecursionError):
            raise PersistenceError(
                "Audit metadata is invalid or contains sensitive material."
            ) from None
        if contains_sensitive_material(
            {
                "output": record.output,
                "error": record.error,
                "provenance": record.provenance,
            }
        ):
            raise PersistenceError("Audit record contains sensitive material.")
        self._ensure_audit_session(record.session_id)
        try:
            self._connection.execute(
                """
                INSERT INTO tool_execution_records(
                    execution_id, session_id, tool_name, action, target,
                    scope_id, status, permission_decision, approval_reference,
                    started_at, completed_at, output_json, error, provenance,
                    parameter_fingerprint, scope_targets_json, classification,
                    audit_metadata_json
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.execution_id,
                    record.session_id,
                    record.tool_name,
                    record.action,
                    record.target,
                    record.scope_id,
                    record.status.value,
                    record.permission_decision.value,
                    record.approval_reference,
                    datetime_to_text(record.started_at),
                    datetime_to_text(record.completed_at)
                    if record.completed_at
                    else None,
                    json_to_text(dict(record.output))
                    if record.output is not None
                    else None,
                    record.error,
                    record.provenance,
                    record.parameter_fingerprint,
                    json_to_text(list(record.scope_targets)),
                    record.classification.value,
                    json_to_text(audit_metadata),
                ),
            )
        except sqlite3.Error as error:
            raise PersistenceError(
                f"Could not persist tool audit record: {error}"
            ) from None

    def update_audit_record(self, record: ExecutionRecord) -> None:
        try:
            audit_metadata = validate_audit_metadata(record.audit_metadata)
        except (TypeError, ValueError, RecursionError):
            raise PersistenceError(
                "Audit metadata is invalid or contains sensitive material."
            ) from None
        self._ensure_audit_session(record.session_id)
        try:
            cursor = self._connection.execute(
                """
                UPDATE tool_execution_records SET
                    session_id = ?, tool_name = ?, action = ?, target = ?,
                    scope_id = ?, status = ?, permission_decision = ?,
                    approval_reference = ?, started_at = ?, completed_at = ?,
                    output_json = ?, error = ?, provenance = ?,
                    parameter_fingerprint = ?, scope_targets_json = ?
                    , classification = ?, audit_metadata_json = ?
                WHERE execution_id = ?
                """,
                (
                    record.session_id,
                    record.tool_name,
                    record.action,
                    record.target,
                    record.scope_id,
                    record.status.value,
                    record.permission_decision.value,
                    record.approval_reference,
                    datetime_to_text(record.started_at),
                    datetime_to_text(record.completed_at)
                    if record.completed_at
                    else None,
                    json_to_text(dict(record.output))
                    if record.output is not None
                    else None,
                    record.error,
                    record.provenance,
                    record.parameter_fingerprint,
                    json_to_text(list(record.scope_targets)),
                    record.classification.value,
                    json_to_text(audit_metadata),
                    record.execution_id,
                ),
            )
            if cursor.rowcount != 1:
                raise PersistenceError(
                    f"Tool audit record '{record.execution_id}' does not exist."
                )
        except sqlite3.Error as error:
            raise PersistenceError(
                f"Could not update tool audit record: {error}"
            ) from None

    def get_audit_record(self, execution_id: str) -> ExecutionRecord | None:
        row = self._connection.execute(
            """
            SELECT * FROM tool_execution_records
            WHERE execution_id = ?
            """,
            (execution_id,),
        ).fetchone()
        return self._audit_record_from_row(row) if row is not None else None

    def list_audit_records(
        self,
        session_id: str | None = None,
    ) -> tuple[ExecutionRecord, ...]:
        if session_id is None:
            rows = self._connection.execute(
                "SELECT * FROM tool_execution_records ORDER BY started_at"
            ).fetchall()
        else:
            rows = self._connection.execute(
                """
                SELECT * FROM tool_execution_records
                WHERE session_id = ? ORDER BY started_at
                """,
                (session_id,),
            ).fetchall()
        return tuple(
            record
            for row in rows
            if (record := self._audit_record_from_row(row)) is not None
        )

    def _touch_session(self, session_id: str) -> None:
        self._connection.execute(
            "UPDATE sessions SET updated_at = ? WHERE session_id = ?",
            (datetime_to_text(datetime.now(UTC)), session_id),
        )

    def _ensure_audit_session(self, session_id: str | None) -> None:
        if session_id is not None and self.get_session(session_id) is None:
            self.create_session(session_id, {"created_for": "tool_audit"})

    def _audit_record_from_row(
        self,
        row: sqlite3.Row,
    ) -> ExecutionRecord:
        output = (
            json_from_text(row["output_json"])
            if row["output_json"] is not None
            else None
        )
        try:
            audit_metadata_text = row["audit_metadata_json"]
            if (
                not isinstance(audit_metadata_text, str)
                or len(audit_metadata_text.encode("utf-8")) > MAX_AUDIT_METADATA_BYTES
            ):
                raise ValueError("Stored audit metadata exceeds the size limit.")
            audit_metadata = validate_audit_metadata(
                json_from_text(audit_metadata_text)
            )
        except (TypeError, ValueError, RecursionError, UnicodeEncodeError) as error:
            raise PersistenceError(
                "Stored audit metadata is invalid or contains sensitive material."
            ) from error
        return ExecutionRecord(
            execution_id=row["execution_id"],
            session_id=row["session_id"],
            tool_name=row["tool_name"],
            action=row["action"],
            target=row["target"],
            scope_id=row["scope_id"],
            status=ExecutionStatus(row["status"]),
            permission_decision=PermissionDecision(row["permission_decision"]),
            approval_reference=row["approval_reference"],
            started_at=datetime_from_text(row["started_at"]),
            completed_at=datetime_from_text(row["completed_at"])
            if row["completed_at"] is not None
            else None,
            output=output,
            error=row["error"],
            provenance=row["provenance"],
            parameter_fingerprint=row["parameter_fingerprint"],
            scope_targets=tuple(json_from_text(row["scope_targets_json"])),
            audit_metadata=audit_metadata or None,
        )
