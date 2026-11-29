from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol

from core.models import Conversation, Evidence, EvidenceCollection, Message
from tools.contracts import ExecutionRecord


class SessionRepository(Protocol):
    def create_session(
        self,
        session_id: str,
        metadata: Mapping[str, Any] | None = None,
    ) -> None: ...

    def get_session(self, session_id: str) -> dict[str, Any] | None: ...

    def restore_conversation(self, session_id: str) -> Conversation: ...

    def persist_turn(
        self,
        session_id: str,
        user_message: Message,
        assistant_message: Message,
    ) -> None: ...

    def persist_message(self, session_id: str, message: Message) -> None: ...


class EvidenceRepository(Protocol):
    def persist_evidence(
        self,
        session_id: str,
        evidence: EvidenceCollection,
    ) -> None: ...


class AuditRecordRepository(Protocol):
    def persist_audit_record(self, record: ExecutionRecord) -> None: ...

    def update_audit_record(self, record: ExecutionRecord) -> None: ...

    def get_audit_record(self, execution_id: str) -> ExecutionRecord | None: ...

    def list_audit_records(
        self,
        session_id: str | None = None,
    ) -> tuple[ExecutionRecord, ...]: ...
