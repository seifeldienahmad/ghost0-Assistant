from datetime import UTC, datetime

from core.models import Conversation, Evidence, EvidenceCollection
from tools.contracts import ExecutionRecord

from .domain import (
    MemoryCategory,
    MemoryLifecycle,
    MemoryRecord,
    ProvenanceReference,
    VerificationStatus,
)


def session_candidate(
    conversation: Conversation,
    session_id: str,
) -> MemoryRecord:
    last = conversation.messages[-1] if conversation.messages else None
    payload = {
        "summary": last.content if last is not None else "",
        "message_count": len(conversation.messages),
    }
    return MemoryRecord(
        memory_id="",
        category=MemoryCategory.EPISODIC,
        status=MemoryLifecycle.CANDIDATE,
        payload=payload,
        provenance=(
            ProvenanceReference(
                source_type="session",
                source_id=session_id,
                session_id=session_id,
                original_timestamp=datetime.now(UTC),
            ),
        ),
    )


def evidence_candidate(
    evidence: Evidence,
    session_id: str,
) -> MemoryRecord:
    return MemoryRecord(
        memory_id="",
        category=MemoryCategory.EPISODIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={
            "observation": evidence.content,
            "title": evidence.title,
            "evidence_type": evidence.evidence_type,
        },
        provenance=(
            ProvenanceReference(
                source_type="evidence",
                source_id=evidence.evidence_id,
                session_id=session_id,
                evidence_id=evidence.evidence_id,
                original_timestamp=evidence.created_at,
            ),
        ),
    )


def execution_candidate(record: ExecutionRecord) -> MemoryRecord:
    return MemoryRecord(
        memory_id="",
        category=MemoryCategory.EPISODIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={
            "attempt": record.action or record.tool_name,
            "tool_name": record.tool_name,
            "target": record.target,
            "execution_status": record.status.value,
            "finding_verification": "unverified",
            "task_success": record.status.value,
        },
        provenance=(
            ProvenanceReference(
                source_type="tool_execution",
                source_id=record.execution_id,
                session_id=record.session_id,
                execution_id=record.execution_id,
                original_timestamp=record.started_at,
            ),
        ),
        verification_status=VerificationStatus.UNVERIFIED,
    )
