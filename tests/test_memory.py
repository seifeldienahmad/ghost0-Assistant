from datetime import UTC, datetime

import pytest

from core.models import (
    Conversation,
    Evidence,
    EvidenceCollection,
    Message,
    Role,
)
from persistence.sqlite_store import SQLiteStore
from memory.chroma_vector_store import ChromaVectorStore
from memory.domain import (
    MemoryCategory,
    MemoryLifecycle,
    MemoryRecord,
    ProvenanceReference,
    VerificationStatus,
)
from memory.exceptions import InvalidMemoryTransitionError
from memory.exceptions import MemoryError
from memory.sqlite_repository import SQLiteMemoryRepository
from memory.service import MemoryService
from tools.contracts import (
    ExecutionRecord,
    ExecutionStatus,
    PermissionDecision,
)


class MockEmbedding:
    model_name = "mock-embedding"
    dimension = 3

    def embed(self, text):
        return [float(len(text) % 10), 0.25, 1.0]


class MockVectorStore:
    def __init__(self):
        self.values = {}

    def upsert(self, memory_id, text, embedding, metadata):
        self.values[memory_id] = (text, list(embedding), dict(metadata))

    def query(self, embedding, limit, filters=None):
        matches = []
        for memory_id, (_, _, metadata) in self.values.items():
            if filters:
                if "status" in filters and metadata.get("status") != filters["status"]:
                    continue
                if "category" in filters and metadata.get("category") != filters["category"]:
                    continue
            matches.append((memory_id, 0.1))
        return tuple(matches[:limit])

    def delete(self, memory_id):
        self.values.pop(memory_id, None)

    def ids(self):
        return set(self.values)

    def close(self):
        pass


def test_memory_categories_lifecycle_and_explicit_approval(tmp_path):
    store = SQLiteStore(tmp_path / "memory.db")
    repository = SQLiteMemoryRepository(store)
    service = MemoryService(repository)
    memory = MemoryRecord(
        memory_id="memory-1",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"fact": "HTTP uses TCP"},
        provenance=(
            ProvenanceReference(
                source_type="explicit",
                source_id="source-1",
            ),
        ),
        applicable_context={
            "customer_id": "customer-1",
            "engagement_id": "engagement-1",
        },
    )
    repository.create(memory)

    assert service.get_memory("memory-1").status is MemoryLifecycle.CANDIDATE
    approved = service.approve_memory("memory-1", 0.7)
    assert approved.status is MemoryLifecycle.APPROVED
    assert approved.verification_status is VerificationStatus.UNVERIFIED

    with pytest.raises(InvalidMemoryTransitionError):
        service.approve_memory("memory-1")
    store.close()


def test_candidate_from_completed_session_is_not_approved(tmp_path):
    store = SQLiteStore(tmp_path / "memory.db")
    service = MemoryService(SQLiteMemoryRepository(store))
    conversation = Conversation()
    conversation.add(Message(Role.USER, "What is HTTP"))
    conversation.add(Message(Role.ASSISTANT, "HTTP is an application protocol"))

    candidate = service.create_candidate(conversation, "session-1")

    assert candidate.category is MemoryCategory.EPISODIC
    assert candidate.status is MemoryLifecycle.CANDIDATE
    assert candidate.verification_status is VerificationStatus.UNVERIFIED
    assert candidate.provenance[0].session_id == "session-1"
    store.close()


def test_candidate_from_evidence_and_failed_execution(tmp_path):
    store = SQLiteStore(tmp_path / "memory.db")
    service = MemoryService(SQLiteMemoryRepository(store))
    evidence = Evidence(
        evidence_id="evidence-1",
        content="Port 443 responded",
        source="https://example.test",
    )
    evidence_candidate = service.create_candidate(evidence, "session-1")

    failed = ExecutionRecord(
        execution_id="execution-1",
        session_id="session-1",
        tool_name="mock.scan",
        action="scan",
        target="host-a",
        scope_id="scope-1",
        status=ExecutionStatus.FAILED,
        permission_decision=PermissionDecision.AUTHORIZED,
        approval_reference=None,
        started_at=datetime.now(UTC),
        completed_at=datetime.now(UTC),
        output=None,
        error="timeout",
        provenance="registered-tool:mock.scan",
        parameter_fingerprint="fingerprint",
        scope_targets=("host-a",),
    )
    execution_candidate = service.create_candidate(failed, "session-1")

    assert evidence_candidate.status is MemoryLifecycle.CANDIDATE
    assert execution_candidate.payload["execution_status"] == "failed"
    assert execution_candidate.verification_status is VerificationStatus.UNVERIFIED
    store.close()


def test_successful_execution_is_not_automatically_verified(tmp_path):
    store = SQLiteStore(tmp_path / "memory.db")
    service = MemoryService(SQLiteMemoryRepository(store))
    record = ExecutionRecord(
        execution_id="execution-2",
        session_id="session-1",
        tool_name="mock.scan",
        action="scan",
        target="host-a",
        scope_id="scope-1",
        status=ExecutionStatus.SUCCEEDED,
        permission_decision=PermissionDecision.AUTHORIZED,
        approval_reference=None,
        started_at=datetime.now(UTC),
        completed_at=datetime.now(UTC),
        output={"answer": "result"},
        error=None,
        provenance="registered-tool:mock.scan",
        parameter_fingerprint="fingerprint",
        scope_targets=("host-a",),
    )

    candidate = service.create_candidate(record, "session-1")
    assert candidate.payload["finding_verification"] == "unverified"
    assert candidate.verification_status is VerificationStatus.UNVERIFIED
    store.close()


def test_retrieval_feedback_supersession_and_expiration(tmp_path):
    store = SQLiteStore(tmp_path / "memory.db")
    repository = SQLiteMemoryRepository(store)
    vectors = MockVectorStore()
    service = MemoryService(repository, MockEmbedding(), vectors)
    first = MemoryRecord(
        memory_id="memory-1",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "Verified fact"},
        applicable_context={
            "customer_id": "customer-1",
            "engagement_id": "engagement-1",
        },
    )
    second = MemoryRecord(
        memory_id="memory-2",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "New fact"},
        applicable_context={
            "customer_id": "customer-1",
            "engagement_id": "engagement-1",
        },
    )
    repository.create(first)
    repository.create(second)
    service.approve_memory("memory-1", 0.9)
    service.approve_memory("memory-2", 0.95)

    results = service.retrieve_memories(
        "fact",
        context={
            "customer_id": "customer-1",
            "engagement_id": "engagement-1",
        },
        include_unverified=True,
    )
    assert {item["memory_id"] for item in results} == {"memory-1", "memory-2"}
    assert "_similarity_is_not_confidence" in results[0]

    feedback = service.record_feedback(
        "memory-1",
        "contradicted",
        session_id="session-1",
        explanation="New evidence disputes it.",
    )
    assert feedback.memory_id == "memory-1"
    service.supersede_memory("memory-1", "memory-2")
    assert service.get_memory("memory-1").status is MemoryLifecycle.SUPERSEDED
    assert "memory-1" not in vectors.ids()

    service.expire_memory("memory-2")
    assert service.get_memory("memory-2").status is MemoryLifecycle.EXPIRED
    assert "memory-2" not in vectors.ids()
    store.close()


def test_vector_rebuild_is_idempotent_and_removes_orphans(tmp_path):
    store = SQLiteStore(tmp_path / "memory.db")
    repository = SQLiteMemoryRepository(store)
    vectors = MockVectorStore()
    service = MemoryService(repository, MockEmbedding(), vectors)
    memory = MemoryRecord(
        memory_id="memory-1",
        category=MemoryCategory.PROCEDURAL,
        status=MemoryLifecycle.CANDIDATE,
        payload={"steps": ["step one"]},
        applicable_context={
            "customer_id": "customer-1",
            "engagement_id": "engagement-1",
        },
    )
    repository.create(memory)
    service.approve_memory("memory-1")
    service.rebuild_vector_index()
    service.rebuild_vector_index()

    assert vectors.ids() == {"memory-1"}
    vectors.upsert("orphan", "orphan", [1.0, 2.0, 3.0], {})
    report = service.rebuild_vector_index()
    assert report["removed"] == 1
    assert "orphan" not in vectors.ids()
    store.close()


def test_memory_payload_rejects_sensitive_field_names(tmp_path):
    store = SQLiteStore(tmp_path / "memory.db")
    repository = SQLiteMemoryRepository(store)
    service = MemoryService(repository)
    memory = MemoryRecord(
        memory_id="memory-secret",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "safe"},
    )
    repository.create(memory)

    with pytest.raises(MemoryError, match="sensitive field"):
        service.classify_candidate(
            "memory-secret",
            MemoryCategory.SEMANTIC,
            payload={"api_key": "sensitive"},
            expected_content_version=1,
        )

    store.close()


def test_secret_values_nested_lists_and_free_text_are_rejected(tmp_path):
    store = SQLiteStore(tmp_path / "memory.db")
    service = MemoryService(SQLiteMemoryRepository(store))
    base = MemoryRecord(
        memory_id="memory-secret-value",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "safe"},
    )
    service.repository.create(base)

    with pytest.raises(MemoryError, match="recognizable secret"):
        service.classify_candidate(
            "memory-secret-value",
            MemoryCategory.SEMANTIC,
            payload={
                "claim": "rotation note",
                "nested": [{"note": "Authorization Bearer eyJabc123456789"}],
            },
            expected_content_version=1,
        )
    store.close()


def test_approval_does_not_verify_and_edit_resets_review(tmp_path):
    store = SQLiteStore(tmp_path / "memory.db")
    repository = SQLiteMemoryRepository(store)
    service = MemoryService(repository)
    memory = MemoryRecord(
        memory_id="memory-versioned",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "original"},
        applicable_context={
            "customer_id": "customer-1",
            "engagement_id": "engagement-1",
        },
    )
    repository.create(memory)
    approved = service.approve_memory("memory-versioned")
    assert approved.verification_status is VerificationStatus.UNVERIFIED

    store.create_session("session-1")
    store.persist_evidence(
        "session-1",
        EvidenceCollection([
            Evidence(
                evidence_id="evidence-1",
                content="Independent support",
                source="fixture",
                metadata={
                    "customer_id": "customer-1",
                    "engagement_id": "engagement-1",
                },
                provenance={
                    "customer_id": "customer-1",
                    "engagement_id": "engagement-1",
                },
            )
        ]),
    )

    verified = service.verify_memory(
        "memory-versioned",
        evidence_ids=("evidence-1",),
        confidence=0.9,
    )
    assert verified.verification_status is VerificationStatus.VERIFIED

    edited = service.update_memory(
        "memory-versioned",
        payload={"claim": "changed"},
        expected_content_version=2,
    )
    assert edited.status is MemoryLifecycle.PENDING_REVIEW
    assert edited.verification_status is VerificationStatus.UNVERIFIED
    assert edited.content_version == 3
    assert repository.get("memory-versioned").content_version == 3
    store.close()


def test_memory_outbox_retries_and_records_failure(tmp_path):
    store = SQLiteStore(tmp_path / "memory.db")
    repository = SQLiteMemoryRepository(store)

    class FailingEmbedding(MockEmbedding):
        def embed(self, text):
            raise RuntimeError("embedding unavailable")

    service = MemoryService(
        repository,
        FailingEmbedding(),
        MockVectorStore(),
    )
    memory = MemoryRecord(
        memory_id="memory-outbox",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "retry later"},
        applicable_context={
            "customer_id": "customer-1",
            "engagement_id": "engagement-1",
        },
    )
    repository.create(memory)

    with pytest.raises(RuntimeError, match="embedding unavailable"):
        service.approve_memory("memory-outbox")

    result = service.process_outbox()
    assert result["failed"] == 1
    pending = repository.pending_outbox()
    assert len(pending) == 1
    assert pending[0]["attempts"] == 1
    assert pending[0]["last_error"] == "RuntimeError"
    store.close()


def test_chroma_persistence_and_delete(tmp_path):
    chromadb = pytest.importorskip("chromadb")
    service_store = ChromaVectorStore(
        tmp_path / "chroma",
        "test_memories",
    )
    embedding = [0.1, 0.2, 0.3]
    service_store.upsert(
        "memory-1",
        "HTTP application protocol",
        embedding,
        {"category": "semantic", "status": "approved"},
    )
    assert "memory-1" in service_store.ids()
    service_store.upsert(
        "memory-1",
        "HTTP application protocol",
        embedding,
        {"category": "semantic", "status": "approved"},
    )
    assert service_store.ids() == {"memory-1"}
    service_store.delete("memory-1")
    assert service_store.ids() == set()


def test_real_chroma_sqlite_outbox_memory_lifecycle(tmp_path):
    pytest.importorskip("chromadb")
    store = SQLiteStore(tmp_path / "integrated-memory.db")
    repository = SQLiteMemoryRepository(store)
    vectors = ChromaVectorStore(tmp_path / "integrated-chroma", "lifecycle")
    service = MemoryService(repository, MockEmbedding(), vectors)
    context = {"customer_id": "customer-a", "engagement_id": "engagement-a"}

    def candidate(memory_id, claim):
        return MemoryRecord(
            memory_id=memory_id,
            category=MemoryCategory.SEMANTIC,
            status=MemoryLifecycle.CANDIDATE,
            payload={"claim": claim},
            applicable_context=context,
        )

    repository.create(candidate("approved", "approved claim"))
    service.approve_memory("approved")
    assert "approved" in vectors.ids()
    assert service.retrieve_memories(
        "approved claim", context=context, include_unverified=True
    )[0]["memory_id"] == "approved"

    service.reject_memory("approved")
    assert "approved" not in vectors.ids()
    assert service.retrieve_memories(
        "approved claim", context=context, include_unverified=True
    ) == ()

    repository.create(candidate("expired", "expired claim"))
    service.approve_memory("expired")
    service.expire_memory("expired")
    assert "expired" not in vectors.ids()

    repository.create(candidate("old", "old claim"))
    repository.create(candidate("replacement", "replacement claim"))
    service.approve_memory("old")
    service.approve_memory("replacement")
    service.supersede_memory("old", "replacement")
    assert "old" not in vectors.ids()

    old = repository.get("approved")
    repository.add_outbox(old, "upsert", "stale approved vector")
    assert service.process_outbox()["failed"] == 0
    assert "approved" not in vectors.ids()

    vectors.upsert("orphan", "orphan", [0.1, 0.2, 0.3], {"status": "approved"})
    result = service.rebuild_vector_index()
    assert result["removed"] == 1
    assert "orphan" not in vectors.ids()
    assert "replacement" in vectors.ids()
    assert service.retrieve_memories(
        "replacement claim",
        context={"customer_id": "customer-b", "engagement_id": "engagement-a"},
        include_unverified=True,
    ) == ()
    vectors.close()
    store.close()


def test_real_chroma_sqlite_outbox_memory_lifecycle(tmp_path):
    pytest.importorskip("chromadb")
    store = SQLiteStore(tmp_path / "integrated-memory.db")
    repository = SQLiteMemoryRepository(store)
    vectors = ChromaVectorStore(tmp_path / "integrated-chroma", "lifecycle")
    service = MemoryService(repository, MockEmbedding(), vectors)
    context = {"customer_id": "customer-a", "engagement_id": "engagement-a"}

    def candidate(memory_id, claim):
        return MemoryRecord(
            memory_id=memory_id,
            category=MemoryCategory.SEMANTIC,
            status=MemoryLifecycle.CANDIDATE,
            payload={"claim": claim},
            applicable_context=context,
        )

    repository.create(candidate("approved", "approved claim"))
    service.approve_memory("approved")
    assert "approved" in vectors.ids()
    assert service.retrieve_memories(
        "approved claim", context=context, include_unverified=True
    )[0]["memory_id"] == "approved"

    service.reject_memory("approved")
    assert "approved" not in vectors.ids()
    assert service.retrieve_memories(
        "approved claim", context=context, include_unverified=True
    ) == ()

    repository.create(candidate("expired", "expired claim"))
    service.approve_memory("expired")
    service.expire_memory("expired")
    assert "expired" not in vectors.ids()

    repository.create(candidate("old", "old claim"))
    repository.create(candidate("replacement", "replacement claim"))
    service.approve_memory("old")
    service.approve_memory("replacement")
    service.supersede_memory("old", "replacement")
    assert "old" not in vectors.ids()

    old = repository.get("approved")
    repository.add_outbox(old, "upsert", "stale approved vector")
    assert service.process_outbox()["failed"] == 0
    assert "approved" not in vectors.ids()

    vectors.upsert("orphan", "orphan", [0.1, 0.2, 0.3], {"status": "approved"})
    result = service.rebuild_vector_index()
    assert result["removed"] == 1
    assert "orphan" not in vectors.ids()
    assert "replacement" in vectors.ids()
    assert service.retrieve_memories(
        "replacement claim",
        context={"customer_id": "customer-b", "engagement_id": "engagement-a"},
        include_unverified=True,
    ) == ()

    repository.create(candidate("retry", "retry vector"))
    original_upsert = vectors.upsert
    failure = {"remaining": 1}

    def fail_once(*args, **kwargs):
        if failure["remaining"]:
            failure["remaining"] -= 1
            raise RuntimeError("synthetic vector outage")
        return original_upsert(*args, **kwargs)

    vectors.upsert = fail_once
    with pytest.raises(RuntimeError, match="synthetic"):
        service.approve_memory("retry")
    assert any(row["memory_id"] == "retry" for row in repository.pending_outbox())
    vectors.upsert = original_upsert
    assert service.process_outbox() == {"processed": 1, "failed": 0}
    assert "retry" in vectors.ids()
    vectors.close()
    store.close()
