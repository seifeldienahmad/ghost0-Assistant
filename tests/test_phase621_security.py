import asyncio
import multiprocessing
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from threading import Barrier

import pytest

from config import OllamaConfig, OllamaModelsConfig
from core.models import Evidence, EvidenceCollection
from memory.domain import (
    MemoryCategory,
    MemoryLifecycle,
    MemoryRecord,
    ProvenanceReference,
    ProvenanceReference,
)
from memory.exceptions import InvalidMemoryTransitionError, MemoryError
from memory.sqlite_repository import SQLiteMemoryRepository
from memory.service import MemoryService
from persistence.sqlite_store import SQLiteStore
from providers.ollama import OllamaProvider
from security.external_data_policy import ExternalDataPolicyEngine
from tools import (
    AuthorizationGrant,
    AuthorizationRequirements,
    EngagementScope,
    ExecutionAuditLog,
    ExecutionContext,
    ToolContract,
    ToolExecutor,
    ToolRegistry,
    ToolRequest,
    ToolRisk,
    operation_fingerprint,
)


def _context(customer="customer-a", engagement="engagement-a"):
    return {
        "customer_id": customer,
        "engagement_id": engagement,
    }


def _consume_from_process(path, barrier, results):
    store = SQLiteStore(path)
    barrier.wait(timeout=10)
    results.put(store.consume_pending_approval(
        approval_id="shared-approval",
        session_id="session-a",
        operation_fingerprint="operation-fingerprint",
        arguments_digest="arguments-digest",
        now=datetime.now(UTC),
        ttl_seconds=300,
    ))
    store.close()


@pytest.mark.parametrize(
    "value,category",
    [
        ("8.8.8.8", "public_ip"),
        ("2001:4860:4860::8888", "public_ipv6"),
        ("target.example.com", "public_domain"),
        ("Acme Corporation", "organization"),
        ("engagement_id ENG-123", "engagement_identifier"),
        ("Authorization: Bearer eyJabc.def.ghi", "sensitive_credential"),
    ],
)
def test_external_policy_classifies_public_target_and_engagement_data(
    value,
    category,
):
    decision = ExternalDataPolicyEngine().evaluate_text(value)
    assert not decision.allowed
    assert category in decision.categories


@pytest.mark.parametrize(
    "value,category",
    [
        ("192.168.4.8", "private_ip"),
        ("Acme Ltd customer onboarding", "organization"),
        ("Project Falcon ID 93812", "engagement_identifier"),
        ("ssh-rsa AAAAB3NzaC1yc2EAAAAAAAAAAAAAAAAAAAAA", "sensitive_credential"),
    ],
)
def test_external_policy_covers_source_review_misses(value, category):
    decision = ExternalDataPolicyEngine().evaluate_text(value)
    assert not decision.allowed
    assert category in decision.categories


def test_external_policy_consent_is_operation_and_destination_scoped():
    policy = ExternalDataPolicyEngine(
        allow_external_target_data=True,
        explicit_operator_consent=True,
        allowed_categories=("organization",),
        authorized_external_operations=("openai:generate",),
    )
    assert not policy.evaluate_text(
        "Acme Ltd", destination="anthropic", operation="generate"
    ).allowed
    assert not policy.evaluate_text(
        "Acme Ltd", destination="openai", operation="stream"
    ).allowed
    assert policy.evaluate_text(
        "Acme Ltd", destination="openai", operation="generate"
    ).allowed


def test_web_research_requires_policy_before_transport(monkeypatch):
    from retrieval.web import WebResearch

    with pytest.raises(ValueError, match="policy is required"):
        WebResearch()
    called = []

    class FakeDDGS:
        def __enter__(self):
            called.append("entered")
            return self

        def __exit__(self, *args):
            return None

        def text(self, *args, **kwargs):
            called.append("sent")
            return []

    monkeypatch.setattr("ddgs.DDGS", FakeDDGS)
    research = WebResearch(ExternalDataPolicyEngine())
    with pytest.raises(ValueError, match="denied"):
        research.search("Project Falcon ID 93812")
    assert called == []


@pytest.mark.parametrize(
    "value,category",
    [
        ("192.168.4.8", "private_ip"),
        ("Acme Ltd customer onboarding", "organization"),
        ("Project Falcon ID 93812", "engagement_identifier"),
        ("ssh-rsa AAAAB3NzaC1yc2EAAAAAAAAAAAAAAAAAAAAA", "sensitive_credential"),
    ],
)
def test_external_policy_covers_source_review_misses(value, category):
    decision = ExternalDataPolicyEngine().evaluate_text(value)
    assert not decision.allowed
    assert category in decision.categories


def test_external_policy_consent_is_operation_and_destination_scoped():
    policy = ExternalDataPolicyEngine(
        allow_external_target_data=True,
        explicit_operator_consent=True,
        allowed_categories=("organization",),
        authorized_external_operations=("openai:generate",),
    )
    assert not policy.evaluate_text(
        "Acme Ltd", destination="anthropic", operation="generate"
    ).allowed
    assert not policy.evaluate_text(
        "Acme Ltd", destination="openai", operation="stream"
    ).allowed
    assert policy.evaluate_text(
        "Acme Ltd", destination="openai", operation="generate"
    ).allowed


def test_web_research_requires_policy_before_transport(monkeypatch):
    from retrieval.web import WebResearch

    with pytest.raises(ValueError, match="policy is required"):
        WebResearch()
    called = []

    class FakeDDGS:
        def __enter__(self):
            called.append("entered")
            return self

        def __exit__(self, *args):
            return None

        def text(self, *args, **kwargs):
            called.append("sent")
            return []

    monkeypatch.setattr("ddgs.DDGS", FakeDDGS)
    research = WebResearch(ExternalDataPolicyEngine())
    with pytest.raises(ValueError, match="denied"):
        research.search("Project Falcon ID 93812")
    assert called == []


@pytest.mark.parametrize(
    "host",
    [
        "http://localhost:11434",
        "http://127.0.0.1:11434",
        "http://[::1]:11434",
    ],
)
def test_ollama_accepts_only_approved_local_endpoints(host):
    policy = ExternalDataPolicyEngine()
    assert policy.validate_ollama_host(host)


def test_ollama_rejects_remote_endpoint_without_explicit_authorization():
    policy = ExternalDataPolicyEngine()
    assert not policy.validate_ollama_host("https://ollama.example.com")
    assert not policy.validate_ollama_host("http://10.0.0.25:11434")


def test_private_ollama_requires_explicit_remote_authorization():
    policy = ExternalDataPolicyEngine(
        allow_external_target_data=True,
        explicit_operator_consent=True,
        allowed_categories=("remote_ollama",),
        authorized_external_operations=(
            "ollama:10.0.0.25:generate",
            "ollama:10.0.0.25:stream",
        ),
    )
    assert policy.validate_ollama_host("http://10.0.0.25:11434")


def test_ollama_rejects_remote_endpoint_at_construction():
    config = OllamaConfig(
        host="https://ollama.example.com",
        models=OllamaModelsConfig(chat="chat", summarizer="summary"),
    )
    with pytest.raises(Exception, match="approved local endpoint"):
        OllamaProvider(config, ExternalDataPolicyEngine())


def test_remote_ollama_hostname_is_rejected_to_prevent_dns_rebinding():
    policy = ExternalDataPolicyEngine(
        allow_external_target_data=True,
        explicit_operator_consent=True,
        allowed_categories=("remote_ollama",),
        authorized_external_operations=("ollama:ollama.example.com:chat",),
    )
    assert not policy.validate_ollama_host("https://ollama.example.com")


def test_remote_ollama_hostname_is_rejected_to_prevent_dns_rebinding():
    policy = ExternalDataPolicyEngine(
        allow_external_target_data=True,
        explicit_operator_consent=True,
        allowed_categories=("remote_ollama",),
        authorized_external_operations=("ollama:ollama.example.com:generate",),
    )
    assert not policy.validate_ollama_host("https://ollama.example.com")


def test_missing_memory_context_returns_no_results(tmp_path):
    store = SQLiteStore(tmp_path / "memory.db")
    repository = SQLiteMemoryRepository(store)
    service = MemoryService(repository)
    memory = MemoryRecord(
        memory_id="memory-a",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "tenant fact"},
        applicable_context=_context(),
    )
    repository.create(memory)
    service.approve_memory("memory-a")

    with pytest.raises(MemoryError, match="explicit engagement context"):
        service.retrieve_memories("fact")
    assert service.retrieve_memories(
        "fact",
        context=_context("customer-b", "engagement-a"),
    ) == ()
    store.close()


def test_cross_customer_engagement_context_is_rejected(tmp_path):
    store = SQLiteStore(tmp_path / "memory.db")
    repository = SQLiteMemoryRepository(store)
    service = MemoryService(repository)
    memory = MemoryRecord(
        memory_id="memory-a",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "customer-a fact"},
        applicable_context=_context(),
    )
    repository.create(memory)
    service.approve_memory("memory-a")

    for context in (
        {},
        {"customer_id": "customer-a"},
        {"engagement_id": "engagement-a"},
        {"customer_id": None, "engagement_id": "engagement-a"},
        {"customer_id": "*", "engagement_id": "engagement-a"},
    ):
        with pytest.raises(MemoryError):
            service.retrieve_memories("fact", context=context)
    store.close()


def test_direct_repository_incomplete_approved_memory_is_never_retrieved(tmp_path):
    store = SQLiteStore(tmp_path / "incomplete-context.db")
    repository = SQLiteMemoryRepository(store)
    service = MemoryService(repository)
    repository.create(MemoryRecord(
        memory_id="legacy-incomplete",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.APPROVED,
        payload={"claim": "unscoped"},
        applicable_context={},
    ))
    assert service.retrieve_memories(
        "unscoped", context=_context(), include_unverified=True
    ) == ()
    store.close()


def test_context_mutation_requires_review(tmp_path):
    store = SQLiteStore(tmp_path / "memory.db")
    repository = SQLiteMemoryRepository(store)
    service = MemoryService(repository)
    memory = MemoryRecord(
        memory_id="memory-context",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "fact"},
        applicable_context=_context(),
    )
    repository.create(memory)
    service.approve_memory("memory-context")

    edited = service.update_memory(
        "memory-context",
        applicable_context=_context("customer-b", "engagement-b"),
        expected_content_version=1,
        changed_by="operator",
        change_reason="correct engagement assignment",
    )
    assert edited.status is MemoryLifecycle.PENDING_REVIEW
    assert edited.verification_status.value == "unverified"
    assert edited.content_version == 2
    store.close()


def test_rejected_memory_cannot_be_edited(tmp_path):
    store = SQLiteStore(tmp_path / "memory.db")
    repository = SQLiteMemoryRepository(store)
    service = MemoryService(repository)
    memory = MemoryRecord(
        memory_id="memory-rejected",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "fact"},
        applicable_context=_context(),
    )
    repository.create(memory)
    service.reject_memory("memory-rejected")

    with pytest.raises(InvalidMemoryTransitionError):
        service.update_memory(
            "memory-rejected",
            payload={"claim": "changed"},
            expected_content_version=1,
        )
    store.close()


def test_superseded_memory_cannot_be_edited_or_cross_engagement_superseded(tmp_path):
    store = SQLiteStore(tmp_path / "superseded.db")
    repository = SQLiteMemoryRepository(store)
    service = MemoryService(repository)
    old = MemoryRecord(
        memory_id="old-engagement",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "old"},
        applicable_context=_context(),
    )
    replacement = MemoryRecord(
        memory_id="same-engagement-replacement",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "new"},
        applicable_context=_context(),
    )
    cross = MemoryRecord(
        memory_id="new-engagement",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "other"},
        applicable_context=_context("customer-b", "engagement-b"),
    )
    repository.create(old)
    repository.create(replacement)
    repository.create(cross)
    service.approve_memory("old-engagement")
    service.approve_memory("same-engagement-replacement")
    service.approve_memory("new-engagement")
    with pytest.raises(InvalidMemoryTransitionError, match="same engagement"):
        service.supersede_memory("old-engagement", "new-engagement")
    service.supersede_memory("old-engagement", "same-engagement-replacement")
    with pytest.raises(InvalidMemoryTransitionError):
        service.update_memory(
            "old-engagement", payload={"claim": "resurrected"},
            expected_content_version=1,
        )
    store.close()


def test_concurrent_memory_update_uses_optimistic_version(tmp_path):
    store = SQLiteStore(tmp_path / "memory.db")
    repository = SQLiteMemoryRepository(store)
    service = MemoryService(repository)
    memory = MemoryRecord(
        memory_id="memory-concurrent",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "original"},
        applicable_context=_context(),
    )
    repository.create(memory)

    with pytest.raises(MemoryError, match="expected content version"):
        service.update_memory("memory-concurrent", payload={"claim": "missing"})
    service.update_memory(
        "memory-concurrent",
        payload={"claim": "first update"},
        expected_content_version=1,
    )
    with pytest.raises(MemoryError, match="concurrently"):
        service.update_memory(
            "memory-concurrent",
            payload={"claim": "stale update"},
            expected_content_version=1,
        )
    store.close()


def test_memory_revision_failure_rolls_back_update(tmp_path, monkeypatch):
    store = SQLiteStore(tmp_path / "revision.db")
    repository = SQLiteMemoryRepository(store)
    service = MemoryService(repository)
    repository.create(MemoryRecord(
        memory_id="revision-failure",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "before"},
        applicable_context=_context(),
    ))

    def fail_revision(**kwargs):
        raise MemoryError("revision insertion failed")

    monkeypatch.setattr(repository, "record_revision", fail_revision)
    with pytest.raises(MemoryError):
        service.update_memory(
            "revision-failure",
            payload={"claim": "after"},
            expected_content_version=1,
        )
    restored = repository.get("revision-failure")
    assert restored.payload == {"claim": "before"}
    assert restored.content_version == 1
    store.close()


def test_concurrent_updates_from_independent_connections_have_one_winner(tmp_path):
    path = tmp_path / "concurrent-memory.db"
    store = SQLiteStore(path)
    SQLiteMemoryRepository(store).create(MemoryRecord(
        memory_id="parallel-update",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "original"},
        applicable_context=_context(),
    ))
    store.close()
    start = Barrier(2)

    def update_from_connection(value):
        connection_store = SQLiteStore(path)
        repository = SQLiteMemoryRepository(connection_store)
        service = MemoryService(repository)
        assert repository.get("parallel-update") is not None
        start.wait(timeout=10)
        try:
            service.update_memory(
                "parallel-update",
                payload={"claim": value},
                expected_content_version=1,
            )
            return "updated"
        except MemoryError:
            return "stale"
        finally:
            connection_store.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(update_from_connection, ("first", "second")))
    assert sorted(outcomes) == ["stale", "updated"]
    reloaded_store = SQLiteStore(path)
    reloaded = SQLiteMemoryRepository(reloaded_store).get("parallel-update")
    assert reloaded.content_version == 2
    assert reloaded.payload in ({"claim": "first"}, {"claim": "second"})
    reloaded_store.close()


def test_memory_revision_failure_rolls_back_update(tmp_path, monkeypatch):
    store = SQLiteStore(tmp_path / "revision.db")
    repository = SQLiteMemoryRepository(store)
    service = MemoryService(repository)
    repository.create(MemoryRecord(
        memory_id="revision-failure",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "before"},
        applicable_context=_context(),
    ))

    def fail_revision(**kwargs):
        raise MemoryError("revision insertion failed")

    monkeypatch.setattr(repository, "record_revision", fail_revision)
    with pytest.raises(MemoryError):
        service.update_memory(
            "revision-failure",
            payload={"claim": "after"},
            expected_content_version=1,
        )
    restored = repository.get("revision-failure")
    assert restored.payload == {"claim": "before"}
    assert restored.content_version == 1
    store.close()


def test_memory_outbox_failure_rolls_back_content_and_revision(tmp_path, monkeypatch):
    store = SQLiteStore(tmp_path / "outbox-rollback.db")
    repository = SQLiteMemoryRepository(store)
    service = MemoryService(repository)
    repository.create(MemoryRecord(
        memory_id="outbox-failure",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "before"},
        applicable_context=_context(),
    ))

    def fail_outbox(*args, **kwargs):
        raise MemoryError("outbox insertion failed")

    monkeypatch.setattr(repository, "add_outbox", fail_outbox)
    with pytest.raises(MemoryError):
        service.update_memory(
            "outbox-failure",
            payload={"claim": "after"},
            expected_content_version=1,
        )
    restored = repository.get("outbox-failure")
    assert restored.payload == {"claim": "before"}
    assert restored.content_version == 1
    assert store._connection.execute(
        "SELECT COUNT(*) FROM memory_versions WHERE memory_id = ?",
        ("outbox-failure",),
    ).fetchone()[0] == 0
    store.close()


def test_direct_repository_rejects_nested_secret(tmp_path):
    store = SQLiteStore(tmp_path / "memory.db")
    repository = SQLiteMemoryRepository(store)
    memory = MemoryRecord(
        memory_id="memory-secret",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={
            "claim": "technical note",
            "nested": {"value": "postgresql://admin:password@example.test/db"},
        },
        applicable_context=_context(),
    )
    with pytest.raises(MemoryError):
        repository.create(memory)
    store.close()


def test_secret_canary_in_provenance_and_feedback_is_rejected(tmp_path):
    store = SQLiteStore(tmp_path / "secret-boundaries.db")
    repository = SQLiteMemoryRepository(store)
    secret = "ghp_" + "A" * 32
    with pytest.raises(MemoryError):
        repository.create(MemoryRecord(
            memory_id="secret-provenance",
            category=MemoryCategory.SEMANTIC,
            status=MemoryLifecycle.CANDIDATE,
            payload={"claim": "safe"},
            applicable_context=_context(),
            provenance=(ProvenanceReference("source", secret),),
        ))
    store.close()


def test_evidence_persistence_rejects_secrets_in_metadata(tmp_path):
    store = SQLiteStore(tmp_path / "evidence-secret.db")
    store.create_session("session-secret")
    with pytest.raises(Exception, match="sensitive material"):
        store.persist_evidence(
            "session-secret",
            EvidenceCollection([Evidence(
                evidence_id="evidence-secret",
                content="safe",
                source="fixture",
                metadata={"nested": {"api_key": "canary"}},
            )]),
        )
    assert store._connection.execute(
        "SELECT 1 FROM evidence_records WHERE evidence_id = ?",
        ("evidence-secret",),
    ).fetchone() is None
    store.close()


def test_approval_cannot_set_factual_verification(tmp_path):
    store = SQLiteStore(tmp_path / "approval-verification.db")
    service = MemoryService(SQLiteMemoryRepository(store))
    service.repository.create(MemoryRecord(
        memory_id="approval-unverified",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "fact"},
        applicable_context=_context(),
    ))
    with pytest.raises(TypeError):
        service.approve_memory(
            "approval-unverified",
            verification_status="corroborated",
        )
    assert service.approve_memory("approval-unverified").verification_status.value == "unverified"
    store.close()


@pytest.mark.parametrize(
    "secret",
    [
        "sk-testsecret_0123456789abcdef",
        "Bearer " + "A" * 24,
        "eyJabcdefghijk.abcdefgh.abcdefgh",
        "-----BEGIN RSA PRIVATE KEY-----",
        "password = synthetic-canary-value",
        "postgresql://user:synthetic-canary@example.test/db",
        "aws_secret_access_key = synthetic-canary-value",
        "".join(("xoxb", "-", "A" * 20)),
        "ssh-ed25519 " + "A" * 30,
    ],
)
def test_repository_secret_heuristics_block_common_formats(tmp_path, secret):
    store = SQLiteStore(tmp_path / "secret-formats.db")
    repository = SQLiteMemoryRepository(store)
    memory_id = "secret-" + str(abs(hash(secret)))
    with pytest.raises(MemoryError):
        repository.create(MemoryRecord(
            memory_id=memory_id,
            category=MemoryCategory.SEMANTIC,
            status=MemoryLifecycle.CANDIDATE,
            payload={"nested": [{"claim": "ordinary note " + secret}]},
            applicable_context=_context(),
        ))
    assert store._connection.execute(
        "SELECT 1 FROM memories WHERE memory_id = ?", (memory_id,)
    ).fetchone() is None
    assert store._connection.execute(
        "SELECT 1 FROM memory_outbox WHERE memory_id = ?", (memory_id,)
    ).fetchone() is None
    store.close()


def test_secret_canary_in_provenance_and_feedback_is_rejected(tmp_path):
    store = SQLiteStore(tmp_path / "secret-boundaries.db")
    repository = SQLiteMemoryRepository(store)
    secret = "ghp_" + "A" * 32
    with pytest.raises(MemoryError):
        repository.create(MemoryRecord(
            memory_id="secret-provenance",
            category=MemoryCategory.SEMANTIC,
            status=MemoryLifecycle.CANDIDATE,
            payload={"claim": "safe"},
            applicable_context=_context(),
            provenance=(ProvenanceReference("source", secret),),
        ))
    store.close()


def test_evidence_persistence_rejects_secrets_in_metadata(tmp_path):
    store = SQLiteStore(tmp_path / "evidence-secret.db")
    store.create_session("session-secret")
    with pytest.raises(Exception, match="sensitive material"):
        store.persist_evidence(
            "session-secret",
            EvidenceCollection([Evidence(
                evidence_id="evidence-secret",
                content="safe",
                source="fixture",
                metadata={"nested": {"api_key": "canary"}},
            )]),
        )
    assert store._connection.execute(
        "SELECT 1 FROM evidence_records WHERE evidence_id = ?",
        ("evidence-secret",),
    ).fetchone() is None
    store.close()


def test_approval_cannot_set_factual_verification(tmp_path):
    store = SQLiteStore(tmp_path / "approval-verification.db")
    service = MemoryService(SQLiteMemoryRepository(store))
    service.repository.create(MemoryRecord(
        memory_id="approval-unverified",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "fact"},
        applicable_context=_context(),
    ))
    with pytest.raises(TypeError):
        service.approve_memory(
            "approval-unverified",
            verification_status="corroborated",
        )
    assert service.approve_memory("approval-unverified").verification_status.value == "unverified"
    store.close()


def test_vector_completion_does_not_overwrite_concurrent_update(tmp_path):
    store = SQLiteStore(tmp_path / "memory.db")
    repository = SQLiteMemoryRepository(store)
    memory = MemoryRecord(
        memory_id="memory-vector",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "original"},
        applicable_context=_context(),
    )
    repository.create(memory)
    memory.status = MemoryLifecycle.APPROVED
    repository.update(memory)

    snapshot = repository.get("memory-vector")
    assert snapshot is not None
    snapshot.embedding_model = "mock"
    snapshot.embedding_dimension = 3

    current = repository.get("memory-vector")
    assert current is not None
    current.payload = {"claim": "concurrent update"}
    current.content_version = 2
    repository.update(current)

    with pytest.raises(MemoryError, match="changed during vector"):
        repository.mark_indexed(snapshot)
    reloaded = repository.get("memory-vector")
    assert reloaded is not None
    assert reloaded.payload == {"claim": "concurrent update"}
    store.close()


def test_verification_requires_matching_persisted_evidence(tmp_path):
    store = SQLiteStore(tmp_path / "memory.db")
    repository = SQLiteMemoryRepository(store)
    service = MemoryService(repository)
    memory = MemoryRecord(
        memory_id="memory-verification",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "fact"},
        applicable_context=_context(),
    )
    repository.create(memory)
    service.approve_memory("memory-verification")

    store.create_session("session-1")
    store.persist_evidence(
        "session-1",
        EvidenceCollection([
            Evidence(
                evidence_id="evidence-a",
                content="support",
                source="fixture",
                metadata=_context(),
                provenance=_context(),
            )
        ]),
    )
    with pytest.raises(ValueError, match="at least one evidence"):
        service.verify_memory("memory-verification")
    with pytest.raises(MemoryError, match="does not exist"):
        service.verify_memory(
            "memory-verification", evidence_ids=("missing-evidence",)
        )
    store.persist_evidence(
        "session-1",
        EvidenceCollection([Evidence(
            evidence_id="cross-context",
            content="support",
            source="fixture",
            metadata=_context("customer-b", "engagement-b"),
        )]),
    )
    with pytest.raises(MemoryError, match="different context"):
        service.verify_memory("memory-verification", evidence_ids=("cross-context",))
    verified = service.verify_memory(
        "memory-verification",
        evidence_ids=("evidence-a",),
        confidence=0.9,
    )
    reloaded = repository.get("memory-verification")
    assert verified.verification_status.value == "verified"
    assert reloaded is not None
    assert reloaded.verification_status.value == "verified"
    assert any(
        item.source_type == "verification_evidence"
        for item in reloaded.provenance
    )
    assert reloaded.content_version == 2
    versions = store._connection.execute(
        "SELECT content_version FROM memory_versions WHERE memory_id = ?",
        ("memory-verification",),
    ).fetchall()
    assert [row[0] for row in versions] == [2]
    store.close()


def test_verification_provenance_failure_rolls_back_status(tmp_path, monkeypatch):
    store = SQLiteStore(tmp_path / "verification-rollback.db")
    repository = SQLiteMemoryRepository(store)
    service = MemoryService(repository)
    repository.create(MemoryRecord(
        memory_id="verification-rollback",
        category=MemoryCategory.SEMANTIC,
        status=MemoryLifecycle.CANDIDATE,
        payload={"claim": "fact"},
        applicable_context=_context(),
    ))
    service.approve_memory("verification-rollback")
    store.create_session("session-1")
    store.persist_evidence("session-1", EvidenceCollection([Evidence(
        evidence_id="evidence-rollback",
        content="support",
        source="fixture",
        metadata=_context(),
    )]))

    def fail_revision(**kwargs):
        raise MemoryError("verification provenance transaction failed")

    monkeypatch.setattr(repository, "record_revision", fail_revision)
    with pytest.raises(MemoryError):
        service.verify_memory(
            "verification-rollback", evidence_ids=("evidence-rollback",)
        )
    restored = repository.get("verification-rollback")
    assert restored.verification_status.value == "unverified"
    assert restored.content_version == 1
    assert all(item.source_type != "verification_evidence" for item in restored.provenance)
    store.close()


def test_approval_durable_consumption_is_one_time(tmp_path, monkeypatch):
    monkeypatch.setenv(
        "GHOST0_APPROVAL_HMAC_KEY",
        "x" * 32,
    )
    store = SQLiteStore(tmp_path / "approvals.db")
    contract = ToolContract(
        name="mock.inspect",
        description="test",
        action="inspect",
        input_schema={
            "type": "object",
            "properties": {"target": {"type": "string"}},
            "required": ["target"],
            "additionalProperties": False,
        },
        output_schema={
            "type": "object",
            "properties": {"ok": {"type": "boolean"}},
            "required": ["ok"],
            "additionalProperties": False,
        },
        risk=ToolRisk.LOW,
        authorization=AuthorizationRequirements(target_parameter="target"),
        reason="test",
        expected_impact="test",
        reversible=True,
    )

    class Tool:
        @property
        def contract(self):
            return contract

        async def execute(self, arguments):
            return {"ok": True}

    registry = ToolRegistry()
    registry.register(Tool())
    executor = ToolExecutor(
        registry,
        audit_log=ExecutionAuditLog(store),
        store=store,
    )
    scope = EngagementScope("engagement-a", ("host-a",))
    context = ExecutionContext(
        engagement_scope=scope,
        session_id="session-a",
    )

    async def scenario():
        arguments = {"target": "host-a"}
        fingerprint = operation_fingerprint(
            contract, arguments, context, hmac_key=executor._hmac_key
        )
        unissued = await executor.execute(
            ToolRequest("mock.inspect", arguments),
            replace(context, authorizations=(AuthorizationGrant(
                fingerprint,
                "engagement-a",
                "session-a",
                tool_name="mock.inspect",
                action="inspect",
                target="host-a",
            ),)),
        )
        assert unissued.record.status.value == "denied"
        pending = await executor.execute(
            ToolRequest("mock.inspect", {"target": "host-a"}),
            context,
        )
        assert pending.approval_request is not None
        first = await executor.resolve_approval(
            pending.approval_request.approval_id,
            True,
            context,
        )
        second = await executor.resolve_approval(
            pending.approval_request.approval_id,
            True,
            context,
        )
        return first, second

    first, second = asyncio.run(scenario())
    assert first.record.status.value == "succeeded"
    assert second.record.status.value == "invalid"

    pending = asyncio.run(executor.execute(
        ToolRequest("mock.inspect", {"target": "host-a"}), context
    ))
    restarted = ToolExecutor(
        registry,
        audit_log=ExecutionAuditLog(store),
        store=store,
    )
    replay_after_restart = asyncio.run(restarted.resolve_approval(
        pending.approval_request.approval_id, True, context
    ))
    old_executor_replay = asyncio.run(executor.resolve_approval(
        pending.approval_request.approval_id, True, context
    ))
    assert replay_after_restart.record.status.value == "invalid"
    assert old_executor_replay.record.status.value == "denied"
    assert store._connection.execute(
        "SELECT COUNT(*) FROM pending_approvals WHERE status = 'pending'"
    ).fetchone()[0] == 0
    store.close()


def test_multiprocess_pending_approval_consumption_is_atomic(tmp_path):
    path = tmp_path / "multiprocess-approval.db"
    store = SQLiteStore(path)
    now = datetime.now(UTC)
    store.create_pending_approval(
        approval_id="shared-approval",
        execution_id="execution-a",
        session_id="session-a",
        tool_name="mock.inspect",
        action="inspect",
        target="host-a",
        scope_id="engagement-a",
        operation_fingerprint="operation-fingerprint",
        arguments_digest="arguments-digest",
        created_at=now,
        expires_at=now + timedelta(minutes=5),
        limit=10,
    )
    store.close()

    context = multiprocessing.get_context("spawn")
    barrier = context.Barrier(2)
    results = context.Queue()
    workers = [
        context.Process(target=_consume_from_process, args=(str(path), barrier, results))
        for _ in range(2)
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=15)
    assert all(worker.exitcode == 0 for worker in workers)
    outcomes = [results.get(timeout=2), results.get(timeout=2)]
    assert sorted(outcomes) == [False, True]


@pytest.mark.parametrize("key", ["", "short"])
def test_invalid_hmac_configuration_fails_closed(monkeypatch, tmp_path, key):
    monkeypatch.setenv("GHOST0_APPROVAL_HMAC_KEY", key)
    store = SQLiteStore(tmp_path / f"{len(key)}.db")
    with pytest.raises(ValueError, match="32 bytes"):
        ToolExecutor(ToolRegistry(), store=store)
    store.close()
