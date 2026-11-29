from datetime import UTC, datetime, timedelta

import pytest

from memory.chroma_vector_store import ChromaVectorStore
from persistence.sqlite_store import SQLiteStore
from persistence.exceptions import PersistenceError
from security.classification import (
    ClassificationEngine,
    DataClassification,
    combine_classifications,
    create_sanitized_derivative,
    deserialize_classification,
)
from security.egress_consent import EgressConsentService
from security.execution_trust import (
    ExecutionLocation,
    ExecutionTrustPolicy,
    ProviderTrustMetadata,
    adapter_trust_metadata,
    _authorization_after_consumption,
)


def test_classification_parser_and_highest_sensitivity_wins():
    assert deserialize_classification("bogus") is DataClassification.UNKNOWN
    assert combine_classifications("level_4", "level_1") is DataClassification.LEVEL_1
    assert combine_classifications("level_4", "unknown") is DataClassification.UNKNOWN


def test_classifier_detects_secrets_and_target_provenance():
    engine = ClassificationEngine()
    assert (
        engine.classify("api_key=sk-abcdefghijklmnop").classification
        is DataClassification.LEVEL_0
    )
    assert (
        engine.classify("routine notes", {"engagement_id": "eng-7"}).classification
        is DataClassification.LEVEL_1
    )
    assert engine.classify("ordinary text").classification is DataClassification.LEVEL_3
    assert engine.classify("").classification is DataClassification.UNKNOWN


def test_execution_policy_all_locations_and_levels():
    policy = ExecutionTrustPolicy(
        allow_level_3_remote=True, allow_level_3_hybrid=True
    )
    restrictive_policy = ExecutionTrustPolicy()
    local = adapter_trust_metadata(
        "ollama", "http://127.0.0.1:11434", ExecutionLocation.LOCAL,
        provider_type="ollama", requires_network=False, supports_local_processing=True,
    )
    for level in DataClassification:
        decision = policy.evaluate(level, local, "generate")
        assert decision.allowed
    remote = adapter_trust_metadata(
        "openai", "https://api.openai.com/v1", ExecutionLocation.REMOTE,
        provider_type="cloud_api", requires_network=True,
    )
    hybrid = adapter_trust_metadata(
        "gateway", "https://gateway.example.org/v1", ExecutionLocation.HYBRID,
        provider_type="gateway", requires_network=True,
    )
    unknown = adapter_trust_metadata(
        "gateway", "http://127.0.0.1:7373/v1", ExecutionLocation.UNKNOWN,
        provider_type="gateway", requires_network=True,
    )
    providers = {
        ExecutionLocation.REMOTE: remote,
        ExecutionLocation.HYBRID: hybrid,
        ExecutionLocation.UNKNOWN: unknown,
    }
    for location, provider in providers.items():
        assert not restrictive_policy.evaluate(
            DataClassification.LEVEL_3, provider, "generate"
        ).allowed
        for level in (
            DataClassification.LEVEL_0,
            DataClassification.LEVEL_1,
            DataClassification.UNKNOWN,
        ):
            assert not policy.evaluate(level, provider, "generate").allowed
        assert not policy.evaluate(DataClassification.LEVEL_2, provider, "generate").allowed
        if location is ExecutionLocation.REMOTE:
            authorization = _authorization_after_consumption(
                consent_id="c1", session_id="s1", provider_id="openai",
                destination=remote.destination, operation="generate", payload_digest="d1",
            )
            assert policy.evaluate(
                DataClassification.LEVEL_2, remote, "generate", session_id="s1",
                payload_digest="d1", authorization=authorization,
            ).allowed
            assert policy.evaluate(DataClassification.LEVEL_3, remote, "generate").allowed
            assert not policy.evaluate(DataClassification.LEVEL_4, remote, "generate").allowed
        elif location is ExecutionLocation.HYBRID:
            assert not policy.evaluate(
                DataClassification.LEVEL_2, provider, "generate", session_id="s1",
                payload_digest="d1", authorization=_authorization_after_consumption(
                    consent_id="c1", session_id="s1", provider_id=provider.provider_id,
                    destination=provider.destination, operation="generate", payload_digest="d1",
                ),
            ).allowed
            assert policy.evaluate(DataClassification.LEVEL_3, hybrid, "generate").allowed
            assert not policy.evaluate(DataClassification.LEVEL_4, hybrid, "generate").allowed
        else:
            for level in (DataClassification.LEVEL_2, DataClassification.LEVEL_3, DataClassification.LEVEL_4):
                assert not policy.evaluate(level, provider, "generate").allowed
    untrusted = ProviderTrustMetadata("openai", "cloud_api", ExecutionLocation.LOCAL, "http://127.0.0.1", False)
    assert not policy.evaluate(DataClassification.LEVEL_1, untrusted, "generate").allowed
    with pytest.raises(TypeError):
        policy.evaluate(DataClassification.LEVEL_2, remote, "generate", authorized=True)


def test_unimplemented_sanitization_cannot_claim_verified_derivative():
    with pytest.raises(NotImplementedError, match="No deterministic sanitizer"):
        create_sanitized_derivative(
            "[removed]",
            original_classification=DataClassification.LEVEL_0,
            source_id="message-1",
            transformation="credential-redaction",
            method_version="1",
            verification_passed=True,
        )


def test_level_2_consent_is_durable_exact_scope_and_one_time(tmp_path):
    store = SQLiteStore(tmp_path / "consent.db")
    store.create_session("s1")
    provider = adapter_trust_metadata(
        "openai", "https://api.openai.com/v1", ExecutionLocation.REMOTE,
        provider_type="cloud_api", requires_network=True,
    )
    service = EgressConsentService(store, approval_callback=lambda preview: True)
    preview = service.preview(
        session_id="s1", provider=provider, operation="generate",
        payload={"messages": [{"role": "user", "content": "safe"}]},
        classification=DataClassification.LEVEL_2,
    )
    consent_id = service.approve(preview)
    assert consent_id
    with pytest.raises(PersistenceError, match="trusted operator approval"):
        store.issue_egress_consent(
            consent_id="manual", session_id="s1", provider_id="openai",
            destination=provider.destination, operation="generate",
            payload_digest=preview.payload_digest,
            expires_at=datetime.now(UTC) + timedelta(minutes=1),
        )
    assert not store.consume_egress_consent(
        consent_id=consent_id, session_id="s1", provider_id="wrong",
        destination=provider.destination, operation="generate",
        payload_digest=preview.payload_digest,
    )
    authorization = store.consume_matching_egress_consent(
        session_id="s1", provider_id="openai", destination=provider.destination,
        operation="generate", payload_digest=preview.payload_digest,
    )
    assert authorization is not None
    assert store.consume_matching_egress_consent(
        session_id="s1", provider_id="openai", destination=provider.destination,
        operation="generate", payload_digest=preview.payload_digest,
    ) is None
    events = store._connection.execute(
        "SELECT event FROM egress_consent_audit ORDER BY occurred_at, event"
    ).fetchall()
    assert {row[0] for row in events} == {"issued", "consumed"}
    store.close()


def test_real_chroma_index_retains_classification_metadata(tmp_path):
    vectors = ChromaVectorStore(tmp_path / "chroma", "classification_test")
    vectors.upsert(
        "memory-1",
        "sanitized finding",
        [0.1, 0.2],
        {"classification": DataClassification.LEVEL_2.value},
    )
    indexed = vectors._collection.get(ids=["memory-1"], include=["metadatas"])
    assert indexed["metadatas"][0]["classification"] == "level_2"
    assert vectors.query([0.1, 0.2], limit=1)[0][0] == "memory-1"
    vectors.close()
