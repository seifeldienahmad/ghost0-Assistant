import json

import pytest

from memory.embeddings import OllamaEmbeddingProvider
from persistence.sqlite_store import SQLiteStore
from security.classification import DataClassification
from security.egress_consent import EgressConsentService
from security.external_data_policy import ExternalDataPolicyEngine
from memory.exceptions import EmbeddingUnavailableError


def test_remote_embedding_denied_without_consent_and_allowed_once_with_consent(
    tmp_path, monkeypatch
):
    calls = []

    class Client:
        def __init__(self, **kwargs):
            pass

        def post(self, path, json):
            calls.append((path, json))
            return type("R", (), {
                "json": lambda self: {"embeddings": [[0.1, 0.2]]},
                "raise_for_status": lambda self: None,
            })()

        def close(self):
            pass

    monkeypatch.setattr("memory.embeddings.httpx.Client", Client)
    policy = ExternalDataPolicyEngine(
        allow_external_target_data=True,
        explicit_operator_consent=True,
        allowed_categories=("remote_ollama",),
        authorized_external_operations=("ollama:8.8.8.8:embeddings",),
    )
    store = SQLiteStore(tmp_path / "embedding.db")
    store.create_session("s1")
    provider = OllamaEmbeddingProvider(
        "http://8.8.8.8:11434", "embed-test",
        external_data_policy=policy, consent_store=store,
    )
    text = "sanitized technical context"
    with pytest.raises(EmbeddingUnavailableError, match="Level 2"):
        provider.embed(text, classification=DataClassification.LEVEL_2, session_id="s1")
    assert calls == []

    service = EgressConsentService(store, approval_callback=lambda preview: True)
    preview = provider.prepare_egress_consent(
        text, DataClassification.LEVEL_2, "s1", service
    )
    assert service.approve(preview)
    assert provider.embed(
        text, classification=DataClassification.LEVEL_2, session_id="s1"
    ) == [0.1, 0.2]
    assert calls == [("/api/embed", {"model": "embed-test", "input": text})]
    with pytest.raises(EmbeddingUnavailableError, match="Level 2"):
        provider.embed(text, classification=DataClassification.LEVEL_2, session_id="s1")
    assert len(calls) == 1
    provider.close()
    store.close()
