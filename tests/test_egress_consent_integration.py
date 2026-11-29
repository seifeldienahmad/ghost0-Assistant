import importlib
from types import SimpleNamespace

import pytest

from config import OpenAIConfig
from core.interfaces import ProviderInvalidRequestError
from core.models import Message, Prompt, Role
from persistence.sqlite_store import SQLiteStore
from providers.openai import OpenAIProvider
from security.classification import DataClassification
from security.egress_consent import EgressConsentService
from security.external_data_policy import ExternalDataPolicyEngine


def _provider(monkeypatch, store, calls):
    class Client:
        def __init__(self, **kwargs):
            pass

        def close(self):
            pass

    def create(**kwargs):
        calls.append(kwargs)
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content="approved"))],
            model="mock",
            usage=None,
        )

    Client.chat = SimpleNamespace(
        completions=SimpleNamespace(create=create)
    )
    monkeypatch.setattr(importlib, "import_module", lambda _: SimpleNamespace(OpenAI=Client))
    monkeypatch.setenv("GHOST0_TEST_API_KEY", "test-only")
    return OpenAIProvider(
        OpenAIConfig(model="mock", api_key_env="GHOST0_TEST_API_KEY"),
        external_data_policy=ExternalDataPolicyEngine(),
        consent_store=store,
    )


def _level_2_prompt():
    return Prompt(
        session_id="session-1",
        messages=[
            Message(role=Role.SYSTEM, content="Ghost0 policy", classification=DataClassification.LEVEL_3),
            Message(role=Role.USER, content="sanitized technical context", classification=DataClassification.LEVEL_2),
        ],
    )


def test_remote_level_2_is_denied_without_consent_and_consumed_consent_is_one_time(
    tmp_path, monkeypatch
):
    store = SQLiteStore(tmp_path / "consent.db")
    store.create_session("session-1")
    calls = []
    provider = _provider(monkeypatch, store, calls)
    prompt = _level_2_prompt()

    with pytest.raises(ProviderInvalidRequestError, match="Level 2"):
        provider.generate(prompt)
    assert calls == []

    seen = []
    service = EgressConsentService(
        store,
        approval_callback=lambda preview: seen.append(preview) or True,
    )
    preview = provider.prepare_egress_consent(prompt, "generate", service)
    assert preview.classification is DataClassification.LEVEL_2
    assert preview.provider_id == "openai"
    assert preview.destination == "https://api.openai.com/v1"
    assert "sanitized technical context" in str(preview.payload_preview)
    assert service.approve(preview)

    assert provider.generate(prompt).content == "approved"
    assert len(calls) == 1
    with pytest.raises(ProviderInvalidRequestError, match="Level 2"):
        provider.generate(prompt)
    assert len(calls) == 1
    assert seen == [preview]
    provider.close()
    store.close()
