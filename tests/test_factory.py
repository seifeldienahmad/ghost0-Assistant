from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from bootstrap import factory
from core.models import Conversation, Prompt, Response
from core.models.evidence_collection import EvidenceCollection


def test_factory_wires_pipeline_dependencies_and_provider_cleanup(monkeypatch):
    ollama_config = object()
    config = SimpleNamespace(
        providers=SimpleNamespace(
            active="ollama",
            ollama=ollama_config,
            anthropic=None,
            openai=None,
        ),
    )
    provider = Mock()
    prompt_loader = Mock()
    research = Mock()
    evidence = EvidenceCollection()
    evidence_collector = Mock()
    evidence_collector.collect.return_value = evidence
    prompt_builder = Mock()
    prompt = Prompt(messages=[])
    prompt_builder.build.return_value = prompt
    response = Response("done")
    provider.generate.return_value = response

    monkeypatch.setattr(factory, "load_config", Mock(return_value=config))
    monkeypatch.setattr(factory, "OllamaProvider", Mock(return_value=provider))
    monkeypatch.setattr(factory, "PromptLoader", Mock(return_value=prompt_loader))
    monkeypatch.setattr(factory, "WebResearch", Mock(return_value=research))
    monkeypatch.setattr(
        factory,
        "WebEvidenceCollector",
        Mock(return_value=evidence_collector),
    )
    prompt_builder_factory = Mock(return_value=prompt_builder)
    monkeypatch.setattr(factory, "PromptBuilderService", prompt_builder_factory)

    pipeline = factory.build_pipeline()
    conversation = Conversation()

    assert pipeline.run(conversation) is response
    pipeline.close()

    assert factory.OllamaProvider.call_args.args == (ollama_config,)
    assert "external_data_policy" in factory.OllamaProvider.call_args.kwargs
    policy = factory.OllamaProvider.call_args.kwargs["external_data_policy"]
    assert factory.WebResearch.call_args.kwargs["external_data_policy"] is policy
    prompt_builder_factory.assert_called_once_with(loader=prompt_loader)
    assert factory.WebEvidenceCollector.call_args.args == (research,)
    assert "external_data_policy" in factory.WebEvidenceCollector.call_args.kwargs
    assert (
        factory.WebEvidenceCollector.call_args.kwargs["external_data_policy"] is policy
    )
    evidence_collector.collect.assert_called_once_with(conversation)
    prompt_builder.build.assert_called_once_with(conversation, evidence)
    provider.generate.assert_called_once_with(prompt)
    provider.close.assert_called_once_with()


def test_ollama_factory_never_constructs_gateway(monkeypatch):
    ollama_config = object()
    gateway_config = object()
    config = SimpleNamespace(
        providers=SimpleNamespace(
            active="ollama",
            ollama=ollama_config,
            anthropic=None,
            openai=None,
            gateway=gateway_config,
        ),
        external_data_policy=SimpleNamespace(
            allow_external_target_data=False,
            explicit_operator_consent=False,
            allow_level_3_remote=False,
        ),
    )
    provider = Mock()
    monkeypatch.setattr(factory, "load_config", Mock(return_value=config))
    monkeypatch.setattr(factory, "OllamaProvider", Mock(return_value=provider))
    monkeypatch.setattr(factory, "PromptLoader", Mock())
    monkeypatch.setattr(
        factory,
        "PromptBuilderService",
        Mock(return_value=Mock()),
    )
    monkeypatch.setattr(factory, "WebResearch", Mock())
    monkeypatch.setattr(
        factory,
        "WebEvidenceCollector",
        Mock(return_value=Mock()),
    )

    pipeline = factory.build_pipeline()

    assert pipeline._provider is provider
    assert "GatewayManager" not in factory.__dict__


def test_factory_rejects_non_ollama_provider(monkeypatch):
    config = SimpleNamespace(
        providers=SimpleNamespace(
            active="gateway",
            ollama=object(),
            anthropic=None,
            openai=None,
            gateway=object(),
        ),
    )
    monkeypatch.setattr(factory, "load_config", Mock(return_value=config))
    with pytest.raises(ValueError, match="Unsupported active provider"):
        factory.build_pipeline()
