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


def test_factory_selects_anthropic_or_openai_from_configuration(monkeypatch):
    for active, config_name, adapter_name in (
        ("anthropic", "anthropic", "AnthropicProvider"),
        ("openai", "openai", "OpenAIProvider"),
    ):
        provider_config = object()
        provider = Mock()
        config = SimpleNamespace(
            providers=SimpleNamespace(
                active=active,
                ollama=object(),
                anthropic=provider_config if active == "anthropic" else None,
                openai=provider_config if active == "openai" else None,
            ),
        )
        monkeypatch.setattr(factory, "load_config", Mock(return_value=config))
        adapter = Mock(return_value=provider)
        monkeypatch.setattr(factory, adapter_name, adapter)

        pipeline = factory.build_pipeline()

        assert adapter.call_args.args == (provider_config,)
        assert "external_data_policy" in adapter.call_args.kwargs
        assert pipeline._provider is provider


def test_factory_selects_gateway_and_starts_manager(monkeypatch):
    gateway_config = SimpleNamespace(
        port=7373,
        model="auto",
        api_key_env="GHOST0_GATEWAY_TEST_KEY",
        base_url="http://127.0.0.1:7373/v1",
        timeout=120,
        external_data_allowed=False,
        parameters={},
    )
    config = SimpleNamespace(
        providers=SimpleNamespace(
            active="gateway",
            ollama=object(),
            anthropic=None,
            openai=None,
            gateway=gateway_config,
        ),
        external_data_policy=SimpleNamespace(allow_external_target_data=False),
    )
    manager = Mock()
    manager.start.return_value = "fgk-master-" + ("d" * 32)
    manager_factory = Mock(return_value=manager)
    gateway_provider = Mock()
    gateway_provider_factory = Mock(return_value=gateway_provider)

    monkeypatch.setattr(factory, "load_config", Mock(return_value=config))
    monkeypatch.setattr(factory, "GatewayManager", manager_factory)
    monkeypatch.setattr(factory, "GatewayProvider", gateway_provider_factory)

    pipeline = factory.build_pipeline()

    manager.start.assert_called_once_with()
    gateway_provider_factory.assert_called_once()
    assert gateway_provider_factory.call_args.args[0] is gateway_config
    assert pipeline._provider is gateway_provider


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
    manager_factory = Mock(side_effect=AssertionError("Gateway must not start"))
    monkeypatch.setattr(factory, "load_config", Mock(return_value=config))
    monkeypatch.setattr(factory, "GatewayManager", manager_factory)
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
    manager_factory.assert_not_called()


def test_gateway_bootstrap_failure_closes_manager(monkeypatch):
    gateway_config = SimpleNamespace(
        port=7373,
        model="auto",
        api_key_env="GHOST0_GATEWAY_TEST_KEY",
        base_url="http://127.0.0.1:7373/v1",
        timeout=120,
        external_data_allowed=False,
        parameters={},
    )
    config = SimpleNamespace(
        providers=SimpleNamespace(
            active="gateway",
            ollama=object(),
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
    manager = Mock()
    monkeypatch.setattr(factory, "load_config", Mock(return_value=config))
    monkeypatch.setattr(factory, "GatewayManager", Mock(return_value=manager))
    monkeypatch.setattr(
        factory,
        "GatewayProvider",
        Mock(return_value=Mock()),
    )
    monkeypatch.setattr(
        factory,
        "PromptLoader",
        Mock(side_effect=RuntimeError("prompt initialization failed")),
    )

    with pytest.raises(RuntimeError, match="prompt initialization failed"):
        factory.build_pipeline()

    manager.start.assert_called_once_with()
    manager.close.assert_called_once_with()
