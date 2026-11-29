import importlib
from types import SimpleNamespace

import pytest

from config import AnthropicConfig, OpenAIConfig
from core.interfaces import (
    ProviderAuthenticationError,
    ProviderError,
    ProviderInvalidRequestError,
    ProviderRateLimitError,
    StreamEventType,
    ProviderTimeoutError,
)
from core.models import Message, Prompt, Role
from security.classification import DataClassification
from providers.anthropic import AnthropicProvider
from providers.openai import OpenAIProvider
from security.external_data_policy import ExternalDataPolicyEngine


def _prompt():
    return Prompt(messages=[
        Message(role=Role.SYSTEM, content="Be concise.", classification=DataClassification.LEVEL_3),
        Message(role=Role.USER, content="hello", classification=DataClassification.LEVEL_3),
        Message(role=Role.ASSISTANT, content="hi", classification=DataClassification.LEVEL_3),
    ])


def test_anthropic_normalizes_response_and_separates_system(monkeypatch):
    calls = {}

    class Messages:
        def create(self, **kwargs):
            calls.update(kwargs)
            return SimpleNamespace(
                model="claude-test",
                content=[SimpleNamespace(type="text", text="hello back")],
                usage=SimpleNamespace(input_tokens=10, output_tokens=4),
            )

    class Client:
        def __init__(self, **kwargs):
            calls["client"] = kwargs

        messages = Messages()

        def close(self):
            calls["closed"] = True

    fake = SimpleNamespace(Anthropic=Client)
    monkeypatch.setattr(importlib, "import_module", lambda name: fake)
    monkeypatch.setenv("ANTHROPIC_TEST_KEY", "secret")
    provider = AnthropicProvider(AnthropicConfig(
        model="claude-test",
        api_key_env="ANTHROPIC_TEST_KEY",
        base_url="https://api.example.test",
        timeout=12,
        max_tokens=256,
        temperature=0.3,
    ), external_data_policy=ExternalDataPolicyEngine(allow_level_3_remote=True))

    response = provider.generate(_prompt())
    provider.close()

    assert response.content == "hello back"
    assert response.metadata["provider"] == "anthropic"
    assert calls["system"] == "Be concise."
    assert calls["messages"] == [
        {"role": "user", "content": "hello"},
        {"role": "assistant", "content": "hi"},
    ]
    assert calls["client"]["api_key"] == "secret"
    assert calls["closed"]
    assert "secret" not in str(response.metadata)


def test_anthropic_native_stream_normalizes_text_and_completion(monkeypatch):
    calls = {}

    class Messages:
        def stream(self, **kwargs):
            calls.update(kwargs)

            class ResponseStream:
                def __enter__(self):
                    return iter([
                        SimpleNamespace(
                            type="content_block_start",
                            delta=SimpleNamespace(text=""),
                        ),
                        SimpleNamespace(
                            type="content_block_delta",
                            delta=SimpleNamespace(text="first "),
                        ),
                        SimpleNamespace(
                            type="content_block_delta",
                            delta=SimpleNamespace(text="second"),
                        ),
                        SimpleNamespace(type="message_stop"),
                    ])

                def __exit__(self, *args):
                    calls["closed"] = True

            return ResponseStream()

    class Client:
        def __init__(self, **kwargs):
            self.messages = Messages()

    monkeypatch.setattr(
        importlib,
        "import_module",
        lambda name: SimpleNamespace(Anthropic=Client),
    )
    monkeypatch.setenv("ANTHROPIC_TEST_KEY", "secret")
    provider = AnthropicProvider(AnthropicConfig(
        model="claude-test",
        api_key_env="ANTHROPIC_TEST_KEY",
    ), external_data_policy=ExternalDataPolicyEngine(allow_level_3_remote=True))

    events = list(provider.stream(_prompt()))

    assert [event.text for event in events if event.type is StreamEventType.TEXT_DELTA] == [
        "first ",
        "second",
    ]
    assert events[-1].type is StreamEventType.COMPLETED
    assert calls["closed"]
    assert calls["system"] == "Be concise."


def test_openai_normalizes_response_and_preserves_history(monkeypatch):
    calls = {}

    class Completions:
        def create(self, **kwargs):
            calls.update(kwargs)
            return SimpleNamespace(
                model="gpt-test",
                choices=[SimpleNamespace(
                    message=SimpleNamespace(content="hello back")
                )],
                usage=SimpleNamespace(
                    prompt_tokens=10,
                    completion_tokens=4,
                    total_tokens=14,
                ),
            )

    class Chat:
        completions = Completions()

    class Client:
        def __init__(self, **kwargs):
            calls["client"] = kwargs

        chat = Chat()

        def close(self):
            calls["closed"] = True

    fake = SimpleNamespace(OpenAI=Client)
    monkeypatch.setattr(importlib, "import_module", lambda name: fake)
    monkeypatch.setenv("OPENAI_TEST_KEY", "secret")
    provider = OpenAIProvider(OpenAIConfig(
        model="gpt-test",
        api_key_env="OPENAI_TEST_KEY",
        base_url="https://api.example.test",
        timeout=12,
        max_tokens=256,
        temperature=0.3,
    ), external_data_policy=ExternalDataPolicyEngine(allow_level_3_remote=True))

    response = provider.generate(_prompt())
    provider.close()

    assert response.content == "hello back"
    assert response.metadata["provider"] == "openai"
    assert calls["messages"] == [
        {"role": "system", "content": "Be concise."},
        {"role": "user", "content": "hello"},
        {"role": "assistant", "content": "hi"},
    ]
    assert calls["client"]["api_key"] == "secret"
    assert calls["closed"]
    assert "secret" not in str(response.metadata)


def test_openai_native_stream_normalizes_text_and_closes_stream(monkeypatch):
    calls = {}

    class EventStream:
        def __iter__(self):
            return iter([
                SimpleNamespace(
                    choices=[SimpleNamespace(
                        delta=SimpleNamespace(content="first ")
                    )]
                ),
                SimpleNamespace(choices=[]),
                SimpleNamespace(
                    choices=[SimpleNamespace(
                        delta=SimpleNamespace(content=None)
                    )]
                ),
                SimpleNamespace(
                    choices=[SimpleNamespace(
                        delta=SimpleNamespace(content="second")
                    )]
                ),
            ])

        def close(self):
            calls["closed"] = True

    class Completions:
        def create(self, **kwargs):
            calls.update(kwargs)
            return EventStream()

    class Chat:
        completions = Completions()

    class Client:
        def __init__(self, **kwargs):
            self.chat = Chat()

    monkeypatch.setattr(
        importlib,
        "import_module",
        lambda name: SimpleNamespace(OpenAI=Client),
    )
    monkeypatch.setenv("OPENAI_TEST_KEY", "secret")
    provider = OpenAIProvider(OpenAIConfig(
        model="gpt-test",
        api_key_env="OPENAI_TEST_KEY",
    ), external_data_policy=ExternalDataPolicyEngine(allow_level_3_remote=True))

    events = list(provider.stream(_prompt()))

    assert calls["stream"] is True
    assert [event.text for event in events if event.type is StreamEventType.TEXT_DELTA] == [
        "first ",
        "second",
    ]
    assert events[-1].type is StreamEventType.COMPLETED
    assert calls["closed"]


def test_openai_denies_target_data_before_transport(monkeypatch):
    calls = []

    class Completions:
        def create(self, **kwargs):
            calls.append(kwargs)

    class Client:
        def __init__(self, **kwargs):
            pass

        chat = SimpleNamespace(completions=Completions())

    monkeypatch.setenv("OPENAI_TEST_KEY", "test-key")
    monkeypatch.setattr(importlib, "import_module", lambda name: SimpleNamespace(OpenAI=Client))
    provider = OpenAIProvider(
        OpenAIConfig(model="gpt-test", api_key_env="OPENAI_TEST_KEY"),
        external_data_policy=ExternalDataPolicyEngine(allow_level_3_remote=True),
    )
    with pytest.raises(ProviderInvalidRequestError, match="denied"):
        provider.generate(Prompt(messages=[
            Message(Role.USER, "Project Falcon ID 93812")
        ]))
    assert calls == []


def test_openai_direct_construction_without_policy_fails_closed(monkeypatch):
    clients = []

    class Client:
        def __init__(self, **kwargs):
            clients.append(self)

    monkeypatch.setenv("OPENAI_TEST_KEY", "test-key")
    monkeypatch.setattr(importlib, "import_module", lambda name: SimpleNamespace(OpenAI=Client))
    with pytest.raises(ValueError, match="policy is required"):
        OpenAIProvider(OpenAIConfig(model="gpt-test", api_key_env="OPENAI_TEST_KEY"))
    assert clients == []


@pytest.mark.parametrize(
    ("provider_type", "config", "env_name"),
    [
        (
            AnthropicProvider,
            AnthropicConfig(model="claude-test", api_key_env="MISSING_ANTHROPIC"),
            "MISSING_ANTHROPIC",
        ),
        (
            OpenAIProvider,
            OpenAIConfig(model="gpt-test", api_key_env="MISSING_OPENAI"),
            "MISSING_OPENAI",
        ),
    ],
)
def test_missing_hosted_credentials_are_actionable(
    monkeypatch,
    provider_type,
    config,
    env_name,
):
    monkeypatch.delenv(env_name, raising=False)

    with pytest.raises(
        ProviderAuthenticationError,
        match=env_name,
    ):
        provider_type(config, external_data_policy=ExternalDataPolicyEngine(allow_level_3_remote=True))


@pytest.mark.parametrize(
    ("provider_type", "config", "env_name"),
    [
        (
            AnthropicProvider,
            AnthropicConfig(model="claude-test", api_key_env="ANTHROPIC_TEST_KEY"),
            "ANTHROPIC_TEST_KEY",
        ),
        (
            OpenAIProvider,
            OpenAIConfig(model="gpt-test", api_key_env="OPENAI_TEST_KEY"),
            "OPENAI_TEST_KEY",
        ),
    ],
)
def test_missing_hosted_sdk_is_actionable(
    monkeypatch,
    provider_type,
    config,
    env_name,
):
    monkeypatch.setenv(env_name, "test-key")
    monkeypatch.setattr(
        importlib,
        "import_module",
        lambda name: (_ for _ in ()).throw(ModuleNotFoundError(name)),
    )

    with pytest.raises(ProviderError, match="SDK is not installed"):
        provider_type(config, external_data_policy=ExternalDataPolicyEngine(allow_level_3_remote=True))


@pytest.mark.parametrize(
    ("provider_type", "config", "env_name"),
    [
        (
            AnthropicProvider,
            AnthropicConfig(model="claude-test", api_key_env="ANTHROPIC_TEST_KEY"),
            "ANTHROPIC_TEST_KEY",
        ),
        (
            OpenAIProvider,
            OpenAIConfig(model="gpt-test", api_key_env="OPENAI_TEST_KEY"),
            "OPENAI_TEST_KEY",
        ),
    ],
)
def test_hosted_providers_reject_tool_messages(
    monkeypatch,
    provider_type,
    config,
    env_name,
):
    monkeypatch.setenv(env_name, "test-key")
    module_name = "anthropic" if provider_type is AnthropicProvider else "openai"
    monkeypatch.setattr(
        importlib,
        "import_module",
        lambda name: SimpleNamespace(
            Anthropic=lambda **kwargs: SimpleNamespace(),
            OpenAI=lambda **kwargs: SimpleNamespace(),
        ),
    )
    provider = provider_type(config, external_data_policy=ExternalDataPolicyEngine(allow_level_3_remote=True))
    prompt = Prompt(messages=[
        Message(role=Role.TOOL, content="tool output"),
    ])

    with pytest.raises(ProviderInvalidRequestError, match="tool messages"):
        provider.generate(prompt)


@pytest.mark.parametrize("provider_type", [AnthropicProvider, OpenAIProvider])
def test_hosted_provider_capabilities_advertise_streaming_only(
    provider_type,
):
    provider = object.__new__(provider_type)
    capabilities = provider.capabilities
    assert capabilities.streaming is True
    assert capabilities.tool_calling is False
    assert capabilities.structured_output is False


@pytest.mark.parametrize(
    ("provider_type", "config", "env_name", "module_name"),
    [
        (
            AnthropicProvider,
            AnthropicConfig(
                model="claude-test",
                api_key_env="ANTHROPIC_TEST_KEY",
            ),
            "ANTHROPIC_TEST_KEY",
            "anthropic",
        ),
        (
            OpenAIProvider,
            OpenAIConfig(
                model="gpt-test",
                api_key_env="OPENAI_TEST_KEY",
            ),
            "OPENAI_TEST_KEY",
            "openai",
        ),
    ],
)
@pytest.mark.parametrize(
    ("error_name", "status_code", "expected_type"),
    [
        ("AuthenticationError", 401, ProviderAuthenticationError),
        ("RateLimitError", 429, ProviderRateLimitError),
        ("APITimeoutError", None, ProviderTimeoutError),
        ("BadRequestError", 400, ProviderInvalidRequestError),
    ],
)
def test_hosted_provider_errors_are_normalized(
    monkeypatch,
    provider_type,
    config,
    env_name,
    module_name,
    error_name,
    status_code,
    expected_type,
):
    monkeypatch.setenv(env_name, "test-key")

    class SDKError(Exception):
        pass

    SDKError.__name__ = error_name
    sdk_error = SDKError("authorization secret or private details")
    sdk_error.status_code = status_code

    if provider_type is AnthropicProvider:
        class Messages:
            def create(self, **kwargs):
                raise sdk_error

        class Client:
            def __init__(self, **kwargs):
                self.messages = Messages()

        fake = SimpleNamespace(Anthropic=Client)
    else:
        class Completions:
            def create(self, **kwargs):
                raise sdk_error

        class Chat:
            completions = Completions()

        class Client:
            def __init__(self, **kwargs):
                self.chat = Chat()

        fake = SimpleNamespace(OpenAI=Client)

    monkeypatch.setattr(
        importlib,
        "import_module",
        lambda name: fake,
    )
    provider = provider_type(config, external_data_policy=ExternalDataPolicyEngine(allow_level_3_remote=True))

    with pytest.raises(expected_type) as error:
        provider.generate(_prompt())

    assert "authorization secret or private details" not in str(error.value)


@pytest.mark.parametrize(
    ("provider_type", "config", "env_name"),
    [
        (
            AnthropicProvider,
            AnthropicConfig(model="claude-test", api_key_env="ANTHROPIC_TEST_KEY"),
            "ANTHROPIC_TEST_KEY",
        ),
        (
            OpenAIProvider,
            OpenAIConfig(model="gpt-test", api_key_env="OPENAI_TEST_KEY"),
            "OPENAI_TEST_KEY",
        ),
    ],
)
def test_hosted_stream_errors_are_normalized(
    monkeypatch,
    provider_type,
    config,
    env_name,
):
    monkeypatch.setenv(env_name, "test-key")

    class RateLimitError(Exception):
        status_code = 429

    class BrokenStream:
        def __enter__(self):
            return self

        def __iter__(self):
            yield SimpleNamespace(
                type="content_block_delta",
                delta=SimpleNamespace(text="partial"),
                choices=[SimpleNamespace(
                    delta=SimpleNamespace(content="partial")
                )],
            )
            raise RateLimitError("private headers")

        def __exit__(self, *args):
            pass

    class Client:
        def __init__(self, **kwargs):
            if provider_type is AnthropicProvider:
                self.messages = SimpleNamespace(
                    stream=lambda **kwargs: BrokenStream()
                )
            else:
                self.chat = SimpleNamespace(
                    completions=SimpleNamespace(
                        create=lambda **kwargs: BrokenStream()
                    )
                )

    sdk = SimpleNamespace(
        Anthropic=Client,
        OpenAI=Client,
    )
    monkeypatch.setattr(importlib, "import_module", lambda name: sdk)
    provider = provider_type(config, external_data_policy=ExternalDataPolicyEngine(allow_level_3_remote=True))

    with pytest.raises(ProviderRateLimitError) as error:
        list(provider.stream(_prompt()))
    assert "private headers" not in str(error.value)
