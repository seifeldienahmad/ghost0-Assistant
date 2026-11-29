import importlib.util
import json
import time
from types import SimpleNamespace

import pytest

from config import AnthropicConfig, OpenAIConfig
from providers.anthropic import AnthropicProvider
from providers.openai import OpenAIProvider
from security.external_data_policy import ExternalDataPolicyEngine
from security.classification import DataClassification
from core.interfaces import ProviderInvalidRequestError
from core.models import Message, Prompt, Role


@pytest.mark.parametrize("sdk_name", ["openai", "anthropic"])
def test_installed_sdk_accepts_guarded_no_retry_no_redirect_client(monkeypatch, sdk_name):
    if importlib.util.find_spec(sdk_name) is None:
        pytest.skip(f"{sdk_name} SDK is unavailable in the designated environment")
    if sdk_name == "openai":
        monkeypatch.setenv("GHOST0_OPENAI_DUMMY_KEY", "not-a-real-key")
        provider = OpenAIProvider(
            OpenAIConfig(model="test", api_key_env="GHOST0_OPENAI_DUMMY_KEY"),
            external_data_policy=ExternalDataPolicyEngine(),
        )
    else:
        monkeypatch.setenv("GHOST0_ANTHROPIC_DUMMY_KEY", "not-a-real-key")
        provider = AnthropicProvider(
            AnthropicConfig(model="test", api_key_env="GHOST0_ANTHROPIC_DUMMY_KEY"),
            external_data_policy=ExternalDataPolicyEngine(),
        )
    provider.close()


def test_openai_real_sdk_routes_only_through_guarded_transport(monkeypatch):
    if importlib.util.find_spec("openai") is None:
        pytest.skip("OpenAI SDK is unavailable in the designated environment")
    import openai

    sdk_http = openai._base_client.httpx2
    attempts = []
    response = {
        "id": "mock-response",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": "mock-model",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 2, "completion_tokens": 1, "total_tokens": 3},
    }
    def handler(request):
        attempts.append(request)
        if json.loads(request.content).get("stream"):
            return sdk_http.Response(
                200,
                headers={"content-type": "text/event-stream"},
                content=(
                    'data: {"id":"chunk","object":"chat.completion.chunk",'
                    '"created":1,"model":"mock-model","choices":[{"index":0,'
                    '"delta":{"content":"streamed"},"finish_reason":null}]}\n\n'
                    "data: [DONE]\n\n"
                ),
            )
        return sdk_http.Response(200, json=response)

    monkeypatch.setattr(
        sdk_http, "HTTPTransport",
        lambda retries=0: sdk_http.MockTransport(handler),
    )
    monkeypatch.setenv("GHOST0_OPENAI_DUMMY_KEY", "not-a-real-key")
    provider = OpenAIProvider(
        OpenAIConfig(model="mock-model", api_key_env="GHOST0_OPENAI_DUMMY_KEY"),
        external_data_policy=ExternalDataPolicyEngine(allow_level_3_remote=True),
    )
    prompt = Prompt(messages=[
        Message(role=Role.SYSTEM, content="Ghost0 policy", classification=DataClassification.LEVEL_3),
        Message(role=Role.USER, content="generic troubleshooting", classification=DataClassification.LEVEL_3),
    ])
    assert provider.generate(prompt).content == "ok"
    assert len(attempts) == 1
    stream_text = "".join(event.text or "" for event in provider.stream(prompt))
    assert stream_text == "streamed"
    assert len(attempts) == 2

    secret_prompt = Prompt(messages=[
        Message(role=Role.USER, content="password=real-secret-value", classification=DataClassification.LEVEL_3),
    ])
    with pytest.raises(ProviderInvalidRequestError):
        provider.generate(secret_prompt)
    assert len(attempts) == 2
    provider.close()


def test_anthropic_real_sdk_uses_guarded_transport(monkeypatch):
    if importlib.util.find_spec("anthropic") is None:
        pytest.skip("Anthropic SDK is unavailable in the designated environment")
    import anthropic

    sdk_http = anthropic._base_client.httpx2
    attempts = []
    response = {
        "id": "msg_mock",
        "type": "message",
        "role": "assistant",
        "model": "mock-model",
        "content": [{"type": "text", "text": "ok"}],
        "stop_reason": "end_turn",
        "stop_sequence": None,
        "usage": {"input_tokens": 2, "output_tokens": 1},
    }

    def handler(request):
        attempts.append(request)
        return sdk_http.Response(200, json=response)

    monkeypatch.setattr(
        sdk_http, "HTTPTransport",
        lambda retries=0: sdk_http.MockTransport(handler),
    )
    monkeypatch.setenv("GHOST0_ANTHROPIC_DUMMY_KEY", "not-a-real-key")
    provider = AnthropicProvider(
        AnthropicConfig(model="mock-model", api_key_env="GHOST0_ANTHROPIC_DUMMY_KEY"),
        external_data_policy=ExternalDataPolicyEngine(allow_level_3_remote=True),
    )
    prompt = Prompt(messages=[
        Message(role=Role.SYSTEM, content="Ghost0 policy", classification=DataClassification.LEVEL_3),
        Message(role=Role.USER, content="generic troubleshooting", classification=DataClassification.LEVEL_3),
    ])
    assert provider.generate(prompt).content == "ok"
    assert len(attempts) == 1
    provider.close()
