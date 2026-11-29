import httpx
import pytest

from config import OllamaConfig, OllamaModelsConfig
from core.interfaces import StreamEventType
from core.models import Message, Prompt, Role
from providers.ollama import (
    OllamaConnectionError,
    OllamaHTTPError,
    OllamaProvider,
    OllamaResponseError,
    OllamaTimeoutError,
)
from security.external_data_policy import ExternalDataPolicyEngine


def _provider(monkeypatch, handler):
    clients = []
    client_type = httpx.Client

    def create_client(**kwargs):
        kwargs.pop("transport", None)
        client = client_type(
            transport=httpx.MockTransport(handler),
            **kwargs,
        )
        clients.append(client)
        return client

    monkeypatch.setattr(httpx, "Client", create_client)
    config = OllamaConfig(
        host="http://localhost:11434",
        models=OllamaModelsConfig(chat="test-model", summarizer="test-model"),
    )
    return OllamaProvider(config, ExternalDataPolicyEngine()), clients


def _prompt():
    return Prompt(messages=[Message(role=Role.USER, content="hello")])


def test_generate_parses_valid_response_and_close_releases_client(monkeypatch):
    provider, clients = _provider(
        monkeypatch,
        lambda request: httpx.Response(
            200,
            json={"message": {"content": "hello back"}},
        ),
    )

    response = provider.generate(_prompt())
    provider.close()

    assert response.content == "hello back"
    assert clients[0].is_closed


def test_timeout_has_provider_specific_error(monkeypatch):
    def timeout(request):
        raise httpx.ReadTimeout("request timed out", request=request)

    provider, _ = _provider(monkeypatch, timeout)

    with pytest.raises(OllamaTimeoutError, match="timed out"):
        provider.generate(_prompt())


def test_connection_error_has_provider_specific_message(monkeypatch):
    def connection_error(request):
        raise httpx.ConnectError("private connection details", request=request)

    provider, _ = _provider(monkeypatch, connection_error)

    with pytest.raises(
        OllamaConnectionError,
        match="Could not connect to the Ollama service",
    ) as error:
        provider.generate(_prompt())

    assert "private connection details" not in str(error.value)


def test_http_error_does_not_expose_response_body(monkeypatch):
    provider, _ = _provider(
        monkeypatch,
        lambda request: httpx.Response(503, text="private server details"),
    )

    with pytest.raises(OllamaHTTPError, match="503") as error:
        provider.generate(_prompt())

    assert "private server details" not in str(error.value)


@pytest.mark.parametrize(
    "body",
    [
        "not json",
        [],
        {},
        {"message": {"content": 1}},
    ],
)
def test_invalid_responses_raise_provider_error(monkeypatch, body):
    def response(request):
        if isinstance(body, str):
            return httpx.Response(200, text=body)
        return httpx.Response(200, json=body)

    provider, _ = _provider(monkeypatch, response)

    with pytest.raises(OllamaResponseError):
        provider.generate(_prompt())


def test_stream_emits_native_ollama_deltas_and_completion(monkeypatch):
    response_body = (
        b'{"message":{"content":"hello"},"done":false}\n'
        b'{"message":{"content":" world!"},"done":false}\n'
        b'{"done":true}\n'
    )
    provider, clients = _provider(
        monkeypatch,
        lambda request: httpx.Response(200, content=response_body),
    )

    events = list(provider.stream(_prompt()))

    assert [event.text for event in events if event.type is StreamEventType.TEXT_DELTA] == [
        "hello",
        " world!",
    ]
    assert events[-1].type is StreamEventType.COMPLETED
    assert clients[0].is_closed is False
    provider.close()
    assert clients[0].is_closed


def test_stream_skips_empty_events_and_propagates_provider_errors(monkeypatch):
    status = [200]
    provider, _ = _provider(
        monkeypatch,
        lambda request: httpx.Response(
            status[0],
            content=(
                b'{"message":{"content":""},"done":false}\n{"done":true}\n'
                if status[0] == 200
                else b""
            ),
        ),
    )

    assert [event.type for event in provider.stream(_prompt())] == [
        StreamEventType.COMPLETED,
    ]

    status[0] = 503
    with pytest.raises(OllamaHTTPError, match="503"):
        list(provider.stream(_prompt()))
