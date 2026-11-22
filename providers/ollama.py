from __future__ import annotations

import httpx

from config import OllamaConfig
from core.interfaces import (
    Provider,
    ProviderCapabilities,
    ProviderConnectionError,
    ProviderError,
    ProviderHTTPError,
    ProviderResponseError,
    ProviderStreamEvent,
    ProviderTimeoutError,
)
from core.models import Prompt, Response


class OllamaProviderError(ProviderError):
    """Base error for Ollama request and response failures."""


class OllamaTimeoutError(OllamaProviderError, ProviderTimeoutError):
    """Raised when an Ollama request exceeds its configured timeout."""


class OllamaConnectionError(OllamaProviderError, ProviderConnectionError):
    """Raised when the Ollama service cannot be reached."""


class OllamaHTTPError(OllamaProviderError, ProviderHTTPError):
    """Raised when Ollama returns an unsuccessful HTTP status."""


class OllamaResponseError(OllamaProviderError, ProviderResponseError):
    """Raised when Ollama returns an invalid response."""


class OllamaProvider(Provider):
    def __init__(self, config: OllamaConfig) -> None:
        self._model = config.models.chat

        self._client = httpx.Client(
            base_url=config.host,
            timeout=httpx.Timeout(config.timeout),
        )

    def generate(self, prompt: Prompt) -> Response:
        payload = {
            "model": self._model,
            "messages": self._serialize(prompt),
            "stream": False,
        }

        try:
            response = self._client.post(
                "/api/chat",
                json=payload,
            )
            response.raise_for_status()
        except httpx.TimeoutException:
            raise OllamaTimeoutError("Ollama request timed out.") from None
        except httpx.HTTPStatusError as error:
            raise OllamaHTTPError(
                f"Ollama returned HTTP status {error.response.status_code}."
            ) from None
        except httpx.RequestError:
            raise OllamaConnectionError(
                "Could not connect to the Ollama service."
            ) from None

        try:
            data = response.json()
        except ValueError:
            raise OllamaResponseError(
                "Ollama returned a response that was not valid JSON."
            ) from None

        if not isinstance(data, dict):
            raise OllamaResponseError(
                "Ollama response must be a JSON object."
            )
        message = data.get("message")
        if not isinstance(message, dict):
            raise OllamaResponseError(
                "Ollama response is missing its message object."
            )
        content = message.get("content")
        if not isinstance(content, str):
            raise OllamaResponseError(
                "Ollama response message is missing string content."
            )

        return Response(
            content=content,
        )

    @property
    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(streaming=True)

    def stream(self, prompt: Prompt):
        payload = {
            "model": self._model,
            "messages": self._serialize(prompt),
            "stream": True,
        }
        try:
            with self._client.stream("POST", "/api/chat", json=payload) as response:
                response.raise_for_status()
                for line in response.iter_lines():
                    if not line:
                        continue
                    try:
                        data = httpx.Response(200, text=line).json()
                    except ValueError:
                        raise OllamaResponseError(
                            "Ollama returned a stream event that was not valid JSON."
                        ) from None
                    if not isinstance(data, dict):
                        raise OllamaResponseError(
                            "Ollama stream event must be a JSON object."
                        )
                    message = data.get("message", {})
                    text = message.get("content") if isinstance(message, dict) else None
                    if text is not None and not isinstance(text, str):
                        raise OllamaResponseError(
                            "Ollama stream event content must be a string."
                        )
                    if text:
                        yield ProviderStreamEvent.text_delta(text)
                    if data.get("done") is True:
                        yield ProviderStreamEvent.completed()
                        return
                raise OllamaResponseError(
                    "Ollama stream ended before completion."
                )
        except httpx.TimeoutException:
            raise OllamaTimeoutError("Ollama request timed out.") from None
        except httpx.HTTPStatusError as error:
            raise OllamaHTTPError(
                f"Ollama returned HTTP status {error.response.status_code}."
            ) from None
        except httpx.RequestError:
            raise OllamaConnectionError(
                "Could not connect to the Ollama service."
            ) from None

    @staticmethod
    def _serialize(prompt: Prompt) -> list[dict[str, str]]:
        return [
            {
                "role": message.role.value,
                "content": message.content,
            }
            for message in prompt.messages
        ]

    def close(self) -> None:
        self._client.close()