from __future__ import annotations

import importlib
import os
import re
from collections.abc import Iterator
from typing import Any

from config import GatewayConfig, OpenAIConfig
from core.interfaces import (
    Provider,
    ProviderAuthenticationError,
    ProviderCapabilities,
    ProviderConnectionError,
    ProviderInvalidRequestError,
    ProviderError,
    ProviderRateLimitError,
    ProviderResponseError,
    ProviderServiceError,
    ProviderStreamEvent,
    ProviderTimeoutError,
)
from core.models import Prompt, Response


class OpenAIProvider(Provider):
    def __init__(self, config: OpenAIConfig) -> None:
        api_key = os.environ.get(config.api_key_env)
        if not api_key:
            raise ProviderAuthenticationError(
                f"Missing API key environment variable '{config.api_key_env}' "
                "for the active OpenAI provider."
            )

        try:
            openai = importlib.import_module("openai")
        except ModuleNotFoundError:
            raise ProviderError(
                "OpenAI SDK is not installed. Install dependencies from "
                "requirements.txt."
            ) from None
        options: dict[str, Any] = {
            "api_key": api_key,
            "timeout": config.timeout,
        }
        if config.base_url:
            options["base_url"] = config.base_url

        self._model = config.model
        self._config = config
        self._openai = openai
        self._client = self._create_client(openai, options)

    @staticmethod
    def _create_client(openai: Any, options: dict[str, Any]) -> Any:
        return openai.OpenAI(**options)

    @property
    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(
            text_generation=True,
            system_messages=True,
            conversation_history=True,
            streaming=True,
            tool_calling=False,
            structured_output=False,
        )

    def generate(self, prompt: Prompt) -> Response:
        kwargs = self._request_kwargs(prompt)
        try:
            result = self._client.chat.completions.create(**kwargs)
        except Exception as error:
            self._raise_normalized(error)

        choices = getattr(result, "choices", None)
        if not isinstance(choices, (list, tuple)) or not choices:
            raise ProviderResponseError(
                "OpenAI response did not contain choices."
            )
        message = getattr(choices[0], "message", None)
        content = getattr(message, "content", None)
        if not isinstance(content, str) or not content:
            raise ProviderResponseError(
                "OpenAI response did not contain text content."
            )

        usage = getattr(result, "usage", None)
        metadata: dict[str, Any] = {
            "provider": "openai",
            "model": getattr(result, "model", self._model),
        }
        if usage is not None:
            metadata["usage"] = {
                "prompt_tokens": getattr(usage, "prompt_tokens", None),
                "completion_tokens": getattr(usage, "completion_tokens", None),
                "total_tokens": getattr(usage, "total_tokens", None),
            }
        return Response(content=content, metadata=metadata)

    def stream(self, prompt: Prompt) -> Iterator[ProviderStreamEvent]:
        stream = None
        kwargs = self._request_kwargs(prompt)
        try:
            stream = self._client.chat.completions.create(
                **kwargs,
                stream=True,
            )
            for chunk in stream:
                choices = getattr(chunk, "choices", ())
                if not choices:
                    continue
                delta = getattr(choices[0], "delta", None)
                text = getattr(delta, "content", None)
                if isinstance(text, str) and text:
                    yield ProviderStreamEvent.text_delta(text)
            yield ProviderStreamEvent.completed()
        except Exception as error:
            self._raise_normalized(error)
        finally:
            close = getattr(stream, "close", None)
            if callable(close):
                close()

    def _request_kwargs(self, prompt: Prompt) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            **self._config.parameters,
            "model": self._model,
            "messages": self._serialize(prompt),
        }
        if self._config.max_tokens is not None:
            kwargs["max_tokens"] = self._config.max_tokens
        if self._config.temperature is not None:
            kwargs["temperature"] = self._config.temperature
        return kwargs

    @staticmethod
    def _serialize(prompt: Prompt) -> list[dict[str, str]]:
        messages: list[dict[str, str]] = []
        for message in prompt.messages:
            if message.role.value in {"system", "user", "assistant"}:
                messages.append({
                    "role": message.role.value,
                    "content": message.content,
                })
            else:
                raise ProviderInvalidRequestError(
                    "OpenAI provider does not support tool messages."
                )
        return messages

    def _raise_normalized(self, error: Exception) -> None:
        if isinstance(error, ProviderError):
            raise error
        name = type(error).__name__
        status = getattr(error, "status_code", None)
        if status == 401 or name in {
            "AuthenticationError",
            "PermissionDeniedError",
        }:
            raise ProviderAuthenticationError(
                "OpenAI authentication failed."
            ) from None
        if status == 429 or name == "RateLimitError":
            raise ProviderRateLimitError(
                "OpenAI rate limit exceeded."
            ) from None
        if status in {400, 404, 422} or name in {"BadRequestError", "NotFoundError"}:
            raise ProviderInvalidRequestError(
                "OpenAI rejected the request."
            ) from None
        if status is not None and status >= 500:
            raise ProviderServiceError(
                f"OpenAI returned HTTP status {status}."
            ) from None
        if name in {"APITimeoutError", "Timeout"}:
            raise ProviderTimeoutError(
                "OpenAI request timed out."
            ) from None
        if name in {"APIConnectionError", "APIConnectionTimeout", "ConnectionError"}:
            raise ProviderConnectionError(
                "Could not connect to the OpenAI API."
            ) from None
        raise ProviderConnectionError(
            "OpenAI request failed."
        ) from None

    def close(self) -> None:
        close = getattr(self._client, "close", None)
        if callable(close):
            close()


class GatewayProvider(OpenAIProvider):
    _SENSITIVE_PATTERNS = (
        r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b",
        r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|test|local|internal)\b",
        r"(?:password|passwd|secret|session[_ -]?cookie|authorization)",
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
        r"\b(?:AKIA|sk-[A-Za-z0-9]|ghp_[A-Za-z0-9])",
    )

    def __init__(
        self,
        config: GatewayConfig,
        external_data_allowed: bool = False,
        manager: Any | None = None,
    ) -> None:
        openai_config = OpenAIConfig(
            model=config.model,
            api_key_env=config.api_key_env,
            base_url=config.base_url,
            timeout=config.timeout,
            max_tokens=None,
            temperature=None,
            parameters=config.parameters,
        )
        self.external_data_allowed = (
            external_data_allowed or config.external_data_allowed
        )
        self._gateway_manager = manager
        super().__init__(openai_config)

    def generate(self, prompt: Prompt) -> Response:
        self._validate_egress(prompt)
        return super().generate(prompt)

    def stream(self, prompt: Prompt) -> Iterator[ProviderStreamEvent]:
        self._validate_egress(prompt)
        yield from super().stream(prompt)

    def _validate_egress(self, prompt: Prompt) -> None:
        if not self.external_data_allowed:
            combined = "\n".join(message.content for message in prompt.messages)
            if any(
                re.search(pattern, combined, re.IGNORECASE)
                for pattern in self._SENSITIVE_PATTERNS
            ):
                raise ProviderInvalidRequestError(
                    "External gateway egress is disabled for target-specific "
                    "or sensitive prompt data."
                )

    def close(self) -> None:
        super().close()
        if self._gateway_manager is not None:
            close_manager = getattr(self._gateway_manager, "close", None)
            if callable(close_manager):
                close_manager()
