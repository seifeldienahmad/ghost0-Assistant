from __future__ import annotations

import importlib
import os
from dataclasses import replace
from collections.abc import Iterator
from typing import Any

import httpx

from config import AnthropicConfig
from core.interfaces import (
    Provider,
    ProviderAuthenticationError,
    ProviderCapabilities,
    ProviderConnectionError,
    ProviderError,
    ProviderInvalidRequestError,
    ProviderRateLimitError,
    ProviderResponseError,
    ProviderServiceError,
    ProviderStreamEvent,
    ProviderTimeoutError,
)
from core.models import Prompt, Response
from security.execution_trust import (
    ExecutionLocation,
    ExecutionTrustPolicy,
    adapter_trust_metadata,
    authorize_prompt,
    destination_is_loopback,
)
from security.external_data_policy import ExternalDataPolicyEngine
from security.outbound import (
    OutboundPolicyError,
    build_guarded_client,
    caused_by_policy_error,
    outbound_request,
)


class AnthropicProvider(Provider):
    def __init__(
        self,
        config: AnthropicConfig,
        external_data_policy: ExternalDataPolicyEngine | None = None,
        consent_store: Any | None = None,
    ) -> None:
        api_key = os.environ.get(config.api_key_env)
        if not api_key:
            raise ProviderAuthenticationError(
                f"Missing API key environment variable '{config.api_key_env}' "
                "for the active Anthropic provider."
            )

        try:
            anthropic = importlib.import_module("anthropic")
        except ModuleNotFoundError:
            raise ProviderError(
                "Anthropic SDK is not installed. Install dependencies from "
                "requirements.txt."
            ) from None
        if external_data_policy is None:
            raise ValueError(
                "An external data policy is required for Anthropic egress."
            )
        options: dict[str, Any] = {
            "api_key": api_key,
            "timeout": config.timeout,
            "max_retries": 0,
            "http_client": build_guarded_client(
                getattr(getattr(anthropic, "_base_client", None), "httpx2", httpx)
            ),
        }
        if config.base_url:
            options["base_url"] = config.base_url

        self._model = config.model
        self._config = config
        self._external_data_policy = external_data_policy
        self._consent_store = consent_store
        self._anthropic = anthropic
        self._client = self._create_client(anthropic, options)

    @staticmethod
    def _create_client(anthropic: Any, options: dict[str, Any]) -> Any:
        return anthropic.Anthropic(**options)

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
        trust = self._validate_egress(prompt, "generate", kwargs)
        try:
            with outbound_request(trust):
                result = self._client.messages.create(**kwargs)
        except OutboundPolicyError as error:
            raise ProviderInvalidRequestError(str(error)) from None
        except Exception as error:
            policy_error = caused_by_policy_error(error)
            if policy_error is not None:
                raise ProviderInvalidRequestError(str(policy_error)) from None
            self._raise_normalized(error)

        content = "".join(
            block.text
            for block in getattr(result, "content", ())
            if getattr(block, "type", None) == "text"
            and isinstance(getattr(block, "text", None), str)
        )
        if not content:
            raise ProviderResponseError(
                "Anthropic response did not contain text content."
            )

        usage = getattr(result, "usage", None)
        metadata: dict[str, Any] = {
            "provider": "anthropic",
            "model": getattr(result, "model", self._model),
        }
        if usage is not None:
            metadata["usage"] = {
                "input_tokens": getattr(usage, "input_tokens", None),
                "output_tokens": getattr(usage, "output_tokens", None),
            }
        return Response(content=content, metadata=metadata)

    def stream(self, prompt: Prompt) -> Iterator[ProviderStreamEvent]:
        kwargs = self._request_kwargs(prompt)
        stream_payload = {**kwargs, "stream": True}
        trust = self._validate_egress(prompt, "stream", stream_payload)
        try:
            with outbound_request(trust):
                with self._client.messages.stream(**kwargs) as response_stream:
                    for event in response_stream:
                        if getattr(event, "type", None) != "content_block_delta":
                            continue
                        delta = getattr(event, "delta", None)
                        text = getattr(delta, "text", None)
                        if isinstance(text, str) and text:
                            yield ProviderStreamEvent.text_delta(text)
                yield ProviderStreamEvent.completed()
        except OutboundPolicyError as error:
            raise ProviderInvalidRequestError(str(error)) from None
        except Exception as error:
            policy_error = caused_by_policy_error(error)
            if policy_error is not None:
                raise ProviderInvalidRequestError(str(policy_error)) from None
            self._raise_normalized(error)

    def _request_kwargs(self, prompt: Prompt) -> dict[str, Any]:
        system, messages = self._serialize(prompt)
        kwargs: dict[str, Any] = {
            **self._config.parameters,
            "model": self._model,
            "max_tokens": self._config.max_tokens,
            "messages": messages,
        }
        if system:
            kwargs["system"] = system
        if self._config.temperature is not None:
            kwargs["temperature"] = self._config.temperature
        return kwargs

    @staticmethod
    def _serialize(prompt: Prompt) -> tuple[str | None, list[dict[str, str]]]:
        system_parts: list[str] = []
        messages: list[dict[str, str]] = []
        for message in prompt.messages:
            if message.role.value == "system":
                system_parts.append(message.content)
            elif message.role.value in {"user", "assistant"}:
                messages.append(
                    {
                        "role": message.role.value,
                        "content": message.content,
                    }
                )
            else:
                raise ProviderInvalidRequestError(
                    "Anthropic provider does not support tool messages."
                )
        system = "\n\n".join(system_parts) or None
        return system, messages

    def _raise_normalized(self, error: Exception) -> None:
        if isinstance(error, ProviderError):
            raise error
        name = type(error).__name__
        status = getattr(error, "status_code", None)
        if status == 401 or name in {"AuthenticationError", "PermissionDeniedError"}:
            raise ProviderAuthenticationError(
                "Anthropic authentication failed."
            ) from None
        if status == 429 or name == "RateLimitError":
            raise ProviderRateLimitError("Anthropic rate limit exceeded.") from None
        if status in {400, 404, 422} or name in {"BadRequestError", "NotFoundError"}:
            raise ProviderInvalidRequestError(
                "Anthropic rejected the request."
            ) from None
        if status is not None and status >= 500:
            raise ProviderServiceError(
                f"Anthropic returned HTTP status {status}."
            ) from None
        if name in {"APITimeoutError", "Timeout"}:
            raise ProviderTimeoutError("Anthropic request timed out.") from None
        if name in {"APIConnectionError", "ConnectionError"}:
            raise ProviderConnectionError(
                "Could not connect to the Anthropic API."
            ) from None
        raise ProviderConnectionError("Anthropic request failed.") from None

    def close(self) -> None:
        close = getattr(self._client, "close", None)
        if callable(close):
            close()

    def _validate_egress(
        self, prompt: Prompt, operation: str, payload: object | None = None
    ):
        trust = authorize_prompt(
            ExecutionTrustPolicy(
                allow_level_3_remote=self._external_data_policy.allow_level_3_remote
            ),
            prompt,
            adapter_trust_metadata(
                "anthropic", self._config.base_url or "https://api.anthropic.com",
                ExecutionLocation.UNKNOWN if self._config.base_url and destination_is_loopback(self._config.base_url) else ExecutionLocation.REMOTE,
                provider_type="cloud_api", requires_network=True,
                data_residency="provider-defined",
            ),
            operation,
            payload=payload,
            consent_store=self._consent_store,
        )
        if not trust.allowed:
            raise ProviderInvalidRequestError(
                f"External provider egress denied: {trust.reason}."
            )
        combined = "\n".join(message.content for message in prompt.messages)
        decision = self._external_data_policy.evaluate_text(
            combined, destination="anthropic", operation=operation
        )
        if not decision.allowed:
            raise ProviderInvalidRequestError(
                "External Anthropic egress is denied by the data policy."
            )
        return replace(
            trust, legacy_policy=self._external_data_policy,
            legacy_destination="anthropic",
        )

    def prepare_egress_consent(self, prompt: Prompt, operation: str, service: object):
        from security.classification import (
            ClassificationEngine,
            DataClassification,
            combine_classifications,
        )

        classification = DataClassification.UNKNOWN
        for message in prompt.messages:
            found = ClassificationEngine().classify(
                message.content, {"classification": message.classification.value}
            ).classification
            classification = (
                found if classification is DataClassification.UNKNOWN
                else combine_classifications(classification, found)
            )
        payload = self._request_kwargs(prompt)
        if operation == "stream":
            payload = {**payload, "stream": True}
        return service.preview(
            session_id=prompt.session_id or "",
            provider=adapter_trust_metadata(
                "anthropic", self._config.base_url or "https://api.anthropic.com",
                ExecutionLocation.UNKNOWN if self._config.base_url and destination_is_loopback(self._config.base_url) else ExecutionLocation.REMOTE,
                provider_type="cloud_api", requires_network=True,
                data_residency="provider-defined",
            ),
            operation=operation,
            payload=payload,
            classification=classification,
        )
