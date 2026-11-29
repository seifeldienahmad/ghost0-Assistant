from __future__ import annotations

import importlib
import os
from dataclasses import replace
from collections.abc import Iterator
from typing import Any

import httpx

from config import GatewayConfig, OpenAIConfig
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
    ProviderTrustMetadata,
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


class OpenAIProvider(Provider):
    def __init__(
        self,
        config: OpenAIConfig,
        external_data_policy: ExternalDataPolicyEngine | None = None,
        consent_store: Any | None = None,
    ) -> None:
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
        if external_data_policy is None:
            raise ValueError("An external data policy is required for OpenAI egress.")
        options: dict[str, Any] = {
            "api_key": api_key,
            "timeout": config.timeout,
            "max_retries": 0,
            "http_client": build_guarded_client(
                getattr(getattr(openai, "_base_client", None), "httpx2", httpx)
            ),
        }
        if config.base_url:
            options["base_url"] = config.base_url

        self._model = config.model
        self._config = config
        self._external_data_policy = external_data_policy
        self._consent_store = consent_store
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
        trust = self._validate_external_egress(prompt, "generate", kwargs)
        try:
            with outbound_request(trust):
                result = self._client.chat.completions.create(**kwargs)
        except OutboundPolicyError as error:
            raise ProviderInvalidRequestError(str(error)) from None
        except Exception as error:
            policy_error = caused_by_policy_error(error)
            if policy_error is not None:
                raise ProviderInvalidRequestError(str(policy_error)) from None
            self._raise_normalized(error)

        choices = getattr(result, "choices", None)
        if not isinstance(choices, (list, tuple)) or not choices:
            raise ProviderResponseError("OpenAI response did not contain choices.")
        message = getattr(choices[0], "message", None)
        content = getattr(message, "content", None)
        if not isinstance(content, str) or not content:
            raise ProviderResponseError("OpenAI response did not contain text content.")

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
        kwargs = self._request_kwargs(prompt)
        stream_payload = {**kwargs, "stream": True}
        trust = self._validate_external_egress(prompt, "stream", stream_payload)
        stream = None
        try:
            with outbound_request(trust):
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
        except OutboundPolicyError as error:
            raise ProviderInvalidRequestError(str(error)) from None
        except Exception as error:
            policy_error = caused_by_policy_error(error)
            if policy_error is not None:
                raise ProviderInvalidRequestError(str(policy_error)) from None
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
                messages.append(
                    {
                        "role": message.role.value,
                        "content": message.content,
                    }
                )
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
            raise ProviderAuthenticationError("OpenAI authentication failed.") from None
        if status == 429 or name == "RateLimitError":
            raise ProviderRateLimitError("OpenAI rate limit exceeded.") from None
        if status in {400, 404, 422} or name in {"BadRequestError", "NotFoundError"}:
            raise ProviderInvalidRequestError("OpenAI rejected the request.") from None
        if status is not None and status >= 500:
            raise ProviderServiceError(
                f"OpenAI returned HTTP status {status}."
            ) from None
        if name in {"APITimeoutError", "Timeout"}:
            raise ProviderTimeoutError("OpenAI request timed out.") from None
        if name in {"APIConnectionError", "APIConnectionTimeout", "ConnectionError"}:
            raise ProviderConnectionError(
                "Could not connect to the OpenAI API."
            ) from None
        raise ProviderConnectionError("OpenAI request failed.") from None

    def close(self) -> None:
        close = getattr(self._client, "close", None)
        if callable(close):
            close()

    def _validate_external_egress(
        self, prompt: Prompt, operation: str, payload: object | None = None
    ):
        trust = authorize_prompt(
            ExecutionTrustPolicy(
                allow_level_3_remote=self._external_data_policy.allow_level_3_remote
            ),
            prompt,
            self._trust_metadata(),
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
            combined, destination="openai", operation=operation
        )
        if not decision.allowed:
            raise ProviderInvalidRequestError(
                "External OpenAI egress is denied by the data policy."
            )
        return replace(
            trust, legacy_policy=self._external_data_policy,
            legacy_destination="openai",
        )

    def _trust_metadata(self) -> ProviderTrustMetadata:
        destination = self._config.base_url or "https://api.openai.com/v1"
        location = ExecutionLocation.REMOTE
        if self._config.base_url and destination_is_loopback(self._config.base_url):
            location = ExecutionLocation.UNKNOWN
        return adapter_trust_metadata(
            "openai", destination, location, provider_type="cloud_api",
            requires_network=True, data_residency="provider-defined",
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
            classification = found if classification is DataClassification.UNKNOWN else combine_classifications(classification, found)
        payload = self._request_kwargs(prompt)
        if operation == "stream":
            payload = {**payload, "stream": True}
        return service.preview(
            session_id=prompt.session_id or "",
            provider=self._trust_metadata(),
            operation=operation,
            payload=payload,
            classification=classification,
        )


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
        external_data_policy: ExternalDataPolicyEngine | None = None,
        consent_store: Any | None = None,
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
        self.external_data_allowed = external_data_allowed
        if not external_data_allowed:
            self.external_data_allowed = config.external_data_allowed
        self._gateway_manager = manager
        super().__init__(
            openai_config,
            external_data_policy=external_data_policy,
            consent_store=consent_store,
        )

    def _trust_metadata(self) -> ProviderTrustMetadata:
        # The local gateway endpoint does not attest to upstream model location.
        return adapter_trust_metadata(
            "gateway", self._config.base_url or "http://127.0.0.1:7373/v1",
            ExecutionLocation.UNKNOWN, provider_type="openai_compatible_gateway",
            requires_network=True, data_residency="unknown",
        )

    def close(self) -> None:
        super().close()
        if self._gateway_manager is not None:
            close_manager = getattr(self._gateway_manager, "close", None)
            if callable(close_manager):
                close_manager()
