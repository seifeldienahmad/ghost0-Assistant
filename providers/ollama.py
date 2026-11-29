from __future__ import annotations

import httpx
from dataclasses import replace
from urllib.parse import urlsplit

from config import OllamaConfig
from core.interfaces import (
    Provider,
    ProviderCapabilities,
    ProviderConnectionError,
    ProviderError,
    ProviderHTTPError,
    ProviderInvalidRequestError,
    ProviderResponseError,
    ProviderStreamEvent,
    ProviderTimeoutError,
)
from core.models import Prompt, Response
from security.execution_trust import (
    ExecutionLocation,
    ExecutionTrustPolicy,
    adapter_trust_metadata,
    authorize_prompt,
)
from security.external_data_policy import ExternalDataPolicyEngine
from security.outbound import GuardedHTTPTransport, OutboundPolicyError, caused_by_policy_error, outbound_request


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
    def __init__(
        self,
        config: OllamaConfig,
        external_data_policy: ExternalDataPolicyEngine | None = None,
    ) -> None:
        if external_data_policy is None:
            raise ValueError("An external data policy is required for Ollama egress.")
        self._external_data_policy = external_data_policy
        if not self._external_data_policy.validate_ollama_host(
            config.host, operation=None
        ):
            raise ProviderInvalidRequestError(
                "Ollama endpoint is not an approved local endpoint."
            )
        self._model = config.models.chat
        self._host = config.host

        self._client = httpx.Client(
            base_url=config.host,
            timeout=httpx.Timeout(config.timeout),
            follow_redirects=False,
            trust_env=False,
            transport=GuardedHTTPTransport(),
        )

    def generate(self, prompt: Prompt) -> Response:
        payload = {
            "model": self._model,
            "messages": self._serialize(prompt),
            "stream": False,
        }
        trust = self._validate_egress(prompt, "generate", payload)

        try:
            with outbound_request(trust):
                response = self._client.post("/api/chat", json=payload)
                response.raise_for_status()
        except httpx.TimeoutException:
            raise OllamaTimeoutError("Ollama request timed out.") from None
        except httpx.HTTPStatusError as error:
            raise OllamaHTTPError(
                f"Ollama returned HTTP status {error.response.status_code}."
            ) from None
        except OutboundPolicyError as error:
            raise ProviderInvalidRequestError(str(error)) from None
        except httpx.RequestError as error:
            policy_error = caused_by_policy_error(error)
            if policy_error is not None:
                raise ProviderInvalidRequestError(str(policy_error)) from None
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
            raise OllamaResponseError("Ollama response must be a JSON object.")
        message = data.get("message")
        if not isinstance(message, dict):
            raise OllamaResponseError("Ollama response is missing its message object.")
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
        trust = self._validate_egress(prompt, "stream", payload)
        try:
            with outbound_request(trust):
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
                raise OllamaResponseError("Ollama stream ended before completion.")
        except httpx.TimeoutException:
            raise OllamaTimeoutError("Ollama request timed out.") from None
        except httpx.HTTPStatusError as error:
            raise OllamaHTTPError(
                f"Ollama returned HTTP status {error.response.status_code}."
            ) from None
        except OutboundPolicyError as error:
            raise ProviderInvalidRequestError(str(error)) from None
        except httpx.RequestError as error:
            policy_error = caused_by_policy_error(error)
            if policy_error is not None:
                raise ProviderInvalidRequestError(str(policy_error)) from None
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

    def _validate_egress(self, prompt: Prompt, operation: str, payload: object):
        local = self._external_data_policy.is_local_ollama_host(self._host)
        location = ExecutionLocation.LOCAL if local else ExecutionLocation.REMOTE
        trust = authorize_prompt(
            ExecutionTrustPolicy(
                allow_level_3_remote=self._external_data_policy.allow_level_3_remote
            ),
            prompt,
            adapter_trust_metadata(
                "ollama", self._host, location,
                provider_type="ollama", requires_network=True,
                supports_local_processing=local,
                data_residency="operator-configured",
            ),
            operation,
            payload=payload,
        )
        if not trust.allowed:
            raise ProviderInvalidRequestError(
                f"Remote Ollama egress denied: {trust.reason}."
            )
        if not local:
            destination = f"ollama:{urlsplit(self._host).hostname or 'unknown'}"
            legacy = self._external_data_policy.evaluate_payload(
                payload, destination=destination, operation=operation
            )
            if not legacy.allowed:
                raise ProviderInvalidRequestError("Ollama egress is denied by the external data policy.")
            trust = replace(trust, legacy_policy=self._external_data_policy, legacy_destination=destination)
        return trust
