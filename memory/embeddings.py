from __future__ import annotations

import httpx
from dataclasses import replace
from urllib.parse import urlsplit
from security.classification import DataClassification, ClassificationEngine, deserialize_classification
from security.execution_trust import (
    ExecutionLocation, ExecutionTrustPolicy, adapter_trust_metadata,
    canonical_payload_digest,
)
from security.outbound import GuardedHTTPTransport, outbound_request
from security.external_data_policy import ExternalDataPolicyEngine

from .exceptions import EmbeddingUnavailableError


class OllamaEmbeddingProvider:
    def __init__(
        self,
        host: str,
        model: str,
        timeout: float = 30.0,
        external_data_policy: ExternalDataPolicyEngine | None = None,
        consent_store: object | None = None,
        allow_level_3_remote: bool = False,
    ) -> None:
        if external_data_policy is None:
            raise EmbeddingUnavailableError(
                "An external data policy is required for embedding egress."
            )
        policy = external_data_policy
        if not policy.validate_ollama_host(host, "embeddings"):
            raise EmbeddingUnavailableError(
                "Ollama embedding endpoint is not an approved local endpoint."
            )
        self._model = model
        self._host = host
        self._host = host
        self._external_data_policy = policy
        self._consent_store = consent_store
        self._trust_policy = ExecutionTrustPolicy(
            allow_level_3_remote=allow_level_3_remote
        )
        self._dimension: int | None = None
        self._client = httpx.Client(
            base_url=host,
            timeout=httpx.Timeout(timeout),
            follow_redirects=False,
            trust_env=False,
            transport=GuardedHTTPTransport(),
        )

    @property
    def model_name(self) -> str:
        return self._model

    @property
    def dimension(self) -> int | None:
        return self._dimension

    def embed(
        self,
        text: str,
        *,
        classification: object = DataClassification.UNKNOWN,
        session_id: str | None = None,
        provenance: object | None = None,
    ) -> list[float]:
        if not isinstance(text, str) or not text.strip():
            raise EmbeddingUnavailableError(
                "Memory text for embedding must be a non-empty string."
            )
        inherited = deserialize_classification(classification)
        detected = ClassificationEngine().classify(
            {"content": text, "provenance": provenance or {},
             "classification": inherited.value}
        ).classification
        local = self._external_data_policy.is_local_ollama_host(self._host)
        metadata = adapter_trust_metadata(
            "ollama", self._host,
            ExecutionLocation.LOCAL if local else ExecutionLocation.REMOTE,
            provider_type="ollama_embeddings", requires_network=not local,
            supports_local_processing=local,
        )
        body = {"model": self._model, "input": text}
        digest = canonical_payload_digest(body)
        authorization = None
        if detected is DataClassification.LEVEL_2 and self._consent_store is not None and session_id:
            consume = getattr(self._consent_store, "consume_matching_egress_consent", None)
            if callable(consume):
                authorization = consume(
                    session_id=session_id, provider_id="ollama",
                    destination=self._host, operation="embeddings",
                    payload_digest=digest,
                )
        trust = self._trust_policy.evaluate(
            detected, metadata, "embeddings", session_id=session_id,
            payload_digest=digest, authorization=authorization,
        )
        if not trust.allowed:
            raise EmbeddingUnavailableError(
                f"Memory embedding egress denied: {trust.reason}."
            )
        if not local:
            hostname = urlsplit(self._host).hostname or "unknown"
            decision = self._external_data_policy.evaluate_text(
                text, destination=f"ollama:{hostname}",
                operation="embeddings",
            )
            if not decision.allowed:
                raise EmbeddingUnavailableError(
                    "Memory embedding egress is denied by the external data policy."
                )
        trust = replace(
            trust, provider=metadata, session_id=session_id,
            operation="embeddings", payload_digest=digest,
            authorization=authorization, policy=self._trust_policy,
            legacy_policy=self._external_data_policy if not local else None,
            legacy_destination=f"ollama:{urlsplit(self._host).hostname or 'unknown'}" if not local else None,
        )
        try:
            with outbound_request(trust):
                response = self._client.post(
                    "/api/embed",
                    json=body,
                )
                response.raise_for_status()
        except httpx.TimeoutException:
            raise EmbeddingUnavailableError(
                "Ollama embedding request timed out."
            ) from None
        except httpx.HTTPStatusError as error:
            raise EmbeddingUnavailableError(
                f"Ollama embedding model returned HTTP "
                f"{error.response.status_code}."
            ) from None
        except httpx.RequestError:
            raise EmbeddingUnavailableError(
                "Could not connect to Ollama for memory embeddings."
            ) from None

        try:
            data = response.json()
        except ValueError:
            raise EmbeddingUnavailableError(
                "Ollama returned invalid embedding JSON."
            ) from None
        embeddings = data.get("embeddings") if isinstance(data, dict) else None
        if (
            not isinstance(embeddings, list)
            or not embeddings
            or not isinstance(embeddings[0], list)
        ):
            raise EmbeddingUnavailableError(
                "Ollama response did not contain an embedding vector."
            )
        vector = embeddings[0]
        if not all(isinstance(value, (int, float)) for value in vector):
            raise EmbeddingUnavailableError(
                "Ollama returned a malformed embedding vector."
            )
        result = [float(value) for value in vector]
        self._dimension = len(result)
        return result

    def prepare_egress_consent(
        self, text: str, classification: DataClassification, session_id: str,
        service: object, provenance: object | None = None,
    ):
        metadata = adapter_trust_metadata(
            "ollama", self._host, ExecutionLocation.REMOTE,
            provider_type="ollama_embeddings", requires_network=True,
        )
        return service.preview(
            session_id=session_id, provider=metadata, operation="embeddings",
            payload={"model": self._model, "input": text},
            classification=classification, sanitized=False,
        )

    def embed_classified(
        self, text: str, *, classification: object, session_id: str | None = None,
        provenance: object | None = None,
    ) -> list[float]:
        return self.embed(
            text, classification=classification, session_id=session_id,
            provenance=provenance,
        )

    def close(self) -> None:
        self._client.close()
