"""Fail-closed execution trust decisions and provider egress metadata."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field, replace
from enum import StrEnum
from urllib.parse import urlsplit

from .classification import (
    ClassificationEngine,
    DataClassification,
    combine_classifications,
    deserialize_classification,
)


class ExecutionLocation(StrEnum):
    LOCAL = "local"
    REMOTE = "remote"
    HYBRID = "hybrid"
    UNKNOWN = "unknown"


_KNOWN_PROVIDERS = frozenset({"openai", "anthropic", "gateway", "ollama", "ddgs"})
_PROVIDER_ID = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_ADAPTER_MARKER = object()


@dataclass(frozen=True, slots=True)
class ProviderTrustMetadata:
    provider_id: str
    provider_type: str
    execution_location: ExecutionLocation
    destination: str
    requires_network: bool
    data_residency: str = "unknown"
    supported_classification_levels: tuple[int, ...] = (0, 1, 2, 3, 4)
    supports_local_processing: bool = False
    capabilities: tuple[str, ...] = ("text_generation",)
    # Adapter metadata is accepted only when issued by this module's adapter helper.
    _trusted: object | None = field(default=None, repr=False, compare=False)

    @property
    def valid(self) -> bool:
        if self._trusted is not _ADAPTER_MARKER or self.provider_id not in _KNOWN_PROVIDERS:
            return False
        if not _PROVIDER_ID.fullmatch(self.provider_id) or not self.destination:
            return False
        if not isinstance(self.execution_location, ExecutionLocation):
            return False
        if any(type(level) is not int or level not in range(5)
               for level in self.supported_classification_levels):
            return False
        try:
            parsed = urlsplit(self.destination)
            host = parsed.hostname
            _ = parsed.port
        except (ValueError, AttributeError):
            return False
        if parsed.scheme not in {"http", "https"} or not host:
            return False
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            return False
        loopback = _is_loopback_host(host)
        if self.execution_location is ExecutionLocation.LOCAL:
            return loopback and self.supports_local_processing
        if self.execution_location is ExecutionLocation.REMOTE:
            return not loopback and self.requires_network
        # Hybrid and unknown routes are intentionally valid, but never normalized
        # into remote. Their explicit matrix rows remain in force.
        return True


def _is_loopback_host(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        name = host.lower().rstrip(".")
        return name == "localhost" or name.endswith(".localhost")


def destination_is_loopback(destination: str) -> bool:
    try:
        host = urlsplit(destination).hostname
    except (ValueError, AttributeError):
        return False
    return bool(host and _is_loopback_host(host))


def adapter_trust_metadata(
    provider_id: str,
    destination: str,
    location: ExecutionLocation,
    *,
    provider_type: str,
    requires_network: bool,
    data_residency: str = "unknown",
    supported_classification_levels: tuple[int, ...] = (0, 1, 2, 3, 4),
    supports_local_processing: bool = False,
    capabilities: tuple[str, ...] = ("text_generation",),
) -> ProviderTrustMetadata:
    """Create adapter-origin metadata after checking identity/location shape."""
    metadata = ProviderTrustMetadata(
        provider_id=provider_id,
        provider_type=provider_type,
        execution_location=location,
        destination=destination,
        requires_network=requires_network,
        data_residency=data_residency,
        supported_classification_levels=supported_classification_levels,
        supports_local_processing=supports_local_processing,
        capabilities=capabilities,
        _trusted=_ADAPTER_MARKER,
    )
    return metadata


_CONSENT_TOKEN = object()


@dataclass(frozen=True, slots=True, init=False)
class ConsumedEgressAuthorization:
    consent_id: str
    session_id: str
    provider_id: str
    destination: str
    operation: str
    classification: DataClassification
    payload_digest: str
    _consumed: bool

    def __init__(self, *, consent_id: str, session_id: str, provider_id: str,
                 destination: str, operation: str, classification: DataClassification,
                 payload_digest: str, _token: object) -> None:
        if _token is not _CONSENT_TOKEN:
            raise ValueError("Egress authorization can only be issued after durable consumption.")
        object.__setattr__(self, "consent_id", consent_id)
        object.__setattr__(self, "session_id", session_id)
        object.__setattr__(self, "provider_id", provider_id)
        object.__setattr__(self, "destination", destination)
        object.__setattr__(self, "operation", operation)
        object.__setattr__(self, "classification", classification)
        object.__setattr__(self, "payload_digest", payload_digest)
        object.__setattr__(self, "_consumed", True)


def _authorization_after_consumption(*, consent_id: str, session_id: str,
                                     provider_id: str, destination: str,
                                     operation: str, payload_digest: str) -> ConsumedEgressAuthorization:
    return ConsumedEgressAuthorization(
        consent_id=consent_id, session_id=session_id, provider_id=provider_id,
        destination=destination, operation=operation,
        classification=DataClassification.LEVEL_2,
        payload_digest=payload_digest, _token=_CONSENT_TOKEN,
    )


@dataclass(frozen=True, slots=True)
class TrustDecision:
    allowed: bool
    reason: str
    classification: DataClassification
    location: ExecutionLocation
    provider: ProviderTrustMetadata | None = field(default=None, repr=False, compare=False)
    session_id: str | None = None
    operation: str | None = None
    payload_digest: str | None = None
    authorization: ConsumedEgressAuthorization | None = field(default=None, repr=False, compare=False)
    policy: ExecutionTrustPolicy | None = field(default=None, repr=False, compare=False)
    legacy_policy: object | None = field(default=None, repr=False, compare=False)
    legacy_destination: str | None = None


class ExecutionTrustPolicy:
    def __init__(
        self,
        *,
        allow_level_3_remote: bool = False,
        allow_level_3_hybrid: bool = False,
        allow_level_4_hybrid: bool = False,
    ) -> None:
        self.allow_level_3_remote = allow_level_3_remote is True
        self.allow_level_3_hybrid = allow_level_3_hybrid is True
        self.allow_level_4_hybrid = allow_level_4_hybrid is True

    def evaluate(
        self,
        classification: object,
        provider: ProviderTrustMetadata | None,
        operation: str,
        *,
        session_id: str | None = None,
        payload_digest: str | None = None,
        authorization: ConsumedEgressAuthorization | None = None,
    ) -> TrustDecision:
        level = deserialize_classification(classification)
        location = getattr(provider, "execution_location", ExecutionLocation.UNKNOWN)
        if provider is None or not provider.valid or not isinstance(operation, str) or not operation:
            return TrustDecision(False, "provider trust metadata is missing or invalid", level, ExecutionLocation.UNKNOWN)
        if location is ExecutionLocation.LOCAL:
            allowed = level is DataClassification.UNKNOWN or level.numeric_level in provider.supported_classification_levels
            return TrustDecision(allowed, "local processing" if allowed else "provider capability excludes classification", level, location)
        if level in (DataClassification.LEVEL_0, DataClassification.LEVEL_1, DataClassification.UNKNOWN):
            return TrustDecision(False, f"{level.value} is not eligible for non-local processing", level, location)
        if location is ExecutionLocation.UNKNOWN:
            return TrustDecision(False, "unknown execution location is denied", level, location)
        if location is ExecutionLocation.HYBRID:
            if level is DataClassification.LEVEL_3 and self.allow_level_3_hybrid:
                return TrustDecision(True, "Level 3 hybrid processing enabled by policy", level, location)
            if level is DataClassification.LEVEL_4:
                return TrustDecision(False, "Level 4 hybrid processing requires verified public-source provenance", level, location)
            return TrustDecision(False, "hybrid execution is denied by policy", level, location)
        if level is DataClassification.LEVEL_2:
            valid_authorization = (
                authorization is not None
                and authorization._consumed
                and authorization.consent_id
                and authorization.session_id == session_id
                and authorization.provider_id == provider.provider_id
                and authorization.destination == provider.destination
                and authorization.operation == operation
                and authorization.classification is level
                and authorization.payload_digest == payload_digest
            )
            return TrustDecision(bool(valid_authorization), "Level 2 requires matching consumed consent" if not valid_authorization else "scoped consent consumed", level, location)
        if level is DataClassification.LEVEL_4:
            return TrustDecision(False, "Level 4 remote processing requires verified public-source provenance", level, location)
        if level is DataClassification.LEVEL_3 and not self.allow_level_3_remote:
            return TrustDecision(False, "Level 3 remote processing is disabled by organization policy", level, location)
        if level.numeric_level not in provider.supported_classification_levels:
            return TrustDecision(False, "provider does not support this classification", level, location)
        return TrustDecision(True, f"remote {operation} allowed by configured policy", level, location)


def canonical_payload_digest(payload: object) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def authorize_prompt(
    policy: ExecutionTrustPolicy,
    prompt: object,
    provider: ProviderTrustMetadata | None,
    operation: str,
    *,
    session_id: str | None = None,
    authorization: ConsumedEgressAuthorization | None = None,
    payload: object | None = None,
    consent_store: object | None = None,
) -> TrustDecision:
    messages = getattr(prompt, "messages", None)
    if not isinstance(messages, list):
        return TrustDecision(False, "prompt classification unavailable", DataClassification.UNKNOWN, ExecutionLocation.UNKNOWN)
    classifier = ClassificationEngine()
    classification: DataClassification | None = None
    serialized = []
    for message in messages:
        explicit = getattr(message, "classification", DataClassification.UNKNOWN)
        result = classifier.classify(
            getattr(message, "content", None),
            {"classification": getattr(explicit, "value", explicit)},
        )
        classification = result.classification if classification is None else combine_classifications(classification, result.classification)
        serialized.append({"role": getattr(getattr(message, "role", None), "value", "unknown"), "content": getattr(message, "content", None)})
    exact_payload = serialized if payload is None else payload
    digest = canonical_payload_digest(exact_payload)
    bound_session = session_id or getattr(prompt, "session_id", None)
    if (
        classification is DataClassification.LEVEL_2
        and authorization is None
        and consent_store is not None
        and isinstance(bound_session, str)
    ):
        consume = getattr(consent_store, "consume_matching_egress_consent", None)
        if callable(consume):
            authorization = consume(
                session_id=bound_session,
                provider_id=provider.provider_id if provider else "",
                destination=provider.destination if provider else "",
                operation=operation,
                payload_digest=digest,
            )
    decision = policy.evaluate(
        classification or DataClassification.UNKNOWN, provider, operation, session_id=bound_session,
        payload_digest=digest, authorization=authorization,
    )
    return replace(
        decision, provider=provider, session_id=bound_session,
        operation=operation, payload_digest=digest,
        authorization=authorization, policy=policy,
    )
