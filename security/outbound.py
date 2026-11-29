"""Explicit guarded HTTPX transport used by provider SDK adapters."""
from __future__ import annotations

import contextvars
import json
from contextlib import contextmanager
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from security.classification import (
    ClassificationEngine,
    DataClassification,
    combine_classifications,
)
from security.execution_trust import TrustDecision, canonical_payload_digest


class OutboundPolicyError(httpx.TransportError):
    pass


def caused_by_policy_error(error: BaseException) -> OutboundPolicyError | None:
    visited: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in visited:
        if isinstance(current, OutboundPolicyError):
            return current
        visited.add(id(current))
        current = current.__cause__ or current.__context__
    return None


@dataclass(slots=True)
class _RequestAuthorization:
    decision: TrustDecision
    sent_count: int = 0


_ACTIVE_REQUEST: contextvars.ContextVar[_RequestAuthorization | None] = (
    contextvars.ContextVar("ghost0_outbound_request", default=None)
)


@contextmanager
def outbound_request(decision: TrustDecision):
    if not decision.allowed or decision.provider is None or decision.policy is None:
        raise OutboundPolicyError("Outbound transport has no allowed trust decision.")
    token = _ACTIVE_REQUEST.set(_RequestAuthorization(decision))
    try:
        yield
    finally:
        _ACTIVE_REQUEST.reset(token)


class GuardedHTTPTransport(httpx.BaseTransport):
    """Re-evaluates destination, exact body, classification, and consent per send."""

    def __init__(self, inner: httpx.BaseTransport | None = None) -> None:
        self._inner = inner or httpx.HTTPTransport(retries=0)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        return _guard_request(self._inner, request)

    @staticmethod
    def _destination_matches(approved: str, actual: str) -> bool:
        try:
            expected = urlsplit(approved)
            received = urlsplit(actual)
            approved_port = expected.port or (443 if expected.scheme == "https" else 80)
            actual_port = received.port or (443 if received.scheme == "https" else 80)
        except ValueError:
            return False
        prefix = expected.path.rstrip("/")
        return (
            expected.scheme == received.scheme
            and (expected.hostname or "").lower() == (received.hostname or "").lower()
            and approved_port == actual_port
            and (not prefix or received.path == prefix or received.path.startswith(prefix + "/"))
            and not received.username
            and not received.password
        )

    def close(self) -> None:
        self._inner.close()


def build_guarded_client(http_module: object) -> object:
    """Build a client and transport from the SDK's supported HTTPX namespace."""
    if http_module is httpx:
        transport = GuardedHTTPTransport()
    else:
        base_transport = getattr(http_module, "BaseTransport")

        class SDKGuardedTransport(base_transport):
            def __init__(self) -> None:
                self._inner = http_module.HTTPTransport(retries=0)

            def handle_request(self, request):
                return _guard_request(self._inner, request)

            def close(self) -> None:
                self._inner.close()

        transport = SDKGuardedTransport()
    return http_module.Client(
        transport=transport,
        follow_redirects=False,
        trust_env=False,
    )


def _guard_request(inner, request):
    active = _ACTIVE_REQUEST.get()
    if active is None:
        raise OutboundPolicyError("Outbound request has no active Ghost0 policy context.")
    decision = active.decision
    provider = decision.provider
    assert provider is not None and decision.policy is not None
    if not GuardedHTTPTransport._destination_matches(provider.destination, str(request.url)):
        raise OutboundPolicyError("Outbound request destination differs from the approved provider destination.")
    try:
        body = request.read()
        parsed = json.loads(body) if body else {}
        digest = canonical_payload_digest(parsed)
    except (ValueError, TypeError, RecursionError):
        raise OutboundPolicyError("Outbound request body is not canonical JSON.") from None
    if digest != decision.payload_digest:
        raise OutboundPolicyError("Outbound request body differs from the classified payload.")
    detected = ClassificationEngine().classify(parsed).classification
    if detected in (DataClassification.LEVEL_0, DataClassification.LEVEL_1):
        effective = detected
    elif decision.classification is DataClassification.UNKNOWN:
        effective = DataClassification.UNKNOWN
    else:
        effective = combine_classifications(decision.classification, detected)
    authorization = decision.authorization if active.sent_count == 0 else None
    checked = decision.policy.evaluate(
        effective, provider, decision.operation or "request",
        session_id=decision.session_id, payload_digest=digest,
        authorization=authorization,
    )
    if not checked.allowed:
        raise OutboundPolicyError(f"Outbound transport denied: {checked.reason}.")
    if decision.legacy_policy is not None:
        legacy = decision.legacy_policy.evaluate_payload(
            parsed, destination=decision.legacy_destination,
            operation=decision.operation,
        )
        if not legacy.allowed:
            raise OutboundPolicyError("Outbound transport denied by the legacy restriction layer.")
    if effective is DataClassification.LEVEL_2:
        active.sent_count += 1
    return inner.handle_request(request)
