from dataclasses import replace

import httpx
import pytest

from security.classification import DataClassification
from security.execution_trust import (
    ExecutionLocation,
    ExecutionTrustPolicy,
    adapter_trust_metadata,
    canonical_payload_digest,
)
from security.outbound import GuardedHTTPTransport, OutboundPolicyError, outbound_request


def _decision(payload, classification=DataClassification.LEVEL_3):
    metadata = adapter_trust_metadata(
        "openai", "https://api.openai.com/v1", ExecutionLocation.REMOTE,
        provider_type="cloud_api", requires_network=True,
    )
    policy = ExecutionTrustPolicy(allow_level_3_remote=True)
    return replace(
        policy.evaluate(classification, metadata, "generate"),
        provider=metadata, operation="generate", payload_digest=canonical_payload_digest(payload),
        policy=policy,
    )


def test_guarded_transport_requires_context_and_exact_destination_and_body():
    sent = []

    def record(request):
        sent.append(request)
        return httpx.Response(200, json={"ok": True})

    client = httpx.Client(
        transport=GuardedHTTPTransport(httpx.MockTransport(record)),
        follow_redirects=False,
    )
    payload = {"model": "m", "messages": [{"role": "user", "content": "generic"}]}
    with pytest.raises(OutboundPolicyError):
        client.post("https://api.openai.com/v1/chat/completions", json=payload)
    with outbound_request(_decision(payload)):
        response = client.post("https://api.openai.com/v1/chat/completions", json=payload)
    assert response.status_code == 200
    assert len(sent) == 1
    with outbound_request(_decision(payload)):
        with pytest.raises(OutboundPolicyError, match="destination"):
            client.post("https://attacker.example/v1/chat/completions", json=payload)
        with pytest.raises(OutboundPolicyError, match="differs from the classified payload"):
            client.post(
                "https://api.openai.com/v1/chat/completions",
                json={**payload, "messages": [{"role": "user", "content": "changed"}]},
            )
    assert len(sent) == 1
    client.close()


def test_guarded_transport_never_transmits_level_0_or_replays_level_2():
    sent = []
    client = httpx.Client(
        transport=GuardedHTTPTransport(
            httpx.MockTransport(lambda request: sent.append(request) or httpx.Response(200))
        ),
        follow_redirects=False,
    )
    secret_payload = {"model": "m", "messages": [{"role": "user", "content": "password=real-secret-value"}]}
    with outbound_request(_decision(secret_payload, DataClassification.LEVEL_3)):
        with pytest.raises(OutboundPolicyError, match="level_0"):
            client.post("https://api.openai.com/v1/chat/completions", json=secret_payload)
    assert sent == []

    payload = {"model": "m", "messages": [{"role": "user", "content": "confidential"}]}
    metadata = adapter_trust_metadata(
        "openai", "https://api.openai.com/v1", ExecutionLocation.REMOTE,
        provider_type="cloud_api", requires_network=True,
    )
    from security.execution_trust import _authorization_after_consumption
    policy = ExecutionTrustPolicy()
    digest = canonical_payload_digest(payload)
    decision = replace(
        policy.evaluate(
            DataClassification.LEVEL_2, metadata, "generate", session_id="s",
            payload_digest=digest,
            authorization=_authorization_after_consumption(
                consent_id="c", session_id="s", provider_id="openai",
                destination=metadata.destination, operation="generate", payload_digest=digest,
            ),
        ),
        provider=metadata, session_id="s", operation="generate",
        payload_digest=digest, policy=policy,
        authorization=_authorization_after_consumption(
            consent_id="c", session_id="s", provider_id="openai",
            destination=metadata.destination, operation="generate", payload_digest=digest,
        ),
    )
    with outbound_request(decision):
        client.post("https://api.openai.com/v1/chat/completions", json=payload)
        with pytest.raises(OutboundPolicyError, match="one-time|authorization|Level 2"):
            client.post("https://api.openai.com/v1/chat/completions", json=payload)
    assert len(sent) == 1
    client.close()
