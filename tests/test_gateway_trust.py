from types import SimpleNamespace

import pytest

from config import GatewayConfig
from core.interfaces import ProviderInvalidRequestError
from core.models import Message, Prompt, Role
from providers.openai import GatewayProvider
from security.classification import DataClassification
from security.external_data_policy import ExternalDataPolicyEngine


@pytest.mark.parametrize("operation", ["generate", "stream"])
@pytest.mark.parametrize("legacy_allow", [False, True])
@pytest.mark.parametrize(
    "classification,content",
    [
        (DataClassification.LEVEL_0, "token=abcd1234secret"),
        (DataClassification.LEVEL_1, "engagement-id: engage-42"),
        (DataClassification.LEVEL_2, "sanitized technical context"),
        (DataClassification.LEVEL_3, "generic internal context"),
        (DataClassification.LEVEL_4, "public text"),
        (DataClassification.UNKNOWN, "ordinary-looking text"),
    ],
)
def test_gateway_unknown_upstream_never_reaches_sdk(
    operation, legacy_allow, classification, content, monkeypatch
):
    calls = []

    class Client:
        def __init__(self, **kwargs):
            pass

        def close(self):
            pass

    def create(**kwargs):
        calls.append(kwargs)
        raise AssertionError("Gateway request must be denied before SDK invocation")

    Client.chat = SimpleNamespace(completions=SimpleNamespace(create=create))
    monkeypatch.setattr(
        "providers.openai.importlib.import_module",
        lambda _: SimpleNamespace(OpenAI=Client),
    )
    monkeypatch.setenv("GHOST0_GATEWAY_TRUST_TEST", "test-key")
    policy = ExternalDataPolicyEngine(
        allow_external_target_data=legacy_allow,
        explicit_operator_consent=legacy_allow,
        allowed_categories=("private_ip", "target_identifier", "credential"),
        authorized_external_operations=("gateway:generate", "gateway:stream"),
        allow_level_3_remote=legacy_allow,
    )
    provider = GatewayProvider(
        GatewayConfig(
            base_url="http://127.0.0.1:7373/v1" if not legacy_allow else "https://gateway.example.net/v1",
            model="auto",
            api_key_env="GHOST0_GATEWAY_TRUST_TEST",
            external_data_allowed=legacy_allow,
        ),
        external_data_allowed=legacy_allow,
        external_data_policy=policy,
    )
    prompt = Prompt(messages=[
        Message(role=Role.USER, content=content, classification=classification)
    ])
    with pytest.raises(ProviderInvalidRequestError):
        if operation == "generate":
            provider.generate(prompt)
        else:
            list(provider.stream(prompt))
    assert calls == []
    provider.close()
