import os
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from config import GatewayConfig
from core.interfaces import ProviderInvalidRequestError
from core.models import Message, Prompt, Role
from integrations.gateway_manager import GatewayManager, GatewayStartupError
from providers.openai import GatewayProvider
from security.external_data_policy import ExternalDataPolicyEngine


def _gateway_project(tmp_path: Path) -> tuple[Path, Path]:
    integration = tmp_path / "integrations" / "app-free-llm-gateway"
    (integration / ".git").mkdir(parents=True)
    return tmp_path, integration


def test_gateway_master_key_is_validated_and_redacted():
    assert GatewayManager._valid_master_key(
        "fgk-master-" + ("a" * 32)
    )
    assert not GatewayManager._valid_master_key("")
    assert not GatewayManager._valid_master_key("fgk-master-change-me")
    assert not GatewayManager._valid_master_key("sk-not-gateway")
    assert not GatewayManager._valid_master_key("fgk-master-short")


def test_gateway_environment_does_not_inherit_ghost0_secrets(monkeypatch, tmp_path):
    manager = GatewayManager(tmp_path)
    monkeypatch.setenv("PATH", "/usr/bin")
    monkeypatch.setenv("OPENAI_API_KEY", "ghost-openai-secret")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "ghost-anthropic-secret")
    monkeypatch.setenv("GHOST0_APPROVAL_HMAC_KEY", "ghost-approval-secret")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "unrelated-secret")

    env = manager._gateway_environment()

    assert env["PATH"] == "/usr/bin"
    assert env["NODE_ENV"] == "development"
    assert env["HOST"] == "127.0.0.1"
    assert "MASTER_KEY" not in env
    assert "ENCRYPTION_KEY" not in env
    assert not {"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GHOST0_APPROVAL_HMAC_KEY", "AWS_SECRET_ACCESS_KEY"} & env.keys()
    assert not any("secret" in value for value in env.values())


def test_gateway_managed_host_cannot_be_overridden_by_host_environment(monkeypatch, tmp_path):
    manager = GatewayManager(tmp_path)
    monkeypatch.setenv("HOST", "0.0.0.0")
    env = manager._gateway_environment()
    assert env["HOST"] == "127.0.0.1"


@pytest.mark.parametrize(
    ("node_output", "npm_output", "node_returncode", "npm_returncode", "valid"),
    [
        ("v22.18.0\n", "10.0.0\n", 0, 0, False),
        ("v22.19.0\n", "10.0.0\n", 0, 0, True),
        ("v24.0.0\n", "12.0.0\n", 0, 0, True),
        ("not-a-version\n", "10.0.0\n", 0, 0, False),
        ("v24.0.0\n", "10.0.0\n", 1, 0, False),
        ("v24.0.0\n", "10.0.0\n", 0, 1, False),
    ],
)
def test_gateway_node_version_validation(
    monkeypatch, node_output, npm_output, node_returncode, npm_returncode, valid
):
    def fake_run(args, **kwargs):
        if args[-1].endswith("node") or args[0].endswith("node"):
            return SimpleNamespace(stdout=node_output, stderr="", returncode=node_returncode)
        return SimpleNamespace(stdout=npm_output, stderr="", returncode=npm_returncode)

    monkeypatch.setattr("subprocess.run", fake_run)
    if valid:
        GatewayManager._validate_node_versions("/usr/bin/node", "/usr/bin/npm")
    else:
        with pytest.raises(GatewayStartupError, match="22\\.19\\.0"):
            GatewayManager._validate_node_versions("/usr/bin/node", "/usr/bin/npm")


def test_gateway_dependency_install_and_build_receive_only_sanitized_env(monkeypatch, tmp_path):
    project_root, _ = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)
    monkeypatch.setenv("PATH", "/usr/bin")
    monkeypatch.setenv("OPENAI_API_KEY", "host-provider-secret")
    env = manager._gateway_environment()
    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr("subprocess.run", fake_run)
    manager._install_and_build("/usr/bin/npm", env)

    assert [call[0][1] for call in calls] == ["ci", "run"]
    assert all(call[1]["env"] == env for call in calls)
    assert all("OPENAI_API_KEY" not in call[1]["env"] for call in calls)


def test_gateway_env_update_is_atomic_and_preserves_other_variables(tmp_path):
    manager = GatewayManager(tmp_path)
    env_path = tmp_path / ".env"
    env_path.write_text(
        "OTHER=value\nGHOST0_LLM_GATEWAY_API_KEY=old-placeholder\n",
        encoding="utf-8",
    )
    key = "fgk-master-" + ("a" * 32)

    manager._update_ghost_env(key)

    content = env_path.read_text(encoding="utf-8")
    assert "OTHER=value" in content
    assert f"GHOST0_LLM_GATEWAY_API_KEY={key}" in content
    assert oct(env_path.stat().st_mode & 0o777) == "0o600"


def test_gateway_existing_process_is_reused_without_starting_duplicate(
    monkeypatch,
    tmp_path,
):
    project_root, _ = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)
    monkeypatch.delenv("GHOST0_LLM_GATEWAY_API_KEY", raising=False)
    monkeypatch.setattr(manager, "_validate_version", lambda: None)
    monkeypatch.setattr(manager, "_validate_node_versions", lambda *_: None)
    monkeypatch.setattr(manager, "_health_ready", lambda: True)
    key = "fgk-master-" + ("b" * 32)
    monkeypatch.setattr(manager, "_discover_and_verify_key", lambda: key)
    update_calls = []
    monkeypatch.setattr(manager, "_update_ghost_env", update_calls.append)

    discovered = manager.start()

    assert discovered == key
    assert manager._process is None
    assert update_calls == [key]


def test_gateway_readiness_timeout_stops_owned_process(
    monkeypatch,
    tmp_path,
):
    project_root, _ = _gateway_project(tmp_path)
    manager = GatewayManager(project_root, readiness_timeout=0.01)
    monkeypatch.setattr(manager, "_validate_version", lambda: None)
    monkeypatch.setattr(
        manager,
        "_validate_node_versions",
        lambda *_: None,
    )
    monkeypatch.setattr(manager, "_health_ready", lambda: False)
    monkeypatch.setattr(manager, "_install_and_build", lambda *_: None)
    monkeypatch.setattr(manager, "_wait_ready", lambda: False)
    stopped = []
    monkeypatch.setattr(manager, "stop", lambda: stopped.append(True))
    monkeypatch.setattr(
        manager,
        "_gateway_environment",
        lambda: {},
    )

    class FakeProcess:
        def poll(self):
            return None

    def fake_popen(*args, **kwargs):
        return FakeProcess()

    monkeypatch.setattr("subprocess.Popen", fake_popen)

    with pytest.raises(GatewayStartupError, match="did not become ready"):
        manager.start()

    assert stopped == [True]


def test_gateway_does_not_stop_unrelated_process_on_close(tmp_path):
    manager = GatewayManager(tmp_path)
    manager._process = None

    manager.close()

    assert manager._process is None


def test_gateway_key_file_is_discovered(monkeypatch, tmp_path):
    project_root, integration = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)
    manager.key_file.parent.mkdir(parents=True, exist_ok=True)
    manager.key_file.write_text(
        json.dumps({
            "MASTER_KEY": "fgk-master-" + ("c" * 32),
            "ENCRYPTION_KEY": "do-not-copy",
        }),
        encoding="utf-8",
    )
    monkeypatch.setattr(manager, "_verify_key", lambda key: True)

    discovered = manager._discover_and_verify_key()

    assert discovered.startswith("fgk-master-")
    assert discovered != "do-not-copy"
    assert not integration.joinpath(".env").exists()


def test_gateway_key_discovery_preserves_existing_key_files(monkeypatch, tmp_path):
    project_root, integration = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)
    manager.key_file.parent.mkdir(parents=True, exist_ok=True)
    manager.key_file.write_text(json.dumps({"MASTER_KEY": "fgk-master-" + "d" * 32, "ENCRYPTION_KEY": "first"}))
    other_file = integration / "apps" / "gateway" / "data" / ".gateway-keys.json"
    other_file.parent.mkdir(parents=True)
    other_file.write_text(json.dumps({"MASTER_KEY": "fgk-master-" + "e" * 32, "ENCRYPTION_KEY": "second"}))
    original_key_file = manager.key_file.read_bytes()
    original_other_file = other_file.read_bytes()
    monkeypatch.delenv("GHOST0_LLM_GATEWAY_API_KEY", raising=False)
    monkeypatch.setattr(manager, "_verify_key", lambda key: True)

    assert manager._discover_and_verify_key() == "fgk-master-" + "d" * 32
    assert manager.key_file.read_bytes() == original_key_file
    assert other_file.read_bytes() == original_other_file


def test_gateway_external_egress_is_denied_by_default(monkeypatch):
    key = "test-local-key"
    monkeypatch.setenv("GHOST0_GATEWAY_TEST_KEY", key)

    class FakeCompletions:
        def create(self, **kwargs):
            raise AssertionError("gateway transport must not be called")

    class FakeChat:
        completions = FakeCompletions()

    class FakeClient:
        def __init__(self, **kwargs):
            self.chat = FakeChat()

        def close(self):
            pass

    fake_module = SimpleNamespace(OpenAI=FakeClient)
    monkeypatch.setattr(
        "providers.openai.importlib.import_module",
        lambda name: fake_module,
    )
    provider = GatewayProvider(
        GatewayConfig(
            model="auto",
            api_key_env="GHOST0_GATEWAY_TEST_KEY",
            external_data_allowed=False,
        ),
        external_data_policy=ExternalDataPolicyEngine(),
    )
    prompt = Prompt(messages=[
        Message(role=Role.USER, content="Scan 10.0.0.5")
    ])

    with pytest.raises(
        ProviderInvalidRequestError,
    ):
        provider.generate(prompt)
