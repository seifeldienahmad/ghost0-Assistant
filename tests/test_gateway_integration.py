import json
import os
import signal
import subprocess
import tempfile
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
    assert GatewayManager._valid_master_key("fgk-master-" + ("a" * 32))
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
    assert env["MASTER_KEY"].startswith("fgk-master-")
    assert len(env["ENCRYPTION_KEY"]) == 64
    assert (
        not {
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GHOST0_APPROVAL_HMAC_KEY",
            "AWS_SECRET_ACCESS_KEY",
        }
        & env.keys()
    )
    assert not any("secret" in value for value in env.values())


def test_gateway_managed_host_cannot_be_overridden_by_host_environment(
    monkeypatch, tmp_path
):
    manager = GatewayManager(tmp_path)
    monkeypatch.setenv("HOST", "0.0.0.0")
    env = manager._gateway_environment()
    assert env["HOST"] == "127.0.0.1"


@pytest.mark.parametrize(
    ("node_output", "npm_output", "node_returncode", "npm_returncode", "valid"),
    [
        ("v22.18.0\n", "10.0.0\n", 0, 0, False),
        ("v22.19.0\n", "12.2.1\n", 0, 0, False),
        ("v22.19.0\n", "12.2.2\n", 0, 0, True),
        ("v24.0.0\n", "12.0.0\n", 0, 0, False),
        ("v24.0.0\n", "12.2.2\n", 0, 0, True),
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
            return SimpleNamespace(
                stdout=node_output, stderr="", returncode=node_returncode
            )
        return SimpleNamespace(stdout=npm_output, stderr="", returncode=npm_returncode)

    monkeypatch.setattr("subprocess.run", fake_run)
    if valid:
        GatewayManager._validate_node_versions("/usr/bin/node", "/usr/bin/npm")
    else:
        with pytest.raises(GatewayStartupError, match="22\\.19\\.0"):
            GatewayManager._validate_node_versions("/usr/bin/node", "/usr/bin/npm")


def test_gateway_dependency_install_and_build_receive_only_sanitized_env(
    monkeypatch, tmp_path
):
    project_root, _ = _gateway_project(tmp_path)
    integration = project_root / "integrations" / "app-free-llm-gateway"
    (integration / "node_modules").mkdir(parents=True)
    (integration / "node_modules" / ".package-lock.json").write_text(
        "{}", encoding="utf-8"
    )
    (integration / "package-lock.json").write_text(
        json.dumps({"lockfileVersion": 3, "packages": {}}),
        encoding="utf-8",
    )
    manager = GatewayManager(project_root)
    monkeypatch.setenv("PATH", "/usr/bin")
    monkeypatch.setenv("OPENAI_API_KEY", "host-provider-secret")
    env = manager._gateway_environment()
    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        if len(args) > 1 and args[1] == "run":
            dist = integration / "apps" / "gateway" / "dist" / "index.js"
            dist.parent.mkdir(parents=True, exist_ok=True)
            dist.write_text("export {};\n", encoding="utf-8")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr("subprocess.run", fake_run)
    manager._install_and_build("/usr/bin/npm", env)

    assert [call[0][1] for call in calls] == ["ci", "run"]
    assert all(call[1]["env"]["PATH"] == env["PATH"] for call in calls)
    assert all(
        call[1]["env"]["npm_config_strict_allow_scripts"] == "true" for call in calls
    )
    assert all(call[1]["env"]["npm_config_ignore_scripts"] == "false" for call in calls)
    assert all("OPENAI_API_KEY" not in call[1]["env"] for call in calls)


def test_gateway_existing_listener_is_never_reused(
    monkeypatch,
    tmp_path,
):
    project_root, _ = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)
    monkeypatch.delenv("GHOST0_LLM_GATEWAY_API_KEY", raising=False)
    monkeypatch.setattr(manager, "_validate_version", lambda: None)
    monkeypatch.setattr(manager, "_validate_node_versions", lambda *_: None)
    monkeypatch.setattr(manager, "_health_ready", lambda: True)
    with pytest.raises(
        GatewayStartupError,
        match="already occupied",
    ):
        manager.start()


def test_gateway_rejects_occupied_port_without_starting_process(monkeypatch, tmp_path):
    project_root, _ = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)
    monkeypatch.setattr(manager, "_validate_version", lambda: None)
    monkeypatch.setattr(manager, "_validate_node_versions", lambda *_: None)
    monkeypatch.setattr(manager, "_health_ready", lambda: False)
    monkeypatch.setattr(manager, "_port_available", lambda: False)

    popen_called = []
    monkeypatch.setattr(
        "subprocess.Popen",
        lambda *args, **kwargs: popen_called.append((args, kwargs)),
    )

    with pytest.raises(GatewayStartupError, match="already occupied"):
        manager.start()

    assert popen_called == []
    assert manager.state == "failed"


def test_gateway_repeated_stop_is_idempotent(monkeypatch, tmp_path):
    manager = GatewayManager(tmp_path)
    assert manager.state == "stopped"
    manager.stop()
    manager.close()
    assert manager.state == "stopped"
    assert manager._process is None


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
        dict,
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


def test_gateway_key_discovery_uses_only_managed_runtime_key(monkeypatch, tmp_path):
    project_root, integration = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)

    class FakeProcess:
        def poll(self):
            return None

    manager._process = FakeProcess()
    monkeypatch.setattr(manager, "_verify_key", lambda key: True)

    discovered = manager._discover_and_verify_key()

    assert discovered == manager._runtime_master_key
    assert discovered != ""
    assert not integration.joinpath(".env").exists()


def test_gateway_key_discovery_does_not_read_existing_key_files(monkeypatch, tmp_path):
    project_root, integration = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)
    manager.key_file.parent.mkdir(parents=True, exist_ok=True)
    manager.key_file.write_text(
        json.dumps({"MASTER_KEY": "fgk-master-" + "d" * 32, "ENCRYPTION_KEY": "first"})
    )
    other_file = integration / "apps" / "gateway" / "data" / ".gateway-keys.json"
    other_file.parent.mkdir(parents=True)
    other_file.write_text(
        json.dumps({"MASTER_KEY": "fgk-master-" + "e" * 32, "ENCRYPTION_KEY": "second"})
    )
    original_key_file = manager.key_file.read_bytes()
    original_other_file = other_file.read_bytes()

    class FakeProcess:
        def poll(self):
            return None

    manager._process = FakeProcess()
    monkeypatch.setattr(manager, "_verify_key", lambda key: True)

    assert manager._discover_and_verify_key() == manager._runtime_master_key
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
    prompt = Prompt(messages=[Message(role=Role.USER, content="Scan 10.0.0.5")])

    with pytest.raises(
        ProviderInvalidRequestError,
    ):
        provider.generate(prompt)


def test_gateway_exact_commit_pin_is_current():
    assert GatewayManager.EXPECTED_COMMIT == (
        "573b802a2ae48541492ab508c3ba51c70ef3059d"
    )


def test_gateway_validate_version_rejects_tracked_modifications(monkeypatch, tmp_path):
    project_root, _integration = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)

    def fake_run(args, **kwargs):
        if "rev-parse" in args:
            return SimpleNamespace(
                stdout=manager.EXPECTED_COMMIT + "\n",
                stderr="",
                returncode=0,
            )
        if "status" in args:
            return SimpleNamespace(
                stdout=" M apps/gateway/src/index.ts\n",
                stderr="",
                returncode=0,
            )
        return SimpleNamespace(stdout="", stderr="", returncode=0)

    monkeypatch.setattr("subprocess.run", fake_run)

    with pytest.raises(GatewayStartupError, match="tracked modifications"):
        manager._validate_version()


def test_gateway_validate_version_rejects_untracked_source(monkeypatch, tmp_path):
    project_root, _integration = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)

    def fake_run(args, **kwargs):
        if "rev-parse" in args:
            return SimpleNamespace(
                stdout=manager.EXPECTED_COMMIT + "\n",
                stderr="",
                returncode=0,
            )
        if "status" in args:
            return SimpleNamespace(stdout="", stderr="", returncode=0)
        if "ls-files" in args:
            return SimpleNamespace(
                stdout="apps/gateway/src/unexpected.ts\n",
                stderr="",
                returncode=0,
            )
        return SimpleNamespace(stdout="", stderr="", returncode=0)

    monkeypatch.setattr("subprocess.run", fake_run)

    with pytest.raises(GatewayStartupError, match="untracked executable or source"):
        manager._validate_version()


def test_gateway_health_requires_exact_ready_contract(monkeypatch, tmp_path):
    manager = GatewayManager(tmp_path)
    monkeypatch.setattr(manager, "_get_json", lambda *_args, **_kwargs: {"ready": True})
    assert manager._health_ready()
    monkeypatch.setattr(
        manager, "_get_json", lambda *_args, **_kwargs: {"status": "ok"}
    )
    assert not manager._health_ready()
    monkeypatch.setattr(
        manager, "_get_json", lambda *_args, **_kwargs: {"ready": "true"}
    )
    assert not manager._health_ready()


def test_gateway_models_auth_requires_openai_list_contract(monkeypatch, tmp_path):
    manager = GatewayManager(tmp_path)

    class FakeResponse:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self):
            return json.dumps({"object": "list", "data": []}).encode("utf-8")

    monkeypatch.setattr(
        "urllib.request.urlopen", lambda *_args, **_kwargs: FakeResponse()
    )
    assert manager._verify_key("fgk-master-" + "a" * 32)

    class BadResponse(FakeResponse):
        def read(self):
            return b'{"ready":true}'

    monkeypatch.setattr(
        "urllib.request.urlopen", lambda *_args, **_kwargs: BadResponse()
    )
    assert not manager._verify_key("fgk-master-" + "a" * 32)


def test_gateway_dependency_state_is_reused(monkeypatch, tmp_path):
    project_root, integration = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)
    (integration / "node_modules").mkdir(parents=True)
    (integration / "node_modules" / ".package-lock.json").write_text(
        "{}", encoding="utf-8"
    )
    (integration / "package-lock.json").write_text(
        json.dumps({"lockfileVersion": 3, "packages": {}}),
        encoding="utf-8",
    )
    dist = integration / "apps" / "gateway" / "dist" / "index.js"
    dist.parent.mkdir(parents=True)
    dist.write_text("built", encoding="utf-8")
    dependency_hash = manager._dependency_fingerprint()
    build_hash = manager._build_fingerprint(dependency_hash)
    manager.data_dir.mkdir(parents=True)
    manager._write_state_marker("dependencies", dependency_hash)
    manager._write_state_marker("build", build_hash)
    manager._write_build_manifest(build_hash)
    calls = []

    monkeypatch.setattr(
        "subprocess.run",
        lambda args, **kwargs: (
            calls.append((args, kwargs)) or SimpleNamespace(returncode=0)
        ),
    )
    manager._install_and_build("/usr/bin/npm", {})

    assert calls == []


def test_gateway_build_output_clean_manifest_passes(tmp_path):
    project_root, integration = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)
    dist = integration / "apps" / "gateway" / "dist"
    dist.mkdir(parents=True)
    (dist / "index.js").write_text("export {};\\n", encoding="utf-8")
    (dist / "app.js").write_text("export {};\\n", encoding="utf-8")
    fingerprint = manager._build_fingerprint(manager._dependency_fingerprint())
    manager.data_dir.mkdir(parents=True)
    manager._write_build_manifest(fingerprint)

    assert manager._validate_build_output(manager._dependency_fingerprint())


@pytest.mark.parametrize("filename", ["index.js", "app.js"])
def test_gateway_build_output_detects_modified_sibling_or_entry(tmp_path, filename):
    project_root, integration = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)
    dist = integration / "apps" / "gateway" / "dist"
    dist.mkdir(parents=True)
    (dist / "index.js").write_text("export {};\\n", encoding="utf-8")
    (dist / "app.js").write_text("export {};\\n", encoding="utf-8")
    fingerprint = manager._build_fingerprint(manager._dependency_fingerprint())
    manager.data_dir.mkdir(parents=True)
    manager._write_build_manifest(fingerprint)
    (dist / filename).write_text("tampered\\n", encoding="utf-8")

    assert not manager._validate_build_output(manager._dependency_fingerprint())


def test_gateway_build_output_detects_extra_executable(tmp_path):
    project_root, integration = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)
    dist = integration / "apps" / "gateway" / "dist"
    dist.mkdir(parents=True)
    (dist / "index.js").write_text("export {};\\n", encoding="utf-8")
    fingerprint = manager._build_fingerprint(manager._dependency_fingerprint())
    manager.data_dir.mkdir(parents=True)
    manager._write_build_manifest(fingerprint)
    (dist / "unexpected.js").write_text("unexpected\\n", encoding="utf-8")

    assert not manager._validate_build_output(manager._dependency_fingerprint())


def test_gateway_build_output_detects_removed_required_file(tmp_path):
    project_root, integration = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)
    dist = integration / "apps" / "gateway" / "dist"
    dist.mkdir(parents=True)
    index = dist / "index.js"
    index.write_text("export {};\\n", encoding="utf-8")
    (dist / "app.js").write_text("export {};\\n", encoding="utf-8")
    fingerprint = manager._build_fingerprint(manager._dependency_fingerprint())
    manager.data_dir.mkdir(parents=True)
    manager._write_build_manifest(fingerprint)
    (dist / "app.js").unlink()

    assert not manager._validate_build_output(manager._dependency_fingerprint())


def test_gateway_build_output_legitimate_rebuild_restores_manifest(tmp_path):
    project_root, integration = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)
    dist = integration / "apps" / "gateway" / "dist"
    dist.mkdir(parents=True)
    (dist / "index.js").write_text("old\\n", encoding="utf-8")
    old_fingerprint = manager._build_fingerprint(manager._dependency_fingerprint())
    manager.data_dir.mkdir(parents=True)
    manager._write_build_manifest(old_fingerprint)
    (dist / "index.js").write_text("rebuilt\\n", encoding="utf-8")
    (dist / "app.js").write_text("rebuilt app\\n", encoding="utf-8")
    assert not manager._validate_build_output(manager._dependency_fingerprint())

    rebuilt_fingerprint = manager._build_fingerprint(manager._dependency_fingerprint())
    manager._write_build_manifest(rebuilt_fingerprint)
    assert manager._validate_build_output(manager._dependency_fingerprint())


def test_gateway_ignored_build_artifact_without_manifest_is_rejected(
    monkeypatch, tmp_path
):
    project_root, integration = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)
    dist = integration / "apps" / "gateway" / "dist"
    dist.mkdir(parents=True)
    (dist / "app.js").write_text("ignored stale artifact\\n", encoding="utf-8")
    monkeypatch.setattr(manager, "_validate_build_output", lambda *_args: False)

    with pytest.raises(GatewayStartupError, match="without an integrity manifest"):
        manager._install_and_build("/usr/bin/npm", {})


def test_gateway_dependency_lockfile_change_forces_reinstall(monkeypatch, tmp_path):
    project_root, integration = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)
    (integration / "node_modules").mkdir(parents=True)
    (integration / "node_modules" / ".package-lock.json").write_text(
        "{}", encoding="utf-8"
    )
    lock = integration / "package-lock.json"
    lock.write_text(
        json.dumps({"lockfileVersion": 3, "packages": {}}), encoding="utf-8"
    )
    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        if len(args) > 1 and args[1] == "run":
            dist = integration / "apps" / "gateway" / "dist" / "index.js"
            dist.parent.mkdir(parents=True, exist_ok=True)
            dist.write_text("built", encoding="utf-8")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr("subprocess.run", fake_run)
    manager._install_and_build("/usr/bin/npm", {})

    assert calls
    assert calls[0][0][1] == "ci"
    assert "--strict-allow-scripts=true" in calls[0][0]
    assert calls[0][1]["env"]["npm_config_strict_allow_scripts"] == "true"
    assert calls[0][1]["env"]["npm_config_ignore_scripts"] == "false"


def test_gateway_stop_sigterm_success(monkeypatch, tmp_path):
    manager = GatewayManager(tmp_path)

    class FakeProcess:
        pid = 1234

        def poll(self):
            return None

        def wait(self, timeout=None):
            return 0

    process = FakeProcess()
    manager._process = process
    signals = []
    monkeypatch.setattr(os, "killpg", lambda pid, sig: signals.append((pid, sig)))

    manager.stop()

    assert signals == [(1234, signal.SIGTERM)]
    assert manager._process is None


def test_gateway_stop_sigkill_fallback(monkeypatch, tmp_path):
    manager = GatewayManager(tmp_path)

    class FakeProcess:
        pid = 4321

        def poll(self):
            return None

        def wait(self, timeout=None):
            raise subprocess.TimeoutExpired("process", timeout)

    process = FakeProcess()
    manager._process = process
    monkeypatch.setattr(os, "killpg", lambda _pid, _sig: None)
    killed = []
    monkeypatch.setattr(os, "killpg", lambda pid, sig: killed.append((pid, sig)))

    manager.stop()

    assert (4321, signal.SIGKILL) in killed
    assert manager._process is None


def test_gateway_stop_processlookup_race_is_safe(monkeypatch, tmp_path):
    manager = GatewayManager(tmp_path)

    class FakeProcess:
        pid = 55

        def poll(self):
            return None

        def wait(self, timeout=None):
            raise subprocess.TimeoutExpired("process", timeout)

        def kill(self):
            raise ProcessLookupError

    manager._process = FakeProcess()
    monkeypatch.setattr(
        os, "killpg", lambda _pid, _sig: (_ for _ in ()).throw(ProcessLookupError())
    )

    manager.stop()

    assert manager._process is None


def test_gateway_startup_cleanup_premature_exit(monkeypatch, tmp_path):
    project_root, _ = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)
    monkeypatch.setattr(manager, "_validate_version", lambda: None)
    monkeypatch.setattr(manager, "_validate_node_versions", lambda *_: None)
    monkeypatch.setattr(manager, "_health_ready", lambda: False)
    monkeypatch.setattr(manager, "_install_and_build", lambda *_: None)
    monkeypatch.setattr(manager, "_gateway_environment", dict)
    monkeypatch.setattr(manager, "_wait_ready", lambda: True)

    class FakeProcess:
        def poll(self):
            return 1

        def wait(self, timeout=None):
            return 1

    process = FakeProcess()
    monkeypatch.setattr("subprocess.Popen", lambda *args, **kwargs: process)

    stopped = []
    monkeypatch.setattr(manager, "stop", lambda: stopped.append(True))

    with pytest.raises(GatewayStartupError, match="exited during startup"):
        manager.start()

    assert stopped == [True]


def test_gateway_startup_cleanup_key_discovery_failure(monkeypatch, tmp_path):
    project_root, _ = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)
    monkeypatch.setattr(manager, "_validate_version", lambda: None)
    monkeypatch.setattr(manager, "_validate_node_versions", lambda *_: None)
    monkeypatch.setattr(manager, "_health_ready", lambda: False)
    monkeypatch.setattr(manager, "_install_and_build", lambda *_: None)
    monkeypatch.setattr(manager, "_gateway_environment", dict)
    monkeypatch.setattr(manager, "_wait_ready", lambda: True)
    monkeypatch.setattr(manager, "_discover_and_verify_key", lambda: None)

    class FakeProcess:
        def poll(self):
            return None

        def wait(self, timeout=None):
            return 0

    process = FakeProcess()
    monkeypatch.setattr("subprocess.Popen", lambda *args, **kwargs: process)
    stopped = []
    monkeypatch.setattr(manager, "stop", lambda: stopped.append(True))

    with pytest.raises(GatewayStartupError, match="MASTER_KEY"):
        manager.start()

    assert stopped == [True]


def test_gateway_managed_start_does_not_persist_master_key_to_dotenv(
    monkeypatch, tmp_path
):
    project_root, _ = _gateway_project(tmp_path)
    manager = GatewayManager(project_root)
    monkeypatch.setattr(manager, "_validate_version", lambda: None)
    monkeypatch.setattr(manager, "_validate_node_versions", lambda *_: None)
    monkeypatch.setattr(manager, "_health_ready", lambda: False)
    monkeypatch.setattr(manager, "_install_and_build", lambda *_: None)
    monkeypatch.setattr(manager, "_gateway_environment", dict)
    monkeypatch.setattr(manager, "_wait_ready", lambda: True)
    monkeypatch.setattr(
        manager,
        "_discover_and_verify_key",
        lambda: "fgk-master-" + "a" * 32,
    )

    class FakeProcess:
        def poll(self):
            return None

        def wait(self, timeout=None):
            return 0

    process = FakeProcess()
    monkeypatch.setattr("subprocess.Popen", lambda *args, **kwargs: process)
    env_path = tmp_path / ".env"
    env_path.write_text("OTHER=value\n", encoding="utf-8")
    key = "fgk-master-" + "a" * 32
    monkeypatch.setattr(manager, "_discover_and_verify_key", lambda: key)

    discovered = manager.start()

    assert discovered == key
    assert env_path.read_text(encoding="utf-8") == "OTHER=value\n"


def test_gateway_diagnostics_redact_secrets(tmp_path):
    manager = GatewayManager(tmp_path)
    with tempfile.TemporaryFile(mode="w+b") as diagnostic_file:
        manager._diagnostic_file = diagnostic_file
        diagnostic_file.write(
            ("Authorization: Bearer secret-token fgk-master-" + "a" * 32).encode(
                "utf-8"
            )
        )
        tail = manager._diagnostic_tail()
        assert "secret-token" not in tail
        assert "fgk-master-" not in tail
        assert "[REDACTED" in tail
