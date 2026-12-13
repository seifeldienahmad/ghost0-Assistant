import os
from pathlib import Path

import pytest

from config import load_config


def _write_config(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path


def test_default_config_loads_outside_repository(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)

    config = load_config()

    assert config.providers.ollama.host == "http://localhost:11434"
    assert config.providers.ollama.models.chat == "qwen2.5:7b"
    assert config.providers.active == "ollama"
    assert config.providers.anthropic is None
    assert config.providers.openai is None
    assert config.providers.gateway is None
    assert config.memory.enabled is False
    assert config.memory.backend == "chromadb"
    assert config.memory.embeddings.provider == "ollama"
    assert config.execution.workspace_root == (
        Path.home() / ".local" / "share" / "ghost0" / "workspace"
    )


def test_execution_workspace_path_is_expanded_and_configurable(tmp_path):
    path = _write_config(
        tmp_path / "config.yaml",
        "providers:\n"
        "  ollama:\n"
        "    host: http://localhost:11434\n"
        "    models:\n"
        "      chat: model\n"
        "      summarizer: model\n"
        "execution:\n"
        f"  workspace_root: {str(tmp_path / 'assessment-workspace')!r}\n",
    )

    config = load_config(path)

    assert config.execution.workspace_root == tmp_path / "assessment-workspace"


def test_missing_required_field_has_path_in_error(tmp_path):
    path = _write_config(
        tmp_path / "config.yaml",
        "providers:\n  ollama:\n    host: http://localhost:11434\n    models:\n      chat: model\n",
    )

    with pytest.raises(ValueError, match="providers.ollama.models.summarizer"):
        load_config(path)


def test_malformed_yaml_has_clear_error(tmp_path):
    path = _write_config(tmp_path / "config.yaml", "providers: [")

    with pytest.raises(ValueError, match="Invalid YAML configuration"):
        load_config(path)


def test_invalid_yaml_structure_has_clear_error(tmp_path):
    path = _write_config(tmp_path / "config.yaml", "providers: []")

    with pytest.raises(TypeError, match="Configuration section 'providers'"):
        load_config(path)


@pytest.mark.parametrize(
    "host",
    [
        "",
        "localhost:11434",
        "ftp://localhost:11434",
        "http://user:pass@localhost",
        "http://[invalid",
    ],
)
def test_invalid_ollama_host_is_rejected(tmp_path, host):
    path = _write_config(
        tmp_path / "config.yaml",
        "providers:\n"
        "  ollama:\n"
        f"    host: {host!r}\n"
        "    models:\n"
        "      chat: model\n"
        "      summarizer: model\n",
    )

    with pytest.raises(ValueError, match="providers.ollama.host"):
        load_config(path)


@pytest.mark.parametrize(
    "host",
    [
        "http://localhost:abc",
        "http://localhost:0",
        "http://localhost:65536",
        "http://localhost:",
        "https://[::1]:65536",
    ],
)
def test_invalid_ollama_port_is_rejected(tmp_path, host):
    path = _write_config(
        tmp_path / "config.yaml",
        "providers:\n"
        "  ollama:\n"
        f"    host: {host!r}\n"
        "    models:\n"
        "      chat: model\n"
        "      summarizer: model\n",
    )

    with pytest.raises(ValueError, match="providers.ollama.host"):
        load_config(path)


@pytest.mark.parametrize(
    "host",
    [
        "http://localhost",
        "http://localhost:1",
        "https://example.test",
        "https://[::1]:65535",
    ],
)
def test_valid_http_and_https_urls_are_preserved(tmp_path, host):
    path = _write_config(
        tmp_path / "config.yaml",
        "providers:\n"
        "  ollama:\n"
        f"    host: {host!r}\n"
        "    models:\n"
        "      chat: model\n"
        "      summarizer: model\n",
    )

    assert load_config(path).providers.ollama.host == host


def test_missing_config_file_has_resolved_path(tmp_path):
    with pytest.raises(FileNotFoundError, match=str(tmp_path / "missing.yaml")):
        load_config(tmp_path / "missing.yaml")


def test_ollama_is_loaded_as_active_provider(tmp_path):
    path = _write_config(
        tmp_path / "config.yaml",
        "providers:\n"
        "  active: ollama\n"
        "  ollama:\n"
        "    host: http://localhost:11434\n"
        "    timeout: 30\n"
        "    models:\n"
        "      chat: local-model\n"
        "      summarizer: summary-model\n",
    )

    config = load_config(path)

    assert config.providers.active == "ollama"
    assert config.providers.anthropic is None
    assert config.providers.openai is None
    assert config.providers.gateway is None
    assert config.providers.ollama.timeout == 30


@pytest.mark.parametrize("active", ["anthropic", "openai", "gateway"])
def test_non_ollama_active_provider_is_rejected(tmp_path, active):
    path = _write_config(
        tmp_path / "config.yaml",
        "providers:\n"
        f"  active: {active}\n"
        "  ollama:\n"
        "    host: http://localhost:11434\n"
        "    models:\n"
        "      chat: local-model\n"
        "      summarizer: summary-model\n",
    )
    with pytest.raises(ValueError, match="only as 'ollama'"):
        load_config(path)


def test_invalid_active_provider_is_rejected(tmp_path):
    path = _write_config(
        tmp_path / "config.yaml",
        "providers:\n"
        "  active: unsupported\n"
        "  ollama:\n"
        "    host: http://localhost:11434\n"
        "    models:\n"
        "      chat: local-model\n"
        "      summarizer: summary-model\n",
    )

    with pytest.raises(ValueError, match="providers.active"):
        load_config(path)


def test_gateway_active_config_is_rejected_in_ollama_only_release(tmp_path):
    path = _write_config(
        tmp_path / "config.yaml",
        "providers:\n"
        "  active: gateway\n"
        "  ollama:\n"
        "    host: http://localhost:11434\n"
        "    models:\n"
        "      chat: local-model\n"
        "      summarizer: summary-model\n"
        "  gateway:\n"
        "    base_url: http://127.0.0.1:7373/v1\n"
        "    model: auto\n"
        "    api_key_env: GHOST0_GATEWAY_TEST_KEY\n"
        "    timeout: 45\n"
        "    port: 7373\n"
        "    external_data_allowed: false\n"
        "    fallback_tiers: []\n"
        "external_data_policy:\n"
        "  allow_external_target_data: false\n",
    )

    with pytest.raises(ValueError, match="only as 'ollama'"):
        load_config(path)


def test_gateway_rejects_non_loopback_endpoint(tmp_path):
    path = _write_config(
        tmp_path / "config.yaml",
        "providers:\n"
        "  active: gateway\n"
        "  ollama:\n"
        "    host: http://localhost:11434\n"
        "    models:\n"
        "      chat: local-model\n"
        "      summarizer: summary-model\n"
        "  gateway:\n"
        "    base_url: https://gateway.example.test/v1\n"
        "    model: auto\n",
    )

    with pytest.raises(ValueError, match="only as 'ollama'"):
        load_config(path)


@pytest.mark.parametrize(
    "base_url",
    [
        "http://127.0.0.1.evil.example/v1",
        "http://localhost.evil.example/v1",
        "http://localhost:7373/v1",
        "http://[::1]:7373/v1",
        "http://127.0.0.1:7374/v1",
        "http://127.0.0.1/v1?redirect=https://evil.example",
        "http://127.0.0.1:7373/evil",
    ],
)
def test_gateway_rejects_malformed_or_mismatched_loopback_urls(tmp_path, base_url):
    path = _write_config(
        tmp_path / "config.yaml",
        "providers:\n"
        "  active: gateway\n"
        "  ollama:\n"
        "    host: http://localhost:11434\n"
        "    models:\n"
        "      chat: local-model\n"
        "      summarizer: summary-model\n"
        "  gateway:\n"
        f"    base_url: {base_url}\n"
        "    port: 7373\n"
        "    model: auto\n",
    )

    with pytest.raises(ValueError):
        load_config(path)


def test_root_dotenv_is_loaded_without_overriding_external_environment(
    monkeypatch,
    tmp_path,
):
    from config import loader

    monkeypatch.setattr(loader, "_PROJECT_ROOT", tmp_path)
    tmp_path.joinpath(".env").write_text(
        "GHOST0_LLM_GATEWAY_API_KEY=root-value\nDOTENV_TEST_VALUE=root-default\n",
        encoding="utf-8",
    )
    monkeypatch.setenv(
        "GHOST0_LLM_GATEWAY_API_KEY",
        "external-gateway-value",
    )
    monkeypatch.setenv("DOTENV_TEST_VALUE", "external-value")
    config_path = _write_config(
        tmp_path / "config.yaml",
        "providers:\n"
        "  active: ollama\n"
        "  ollama:\n"
        "    host: http://localhost:11434\n"
        "    models:\n"
        "      chat: local-model\n"
        "      summarizer: summary-model\n",
    )

    load_config(config_path)

    assert os.environ["GHOST0_LLM_GATEWAY_API_KEY"] == "external-gateway-value"
    assert os.environ["DOTENV_TEST_VALUE"] == "external-value"
