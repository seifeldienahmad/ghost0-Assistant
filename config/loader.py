from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml
from dotenv import load_dotenv

from .models import (
    AnthropicConfig,
    Config,
    ExternalDataPolicy,
    GatewayConfig,
    OllamaConfig,
    OllamaModelsConfig,
    OpenAIConfig,
    ProvidersConfig,
)

_PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _resolve_path(path: str | Path) -> Path:
    path = Path(path)
    if not path.is_absolute():
        path = _PROJECT_ROOT / path
    return path


def _mapping(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"Configuration section '{name}' must be a mapping.")
    return value


def _get(mapping: Mapping[str, Any], key: str, section: str) -> Any:
    if key not in mapping:
        raise ValueError(f"Missing configuration key: '{section}.{key}'")
    return mapping[key]


def _required_string(mapping: Mapping[str, Any], key: str, section: str) -> str:
    value = _get(mapping, key, section)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"Configuration value '{section}.{key}' must be a non-empty string."
        )
    return value.strip()


def _optional_string(
    mapping: Mapping[str, Any],
    key: str,
    section: str,
    default: str | None = None,
) -> str | None:
    value = mapping.get(key, default)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"Configuration value '{section}.{key}' must be a non-empty string."
        )
    return value.strip()


def _timeout(mapping: Mapping[str, Any], section: str, default: float) -> float:
    value = mapping.get("timeout", default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(
            f"Configuration value '{section}.timeout' must be a positive number."
        )
    timeout = float(value)
    if timeout <= 0:
        raise ValueError(
            f"Configuration value '{section}.timeout' must be a positive number."
        )
    return timeout


def _optional_temperature(
    mapping: Mapping[str, Any],
    section: str,
) -> float | None:
    value = mapping.get("temperature")
    if value is None:
        return None
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not 0 <= float(value) <= 2
    ):
        raise ValueError(
            f"Configuration value '{section}.temperature' must be between 0 and 2."
        )
    return float(value)


def _optional_http_url(
    mapping: Mapping[str, Any],
    key: str,
    section: str,
    default: str | None = None,
) -> str | None:
    value = _optional_string(mapping, key, section, default)
    if value is None:
        return None
    try:
        parsed = urlsplit(value)
        valid = (
            parsed.scheme in {"http", "https"}
            and bool(parsed.hostname)
            and not parsed.username
            and not parsed.password
            and not parsed.query
            and not parsed.fragment
        )
    except ValueError:
        valid = False
    if not valid:
        raise ValueError(
            f"Configuration value '{section}.{key}' must be an "
            "HTTP(S) URL without credentials, query, or fragment."
        )
    return value


def _optional_max_tokens(
    mapping: Mapping[str, Any],
    key: str,
    section: str,
    default: int | None,
) -> int | None:
    value = mapping.get(key, default)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(
            f"Configuration value '{section}.{key}' must be a positive integer."
        )
    return value


def _optional_parameters(mapping: Mapping[str, Any], section: str) -> dict[str, Any]:
    value = mapping.get("parameters", {})
    parameters = _mapping(value, f"{section}.parameters")
    return dict(parameters)


def load_config(path: str | Path = "config/config.yaml") -> Config:
    load_dotenv(_PROJECT_ROOT / ".env", override=False)
    config_path = _resolve_path(path)

    if not config_path.is_file():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    try:
        with config_path.open("r", encoding="utf-8") as file:
            data = yaml.safe_load(file)
    except yaml.YAMLError:
        raise ValueError(f"Invalid YAML configuration in {config_path}.") from None

    root = _mapping(data, "root")
    providers = _mapping(_get(root, "providers", "root"), "providers")
    active = str(providers.get("active", "ollama")).strip().lower()
    if active not in {"ollama", "anthropic", "openai", "gateway"}:
        raise ValueError(
            "Configuration value 'providers.active' must be one of: "
            "ollama, anthropic, openai, gateway."
        )

    ollama = _mapping(_get(providers, "ollama", "providers"), "providers.ollama")
    models = _mapping(
        _get(ollama, "models", "providers.ollama"),
        "providers.ollama.models",
    )

    host = _required_string(ollama, "host", "providers.ollama")
    try:
        parsed_host = urlsplit(host)
        authority = parsed_host.netloc.rsplit("@", 1)[-1]
        if authority.startswith("["):
            explicit_port = authority.partition("]")[2].startswith(":")
        else:
            explicit_port = ":" in authority
        port = parsed_host.port
        valid_host = (
            parsed_host.scheme in {"http", "https"}
            and bool(parsed_host.hostname)
            and (
                (not explicit_port and port is None)
                or (
                    explicit_port
                    and port is not None
                    and 1 <= port <= 65535
                )
            )
            and not parsed_host.username
            and not parsed_host.password
            and not parsed_host.query
            and not parsed_host.fragment
        )
    except ValueError:
        valid_host = False
    if not valid_host:
        raise ValueError(
            "Configuration value 'providers.ollama.host' must be an "
            "HTTP(S) URL without credentials, query, or fragment."
        )

    ollama_config = OllamaConfig(
                host=host,
                models=OllamaModelsConfig(
                    chat=_required_string(
                        models,
                        "chat",
                        "providers.ollama.models",
                    ),
                    summarizer=_required_string(
                        models,
                        "summarizer",
                        "providers.ollama.models",
                    ),
                ),
                timeout=_timeout(ollama, "providers.ollama", 300.0),
            )

    anthropic_config = None
    if "anthropic" in providers:
        anthropic = _mapping(providers["anthropic"], "providers.anthropic")
        anthropic_config = AnthropicConfig(
            model=_required_string(anthropic, "model", "providers.anthropic"),
            api_key_env=_optional_string(
                anthropic,
                "api_key_env",
                "providers.anthropic",
                "ANTHROPIC_API_KEY",
            ) or "ANTHROPIC_API_KEY",
            base_url=_optional_http_url(
                anthropic,
                "base_url",
                "providers.anthropic",
            ),
            timeout=_timeout(anthropic, "providers.anthropic", 60.0),
            max_tokens=_optional_max_tokens(
                anthropic,
                "max_tokens",
                "providers.anthropic",
                1024,
            ) or 1024,
            temperature=_optional_temperature(
                anthropic,
                "providers.anthropic",
            ),
            parameters=_optional_parameters(
                anthropic,
                "providers.anthropic",
            ),
        )

    openai_config = None
    if "openai" in providers:
        openai = _mapping(providers["openai"], "providers.openai")
        openai_config = OpenAIConfig(
            model=_required_string(openai, "model", "providers.openai"),
            api_key_env=_optional_string(
                openai,
                "api_key_env",
                "providers.openai",
                "OPENAI_API_KEY",
            ) or "OPENAI_API_KEY",
            base_url=_optional_http_url(
                openai,
                "base_url",
                "providers.openai",
            ),
            timeout=_timeout(openai, "providers.openai", 60.0),
            max_tokens=_optional_max_tokens(
                openai,
                "max_tokens",
                "providers.openai",
                None,
            ),
            temperature=_optional_temperature(
                openai,
                "providers.openai",
            ),
            parameters=_optional_parameters(
                openai,
                "providers.openai",
            ),
        )

    gateway_config = None
    if "gateway" in providers:
        gateway = _mapping(providers["gateway"], "providers.gateway")
        base_url = _optional_http_url(
            gateway,
            "base_url",
            "providers.gateway",
            "http://127.0.0.1:7373/v1",
        ) or "http://127.0.0.1:7373/v1"
        if not base_url.startswith("http://127.0.0.1") and not base_url.startswith(
            "http://localhost"
        ):
            raise ValueError(
                "Configuration value 'providers.gateway.base_url' must use "
                "loopback HTTP."
            )
        port_value = gateway.get("port", 7373)
        if (
            isinstance(port_value, bool)
            or not isinstance(port_value, int)
            or not 1 <= port_value <= 65535
        ):
            raise ValueError(
                "Configuration value 'providers.gateway.port' must be "
                "between 1 and 65535."
            )
        tiers_value = gateway.get("fallback_tiers", [])
        if not isinstance(tiers_value, list):
            raise ValueError(
                "Configuration value 'providers.gateway.fallback_tiers' "
                "must be a list of lists."
            )
        fallback_tiers: tuple[tuple[str, ...], ...] = ()
        for tier in tiers_value:
            if not isinstance(tier, list) or not all(
                isinstance(provider_id, str) and provider_id.strip()
                for provider_id in tier
            ):
                raise ValueError(
                    "Configuration value 'providers.gateway.fallback_tiers' "
                    "must contain lists of non-empty provider names."
                )
            fallback_tiers += (
                tuple(provider_id.strip() for provider_id in tier),
            )
        external_allowed_value = gateway.get("external_data_allowed", False)
        if not isinstance(external_allowed_value, bool):
            raise ValueError(
                "Configuration value "
                "'providers.gateway.external_data_allowed' must be boolean."
            )
        gateway_config = GatewayConfig(
            base_url=base_url,
            model=_required_string(gateway, "model", "providers.gateway"),
            api_key_env=_optional_string(
                gateway,
                "api_key_env",
                "providers.gateway",
                "GHOST0_LLM_GATEWAY_API_KEY",
            ) or "GHOST0_LLM_GATEWAY_API_KEY",
            timeout=_timeout(gateway, "providers.gateway", 120.0),
            port=port_value,
            external_data_allowed=external_allowed_value,
            fallback_tiers=fallback_tiers,
            parameters=_optional_parameters(gateway, "providers.gateway"),
        )

    external_policy = _mapping(
        root.get("external_data_policy", {}),
        "external_data_policy",
    )
    allow_external = external_policy.get("allow_external_target_data", False)
    if not isinstance(allow_external, bool):
        raise ValueError(
            "Configuration value "
            "'external_data_policy.allow_external_target_data' must be boolean."
        )

    return Config(
        providers=ProvidersConfig(
            active=active,
            anthropic=anthropic_config,
            openai=openai_config,
            ollama=ollama_config,
            gateway=gateway_config,
        ),
        external_data_policy=ExternalDataPolicy(
            allow_external_target_data=allow_external
        ),
    )