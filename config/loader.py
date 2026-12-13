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
    DatabaseConfig,
    ExecutionConfig,
    ExternalDataPolicy,
    GatewayConfig,
    MemoryChromaConfig,
    MemoryConfig,
    MemoryEmbeddingConfig,
    MemoryRetrievalConfig,
    OllamaConfig,
    OllamaModelsConfig,
    OpenAIConfig,
    ProvidersConfig,
    SQLiteDatabaseConfig,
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
        raise ValueError(  # noqa: TRY004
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
    execution = _mapping(root.get("execution", {}), "execution")
    workspace_root_text = _optional_string(
        execution,
        "workspace_root",
        "execution",
        "~/.local/share/ghost0/workspace",
    )
    workspace_root = Path(workspace_root_text or "").expanduser()
    if not workspace_root.is_absolute():
        workspace_root = _PROJECT_ROOT / workspace_root
    providers = _mapping(_get(root, "providers", "root"), "providers")
    active = str(providers.get("active", "ollama")).strip().lower()
    if active != "ollama":
        raise ValueError(
            "Configuration value 'providers.active' is supported only as "
            "'ollama' in this release."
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
                or (explicit_port and port is not None and 1 <= port <= 65535)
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
            )
            or "ANTHROPIC_API_KEY",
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
            )
            or 1024,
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
            )
            or "OPENAI_API_KEY",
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
        base_url = (
            _optional_http_url(
                gateway,
                "base_url",
                "providers.gateway",
                "http://127.0.0.1:7373/v1",
            )
            or "http://127.0.0.1:7373/v1"
        )
        parsed_gateway_url = urlsplit(base_url)
        gateway_hostname = (parsed_gateway_url.hostname or "").lower()
        if (
            parsed_gateway_url.scheme != "http"
            or gateway_hostname != "127.0.0.1"
            or parsed_gateway_url.username
            or parsed_gateway_url.password
            or parsed_gateway_url.query
            or parsed_gateway_url.fragment
            or parsed_gateway_url.path not in {"", "/v1"}
        ):
            raise ValueError(
                "Configuration value 'providers.gateway.base_url' must use "
                "exact loopback HTTP with an optional /v1 path."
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
        try:
            base_url_port = parsed_gateway_url.port
        except ValueError as error:
            raise ValueError(
                "Configuration value 'providers.gateway.base_url' has an invalid port."
            ) from error
        if base_url_port is not None and base_url_port != port_value:
            raise ValueError(
                "Configuration value 'providers.gateway.base_url' port must "
                "match 'providers.gateway.port'."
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
            fallback_tiers += (tuple(provider_id.strip() for provider_id in tier),)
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
            )
            or "GHOST0_LLM_GATEWAY_API_KEY",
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
        raise ValueError(  # noqa: TRY004
            "Configuration value "
            "'external_data_policy.allow_external_target_data' must be boolean."
        )
    explicit_consent = external_policy.get("explicit_operator_consent", False)
    if not isinstance(explicit_consent, bool):
        raise ValueError(  # noqa: TRY004
            "Configuration value "
            "'external_data_policy.explicit_operator_consent' must be boolean."
        )
    allow_level_3_remote = external_policy.get("allow_level_3_remote", False)
    if not isinstance(allow_level_3_remote, bool):
        raise ValueError(  # noqa: TRY004
            "Configuration value 'external_data_policy.allow_level_3_remote' "
            "must be boolean."
        )
    categories_value = external_policy.get("allowed_categories", [])
    if not isinstance(categories_value, list) or not all(
        isinstance(category, str) and category.strip() for category in categories_value
    ):
        raise ValueError(
            "Configuration value "
            "'external_data_policy.allowed_categories' must be a list "
            "of non-empty category names."
        )
    operations_value = external_policy.get("authorized_external_operations", [])
    if not isinstance(operations_value, list) or not all(
        isinstance(operation, str) and operation.strip() and ":" in operation
        for operation in operations_value
    ):
        raise ValueError(
            "Configuration value 'external_data_policy.authorized_external_operations' "
            "must be a list of destination:operation entries."
        )
    approval_ttl = external_policy.get("approval_ttl_seconds", 300)
    if (
        isinstance(approval_ttl, bool)
        or not isinstance(approval_ttl, (int, float))
        or approval_ttl <= 0
    ):
        raise ValueError(
            "Configuration value "
            "'external_data_policy.approval_ttl_seconds' must be positive."
        )
    pending_limit = external_policy.get("pending_approval_limit", 100)
    if (
        isinstance(pending_limit, bool)
        or not isinstance(pending_limit, int)
        or pending_limit <= 0
    ):
        raise ValueError(
            "Configuration value "
            "'external_data_policy.pending_approval_limit' must be positive."
        )
    external_policy_config = ExternalDataPolicy(
        allow_external_target_data=allow_external,
        explicit_operator_consent=explicit_consent,
        allow_level_3_remote=allow_level_3_remote,
        allowed_categories=tuple(category.strip() for category in categories_value),
        authorized_external_operations=tuple(
            operation.strip() for operation in operations_value
        ),
        approval_ttl_seconds=float(approval_ttl),
        pending_approval_limit=pending_limit,
    )

    database = _mapping(root.get("database", {}), "database")
    database_backend = str(database.get("backend", "sqlite")).strip().lower()
    if database_backend != "sqlite":
        raise ValueError("Configuration value 'database.backend' must be 'sqlite'.")
    sqlite = _mapping(database.get("sqlite", {}), "database.sqlite")
    sqlite_path = (
        _optional_string(
            sqlite,
            "path",
            "database.sqlite",
            "data/ghost0.db",
        )
        or "data/ghost0.db"
    )
    sqlite_timeout = _timeout(
        sqlite,
        "database.sqlite",
        30.0,
    )
    foreign_keys = sqlite.get("enable_foreign_keys", True)
    if not isinstance(foreign_keys, bool):
        raise ValueError(  # noqa: TRY004
            "Configuration value 'database.sqlite.enable_foreign_keys' must be boolean."
        )

    memory = _mapping(root.get("memory", {}), "memory")
    memory_enabled = memory.get("enabled", False)
    if not isinstance(memory_enabled, bool):
        raise ValueError(  # noqa: TRY004
            "Configuration value 'memory.enabled' must be boolean."
        )
    memory_backend = str(memory.get("backend", "chromadb")).strip().lower()
    if memory_backend != "chromadb":
        raise ValueError("Configuration value 'memory.backend' must be 'chromadb'.")
    chroma = _mapping(memory.get("chroma", {}), "memory.chroma")
    chroma_path = (
        _optional_string(
            chroma,
            "persist_directory",
            "memory.chroma",
            "data/memory/chroma",
        )
        or "data/memory/chroma"
    )
    chroma_collection = (
        _required_string(
            chroma,
            "collection_name",
            "memory.chroma",
        )
        if "collection_name" in chroma
        else "ghost0_memories"
    )
    embeddings = _mapping(
        memory.get("embeddings", {}),
        "memory.embeddings",
    )
    embedding_provider = str(embeddings.get("provider", "ollama")).strip().lower()
    if embedding_provider != "ollama":
        raise ValueError(
            "Configuration value 'memory.embeddings.provider' must be 'ollama'."
        )
    embedding_model = (
        _required_string(
            embeddings,
            "model",
            "memory.embeddings",
        )
        if "model" in embeddings
        else "nomic-embed-text"
    )
    embedding_timeout = _timeout(
        embeddings,
        "memory.embeddings",
        30.0,
    )
    retrieval = _mapping(memory.get("retrieval", {}), "memory.retrieval")
    retrieval_limit = retrieval.get("default_limit", 5)
    if (
        isinstance(retrieval_limit, bool)
        or not isinstance(retrieval_limit, int)
        or retrieval_limit <= 0
    ):
        raise ValueError(
            "Configuration value 'memory.retrieval.default_limit' "
            "must be a positive integer."
        )
    include_unverified = retrieval.get("include_unverified", False)
    if not isinstance(include_unverified, bool):
        raise ValueError(  # noqa: TRY004
            "Configuration value 'memory.retrieval.include_unverified' must be boolean."
        )

    return Config(
        providers=ProvidersConfig(
            active=active,
            anthropic=anthropic_config,
            openai=openai_config,
            ollama=ollama_config,
            gateway=gateway_config,
        ),
        external_data_policy=external_policy_config,
        execution=ExecutionConfig(workspace_root=workspace_root),
        database=DatabaseConfig(
            backend=database_backend,
            sqlite=SQLiteDatabaseConfig(
                path=sqlite_path,
                timeout=sqlite_timeout,
                enable_foreign_keys=foreign_keys,
            ),
        ),
        memory=MemoryConfig(
            enabled=memory_enabled,
            backend=memory_backend,
            chroma=MemoryChromaConfig(
                persist_directory=chroma_path,
                collection_name=chroma_collection,
            ),
            embeddings=MemoryEmbeddingConfig(
                provider=embedding_provider,
                model=embedding_model,
                timeout=embedding_timeout,
            ),
            retrieval=MemoryRetrievalConfig(
                default_limit=retrieval_limit,
                include_unverified=include_unverified,
            ),
        ),
    )
