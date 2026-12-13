from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# ----------------------------
# Models
# ----------------------------


@dataclass(slots=True)
class OllamaModelsConfig:
    chat: str
    summarizer: str


@dataclass(slots=True)
class OllamaConfig:
    host: str
    models: OllamaModelsConfig
    timeout: float = 300.0


@dataclass(slots=True)
class AnthropicConfig:
    model: str
    api_key_env: str = "ANTHROPIC_API_KEY"
    base_url: str | None = None
    timeout: float = 60.0
    max_tokens: int = 1024
    temperature: float | None = None
    parameters: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class OpenAIConfig:
    model: str
    api_key_env: str = "OPENAI_API_KEY"
    base_url: str | None = None
    timeout: float = 60.0
    max_tokens: int | None = None
    temperature: float | None = None
    parameters: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class GatewayConfig:
    base_url: str = "http://127.0.0.1:7373/v1"
    model: str = "auto"
    api_key_env: str = "GHOST0_LLM_GATEWAY_API_KEY"
    timeout: float = 120.0
    port: int = 7373
    external_data_allowed: bool = False
    fallback_tiers: tuple[tuple[str, ...], ...] = ()
    parameters: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ExternalDataPolicy:
    allow_external_target_data: bool = False
    explicit_operator_consent: bool = False
    allowed_categories: tuple[str, ...] = ()
    authorized_external_operations: tuple[str, ...] = ()
    allow_level_3_remote: bool = False
    approval_ttl_seconds: float = 300.0
    pending_approval_limit: int = 100


@dataclass(slots=True)
class SQLiteDatabaseConfig:
    path: str = "data/ghost0.db"
    timeout: float = 30.0
    enable_foreign_keys: bool = True


@dataclass(slots=True)
class DatabaseConfig:
    backend: str = "sqlite"
    sqlite: SQLiteDatabaseConfig = field(default_factory=SQLiteDatabaseConfig)


@dataclass(slots=True)
class ExecutionConfig:
    workspace_root: Path = field(
        default_factory=lambda: (
            Path.home() / ".local" / "share" / "ghost0" / "workspace"
        )
    )


@dataclass(slots=True)
class MemoryChromaConfig:
    persist_directory: str = "data/memory/chroma"
    collection_name: str = "ghost0_memories"


@dataclass(slots=True)
class MemoryEmbeddingConfig:
    provider: str = "ollama"
    model: str = "nomic-embed-text"
    timeout: float = 30.0


@dataclass(slots=True)
class MemoryRetrievalConfig:
    default_limit: int = 5
    include_unverified: bool = False


@dataclass(slots=True)
class MemoryConfig:
    enabled: bool = False
    backend: str = "chromadb"
    chroma: MemoryChromaConfig = field(default_factory=MemoryChromaConfig)
    embeddings: MemoryEmbeddingConfig = field(default_factory=MemoryEmbeddingConfig)
    retrieval: MemoryRetrievalConfig = field(default_factory=MemoryRetrievalConfig)


@dataclass(slots=True)
class ProvidersConfig:
    active: str
    ollama: OllamaConfig
    anthropic: AnthropicConfig | None = None
    openai: OpenAIConfig | None = None
    gateway: GatewayConfig | None = None


@dataclass(slots=True)
class Config:
    providers: ProvidersConfig
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    memory: MemoryConfig = field(default_factory=MemoryConfig)
    external_data_policy: ExternalDataPolicy = field(default_factory=ExternalDataPolicy)
    execution: ExecutionConfig = field(default_factory=ExecutionConfig)
