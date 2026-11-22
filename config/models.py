from dataclasses import dataclass, field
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
    external_data_policy: ExternalDataPolicy = field(
        default_factory=ExternalDataPolicy
    )
