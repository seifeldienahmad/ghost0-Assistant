from dataclasses import dataclass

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


@dataclass(slots=True)
class ProvidersConfig:
    ollama: OllamaConfig


@dataclass(slots=True)
class Config:
    providers: ProvidersConfig
