from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .models import Config, OllamaConfig, OllamaModelsConfig, ProvidersConfig

def _get(mapping: dict[str, Any], key: str) -> Any:
    try:
        return mapping[key]
    except KeyError as error:
        raise ValueError(f"Missing configuration key: '{key}'") from error

def load_config(path: str | Path = "config/config.yaml") -> Config:
    path = Path(path)

    if not path.exists():
        raise FileNotFoundError(f"Configuration file not found: {path}")

    with path.open("r", encoding="utf-8") as file:
        data = yaml.safe_load(file)

    providers = _get(data, "providers")
    ollama = _get(providers, "ollama")
    models = _get(ollama, "models")

    return Config(
        providers=ProvidersConfig(
            ollama=OllamaConfig(
                host=_get(ollama, "host"),
                models=OllamaModelsConfig(
                    chat=_get(models, "chat"),
                    summarizer=_get(models, "summarizer"),
                ),
            )
        )
    )