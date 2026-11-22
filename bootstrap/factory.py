from config import load_config
from pathlib import Path
from integrations.gateway_manager import GatewayManager
from pipeline import Pipeline
from prompt.builder import PromptBuilderService
from prompt.loader import PromptLoader
from providers.anthropic import AnthropicProvider
from providers.ollama import OllamaProvider
from providers.openai import GatewayProvider, OpenAIProvider
from evidence.collector import WebEvidenceCollector
from retrieval.web import WebResearch



def build_pipeline() -> Pipeline:
    config = load_config()
    active = config.providers.active
    if active == "ollama":
        provider = OllamaProvider(config.providers.ollama)
    elif active == "anthropic":
        if config.providers.anthropic is None:
            raise ValueError(
                "Active provider 'anthropic' is missing 'providers.anthropic' "
                "configuration."
            )
        provider = AnthropicProvider(config.providers.anthropic)
    elif active == "openai":
        if config.providers.openai is None:
            raise ValueError(
                "Active provider 'openai' is missing 'providers.openai' "
                "configuration."
            )
        provider = OpenAIProvider(config.providers.openai)
    elif active == "gateway":
        if config.providers.gateway is None:
            raise ValueError(
                "Active provider 'gateway' is missing 'providers.gateway' "
                "configuration."
            )
        project_root = Path(__file__).resolve().parent.parent
        manager = GatewayManager(
            project_root,
            port=config.providers.gateway.port,
        )
        manager.start()
        provider = GatewayProvider(
            config.providers.gateway,
            external_data_allowed=(
                config.external_data_policy.allow_external_target_data
            ),
            manager=manager,
        )
    else:
        raise ValueError(f"Unsupported active provider '{active}'.")
    prompt_loader = PromptLoader()
    prompt_builder = PromptBuilderService(loader=prompt_loader)
    research = WebResearch()
    evidence_collector = WebEvidenceCollector(research)

    return Pipeline(
        evidence_collector=evidence_collector,
        prompt_builder=prompt_builder,
        provider=provider,
    )