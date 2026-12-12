from pathlib import Path

from config import load_config
import logging
from evidence.collector import WebEvidenceCollector
from integrations.gateway_manager import GatewayManager
from memory.chroma_vector_store import ChromaVectorStore
from memory.embeddings import OllamaEmbeddingProvider
from memory.service import MemoryService
from memory.sqlite_repository import SQLiteMemoryRepository
from persistence import build_sqlite_store
from persistence.sqlite_store import SQLiteStore
from pipeline import Pipeline
from prompt.builder import PromptBuilderService
from prompt.loader import PromptLoader
from providers.anthropic import AnthropicProvider
from providers.ollama import OllamaProvider
from providers.openai import GatewayProvider, OpenAIProvider
from retrieval.web import WebResearch
from security.external_data_policy import ExternalDataPolicyEngine

logger = logging.getLogger(__name__)
from tools import ToolRegistry


def build_persistence_store() -> SQLiteStore:
    config = load_config()
    return build_sqlite_store(config.database.sqlite)


def build_memory_service(store: SQLiteStore) -> MemoryService:
    config = load_config()
    external_policy = getattr(config, "external_data_policy", None)
    policy = ExternalDataPolicyEngine(
        allow_external_target_data=getattr(
            external_policy,
            "allow_external_target_data",
            False,
        ),
        explicit_operator_consent=getattr(
            external_policy,
            "explicit_operator_consent",
            False,
        ),
        allowed_categories=getattr(
            external_policy,
            "allowed_categories",
            (),
        ),
        authorized_external_operations=getattr(
            external_policy, "authorized_external_operations", ()
        ),
        allow_level_3_remote=getattr(external_policy, "allow_level_3_remote", False),
    )
    repository = SQLiteMemoryRepository(store)
    if not config.memory.enabled:
        return MemoryService(
            repository, default_limit=config.memory.retrieval.default_limit
        )

    ollama_config = config.providers.ollama
    embedding = OllamaEmbeddingProvider(
        ollama_config.host,
        config.memory.embeddings.model,
        config.memory.embeddings.timeout,
        external_data_policy=policy,
        consent_store=store,
        allow_level_3_remote=getattr(external_policy, "allow_level_3_remote", False),
    )
    vector_store = ChromaVectorStore(
        config.memory.chroma.persist_directory,
        config.memory.chroma.collection_name,
    )
    return MemoryService(
        repository,
        embedding=embedding,
        vector_store=vector_store,
        default_limit=config.memory.retrieval.default_limit,
    )


def build_pipeline(
    store: SQLiteStore | None = None,
    memory_service: MemoryService | None = None,
) -> Pipeline:
    config = load_config()
    external_policy = getattr(config, "external_data_policy", None)
    policy = ExternalDataPolicyEngine(
        allow_external_target_data=(
            getattr(external_policy, "allow_external_target_data", False)
        ),
        explicit_operator_consent=(
            getattr(external_policy, "explicit_operator_consent", False)
        ),
        allowed_categories=getattr(external_policy, "allowed_categories", ()),
        authorized_external_operations=getattr(
            external_policy, "authorized_external_operations", ()
        ),
        allow_level_3_remote=getattr(external_policy, "allow_level_3_remote", False),
    )
    active = config.providers.active
    if active == "ollama":
        provider = OllamaProvider(
            config.providers.ollama,
            external_data_policy=policy,
        )
    elif active == "anthropic":
        if config.providers.anthropic is None:
            raise ValueError(
                "Active provider 'anthropic' is missing 'providers.anthropic' "
                "configuration."
            )
        provider = AnthropicProvider(
            config.providers.anthropic,
            external_data_policy=policy,
            consent_store=store,
        )
    elif active == "openai":
        if config.providers.openai is None:
            raise ValueError(
                "Active provider 'openai' is missing 'providers.openai' configuration."
            )
        provider = OpenAIProvider(
            config.providers.openai,
            external_data_policy=policy,
            consent_store=store,
        )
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
        try:
            provider = GatewayProvider(
                config.providers.gateway,
                external_data_allowed=(
                    getattr(
                        external_policy,
                        "allow_external_target_data",
                        False,
                    )
                    and getattr(
                        external_policy,
                        "explicit_operator_consent",
                        False,
                    )
                ),
                manager=manager,
                external_data_policy=policy,
                consent_store=store,
            )
            prompt_loader = PromptLoader()
            prompt_builder = PromptBuilderService(loader=prompt_loader)
            research = WebResearch(external_data_policy=policy)
            evidence_collector = WebEvidenceCollector(
                research,
                external_data_policy=policy,
            )
            return Pipeline(
                evidence_collector=evidence_collector,
                prompt_builder=prompt_builder,
                provider=provider,
                memory_service=memory_service,
            )
        except Exception:
            try:
                manager.close()
            except Exception as cleanup_error:
                logger.warning(
                    "Gateway cleanup failed during pipeline initialization: %s",
                    type(cleanup_error).__name__,
                )
            raise
    else:
        raise ValueError(f"Unsupported active provider '{active}'.")
    prompt_loader = PromptLoader()
    prompt_builder = PromptBuilderService(loader=prompt_loader)
    research = WebResearch(external_data_policy=policy)
    evidence_collector = WebEvidenceCollector(
        research,
        external_data_policy=policy,
    )

    return Pipeline(
        evidence_collector=evidence_collector,
        prompt_builder=prompt_builder,
        provider=provider,
        memory_service=memory_service,
    )


def build_tool_registry() -> ToolRegistry:
    """Construct the deterministic bootstrap registry.

    No production tools are registered automatically. Future registration must
    remain explicit and must be validated by ToolRegistry.
    """
    return ToolRegistry()
