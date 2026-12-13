import json
from collections.abc import Iterator

from core.interfaces import Provider, ProviderStreamEvent
from core.interfaces.evidence_collector import EvidenceCollector
from core.interfaces.prompt_builder import PromptBuilderAdapter
from core.models import Conversation, Evidence, EvidenceCollection, Response
from memory.domain import MemoryLifecycle
from memory.exceptions import MemoryError, VectorIndexError
from memory.service import MemoryService


class Pipeline:
    def __init__(
        self,
        evidence_collector: EvidenceCollector,
        prompt_builder: PromptBuilderAdapter,
        provider: Provider,
        memory_service: MemoryService | None = None,
    ) -> None:
        self._evidence_collector = evidence_collector
        self._prompt_builder = prompt_builder
        self._provider = provider
        self._memory_service = memory_service

    @property
    def provider(self) -> Provider:
        return self._provider

    def run(
        self,
        conversation: Conversation,
        evidence: EvidenceCollection | None = None,
    ) -> Response:
        if evidence is None:
            evidence = self.collect_evidence(conversation)
        evidence = self._attach_verified_memory(conversation, evidence)
        prompt = self._prompt_builder.build(conversation, evidence)
        prompt.session_id = conversation.session_id
        return self._provider.generate(prompt)

    def stream(
        self,
        conversation: Conversation,
        evidence: EvidenceCollection | None = None,
    ) -> Iterator[ProviderStreamEvent]:
        if evidence is None:
            evidence = self.collect_evidence(conversation)
        evidence = self._attach_verified_memory(conversation, evidence)
        prompt = self._prompt_builder.build(conversation, evidence)
        prompt.session_id = conversation.session_id
        yield from self._provider.stream(prompt)

    def collect_evidence(
        self,
        conversation: Conversation,
    ) -> EvidenceCollection:
        return self._evidence_collector.collect(conversation)

    def close(self) -> None:
        self._provider.close()

    def _attach_verified_memory(
        self,
        conversation: Conversation,
        evidence: EvidenceCollection,
    ) -> EvidenceCollection:
        if self._memory_service is None:
            return evidence
        session_id = conversation.session_id
        if not session_id:
            return evidence
        try:
            records = self._memory_service.retrieve_memories(
                conversation.messages[-1].content if conversation.messages else "",
                statuses=(MemoryLifecycle.APPROVED,),
                context={
                    "customer_id": "local",
                    "engagement_id": session_id,
                },
                include_unverified=False,
            )
        except (MemoryError, VectorIndexError, ValueError):
            # Memory is contextual, not a security or authorization authority.
            # Retrieval failure must not change or corrupt the provider turn.
            return evidence
        for record in records:
            provenance = {
                "collector": "memory",
                "memory_id": record["memory_id"],
                "verification_status": record["verification_status"],
            }
            if record["provenance"]:
                source = record["provenance"][0]
                provenance.update(
                    {
                        key: source[key]
                        for key in (
                            "source_type",
                            "source_id",
                            "session_id",
                            "evidence_id",
                            "execution_id",
                        )
                        if key in source
                    }
                )
            evidence.add(
                Evidence(
                    content=json.dumps(record["content"], sort_keys=True),
                    source="ghost0-memory",
                    title="Verified memory",
                    evidence_type="memory",
                    provenance=provenance,
                    metadata={
                        "memory_id": record["memory_id"],
                        "verification_status": record["verification_status"],
                        "similarity_is_not_confidence": True,
                    },
                )
            )
        return evidence
