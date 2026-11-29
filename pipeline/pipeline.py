from collections.abc import Iterator

from core.interfaces import Provider
from core.interfaces import ProviderStreamEvent
from core.interfaces.evidence_collector import EvidenceCollector
from core.interfaces.prompt_builder import PromptBuilderAdapter
from core.models import Conversation, EvidenceCollection, Response


class Pipeline:
    def __init__(
        self,
        evidence_collector: EvidenceCollector,
        prompt_builder: PromptBuilderAdapter,
        provider: Provider,
    ) -> None:
        self._evidence_collector = evidence_collector
        self._prompt_builder = prompt_builder
        self._provider = provider

    def run(
        self,
        conversation: Conversation,
        evidence: EvidenceCollection | None = None,
    ) -> Response:
        if evidence is None:
            evidence = self.collect_evidence(conversation)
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
