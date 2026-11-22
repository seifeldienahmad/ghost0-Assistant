from abc import ABC, abstractmethod

from core.models.conversation import Conversation
from core.models.prompt import Prompt
from core.models.evidence_collection import EvidenceCollection


class PromptBuilderAdapter(ABC):
    @abstractmethod
    def build(self, conversation: Conversation, evidence: EvidenceCollection) -> Prompt:
        """Build a prompt from a conversation."""
        raise NotImplementedError