from abc import ABC, abstractmethod

from core.models.evidence_collection import EvidenceCollection
from core.models import Conversation


class EvidenceCollector(ABC):
    @abstractmethod
    def collect(
        self,
        conversation: Conversation,
    ) -> EvidenceCollection:
        raise NotImplementedError