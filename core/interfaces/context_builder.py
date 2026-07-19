from abc import ABC, abstractmethod

from core.models import Conversation


class ContextBuilder(ABC):
    @abstractmethod
    def build(self, conversation: Conversation) -> Conversation:
        """Prepare the conversation before prompt generation."""
        raise NotImplementedError