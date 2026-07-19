from abc import ABC, abstractmethod

from core.models import Conversation, Prompt


class PromptBuilder(ABC):
    @abstractmethod
    def build(self, conversation: Conversation) -> Prompt:
        """Build a prompt from a conversation."""
        raise NotImplementedError