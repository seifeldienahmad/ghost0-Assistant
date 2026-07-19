from core.interfaces import PromptBuilder
from core.models import Conversation, Prompt

class DefaultPromptBuilder(PromptBuilder):
    def build(self, conversation: Conversation) -> Prompt:
        return Prompt(messages=list(conversation.messages))