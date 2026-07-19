from core.interfaces import ContextBuilder
from core.models import Conversation


class DefaultContextBuilder(ContextBuilder):

    def build(self, conversation: Conversation) -> Conversation:
        return conversation