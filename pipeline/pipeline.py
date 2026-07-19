from core.interfaces import ContextBuilder, PromptBuilder, Provider
from core.models import Conversation, Response


class Pipeline:
    def __init__(self, context_builder: ContextBuilder, prompt_builder: PromptBuilder, provider: Provider) -> None:
        self._context_builder = context_builder
        self._prompt_builder = prompt_builder
        self._provider = provider

    def run(self, conversation: Conversation ) -> Response:

        conversation = self._context_builder.build(conversation)

        prompt = self._prompt_builder.build(conversation)

        return self._provider.generate(prompt)