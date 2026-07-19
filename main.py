from config import load_config
from context.default import DefaultContextBuilder
from core.models import Conversation, Message, Role
from pipeline import Pipeline
from prompt.default import DefaultPromptBuilder
from providers.ollama import OllamaProvider

config = load_config()

provider = OllamaProvider(config.providers.ollama)

pipeline = Pipeline(
    context_builder=DefaultContextBuilder(),
    prompt_builder=DefaultPromptBuilder(),
    provider=provider,
)

conversation = Conversation()

conversation.add(
    Message(
        role=Role.USER,
        content="Hello Ghost0!"
    )
)

response = pipeline.run(conversation)

print(response.content)

provider.close()