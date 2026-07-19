from __future__ import annotations

import httpx

from config import OllamaConfig
from core.interfaces import Provider
from core.models import Message, Prompt, Response


class OllamaProvider(Provider):
    def __init__(self, config: OllamaConfig) -> None:
        self._chat_model = config.models.chat

        self._client = httpx.Client(
            base_url=config.host,
            timeout=60,
        )

    def generate(self, prompt: Prompt) -> Response:

        payload = {
            "model": self._chat_model,
            "messages": self._serialize(prompt.messages),
            "stream": False,
        }

        response = self._client.post(
            "/api/chat",
            json=payload,
        )

        response.raise_for_status()

        data = response.json()

        return Response(
            content=data["message"]["content"],
        )

    @staticmethod
    def _serialize(messages: list[Message]) -> list[dict[str, str]]:
        return [
            {
                "role": message.role.value,
                "content": message.content,
            }
            for message in messages
        ]

    def close(self) -> None:
        self._client.close()