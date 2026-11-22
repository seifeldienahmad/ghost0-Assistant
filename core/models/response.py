from dataclasses import dataclass, field
from typing import Any
from .message import Message
from .message import Role


@dataclass(slots=True)
class Response:
    content: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_message(self) -> Message:
        return Message(
            role=Role.ASSISTANT,
            content=self.content,
        )