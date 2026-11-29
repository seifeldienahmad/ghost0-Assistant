from dataclasses import dataclass

from .message import Message


@dataclass(slots=True)
class Prompt:
    messages: list[Message]
    session_id: str | None = None
