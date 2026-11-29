from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, UTC
from enum import StrEnum
from typing import Any
from uuid import uuid4
from security.classification import DataClassification, deserialize_classification


class Role(StrEnum):
    SYSTEM = "system"
    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"


@dataclass(slots=True)
class Message:
    message_id: str = field(default_factory=lambda: uuid4().hex, kw_only=True)
    role: Role
    content: str

    metadata: dict[str, Any] = field(default_factory=dict)
    classification: DataClassification = DataClassification.UNKNOWN

    def __post_init__(self) -> None:
        self.classification = deserialize_classification(self.classification)

    created_at: datetime = field(
        default_factory=lambda: datetime.now(UTC)
    )
