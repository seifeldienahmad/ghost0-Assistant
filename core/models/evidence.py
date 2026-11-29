from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4
from security.classification import DataClassification, deserialize_classification


@dataclass(slots=True)
class Evidence:
    evidence_id: str = field(default_factory=lambda: uuid4().hex, kw_only=True)
    content: str
    source: str
    title: str | None = None
    evidence_type: str = "web"
    provenance: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    classification: DataClassification = DataClassification.UNKNOWN
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def __post_init__(self) -> None:
        self.classification = deserialize_classification(self.classification)
