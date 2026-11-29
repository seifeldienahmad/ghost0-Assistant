from collections.abc import Mapping, Sequence
from typing import Any, Protocol

from .domain import MemoryFeedback, MemoryRecord


class MemoryRepository(Protocol):
    def create(self, memory: MemoryRecord) -> None: ...

    def get(self, memory_id: str) -> MemoryRecord | None: ...

    def update(self, memory: MemoryRecord) -> None: ...

    def list(self, status: str | None = None) -> tuple[MemoryRecord, ...]: ...

    def record_feedback(self, feedback: MemoryFeedback) -> None: ...


class EmbeddingProvider(Protocol):
    @property
    def model_name(self) -> str: ...

    @property
    def dimension(self) -> int | None: ...

    def embed(self, text: str) -> list[float]: ...


class VectorStore(Protocol):
    def upsert(
        self,
        memory_id: str,
        text: str,
        embedding: Sequence[float],
        metadata: Mapping[str, Any],
    ) -> None: ...

    def query(
        self,
        embedding: Sequence[float],
        limit: int,
        filters: Mapping[str, Any] | None = None,
    ) -> tuple[tuple[str, float], ...]: ...

    def delete(self, memory_id: str) -> None: ...

    def ids(self) -> set[str]: ...

    def close(self) -> None: ...
