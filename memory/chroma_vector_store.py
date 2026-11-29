from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .exceptions import VectorIndexError


class ChromaVectorStore:
    def __init__(
        self,
        persist_directory: str | Path,
        collection_name: str,
    ) -> None:
        try:
            import chromadb
            from chromadb.config import Settings
        except ImportError:
            raise VectorIndexError(
                "ChromaDB is not installed. Install project dependencies "
                "or disable memory vector indexing."
            ) from None

        path = Path(persist_directory)
        if not path.is_absolute():
            path = Path(__file__).resolve().parent.parent / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.mkdir(parents=True, exist_ok=True)
        self._client = chromadb.PersistentClient(
            path=str(path),
            settings=Settings(anonymized_telemetry=False),
        )
        self._collection = self._client.get_or_create_collection(
            name=collection_name,
            metadata={"hnsw:space": "cosine"},
        )

    def upsert(
        self,
        memory_id: str,
        text: str,
        embedding: Sequence[float],
        metadata: Mapping[str, Any],
    ) -> None:
        try:
            self._collection.upsert(
                ids=[memory_id],
                embeddings=[list(embedding)],
                documents=[text],
                metadatas=[dict(metadata)],
            )
        except Exception:
            raise VectorIndexError(
                f"Could not upsert memory vector '{memory_id}'."
            ) from None

    def query(
        self,
        embedding: Sequence[float],
        limit: int,
        filters: Mapping[str, Any] | None = None,
    ) -> tuple[tuple[str, float], ...]:
        try:
            result = self._collection.query(
                query_embeddings=[list(embedding)],
                n_results=max(1, limit),
                where=dict(filters) if filters else None,
                include=["distances"],
            )
        except Exception:
            raise VectorIndexError(
                "Could not query memory vectors."
            ) from None
        ids = result.get("ids") or [[]]
        distances = result.get("distances") or [[]]
        return tuple(
            (memory_id, float(distance))
            for memory_id, distance in zip(ids[0], distances[0])
        )

    def delete(self, memory_id: str) -> None:
        try:
            existing = self._collection.get(ids=[memory_id])
            if existing.get("ids"):
                self._collection.delete(ids=[memory_id])
        except Exception:
            raise VectorIndexError(
                f"Could not delete memory vector '{memory_id}'."
            ) from None

    def get_metadata(self, memory_id: str) -> dict[str, Any] | None:
        try:
            result = self._collection.get(ids=[memory_id], include=["metadatas"])
            ids = result.get("ids") or []
            metadatas = result.get("metadatas") or []
            if not ids or not metadatas or not isinstance(metadatas[0], dict):
                return None
            return dict(metadatas[0])
        except Exception:
            raise VectorIndexError(
                f"Could not read metadata for memory vector '{memory_id}'."
            ) from None

    def ids(self) -> set[str]:
        try:
            result = self._collection.get(include=[])
            return set(result.get("ids") or [])
        except Exception:
            raise VectorIndexError(
                "Could not inspect memory vectors."
            ) from None

    def close(self) -> None:
        return None
