class MemoryError(RuntimeError):
    pass


class MemoryNotFoundError(MemoryError):
    pass


class InvalidMemoryTransitionError(MemoryError):
    pass


class EmbeddingUnavailableError(MemoryError):
    pass


class VectorIndexError(MemoryError):
    pass
