from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass
from enum import StrEnum

from core.models import Prompt, Response


@dataclass(frozen=True, slots=True)
class ProviderCapabilities:
    text_generation: bool = True
    system_messages: bool = True
    conversation_history: bool = True
    streaming: bool = True
    tool_calling: bool = False
    structured_output: bool = False


class ProviderError(RuntimeError):
    """Base normalized provider failure."""


class ProviderAuthenticationError(ProviderError):
    pass


class ProviderTimeoutError(ProviderError):
    pass


class ProviderConnectionError(ProviderError):
    pass


class ProviderHTTPError(ProviderError):
    pass


class ProviderRateLimitError(ProviderHTTPError):
    pass


class ProviderInvalidRequestError(ProviderHTTPError):
    pass


class ProviderServiceError(ProviderHTTPError):
    pass


class ProviderResponseError(ProviderError):
    pass


class StreamEventType(StrEnum):
    TEXT_DELTA = "text_delta"
    COMPLETED = "completed"


@dataclass(frozen=True, slots=True)
class ProviderStreamEvent:
    type: StreamEventType
    text: str = ""

    @classmethod
    def text_delta(cls, text: str) -> ProviderStreamEvent:
        return cls(StreamEventType.TEXT_DELTA, text)

    @classmethod
    def completed(cls) -> ProviderStreamEvent:
        return cls(StreamEventType.COMPLETED)


class Provider(ABC):
    @abstractmethod
    def generate(self, prompt: Prompt) -> Response:
        """Generate a response from a prepared prompt."""
        raise NotImplementedError

    def stream(self, prompt: Prompt) -> Iterator[ProviderStreamEvent]:
        """Stream normalized text deltas followed by a completion event."""
        raise NotImplementedError(
            f"{type(self).__name__} does not implement streaming."
        )

    def close(self) -> None:
        """Release provider resources when the provider owns any."""

    @property
    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities()