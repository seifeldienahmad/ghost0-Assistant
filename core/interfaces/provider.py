from abc import ABC, abstractmethod

from core.models import Prompt, Response


class Provider(ABC):
    @abstractmethod
    def generate(self, prompt: Prompt) -> Response:
        """Generate a response from the AI model."""
        raise NotImplementedError
