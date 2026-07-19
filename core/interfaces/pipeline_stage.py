from abc import ABC, abstractmethod


class PipelineStage(ABC):
    @abstractmethod
    def execute(self, data):
        raise NotImplementedError