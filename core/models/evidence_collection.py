from dataclasses import dataclass, field

from .evidence import Evidence
from collections.abc import Iterator


@dataclass(slots=True)
class EvidenceCollection:
    evidences: list[Evidence] = field(default_factory=list)

    def add(self, evidence: Evidence) -> None:
        self.evidences.append(evidence)
    def __iter__(self) -> Iterator[Evidence]:
        return iter(self.evidences)


    def __len__(self) -> int:
        return len(self.evidences)