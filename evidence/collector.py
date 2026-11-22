import re
from collections.abc import Mapping
from typing import Any

from core.interfaces.evidence_collector import EvidenceCollector
from core.models import Conversation, Role
from core.models.evidence import Evidence
from core.models.evidence_collection import EvidenceCollection

from retrieval.web import WebResearch

_RESEARCH_REQUEST = re.compile(
    r"^\s*(?:(?:please|can you|could you|would you)\s+)?(?:research|look up)\b"
    r"|\b(?:search|browse)\s+(?:the\s+)?(?:web|internet|online)\b"
    r"|\b(?:web|internet)\s+search\b"
    r"|\b(?:look up|research)\b.{0,100}\b(?:online|on the (?:web|internet))\b",
    re.IGNORECASE,
)
_FRESHNESS_TERM = re.compile(
    r"\b(?:latest|current(?:ly)?|most recent|up[- ]to[- ]date)\b",
    re.IGNORECASE,
)


class WebEvidenceCollector(EvidenceCollector):
    def __init__(self, research: WebResearch) -> None:
        self._research = research

    def collect(
        self,
        conversation: Conversation,
    ) -> EvidenceCollection:
        if (
            not conversation.messages
            or conversation.messages[-1].role is not Role.USER
        ):
            return EvidenceCollection()

        query = conversation.messages[-1].content.strip()
        explicit_request = _RESEARCH_REQUEST.search(query)
        freshness_question = "?" in query and _FRESHNESS_TERM.search(query)
        if not query or not (explicit_request or freshness_question):
            return EvidenceCollection()

        results = self._research.search(query)
        if not isinstance(results, list):
            raise ValueError("Web search results must be a list.")

        evidence = []
        for index, result in enumerate(results):
            if not isinstance(result, Mapping):
                raise ValueError(
                    f"Web search result at index {index} must be a mapping."
                )

            title = result.get("title")
            source = result.get("href")
            content = result.get("body")
            if not all(
                isinstance(value, str) and value.strip()
                for value in (title, source, content)
            ):
                raise ValueError(
                    f"Web search result at index {index} must contain "
                    "non-empty string values for title, href, and body."
                )

            evidence.append(
                Evidence(
                    content=content,
                    source=source,
                    metadata={"title": title},
                )
            )

        return EvidenceCollection(evidence)