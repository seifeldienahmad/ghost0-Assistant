from security.classification import ClassificationEngine
from security.execution_trust import (
    ExecutionLocation,
    ExecutionTrustPolicy,
    adapter_trust_metadata,
)


class WebResearch:
    def __init__(self, external_data_policy: object | None = None):
        if external_data_policy is None:
            raise ValueError("An external data policy is required for web research.")
        self._external_data_policy = external_data_policy

    def search(
        self,
        query: str,
        max_results: int = 5,
    ) -> list[dict]:
        from ddgs import DDGS

        decision = self._external_data_policy.evaluate_text(
            query, destination="web", operation="search"
        )
        if not decision.allowed:
            raise ValueError("Web evidence search is denied by the data policy.")
        classification = ClassificationEngine().classify(query).classification
        trust = ExecutionTrustPolicy(
            allow_level_3_remote=getattr(
                self._external_data_policy, "allow_level_3_remote", False
            )
        ).evaluate(
            classification,
            adapter_trust_metadata(
                "ddgs",
                "https://duckduckgo.com",
                ExecutionLocation.REMOTE,
                provider_type="web_search_adapter",
                requires_network=True,
                data_residency="provider-defined",
                supported_classification_levels=(2, 3, 4),
            ),
            "search",
        )
        if not trust.allowed:
            raise ValueError(f"Web evidence search denied: {trust.reason}.")

        with DDGS() as ddgs:
            return list(
                ddgs.text(
                    query,
                    max_results=max_results,
                )
            )
