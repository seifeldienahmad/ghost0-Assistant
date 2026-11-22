class WebResearch:
    def search(
        self,
        query: str,
        max_results: int = 5,
    ) -> list[dict]:
        from ddgs import DDGS

        with DDGS() as ddgs:
            return list(
                ddgs.text(
                    query,
                    max_results=max_results,
                )
            )