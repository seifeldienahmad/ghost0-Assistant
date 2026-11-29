import pytest

from core.models import Conversation, Message, Role
from evidence.collector import WebEvidenceCollector
from security.external_data_policy import ExternalDataPolicyEngine


def _policy():
    return ExternalDataPolicyEngine(
        allow_external_target_data=True,
        explicit_operator_consent=True,
        allowed_categories=("vulnerability_evidence",),
        authorized_external_operations=("web:search",),
    )


class FakeResearch:
    def __init__(self, results=None):
        self.results = results or []
        self.queries = []

    def search(self, query):
        self.queries.append(query)
        return self.results


@pytest.mark.parametrize(
    "content",
    [
        "How does this work?",
        "The current behavior is unexpected.",
        "Can you explain how search works in Python?",
    ],
)
def test_ordinary_message_does_not_trigger_web_research(content):
    research = FakeResearch()
    collector = WebEvidenceCollector(research, _policy())

    evidence = collector.collect(
        Conversation([Message(role=Role.USER, content=content)])
    )

    assert len(evidence) == 0
    assert research.queries == []


@pytest.mark.parametrize(
    "content",
    [
        "Please research this vulnerability online.",
        "Could you search the web for current guidance?",
        "Look up the latest advisory on the internet.",
        "What is the latest advisory status for this package?",
    ],
)
def test_research_requests_collect_provenanced_evidence(content):
    research = FakeResearch(
        [
            {
                "title": "Advisory",
                "href": "https://example.test/advisory",
                "body": "Advisory details",
            }
        ]
    )
    collector = WebEvidenceCollector(research, _policy())

    evidence = collector.collect(
        Conversation([Message(role=Role.USER, content=content)])
    )

    assert research.queries == [content]
    assert len(evidence) == 1
    item = next(iter(evidence))
    assert item.content == "Advisory details"
    assert item.source == "https://example.test/advisory"
    assert item.metadata["title"] == "Advisory"


def test_non_user_latest_message_does_not_trigger_research():
    research = FakeResearch()
    collector = WebEvidenceCollector(research, _policy())

    evidence = collector.collect(
        Conversation(
            [
                Message(role=Role.USER, content="Please research this online."),
                Message(role=Role.ASSISTANT, content="Here is the result."),
            ]
        )
    )

    assert len(evidence) == 0
    assert research.queries == []


def test_malformed_search_result_raises_a_clear_error():
    research = FakeResearch([{"title": "Missing source and content"}])
    collector = WebEvidenceCollector(research, _policy())

    with pytest.raises(ValueError, match="title, href, and body"):
        collector.collect(
            Conversation(
                [Message(role=Role.USER, content="Search the web for this.")]
            )
        )
