from unittest.mock import Mock

import pytest

from core.interfaces import ProviderStreamEvent
from core.models import Conversation, Message, Prompt, Response, Role
from core.models.evidence_collection import EvidenceCollection
from pipeline import Pipeline


def _pipeline(failing_stage=None):
    calls = []

    def stage(name, result=None):
        def execute(*args):
            calls.append(name)
            if failing_stage == name:
                raise RuntimeError(f"{name} failed")
            return result

        return execute

    conversation = Conversation()
    evidence = EvidenceCollection()
    prompt = Prompt(messages=[])
    response = Response("done")
    evidence_collector = Mock()
    evidence_collector.collect.side_effect = stage("evidence", evidence)
    prompt_builder = Mock()
    prompt_builder.build.side_effect = stage("prompt", prompt)
    provider = Mock()
    provider.generate.side_effect = stage("provider", response)
    pipeline = Pipeline(
        evidence_collector,
        prompt_builder,
        provider,
    )
    return pipeline, calls, conversation, evidence, prompt, response


def test_run_executes_stages_in_order_and_passes_outputs_forward():
    pipeline, calls, conversation, evidence, prompt, response = _pipeline()

    assert pipeline.run(conversation) is response
    assert calls == ["evidence", "prompt", "provider"]
    pipeline._evidence_collector.collect.assert_called_once_with(conversation)
    pipeline._prompt_builder.build.assert_called_once_with(conversation, evidence)
    pipeline._provider.generate.assert_called_once_with(prompt)


@pytest.mark.parametrize(
    ("failing_stage", "expected_calls"),
    [
        ("evidence", ["evidence"]),
        ("prompt", ["evidence", "prompt"]),
        ("provider", ["evidence", "prompt", "provider"]),
    ],
)
def test_run_propagates_stage_errors_without_running_later_stages(
    failing_stage,
    expected_calls,
):
    pipeline, calls, conversation, *_ = _pipeline(failing_stage)

    with pytest.raises(RuntimeError, match=f"{failing_stage} failed"):
        pipeline.run(conversation)

    assert calls == expected_calls


def test_stream_uses_existing_pipeline_stages_and_provider_stream():
    conversation = Conversation()
    evidence = EvidenceCollection()
    prompt = Prompt(messages=[])
    evidence_collector = Mock()
    evidence_collector.collect.return_value = evidence
    prompt_builder = Mock()
    prompt_builder.build.return_value = prompt
    provider = Mock()
    expected_events = [
        ProviderStreamEvent.text_delta("hello"),
        ProviderStreamEvent.completed(),
    ]
    provider.stream.return_value = iter(expected_events)
    pipeline = Pipeline(evidence_collector, prompt_builder, provider)

    assert list(pipeline.stream(conversation)) == expected_events
    evidence_collector.collect.assert_called_once_with(conversation)
    prompt_builder.build.assert_called_once_with(conversation, evidence)
    provider.stream.assert_called_once_with(prompt)


def test_verified_memory_is_retrieved_in_context_and_added_as_untrusted_evidence():
    conversation = Conversation()
    conversation.session_id = "session-1"
    conversation.add(Message(role=Role.USER, content="repeat the approved fact"))
    evidence_collector = Mock()
    evidence_collector.collect.return_value = EvidenceCollection()
    prompt_builder = Mock()
    prompt_builder.build.return_value = Prompt(messages=[])
    provider = Mock()
    provider.generate.return_value = Response("done")
    memory = Mock()
    memory.retrieve_memories.return_value = (
        {
            "memory_id": "memory-1",
            "content": {"fact": "approved"},
            "verification_status": "verified",
            "provenance": [
                {
                    "source_type": "evidence",
                    "source_id": "evidence-1",
                    "session_id": "session-1",
                    "evidence_id": "evidence-1",
                    "execution_id": None,
                }
            ],
        },
    )
    pipeline = Pipeline(
        evidence_collector,
        prompt_builder,
        provider,
        memory_service=memory,
    )

    pipeline.run(conversation)

    memory.retrieve_memories.assert_called_once()
    kwargs = memory.retrieve_memories.call_args.kwargs
    assert kwargs["context"] == {
        "customer_id": "local",
        "engagement_id": "session-1",
    }
    assert kwargs["include_unverified"] is False
    evidence = prompt_builder.build.call_args.args[1]
    assert len(evidence) == 1
    assert evidence.evidences[0].evidence_type == "memory"
    assert evidence.evidences[0].source == "ghost0-memory"
