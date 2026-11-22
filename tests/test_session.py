from copy import deepcopy

import pytest

from core.models import Conversation, Response
from core.interfaces import ProviderStreamEvent
from runner.session import Session


class RecordingPipeline:
    def __init__(self):
        self.fail = False
        self.received = []

    def run(self, conversation):
        self.received.append(deepcopy(conversation))
        if self.fail:
            conversation.messages[0].content = "mutated by failed pipeline"
            raise RuntimeError("pipeline failed")
        return Response(f"reply to {conversation.messages[-1].content}")


def test_failed_send_does_not_change_committed_conversation():
    pipeline = RecordingPipeline()
    session = Session(pipeline)
    session.send("first")
    pipeline.fail = True

    with pytest.raises(RuntimeError, match="pipeline failed"):
        session.send("failed turn")

    pipeline.fail = False
    session.send("after failure")

    messages = pipeline.received[-1].messages
    assert [(message.role.value, message.content) for message in messages] == [
        ("user", "first"),
        ("assistant", "reply to first"),
        ("user", "after failure"),
    ]


def test_successful_send_commits_user_and_assistant_messages_in_order():
    pipeline = RecordingPipeline()
    session = Session(pipeline)

    response = session.send("hello")
    session.send("next")

    assert response.content == "reply to hello"
    messages = pipeline.received[-1].messages
    assert [(message.role.value, message.content) for message in messages] == [
        ("user", "hello"),
        ("assistant", "reply to hello"),
        ("user", "next"),
    ]


class StreamingPipeline:
    def __init__(self, chunks, fail=False):
        self.chunks = chunks
        self.fail = fail
        self.received = []
        self.closed = False

    def stream(self, conversation):
        self.received.append(deepcopy(conversation))
        try:
            for chunk in self.chunks:
                yield ProviderStreamEvent.text_delta(chunk)
            if self.fail:
                raise RuntimeError("stream failed")
            yield ProviderStreamEvent.completed()
        finally:
            self.closed = True


def test_successful_stream_commits_one_complete_assistant_message():
    pipeline = StreamingPipeline(["hello", " ", "world!"])
    session = Session(pipeline)

    assert "".join(session.send_stream("say hello")) == "hello world!"
    list(session.send_stream("again"))

    previous_messages = pipeline.received[-1].messages
    assert [(message.role.value, message.content) for message in previous_messages] == [
        ("user", "say hello"),
        ("assistant", "hello world!"),
        ("user", "again"),
    ]
    assert pipeline.closed


def test_failed_stream_does_not_commit_partial_assistant_message():
    pipeline = StreamingPipeline(["partial"], fail=True)
    session = Session(pipeline)
    chunks = session.send_stream("first")

    assert next(chunks) == "partial"
    with pytest.raises(RuntimeError, match="stream failed"):
        next(chunks)
    pipeline.fail = False
    pipeline.chunks = ["complete"]
    list(session.send_stream("retry"))

    messages = pipeline.received[-1].messages
    assert [(message.role.value, message.content) for message in messages] == [
        ("user", "retry"),
    ]
    assert pipeline.closed


def test_stream_without_completion_does_not_commit():
    class IncompletePipeline:
        def stream(self, conversation):
            yield ProviderStreamEvent.text_delta("incomplete")

    session = Session(IncompletePipeline())

    with pytest.raises(RuntimeError, match="without a completion event"):
        list(session.send_stream("hello"))
