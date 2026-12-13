import sys

from core.interfaces import ProviderStreamEvent
from core.models import Response
from runner.cli import _run_agent_command, run_cli


class FakePipeline:
    def __init__(self, fail=False):
        self.closed = False
        self.fail = fail

    def run(self, conversation):
        if self.fail:
            raise RuntimeError("pipeline failed")
        return Response("done")

    def stream(self, conversation):
        yield ProviderStreamEvent.text_delta("done ")
        yield ProviderStreamEvent.completed()

    def close(self):
        self.closed = True


def test_cli_closes_pipeline_after_exit(monkeypatch):
    pipeline = FakePipeline()
    monkeypatch.setattr("builtins.input", lambda prompt: "quit")

    run_cli(pipeline)

    assert pipeline.closed


def test_cli_reports_pipeline_failure_and_closes_pipeline(monkeypatch):
    output = CapturedOutput()
    errors = CapturedOutput()
    monkeypatch.setattr(sys, "stdout", output)
    monkeypatch.setattr(sys, "stderr", errors)
    inputs = iter(["hello", "quit"])
    monkeypatch.setattr("builtins.input", lambda prompt: next(inputs))

    class FailingPipeline(FakePipeline):
        def stream(self, conversation):
            raise RuntimeError("pipeline failed")

    pipeline = FailingPipeline()
    run_cli(pipeline)

    assert "Response stream failed: pipeline failed" in errors.content
    assert pipeline.closed


class CapturedOutput:
    def __init__(self):
        self.content = ""
        self.flushes = 0

    def write(self, text):
        self.content += text

    def flush(self):
        self.flushes += 1


def test_cli_streams_completed_words_and_preserves_whitespace(monkeypatch):
    output = CapturedOutput()
    errors = CapturedOutput()
    monkeypatch.setattr(sys, "stdout", output)
    monkeypatch.setattr(sys, "stderr", errors)
    inputs = iter(["format", "quit"])
    monkeypatch.setattr("builtins.input", lambda prompt: next(inputs))

    class ProgressivePipeline(FakePipeline):
        def stream(self, conversation):
            chunks = ["Hello,", " ", "world", "!\nNext ", "line."]
            for chunk in chunks:
                yield ProviderStreamEvent.text_delta(chunk)
                if chunk == " ":
                    assert output.content.endswith("Hello, ")
                    assert output.flushes >= 2
            yield ProviderStreamEvent.completed()

    pipeline = ProgressivePipeline()
    run_cli(pipeline)

    assert "Hello, world!\nNext line." in output.content
    assert output.flushes >= 4
    assert pipeline.closed
    assert errors.content == ""


def test_cli_keeps_auto_mode_unavailable_without_a_grant_lifecycle(monkeypatch):
    errors = CapturedOutput()
    monkeypatch.setattr(sys, "stderr", errors)

    _run_agent_command(object(), "/agent auto run a scan")

    assert "Auto Mode is unavailable" in errors.content


def test_cli_reports_stream_failure_and_closes_pipeline(monkeypatch):
    output = CapturedOutput()
    errors = CapturedOutput()
    monkeypatch.setattr(sys, "stdout", output)
    monkeypatch.setattr(sys, "stderr", errors)
    inputs = iter(["hello", "quit"])
    monkeypatch.setattr("builtins.input", lambda prompt: next(inputs))

    class FailingPipeline(FakePipeline):
        def stream(self, conversation):
            yield ProviderStreamEvent.text_delta("partial ")
            raise RuntimeError("normalized provider failure")

    pipeline = FailingPipeline()
    run_cli(pipeline)

    assert "Response stream failed: normalized provider failure" in errors.content
    assert pipeline.closed
