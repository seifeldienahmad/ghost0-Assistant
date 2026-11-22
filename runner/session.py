from copy import deepcopy
from dataclasses import replace
from collections.abc import Iterator
from uuid import uuid4

from pipeline import Pipeline

from core.models import (
    Conversation,
    Message,
    Response,
    Role,
)
from core.interfaces import ProviderResponseError, ProviderStreamEvent, StreamEventType
from tools.contracts import (
    ExecutionContext,
    ToolExecutionResult,
    ToolRequest,
)
from tools.executor import ToolExecutor


class Session:
    def __init__(
        self,
        pipeline: Pipeline,
        tool_executor: ToolExecutor | None = None,
    ) -> None:
        self._pipeline = pipeline
        self._tool_executor = tool_executor
        self._session_id = uuid4().hex
        self._conversation = Conversation()

    @property
    def session_id(self) -> str:
        return self._session_id

    def send(
        self,
        content: str,
    ) -> Response:
        pending_conversation = deepcopy(self._conversation)
        pending_conversation.add(
            Message(
                role=Role.USER,
                content=content,
            )
        )

        response = self._pipeline.run(pending_conversation)

        pending_conversation.add(response.to_message())
        self._conversation = pending_conversation

        return response

    def send_stream(self, content: str) -> Iterator[str]:
        pending_conversation = deepcopy(self._conversation)
        pending_conversation.add(Message(role=Role.USER, content=content))
        events = self._pipeline.stream(pending_conversation)
        accumulated: list[str] = []
        completed = False
        try:
            for event in events:
                if event.type is StreamEventType.TEXT_DELTA:
                    if event.text:
                        accumulated.append(event.text)
                        yield event.text
                elif event.type is StreamEventType.COMPLETED:
                    completed = True
                else:
                    raise ProviderResponseError(
                        "Provider emitted an unsupported stream event."
                    )
            if not completed:
                raise ProviderResponseError(
                    "Provider stream ended without a completion event."
                )
        finally:
            close = getattr(events, "close", None)
            if callable(close):
                close()

        pending_conversation.add(
            Message(role=Role.ASSISTANT, content="".join(accumulated))
        )
        self._conversation = pending_conversation

    async def request_tool(
        self,
        request: ToolRequest,
        context: ExecutionContext,
    ) -> ToolExecutionResult:
        if self._tool_executor is None:
            raise RuntimeError("Tool execution is not configured for this session.")
        session_context = replace(context, session_id=self._session_id)
        return await self._tool_executor.execute(request, session_context)

    async def resolve_tool_approval(
        self,
        approval_id: str,
        approved: bool,
        context: ExecutionContext,
    ) -> ToolExecutionResult:
        if self._tool_executor is None:
            raise RuntimeError("Tool execution is not configured for this session.")
        session_context = replace(context, session_id=self._session_id)
        return await self._tool_executor.resolve_approval(
            approval_id,
            approved,
            session_context,
        )