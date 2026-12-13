from collections.abc import Iterator
from copy import deepcopy
from dataclasses import replace
from uuid import uuid4

from agentic.agent import AgentCore, AgentStep
from core.interfaces import ProviderResponseError, StreamEventType
from core.models import (
    Conversation,
    EvidenceCollection,
    Message,
    Response,
    Role,
)
from core.models.evidence import EvidenceStatus
from persistence.exceptions import PersistenceError
from pipeline import Pipeline
from security.classification import (
    ClassificationEngine,
    DataClassification,
    combine_classifications,
)
from tools.command_execution import CommandExecutor, CommandProposal, ExecutionMode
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
        store: object | None = None,
        session_id: str | None = None,
        command_executor: CommandExecutor | None = None,
        agent_core: AgentCore | None = None,
    ) -> None:
        self._pipeline = pipeline
        self._tool_executor = tool_executor
        self._command_executor = command_executor
        self._agent_core = agent_core
        self._store = store
        self._session_id = session_id or uuid4().hex
        self._conversation = Conversation()
        if self._store is not None:
            if session_id is None:
                self._store.create_session(self._session_id)
            else:
                if self._store.get_session(self._session_id) is None:
                    raise PersistenceError(
                        f"Persistent session '{self._session_id}' does not exist."
                    )
                self._conversation = self._store.restore_conversation(self._session_id)
        self._conversation.session_id = self._session_id

    @property
    def session_id(self) -> str:
        return self._session_id

    @property
    def conversation(self) -> Conversation:
        return deepcopy(self._conversation)

    def send(
        self,
        content: str,
    ) -> Response:
        pending_conversation = deepcopy(self._conversation)
        user_message = Message(role=Role.USER, content=content)
        user_message.classification = (
            ClassificationEngine().classify(content).classification
        )
        pending_conversation.add(user_message)
        evidence = self._collect_evidence(pending_conversation)
        self._classify_evidence(evidence)
        self._persist_evidence(evidence)
        response = self._run_pipeline(pending_conversation, evidence)
        assistant_message = response.to_message()
        assistant_message.classification = self._turn_classification(
            user_message, evidence, assistant_message.content
        )
        pending_conversation.add(assistant_message)

        if self._store is not None:
            with self._store.transaction():
                self._store.persist_turn(
                    self._session_id,
                    user_message,
                    assistant_message,
                )
        self._conversation = pending_conversation

        return response

    def send_stream(self, content: str) -> Iterator[str]:
        pending_conversation = deepcopy(self._conversation)
        user_message = Message(role=Role.USER, content=content)
        user_message.classification = (
            ClassificationEngine().classify(content).classification
        )
        pending_conversation.add(user_message)
        evidence = self._collect_evidence(pending_conversation)
        self._classify_evidence(evidence)
        self._persist_evidence(evidence)
        events = self._stream_pipeline(pending_conversation, evidence)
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
        assistant_message = Message(
            role=Role.ASSISTANT,
            content="".join(accumulated),
        )
        assistant_message.classification = self._turn_classification(
            user_message, evidence, assistant_message.content
        )
        pending_conversation.add(assistant_message)

        if self._store is not None:
            with self._store.transaction():
                self._store.persist_turn(
                    self._session_id,
                    user_message,
                    assistant_message,
                )
        self._conversation = pending_conversation

    def _collect_evidence(
        self,
        conversation: Conversation,
    ) -> EvidenceCollection:
        collect = getattr(self._pipeline, "collect_evidence", None)
        if callable(collect):
            return collect(conversation)
        return EvidenceCollection()

    def _persist_evidence(self, evidence: EvidenceCollection) -> None:
        if self._store is not None and len(evidence):
            with self._store.transaction():
                self._store.persist_evidence(self._session_id, evidence)
            for item in evidence:
                item.status = EvidenceStatus.PERSISTED

    @staticmethod
    def _classify_evidence(evidence: EvidenceCollection) -> None:
        classifier = ClassificationEngine()
        for item in evidence:
            result = classifier.classify(
                item.content,
                {
                    **item.provenance,
                    **item.metadata,
                    "classification": item.classification.value,
                },
            )
            item.classification = result.classification

    @staticmethod
    def _turn_classification(
        user_message: Message, evidence: EvidenceCollection, response: str
    ) -> DataClassification:
        classifications = [user_message.classification]
        classifications.extend(item.classification for item in evidence)
        classifications.append(ClassificationEngine().classify(response).classification)
        return combine_classifications(*classifications)

    def _run_pipeline(
        self,
        conversation: Conversation,
        evidence: EvidenceCollection,
    ) -> Response:
        collect = getattr(self._pipeline, "collect_evidence", None)
        if callable(collect):
            return self._pipeline.run(conversation, evidence)
        return self._pipeline.run(conversation)

    def _stream_pipeline(
        self,
        conversation: Conversation,
        evidence: EvidenceCollection,
    ):
        collect = getattr(self._pipeline, "collect_evidence", None)
        if callable(collect):
            return self._pipeline.stream(conversation, evidence)
        return self._pipeline.stream(conversation)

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

    async def propose_command(
        self,
        proposal: CommandProposal,
        context: ExecutionContext,
    ) -> ToolExecutionResult:
        if self._command_executor is None:
            raise RuntimeError("Host command execution is not configured.")
        return await self._command_executor.propose(
            proposal,
            replace(context, session_id=self._session_id),
        )

    async def resolve_command_approval(
        self,
        approval_id: str,
        approved: bool,
        context: ExecutionContext,
    ) -> ToolExecutionResult:
        if self._command_executor is None:
            raise RuntimeError("Host command execution is not configured.")
        return await self._command_executor.resolve_approval(
            approval_id,
            approved,
            replace(context, session_id=self._session_id),
        )

    async def start_agent_task(
        self,
        task: str,
        context: ExecutionContext,
        *,
        mode: ExecutionMode = ExecutionMode.MANUAL,
    ) -> AgentStep:
        if self._agent_core is None:
            raise RuntimeError("Agent Core is not configured for this session.")
        return await self._agent_core.start(
            task,
            replace(context, session_id=self._session_id),
            mode=mode,
        )

    async def approve_agent_task(
        self,
        task_id: str,
        approved: bool,
        context: ExecutionContext,
    ) -> AgentStep:
        if self._agent_core is None:
            raise RuntimeError("Agent Core is not configured for this session.")
        return await self._agent_core.approve(
            task_id,
            approved,
            replace(context, session_id=self._session_id),
        )

    async def cancel_agent_task(
        self,
        task_id: str,
        context: ExecutionContext,
    ) -> AgentStep:
        if self._agent_core is None:
            raise RuntimeError("Agent Core is not configured for this session.")
        return await self._agent_core.cancel(
            task_id,
            replace(context, session_id=self._session_id),
        )
