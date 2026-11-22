import asyncio
from dataclasses import replace
from operator import setitem

import pytest

from core.models import Response
from runner.session import Session
from tools import (
    AuthorizationGrant,
    AuthorizationRequirements,
    EngagementScope,
    ExecutionAuditLog,
    ExecutionContext,
    ExecutionStatus,
    PermissionDecision,
    ToolContract,
    ToolExecutor,
    ToolRegistry,
    ToolRequest,
    ToolRisk,
    operation_fingerprint,
)
from tools.errors import (
    DuplicateToolError,
    ToolContractError,
    UnknownToolError,
)


class MockTool:
    def __init__(self, contract=None, handler=None):
        self._contract = contract or _contract()
        self.handler = handler
        self.invocations = []

    @property
    def contract(self):
        return self._contract

    async def execute(self, arguments):
        self.invocations.append(dict(arguments))
        if self.handler is not None:
            return await self.handler(arguments)
        return {"result": arguments["value"], "token": "sensitive-output"}


class FakePipeline:
    def run(self, conversation):
        return Response("conversation response")


def _contract(name="mock.inspect", action="inspect", timeout=1.0):
    return ToolContract(
        name=name,
        description="A deterministic mock inspection tool.",
        action=action,
        input_schema={
            "type": "object",
            "properties": {
                "target": {"type": "string", "minLength": 1},
                "value": {"type": "string"},
                "secret": {"type": "string"},
                "details": {
                    "type": "object",
                    "properties": {
                        "label": {"type": "string"},
                        "tags": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["label", "tags"],
                    "additionalProperties": False,
                },
            },
            "required": ["target", "value"],
            "additionalProperties": False,
        },
        output_schema={
            "type": "object",
            "properties": {
                "result": {"type": "string"},
                "token": {"type": "string"},
            },
            "required": ["result", "token"],
            "additionalProperties": False,
        },
        risk=ToolRisk.LOW,
        authorization=AuthorizationRequirements(target_parameter="target"),
        reason="The user requested a deterministic local inspection.",
        expected_impact="Returns a fixed test result and performs no external action.",
        reversible=True,
        limitations=("Test-only behavior.",),
        sensitive_parameters=("secret",),
        sensitive_output_fields=("token",),
        timeout_seconds=timeout,
    )


def _setup(tool=None):
    tool = tool or MockTool()
    registry = ToolRegistry()
    registry.register(tool)
    audit_log = ExecutionAuditLog()
    executor = ToolExecutor(registry, audit_log)
    scope = EngagementScope("engagement-1", ("host-a", "host-b"))
    context = ExecutionContext(engagement_scope=scope, session_id="session-1")
    arguments = {
        "target": "host-a",
        "value": "safe",
        "secret": "sensitive-input",
        "details": {"label": "reviewed", "tags": ["approved"]},
    }
    return tool, registry, audit_log, executor, context, arguments


def _run(awaitable):
    return asyncio.run(awaitable)


def test_registry_registers_tools_and_rejects_duplicate_and_unknown_names():
    tool, registry, *_ = _setup()

    assert registry.names == ("mock.inspect",)
    assert registry.get("mock.inspect").contract.action == "inspect"
    with pytest.raises(DuplicateToolError):
        registry.register(tool)
    with pytest.raises(UnknownToolError):
        registry.get("missing.tool")


def test_registry_rejects_invalid_tool_schema():
    contract = replace(_contract(), input_schema={"type": "string"})
    registry = ToolRegistry()

    with pytest.raises(ToolContractError):
        registry.register(MockTool(contract))


def test_registry_rejects_invalid_authorization_contract():
    contract = replace(
        _contract(),
        authorization=AuthorizationRequirements(target_parameter=123),
    )

    with pytest.raises(ToolContractError):
        ToolRegistry().register(MockTool(contract))


def test_invalid_arguments_are_structured_and_never_execute():
    tool, _, audit_log, executor, context, arguments = _setup()
    arguments["unexpected"] = True

    result = _run(executor.execute(ToolRequest("mock.inspect", arguments), context))

    assert result.record.status is ExecutionStatus.INVALID
    assert result.record.permission_decision is PermissionDecision.INVALID
    assert result.record.error == (
        "Tool arguments do not match the registered input schema."
    )
    assert tool.invocations == []
    assert audit_log.get(result.record.execution_id) == result.record


def test_recursive_arguments_are_rejected_without_execution():
    tool, _, _, executor, context, arguments = _setup()
    cyclic = []
    cyclic.append(cyclic)
    arguments["value"] = cyclic

    result = _run(executor.execute(ToolRequest("mock.inspect", arguments), context))

    assert result.record.status is ExecutionStatus.INVALID
    assert result.record.error == "Tool arguments must contain only JSON values."
    assert tool.invocations == []


def test_unknown_tool_returns_structured_error_and_audit_record():
    _, _, audit_log, executor, context, arguments = _setup()

    result = _run(executor.execute(ToolRequest("not.registered", arguments), context))

    assert result.record.status is ExecutionStatus.INVALID
    assert result.record.error == "Unknown tool name."
    assert audit_log.records("session-1") == (result.record,)


def test_missing_or_ambiguous_scope_requires_clarification():
    tool, _, _, executor, context, arguments = _setup()
    missing_scope = replace(context, engagement_scope=None)

    missing_result = _run(
        executor.execute(ToolRequest("mock.inspect", arguments), missing_scope)
    )
    ambiguous_scope = replace(
        context,
        engagement_scope=EngagementScope("engagement-1", ("*.example.test",)),
    )
    ambiguous_result = _run(
        executor.execute(ToolRequest("mock.inspect", arguments), ambiguous_scope)
    )

    assert missing_result.record.status is ExecutionStatus.CLARIFICATION_REQUIRED
    assert ambiguous_result.record.status is ExecutionStatus.CLARIFICATION_REQUIRED
    assert tool.invocations == []


@pytest.mark.parametrize(
    "arguments",
    [
        {"value": "safe"},
        {"target": "", "value": "safe"},
        {"target": "   ", "value": "safe"},
    ],
)
def test_missing_or_blank_target_requests_clarification(arguments):
    tool, _, _, executor, context, _ = _setup()

    result = _run(
        executor.execute(ToolRequest("mock.inspect", arguments), context)
    )

    assert result.record.permission_decision is PermissionDecision.CLARIFICATION_REQUIRED
    assert result.clarification
    assert tool.invocations == []


def test_out_of_scope_target_is_invalid_and_never_executes():
    tool, _, _, executor, context, arguments = _setup()
    arguments["target"] = "outside.test"

    result = _run(executor.execute(ToolRequest("mock.inspect", arguments), context))

    assert result.record.status is ExecutionStatus.INVALID
    assert result.record.error == "The requested target is outside the declared scope."
    assert tool.invocations == []


def test_matching_exact_authorization_executes_without_approval():
    tool, _, audit_log, executor, context, arguments = _setup()
    fingerprint = operation_fingerprint(tool.contract, arguments, context)
    authorized_context = replace(
        context,
        authorizations=(
            AuthorizationGrant(fingerprint, "engagement-1", "session-1"),
        ),
    )

    result = _run(
        executor.execute(ToolRequest("mock.inspect", arguments), authorized_context)
    )

    assert result.record.status is ExecutionStatus.SUCCEEDED
    assert result.record.permission_decision is PermissionDecision.AUTHORIZED
    assert result.record.approval_reference is None
    assert result.record.output == {
        "result": "safe",
        "token": "[REDACTED]",
    }
    assert result.record.scope_targets == ("host-a", "host-b")
    assert result.record.completed_at is not None
    assert len(tool.invocations) == 1
    assert audit_log.get(result.record.execution_id).output == result.record.output


def test_existing_authorization_is_consumed_after_one_operation():
    tool, _, _, executor, context, arguments = _setup()
    fingerprint = operation_fingerprint(tool.contract, arguments, context)
    authorized_context = replace(
        context,
        authorizations=(
            AuthorizationGrant(fingerprint, "engagement-1", "session-1"),
        ),
    )

    first = _run(
        executor.execute(ToolRequest("mock.inspect", arguments), authorized_context)
    )
    second = _run(
        executor.execute(ToolRequest("mock.inspect", arguments), authorized_context)
    )

    assert first.record.status is ExecutionStatus.SUCCEEDED
    assert second.record.status is ExecutionStatus.PENDING_APPROVAL
    assert len(tool.invocations) == 1


def test_missing_authorization_returns_complete_pending_approval_request():
    tool, _, _, executor, context, arguments = _setup()

    result = _run(executor.execute(ToolRequest("mock.inspect", arguments), context))

    approval = result.approval_request
    assert result.record.status is ExecutionStatus.PENDING_APPROVAL
    assert result.record.completed_at is None
    assert result.record.permission_decision is PermissionDecision.APPROVAL_REQUIRED
    assert approval is not None
    assert approval.tool_name == "mock.inspect"
    assert approval.action == "inspect"
    assert approval.target == "host-a"
    assert approval.scope_id == "engagement-1"
    assert approval.scope_targets == ("host-a", "host-b")
    assert approval.reason == tool.contract.reason
    assert approval.expected_impact == tool.contract.expected_impact
    assert approval.risk is ToolRisk.LOW
    assert approval.reversible
    assert approval.limitations == ("Test-only behavior.",)
    assert approval.parameters["secret"] == "[REDACTED]"
    assert approval.parameter_fingerprint == result.record.parameter_fingerprint
    assert tool.invocations == []


def test_approval_preview_is_deeply_immutable_and_matches_execution():
    tool, _, _, executor, context, arguments = _setup()
    pending = _run(
        executor.execute(ToolRequest("mock.inspect", arguments), context)
    )
    approval = pending.approval_request
    assert approval is not None

    with pytest.raises(TypeError):
        setitem(approval.parameters, "value", "changed")
    with pytest.raises(TypeError):
        setitem(approval.parameters["details"], "label", "changed")
    with pytest.raises(TypeError):
        setitem(approval.parameters["details"]["tags"], 0, "changed")

    result = _run(
        executor.resolve_approval(approval.approval_id, True, context)
    )

    assert result.record.status is ExecutionStatus.SUCCEEDED
    assert tool.invocations[0]["value"] == "safe"
    assert tool.invocations[0]["details"] == {
        "label": "reviewed",
        "tags": ["approved"],
    }


def test_user_approval_executes_exact_pending_operation_once():
    tool, _, audit_log, executor, context, arguments = _setup()
    pending = _run(
        executor.execute(ToolRequest("mock.inspect", arguments), context)
    )

    result = _run(
        executor.resolve_approval(
            pending.approval_request.approval_id,
            True,
            context,
        )
    )
    duplicate = _run(
        executor.resolve_approval(
            pending.approval_request.approval_id,
            True,
            context,
        )
    )

    assert result.record.status is ExecutionStatus.SUCCEEDED
    assert result.record.permission_decision is PermissionDecision.AUTHORIZED
    assert result.record.approval_reference == pending.approval_request.approval_id
    assert len(tool.invocations) == 1
    assert duplicate.record.status is ExecutionStatus.INVALID
    assert len(audit_log.records()) == 2


def test_rejection_prevents_execution_and_marks_audit_denied():
    tool, _, _, executor, context, arguments = _setup()
    pending = _run(
        executor.execute(ToolRequest("mock.inspect", arguments), context)
    )

    result = _run(
        executor.resolve_approval(
            pending.approval_request.approval_id,
            False,
            context,
        )
    )

    assert result.record.status is ExecutionStatus.DENIED
    assert result.record.permission_decision is PermissionDecision.DENIED
    assert result.record.completed_at is not None
    assert tool.invocations == []


def test_changed_scope_or_session_cannot_reuse_pending_approval():
    tool, _, _, executor, context, arguments = _setup()
    pending = _run(
        executor.execute(ToolRequest("mock.inspect", arguments), context)
    )
    changed_scope = replace(
        context,
        engagement_scope=EngagementScope("engagement-1", ("host-a",)),
    )

    result = _run(
        executor.resolve_approval(
            pending.approval_request.approval_id,
            True,
            changed_scope,
        )
    )

    assert result.record.status is ExecutionStatus.INVALID
    assert tool.invocations == []


def test_approval_cannot_be_submitted_from_another_session():
    tool, _, _, executor, context, arguments = _setup()
    pending = _run(
        executor.execute(ToolRequest("mock.inspect", arguments), context)
    )
    other_session = replace(context, session_id="session-2")

    rejected_attempt = _run(
        executor.resolve_approval(
            pending.approval_request.approval_id,
            True,
            other_session,
        )
    )
    valid_attempt = _run(
        executor.resolve_approval(
            pending.approval_request.approval_id,
            True,
            context,
        )
    )

    assert rejected_attempt.record.status is ExecutionStatus.INVALID
    assert valid_attempt.record.status is ExecutionStatus.SUCCEEDED
    assert len(tool.invocations) == 1


def test_approval_is_not_reused_for_another_target_or_action():
    tool, registry, _, executor, context, arguments = _setup()
    first = _run(
        executor.execute(ToolRequest("mock.inspect", arguments), context)
    )
    other_target_args = {**arguments, "target": "host-b"}
    other_target = _run(
        executor.execute(
            ToolRequest("mock.inspect", other_target_args),
            context,
        )
    )
    other_parameters_args = {**arguments, "value": "different"}
    other_parameters = _run(
        executor.execute(
            ToolRequest("mock.inspect", other_parameters_args),
            context,
        )
    )
    other_action_tool = MockTool(_contract(name="mock.modify", action="modify"))
    registry.register(other_action_tool)
    other_action = _run(
        executor.execute(
            ToolRequest("mock.modify", arguments),
            context,
        )
    )

    approved = _run(
        executor.resolve_approval(
            first.approval_request.approval_id,
            True,
            context,
        )
    )

    assert approved.record.status is ExecutionStatus.SUCCEEDED
    assert other_target.record.status is ExecutionStatus.PENDING_APPROVAL
    assert other_parameters.record.status is ExecutionStatus.PENDING_APPROVAL
    assert other_action.record.status is ExecutionStatus.PENDING_APPROVAL
    assert other_target.approval_request.approval_id != first.approval_request.approval_id
    assert other_action.approval_request.approval_id != first.approval_request.approval_id
    assert other_parameters.approval_request.approval_id != first.approval_request.approval_id
    assert len(tool.invocations) == 1
    assert other_action_tool.invocations == []


def test_model_input_cannot_smuggle_an_approval_decision():
    tool, _, _, executor, context, arguments = _setup()
    arguments["approved"] = True

    result = _run(executor.execute(ToolRequest("mock.inspect", arguments), context))

    assert result.record.status is ExecutionStatus.INVALID
    assert tool.invocations == []


def test_invalid_tool_output_is_not_returned_as_success():
    async def invalid_output(arguments):
        return {"unexpected": "value"}

    tool = MockTool(handler=invalid_output)
    _, _, _, executor, context, arguments = _setup(tool)
    fingerprint = operation_fingerprint(tool.contract, arguments, context)
    context = replace(
        context,
        authorizations=(
            AuthorizationGrant(fingerprint, "engagement-1", "session-1"),
        ),
    )

    result = _run(executor.execute(ToolRequest("mock.inspect", arguments), context))

    assert result.record.status is ExecutionStatus.FAILED
    assert result.record.output is None
    assert result.record.error == (
        "Tool output does not match the registered output schema."
    )


def test_tool_failure_and_timeout_are_normalized_in_audit_records():
    async def fail(arguments):
        raise RuntimeError("sensitive exception details")

    failure_tool, _, _, failure_executor, context, arguments = _setup(
        MockTool(handler=fail)
    )
    failure_context = replace(
        context,
        authorizations=(
            AuthorizationGrant(
                operation_fingerprint(
                    failure_tool.contract,
                    arguments,
                    context,
                ),
                "engagement-1",
                "session-1",
            ),
        ),
    )
    failure = _run(
        failure_executor.execute(
            ToolRequest("mock.inspect", arguments),
            failure_context,
        )
    )

    async def wait_too_long(arguments):
        await asyncio.sleep(0.05)
        return {"result": "late", "token": "not returned"}

    timeout_tool = MockTool(
        contract=_contract(timeout=0.001),
        handler=wait_too_long,
    )
    _, _, _, timeout_executor, timeout_context, timeout_arguments = _setup(timeout_tool)
    timeout_context = replace(
        timeout_context,
        authorizations=(
            AuthorizationGrant(
                operation_fingerprint(
                    timeout_tool.contract,
                    timeout_arguments,
                    timeout_context,
                ),
                "engagement-1",
                "session-1",
            ),
        ),
    )
    timeout = _run(
        timeout_executor.execute(
            ToolRequest("mock.inspect", timeout_arguments),
            timeout_context,
        )
    )

    assert failure.record.status is ExecutionStatus.FAILED
    assert "sensitive exception details" not in failure.record.error
    assert failure_tool.invocations
    assert timeout.record.status is ExecutionStatus.TIMED_OUT
    assert timeout.record.completed_at is not None
    assert timeout_tool.invocations


def test_cancelled_execution_is_audited_and_cancellation_propagates():
    async def wait_forever(arguments):
        await asyncio.sleep(10)

    tool, _, audit_log, executor, context, arguments = _setup(
        MockTool(handler=wait_forever)
    )
    context = replace(
        context,
        authorizations=(
            AuthorizationGrant(
                operation_fingerprint(tool.contract, arguments, context),
                "engagement-1",
                "session-1",
            ),
        ),
    )

    async def cancel_execution():
        task = asyncio.create_task(
            executor.execute(ToolRequest("mock.inspect", arguments), context)
        )
        await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    _run(cancel_execution())

    records = audit_log.records("session-1")
    assert len(records) == 1
    assert records[0].status is ExecutionStatus.CANCELLED
    assert records[0].completed_at is not None
    assert tool.invocations


def test_session_keeps_pending_and_denied_tool_work_out_of_conversation():
    tool, _, audit_log, executor, context, arguments = _setup()
    session = Session(FakePipeline(), executor)

    pending = _run(
        session.request_tool(
            ToolRequest("mock.inspect", arguments),
            context,
        )
    )
    denied = _run(
        session.resolve_tool_approval(
            pending.approval_request.approval_id,
            False,
            context,
        )
    )

    assert pending.record.session_id == session.session_id
    assert pending.record.status is ExecutionStatus.PENDING_APPROVAL
    assert denied.record.status is ExecutionStatus.DENIED
    assert session._conversation.messages == []
    assert tool.invocations == []
    assert audit_log.records(session.session_id)[0].status is ExecutionStatus.DENIED


def test_session_keeps_failed_tool_execution_out_of_conversation():
    async def fail(arguments):
        raise RuntimeError("sensitive exception details")

    tool = MockTool(handler=fail)
    _, _, _, executor, context, arguments = _setup(tool)
    session = Session(FakePipeline(), executor)
    fingerprint = operation_fingerprint(tool.contract, arguments, context)
    context = replace(
        context,
        session_id=session.session_id,
        authorizations=(
            AuthorizationGrant(fingerprint, "engagement-1", session.session_id),
        ),
    )
    session.send("previous successful chat turn")
    previous_history = list(session._conversation.messages)

    result = _run(
        session.request_tool(
            ToolRequest("mock.inspect", arguments),
            context,
        )
    )

    assert result.record.status is ExecutionStatus.FAILED
    assert session._conversation.messages == previous_history


def test_session_records_successful_execution_without_committing_untrusted_output():
    tool, _, audit_log, executor, context, arguments = _setup()
    session = Session(FakePipeline(), executor)
    pending = _run(
        session.request_tool(
            ToolRequest("mock.inspect", arguments),
            context,
        )
    )

    result = _run(
        session.resolve_tool_approval(
            pending.approval_request.approval_id,
            True,
            context,
        )
    )

    assert result.record.status is ExecutionStatus.SUCCEEDED
    assert result.record.session_id == session.session_id
    assert result.record.output["result"] == "safe"
    assert session._conversation.messages == []
    assert audit_log.records(session.session_id)[0] == result.record
