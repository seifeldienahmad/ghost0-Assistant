from agentic.agent import AgentCore, StructuredProviderPlanner
from bootstrap import (
    build_memory_service,
    build_persistence_store,
    build_pipeline,
    build_tool_registry,
)
from config import load_config
from runner import run_cli
from runner.session import Session
from tools import (
    CommandBackend,
    CommandExecutor,
    ExecutionAuditLog,
    ExecutionMode,
    ToolDiscovery,
    ToolExecutor,
)


def main() -> None:
    config = load_config()
    store = build_persistence_store()
    memory = build_memory_service(store)
    pipeline = build_pipeline(store, memory if config.memory.enabled else None)
    registry = build_tool_registry()
    audit_log = ExecutionAuditLog(store)
    tool_executor = ToolExecutor(
        registry,
        audit_log=audit_log,
        store=store,
        approval_ttl_seconds=(config.external_data_policy.approval_ttl_seconds),
        pending_approval_limit=(config.external_data_policy.pending_approval_limit),
    )
    command_executor = CommandExecutor(
        registry,
        tool_executor,
        backend=CommandBackend(
            allowed_working_root=config.execution.workspace_root,
        ),
        mode=ExecutionMode.MANUAL,
        allow_bounded_auto=False,
    )
    agent_core = AgentCore(
        StructuredProviderPlanner(pipeline.provider),
        command_executor,
        ToolDiscovery(command_executor.backend),
    )
    session = Session(
        pipeline,
        tool_executor=tool_executor,
        store=store,
        command_executor=command_executor,
        agent_core=agent_core,
    )
    run_cli(pipeline, session=session, store=store)


if __name__ == "__main__":
    main()
