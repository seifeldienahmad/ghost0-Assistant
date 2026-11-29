from bootstrap import (
    build_persistence_store,
    build_pipeline,
)
from runner import run_cli
from runner.session import Session
from config import load_config
from tools import (
    ExecutionAuditLog,
    ToolExecutor,
    ToolRegistry,
)


def main() -> None:
    config = load_config()
    store = build_persistence_store()
    pipeline = build_pipeline(store)
    registry = ToolRegistry()
    audit_log = ExecutionAuditLog(store)
    tool_executor = ToolExecutor(
        registry,
        audit_log=audit_log,
        store=store,
        approval_ttl_seconds=(
            config.external_data_policy.approval_ttl_seconds
        ),
        pending_approval_limit=(
            config.external_data_policy.pending_approval_limit
        ),
    )
    session = Session(
        pipeline,
        tool_executor=tool_executor,
        store=store,
    )
    run_cli(pipeline, session=session, store=store)


if __name__ == "__main__":
    main()
