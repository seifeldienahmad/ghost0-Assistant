import asyncio
import json
import os
import time
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from agentic.agent import (
    AgentCore,
    AgentLimits,
    AgentTaskStatus,
    StructuredProviderPlanner,
)
from core.models import Response, Role
from tools import (
    CommandBackend,
    CommandExecutor,
    CommandOperator,
    CommandProposal,
    EngagementScope,
    ExecutionAuditLog,
    ExecutionContext,
    ExecutionMode,
    ExecutionRecord,
    ExecutionStatus,
    ImpactDimension,
    PermissionDecision,
    ProposedCommand,
    ToolDiscovery,
    ToolExecutor,
    ToolRegistry,
    parse_command_chain,
)
from tools.audit_metadata import validate_audit_metadata
from tools.command_execution import ImpactControlPolicy


def _run(awaitable):
    return asyncio.run(awaitable)


def _proposal(*commands, operators=(), **overrides):
    values = {
        "commands": tuple(commands),
        "operators": tuple(operators),
        "task_context": "Inspect a harmless local fixture.",
        "working_directory": ".",
        "execution_mode": ExecutionMode.MANUAL,
    }
    values.update(overrides)
    return CommandProposal(**values)


def _command(executable, *arguments, purpose="inspect local fixture", **kwargs):
    return ProposedCommand(
        executable=executable,
        arguments=tuple(arguments),
        purpose=purpose,
        **kwargs,
    )


def _system_command(name):
    backend = CommandBackend(allowed_working_root=os.getcwd())
    return backend.resolve_executable(name)


def _service(
    tmp_path,
    *,
    mode=ExecutionMode.MANUAL,
    allow_bounded_auto=False,
    approval_ttl_seconds=300.0,
):
    registry = ToolRegistry()
    audit = ExecutionAuditLog()
    executor = ToolExecutor(
        registry,
        audit,
        hmac_key="a" * 32,
        approval_ttl_seconds=approval_ttl_seconds,
    )
    backend = CommandBackend(allowed_working_root=tmp_path)
    commands = CommandExecutor(
        registry,
        executor,
        backend,
        mode=mode,
        allow_bounded_auto=allow_bounded_auto,
    )
    context = ExecutionContext(session_id="session-1")
    return commands, executor, audit, context, backend


def test_shell_chain_parser_preserves_quotes_escapes_and_supported_operators():
    proposal = parse_command_chain(
        "printf 'a ; b' && printf escaped\\ value || printf fallback | tr a-z A-Z",
        purpose="Inspect local fixture output",
    )

    assert proposal.operators == (
        CommandOperator.AND,
        CommandOperator.OR,
        CommandOperator.PIPE,
    )
    assert proposal.commands[0].arguments == ("a ; b",)
    assert proposal.commands[1].arguments == ("escaped value",)
    assert proposal.commands[2].arguments == ("fallback",)


@pytest.mark.parametrize(
    "command_line",
    [
        "; printf x",
        "printf x &&",
        "printf x ||| printf y",
        "printf 'unterminated",
        "printf $(id)",
        "printf $HOME",
        "printf `id`",
        "printf x > output.txt",
        "bash -c 'printf x'",
        "printf x & printf y",
    ],
)
def test_shell_chain_parser_rejects_malformed_or_unsupported_syntax(command_line):
    with pytest.raises(ValueError):
        parse_command_chain(command_line, purpose="Parse test")


def test_proposal_round_trip_binds_all_security_relevant_fields():
    proposal = _proposal(
        _command(
            "printf",
            "first",
            purpose="Produce a local fixture",
            expected_outputs=("first line",),
            expected_effects=(ImpactDimension.READ_ONLY,),
        ),
        _command(
            "tr",
            "a-z",
            "A-Z",
            purpose="Normalize local fixture",
            expected_outputs=("uppercase output",),
        ),
        operators=(CommandOperator.PIPE,),
        environment={"LANG": "C"},
        output_limit_bytes=4096,
        timeout_seconds=5,
    )

    assert CommandProposal.from_dict(proposal.to_dict()) == proposal


def test_standalone_execution_uses_argument_arrays_and_normalizes_output(tmp_path):
    backend = CommandBackend(allowed_working_root=tmp_path)
    proposal = _proposal(
        _command(_system_command("printf"), "hello world\\n"),
        working_directory=str(tmp_path),
    )

    result = _run(backend.execute(proposal))

    assert result["exit_code"] == 0
    assert result["stdout"] == "hello world\n"
    assert result["untrusted"] is True
    assert result["redacted"] is False


@pytest.mark.parametrize(
    ("commands", "operators", "expected"),
    [
        (
            (
                _command("printf", "a\\n"),
                _command("tr", "a-z", "A-Z"),
            ),
            (CommandOperator.PIPE,),
            "A\n",
        ),
        (
            (
                _command("false", purpose="Return a non-zero status"),
                _command("printf", "skip"),
                _command("printf", "fallback"),
                _command("printf", " end"),
            ),
            (
                CommandOperator.AND,
                CommandOperator.OR,
                CommandOperator.SEQUENCE,
            ),
            "fallback end",
        ),
    ],
)
def test_explicit_chain_operator_semantics(tmp_path, commands, operators, expected):
    backend = CommandBackend(allowed_working_root=tmp_path)
    proposal = _proposal(
        *commands,
        operators=operators,
        working_directory=str(tmp_path),
    )

    result = _run(backend.execute(proposal))

    assert result["stdout"] == expected


def test_chain_requires_approval_and_preview_lists_order_and_semantics(tmp_path):
    commands, _, audit, context, _ = _service(tmp_path)
    proposal = _proposal(
        _command("printf", "start"),
        _command("printf", "finish"),
        operators=(CommandOperator.AND,),
    )

    pending = _run(commands.propose(proposal, context))

    assert pending.record.status is ExecutionStatus.PENDING_APPROVAL
    assert pending.record.permission_decision is PermissionDecision.APPROVAL_REQUIRED
    assert pending.approval_request is not None
    assert pending.approval_request.parameters["proposal"]["operators"] == ("&&",)
    preview = commands.format_approval_preview(pending.approval_request)
    printf = commands.backend.resolve_executable("printf")
    assert f"1. {printf} start" in preview
    assert f"2. {printf} finish" in preview
    assert "&& (run next only if prior status is zero)" in preview
    assert "Working directory:" in preview
    audit_metadata = audit.get(pending.record.execution_id).audit_metadata
    assert audit_metadata["original_proposal"] == proposal.to_dict()
    assert audit_metadata["proposal"]["working_directory"] == str(tmp_path)


def test_no_execution_before_approval_exact_one_time_and_replay_rejected(tmp_path):
    commands, _, audit, context, _ = _service(tmp_path)
    proposal = _proposal(
        _command("printf", "approved-only"),
        working_directory=str(tmp_path),
    )
    pending = _run(commands.propose(proposal, context))
    assert pending.approval_request is not None
    assert pending.record.output is None

    result = _run(
        commands.resolve_approval(
            pending.approval_request.approval_id,
            True,
            context,
        )
    )
    replay = _run(
        commands.resolve_approval(
            pending.approval_request.approval_id,
            True,
            context,
        )
    )

    assert result.record.status is ExecutionStatus.SUCCEEDED
    assert result.record.output["stdout"] == "approved-only"
    assert result.record.approval_reference == pending.approval_request.approval_id
    assert replay.record.status is ExecutionStatus.INVALID
    assert len(audit.records()) == 2


def test_expired_command_approval_never_executes(tmp_path):
    commands, _, _, context, _ = _service(
        tmp_path,
        approval_ttl_seconds=0.01,
    )
    proposal = _proposal(
        _command("printf", "expired"),
        working_directory=str(tmp_path),
    )
    pending = _run(commands.propose(proposal, context))
    time.sleep(0.02)

    expired = _run(
        commands.resolve_approval(
            pending.approval_request.approval_id,
            True,
            context,
        )
    )

    assert expired.record.status is ExecutionStatus.DENIED
    assert expired.record.error == "Approval has expired."


def test_modified_proposals_have_distinct_approval_fingerprints(tmp_path):
    commands, _, _, context, _ = _service(tmp_path)
    first = _proposal(
        _command("printf", "same"),
        working_directory=str(tmp_path),
    )
    changed_argument = _proposal(
        _command("printf", "changed"),
        working_directory=str(tmp_path),
    )
    other_directory = tmp_path / "subdirectory"
    other_directory.mkdir()
    changed_cwd = replace(first, working_directory=str(other_directory))
    changed_environment = replace(first, environment={"LANG": "C"})
    changed_operator = _proposal(
        _command("printf", "same"),
        _command("printf", "next"),
        operators=(CommandOperator.SEQUENCE,),
        working_directory=str(tmp_path),
    )

    fingerprints = [
        _run(commands.propose(item, context)).record.parameter_fingerprint
        for item in (
            first,
            changed_argument,
            changed_cwd,
            changed_environment,
            changed_operator,
        )
    ]

    assert len(set(fingerprints)) == len(fingerprints)


def test_context_scope_change_rejects_approval(tmp_path):
    commands, _, _, context, _ = _service(tmp_path)
    context = replace(
        context,
        engagement_scope=EngagementScope("engagement-1", ("host-a",)),
    )
    proposal = _proposal(
        _command("printf", "target", target="host-a"),
        working_directory=str(tmp_path),
    )
    pending = _run(commands.propose(proposal, context))
    changed_scope = replace(
        context,
        engagement_scope=EngagementScope("engagement-1", ("host-b",)),
    )

    rejected = _run(
        commands.resolve_approval(
            pending.approval_request.approval_id,
            True,
            changed_scope,
        )
    )

    assert rejected.record.status is ExecutionStatus.INVALID


def test_out_of_scope_target_and_elevation_are_denied_before_approval(tmp_path):
    commands, _, _, context, _ = _service(tmp_path)
    context = replace(
        context,
        engagement_scope=EngagementScope("engagement-1", ("host-a",)),
    )
    out_of_scope = _proposal(
        _command("printf", "x", target="host-b"),
        working_directory=str(tmp_path),
    )
    elevated = _proposal(
        _command("printf", "x"),
        working_directory=str(tmp_path),
        requested_privileges=("root",),
    )

    scope_result = _run(commands.propose(out_of_scope, context))
    elevation_result = _run(commands.propose(elevated, context))

    assert scope_result.record.status is ExecutionStatus.INVALID
    assert elevation_result.record.status is ExecutionStatus.DENIED
    assert scope_result.approval_request is None
    assert elevation_result.approval_request is None


def test_target_binding_requires_scope_and_resolves_supported_url_positions():
    local = _proposal(_command("printf", "fixture"))
    no_scope = ExecutionContext(session_id="session-1")
    _, error = CommandExecutor._bind_and_validate_targets(
        _proposal(_command("curl", "--head", "https://host-a.example")),
        no_scope,
    )
    assert error and "scope" in error

    missing = _proposal(_command("curl", "--head"))
    _, error = CommandExecutor._bind_and_validate_targets(
        missing,
        ExecutionContext(
            engagement_scope=EngagementScope("engagement-1", ("host-a.example",)),
            session_id="session-1",
        ),
    )
    assert error

    local_bound, error = CommandExecutor._bind_and_validate_targets(local, no_scope)
    assert error is None
    assert local_bound.commands[0].declared_targets == ()


def test_scope_validates_every_extracted_target_and_rejects_mismatched_metadata():
    scope = EngagementScope("engagement-1", ("host-a.example",))
    context = ExecutionContext(engagement_scope=scope, session_id="session-1")
    multiple = _proposal(
        _command("curl", "--head", "https://host-a.example", "https://host-b.example")
    )
    _, error = CommandExecutor._bind_and_validate_targets(multiple, context)
    assert error and "outside" in error

    mismatched_binding = _proposal(
        _command("curl", "--head", "https://host-a.example", target="host-b.example")
    )
    _, error = CommandExecutor._bind_and_validate_targets(mismatched_binding, context)
    assert error and "exactly match" in error

    malformed = _proposal(_command("curl", "https://bad host.example"))
    _, error = CommandExecutor._bind_and_validate_targets(malformed, context)
    assert error

    multi_scope = ExecutionContext(
        engagement_scope=EngagementScope(
            "engagement-1",
            ("host-a.example", "host-b.example"),
        ),
        session_id="session-1",
    )
    bound, error = CommandExecutor._bind_and_validate_targets(multiple, multi_scope)
    assert error is None
    assert bound.commands[0].declared_targets == (
        "host-a.example",
        "host-b.example",
    )


def test_supported_external_target_cannot_be_hidden_in_url_argument(tmp_path):
    scope = EngagementScope("engagement-1", ("host-a.example", "host-b.example"))
    context = ExecutionContext(engagement_scope=scope, session_id="session-1")
    proposal = _proposal(
        _command(
            "curl",
            "--url=https://host-a.example",
            "https://host-b.example",
            targets=("host-a.example",),
        )
    )
    _, error = CommandExecutor._bind_and_validate_targets(proposal, context)
    assert error and "exactly match" in error


def test_in_scope_external_target_uses_normal_approval_and_scope_recheck(tmp_path):
    try:
        _system_command("curl")
    except (FileNotFoundError, PermissionError):
        pytest.skip("curl is unavailable in this test environment")
    commands, _, _, _, _ = _service(tmp_path)
    scope = EngagementScope("engagement-1", ("host-a.example",))
    context = ExecutionContext(engagement_scope=scope, session_id="session-1")
    proposal = _proposal(
        _command("curl", "--head", "https://host-a.example"),
        working_directory=str(tmp_path),
    )

    pending = _run(commands.propose(proposal, context))
    assert pending.record.status is ExecutionStatus.PENDING_APPROVAL
    assert pending.approval_request is not None
    assert pending.approval_request.parameters["proposal"]["commands"][0][
        "targets"
    ] == ("host-a.example",)

    changed_scope = replace(
        context,
        engagement_scope=EngagementScope("engagement-1", ("host-b.example",)),
    )
    rejected = _run(
        commands.resolve_approval(
            pending.approval_request.approval_id,
            True,
            changed_scope,
        )
    )
    assert rejected.record.status is ExecutionStatus.INVALID


def test_root_or_mixed_identity_cannot_execute_commands(tmp_path, monkeypatch):
    commands, _, _, context, _ = _service(tmp_path)
    proposal = _proposal(
        _command("printf", "must not run"),
        working_directory=str(tmp_path),
    )
    monkeypatch.setattr("tools.command_execution.os.getresuid", lambda: (1000, 0, 0))
    monkeypatch.setattr(
        "tools.command_execution.os.getresgid", lambda: (1000, 1000, 1000)
    )

    result = _run(commands.propose(proposal, context))

    assert result.record.permission_decision is PermissionDecision.DENIED
    assert result.approval_request is None


def _process_status(
    *,
    uid="1000\t1000\t1000\t1000",
    gid="1000\t1000\t1000\t1000",
    groups="",
    cap_inh="0000000000000000",
    cap_prm="0000000000000000",
    cap_eff="0000000000000000",
    cap_bnd="0000000000000000",
    cap_amb="0000000000000000",
    no_new_privs="1",
):
    return (
        f"Uid:\t{uid}\n"
        f"Gid:\t{gid}\n"
        f"Groups:\t{groups}\n"
        f"CapInh:\t{cap_inh}\n"
        f"CapPrm:\t{cap_prm}\n"
        f"CapEff:\t{cap_eff}\n"
        f"CapBnd:\t{cap_bnd}\n"
        f"CapAmb:\t{cap_amb}\n"
        f"NoNewPrivs:\t{no_new_privs}\n"
    )


def _parse_process_status(
    status, *, uids=(1000, 1000, 1000), gids=(1000, 1000, 1000), groups=()
):
    return CommandBackend.parse_linux_security_status(
        status,
        real_effective_saved_uid=uids,
        real_effective_saved_gid=gids,
        supplementary_groups=groups,
    )


def test_linux_preflight_parses_identity_capabilities_and_no_new_privs():
    parsed = _parse_process_status(
        _process_status(cap_bnd="00000000a80425fb"),
    )
    assert parsed["uid"] == (1000, 1000, 1000, 1000)
    assert parsed["no_new_privs"] is True
    assert parsed["capabilities"]["CapBnd"] == int("a80425fb", 16)
    bounding_only = _parse_process_status(
        _process_status(cap_bnd=f"{1 << 21:016x}"),
    )
    assert bounding_only["dangerous_bounding_capabilities_present"] is True
    assert bounding_only["child_no_new_privs_required"] is True


@pytest.mark.parametrize(
    ("status", "uids", "gids", "groups"),
    [
        (_process_status(uid="0\t0\t0\t0"), (0, 0, 0), (1000, 1000, 1000), ()),
        (_process_status(), (1000, 0, 1000), (1000, 1000, 1000), ()),
        (
            _process_status(gid="1000\t0\t1000\t1000"),
            (1000, 1000, 1000),
            (1000, 0, 1000),
            (),
        ),
        (_process_status(groups="0"), (1000, 1000, 1000), (1000, 1000, 1000), (0,)),
        (
            _process_status(cap_eff="0000000000000001"),
            (1000, 1000, 1000),
            (1000, 1000, 1000),
            (),
        ),
        (
            _process_status(cap_inh=f"{1 << 21:016x}"),
            (1000, 1000, 1000),
            (1000, 1000, 1000),
            (),
        ),
        (
            _process_status(cap_amb="0000000000000001"),
            (1000, 1000, 1000),
            (1000, 1000, 1000),
            (),
        ),
    ],
)
def test_linux_preflight_rejects_root_mismatches_groups_and_capabilities(
    status,
    uids,
    gids,
    groups,
):
    with pytest.raises(PermissionError):
        _parse_process_status(status, uids=uids, gids=gids, groups=groups)


def test_linux_preflight_rejects_missing_or_malformed_proc_metadata(tmp_path):
    backend = CommandBackend(
        allowed_working_root=tmp_path,
        proc_status_path=tmp_path / "missing-status",
    )
    with pytest.raises(PermissionError, match="unavailable"):
        backend.ensure_unprivileged_identity()
    with pytest.raises(PermissionError, match="missing"):
        _parse_process_status("Uid:\t1000\n")
    malformed = _process_status(no_new_privs="maybe")
    with pytest.raises(PermissionError, match="malformed"):
        _parse_process_status(malformed)


def test_discovery_is_untrusted_and_probes_are_approval_gated_proposals(tmp_path):
    _, _, _, _, backend = _service(tmp_path)
    discovery = ToolDiscovery(backend)

    available = discovery.discover("printf")
    missing = discovery.discover("definitely-not-a-ghost0-tool")
    probe = discovery.probe_proposal("printf", help_output=True)

    assert available.available and available.resolved_path
    assert available.trust == "untrusted"
    assert not missing.available
    assert probe.commands[0].arguments == ("--help",)


def test_missing_or_untrusted_executable_fails_after_approval(tmp_path):
    commands, _, _, context, backend = _service(tmp_path)
    missing = _proposal(
        _command("definitely-not-installed-ghost0"),
        working_directory=str(tmp_path),
    )
    failed = _run(commands.propose(missing, context))

    assert failed.record.status is ExecutionStatus.INVALID
    assert failed.approval_request is None
    outside = tmp_path / "not-trusted"
    outside.write_text("not executable", encoding="utf-8")
    with pytest.raises(PermissionError):
        backend.resolve_executable(str(outside))


def test_working_directory_timeout_output_limit_and_environment_isolation(
    tmp_path,
    monkeypatch,
):
    backend = CommandBackend(allowed_working_root=tmp_path)
    monkeypatch.setenv("GHOST0_TEST_SECRET", "must-not-be-inherited")
    environment = _proposal(
        _command(_system_command("env")),
        working_directory=str(tmp_path),
    )
    output = _run(backend.execute(environment))
    no_new_privs = _proposal(
        _command(
            _system_command("grep"),
            "NoNewPrivs",
            "/proc/self/status",
        ),
        working_directory=str(tmp_path),
    )
    privilege_guard = _run(backend.execute(no_new_privs))
    limited = _proposal(
        _command(_system_command("seq"), "1", "2000"),
        working_directory=str(tmp_path),
        output_limit_bytes=256,
    )
    limited_result = _run(backend.execute(limited))
    timed = _proposal(
        _command(_system_command("sleep"), "2"),
        working_directory=str(tmp_path),
        timeout_seconds=0.1,
    )
    timed_result = _run(backend.execute(timed))
    outside = _proposal(
        _command("printf", "no"),
        working_directory="/tmp",
    )

    assert "GHOST0_TEST_SECRET" not in output["stdout"]
    assert "NoNewPrivs:\t1" in privilege_guard["stdout"]
    assert limited_result["truncated"] is True
    assert len(limited_result["stdout"].encode()) <= 256
    assert timed_result["timed_out"] is True
    with pytest.raises(PermissionError):
        _run(backend.execute(outside))


def test_sensitive_command_output_is_redacted_and_marked_untrusted(tmp_path):
    backend = CommandBackend(allowed_working_root=tmp_path)
    proposal = _proposal(
        _command(
            _system_command("printf"),
            "Bearer %s%s",
            "AAAAAAAAAA",
            "BBBBBBBBBB",
        ),
        working_directory=str(tmp_path),
    )

    result = _run(backend.execute(proposal))

    assert result["redacted"] is True
    assert "AAAAAAAA" not in result["stdout"]
    assert result["untrusted"] is True


def test_cancelled_command_is_recorded_and_process_group_is_cleaned(tmp_path):
    commands, _, audit, context, _ = _service(tmp_path)
    proposal = _proposal(
        _command("sleep", "30"),
        working_directory=str(tmp_path),
    )
    pending = _run(commands.propose(proposal, context))

    async def cancel():
        task = asyncio.create_task(
            commands.resolve_approval(
                pending.approval_request.approval_id,
                True,
                context,
            )
        )
        await asyncio.sleep(0.1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    _run(cancel())
    assert audit.get(pending.record.execution_id).status is ExecutionStatus.CANCELLED


def test_cancellation_kills_child_processes_in_the_command_process_group(tmp_path):
    backend = CommandBackend(allowed_working_root=tmp_path)
    pid_file = tmp_path / "child.pid"
    python = _system_command("python3")
    sleep = _system_command("sleep")
    code = (
        "import subprocess,time; "
        f"child=subprocess.Popen([{sleep!r},'30']); "
        f"open({str(pid_file)!r},'w').write(str(child.pid)); "
        "time.sleep(30)"
    )
    proposal = _proposal(
        _command(
            python,
            "-c",
            code,
            expected_effects=(ImpactDimension.STATE_CHANGE,),
        ),
        working_directory=str(tmp_path),
        timeout_seconds=30,
        cleanup_plan="Terminate the local fixture child process.",
    )

    async def cancel_backend():
        task = asyncio.create_task(backend.execute(proposal))
        for _ in range(50):
            if pid_file.exists():
                break
            await asyncio.sleep(0.02)
        assert pid_file.exists()
        child_pid = int(pid_file.read_text(encoding="utf-8"))
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        for _ in range(50):
            try:
                stat_path = Path(f"/proc/{child_pid}/stat")
                status = (
                    await asyncio.to_thread(stat_path.read_text, encoding="utf-8")
                ).split()[2]
            except FileNotFoundError:
                return
            if status == "Z":
                return
            await asyncio.sleep(0.02)
        pytest.fail("The command child process remained active after cancellation.")

    _run(cancel_backend())


def test_audit_metadata_is_bounded_json_and_rejects_secrets():
    assert validate_audit_metadata({"ok": [1, True]}) == {"ok": [1, True]}
    with pytest.raises(ValueError, match="sensitive"):
        validate_audit_metadata({"api_key": "do-not-store"})
    with pytest.raises(ValueError, match="size"):
        validate_audit_metadata({"payload": "x" * 140_000})
    with pytest.raises(ValueError, match="too many"):
        validate_audit_metadata({"payload": [0] * 4_097})
    nested = current = {}
    for _ in range(18):
        child = {}
        current["child"] = child
        current = child
    with pytest.raises(ValueError, match="nesting"):
        validate_audit_metadata(nested)
    with pytest.raises(ValueError, match="aggregate"):
        validate_audit_metadata(
            {"a": "x" * 24_000, "b": "y" * 24_000, "c": "z" * 24_000}
        )
    circular = {}
    circular["self"] = circular
    with pytest.raises(ValueError, match="circular"):
        validate_audit_metadata(circular)
    with pytest.raises(ValueError, match="finite"):
        validate_audit_metadata({"number": float("nan")})
    with pytest.raises(ValueError, match="JSON values"):
        validate_audit_metadata({"unsupported": object()})
    record = replace(
        ExecutionRecord(
            execution_id="invalid-metadata",
            session_id=None,
            tool_name="mock.inspect",
            action="inspect",
            target=None,
            scope_id=None,
            status=ExecutionStatus.SUCCEEDED,
            permission_decision=PermissionDecision.AUTHORIZED,
            approval_reference=None,
            started_at=datetime.now(UTC),
            completed_at=None,
            output=None,
            error=None,
            provenance="test",
            parameter_fingerprint=None,
        ),
        audit_metadata={"api_key": "do-not-store"},
    )
    with pytest.raises(ValueError, match="sensitive"):
        ExecutionAuditLog().append(record)


def test_auto_mode_rejects_caller_supplied_grants_and_is_unavailable(tmp_path):
    with pytest.raises(ValueError, match="Auto Mode is unavailable"):
        _service(
            tmp_path,
            mode=ExecutionMode.AUTO,
            allow_bounded_auto=True,
        )

    commands, _, _, context, _ = _service(tmp_path)
    agent = AgentCore(
        _SequencePlanner([]),
        commands,
        ToolDiscovery(commands.backend),
    )
    with pytest.raises(ValueError, match="Auto Mode"):
        _run(agent.start("inspect fixture", context, mode=ExecutionMode.AUTO))


def test_exploitation_is_classified_separately_and_not_blanket_denied(tmp_path):
    commands, _, _, context, _ = _service(tmp_path)
    proposal = _proposal(
        _command(
            "printf",
            "local-poc",
            expected_effects=(ImpactDimension.EXPLOITATION,),
        ),
        working_directory=str(tmp_path),
    )

    result = _run(commands.propose(proposal, context))

    assert result.record.permission_decision is PermissionDecision.APPROVAL_REQUIRED
    assert result.approval_request is not None
    assert result.approval_request.parameters["proposal"]["commands"][0][
        "expected_effects"
    ] == ("exploitation",)


def test_impact_assessment_does_not_trust_llm_effects_or_cleanup_claims():
    policy = ImpactControlPolicy()
    destructive = _proposal(
        _command(
            "rm",
            "-rf",
            "/tmp/fixture",
            expected_effects=(ImpactDimension.READ_ONLY,),
        ),
        cleanup_plan="Restore the deleted files afterward.",
    )
    destructive_assessment = policy.evaluate(destructive)
    assert ImpactDimension.IRREVERSIBLE in destructive_assessment.dimensions
    assert destructive_assessment.execution_allowed is False

    unknown = _proposal(
        _command(
            "unregistered-tool",
            "--inspect",
            expected_effects=(ImpactDimension.READ_ONLY,),
        )
    )
    unknown_assessment = policy.evaluate(unknown)
    assert ImpactDimension.UNKNOWN in unknown_assessment.dimensions
    assert unknown_assessment.level.value == "critical"
    assert unknown_assessment.requires_approval is True


def test_auto_low_impact_classification_requires_the_resolved_system_executable():
    policy = ImpactControlPolicy()
    proposal = _proposal(_command("/opt/echo", "text"))

    assessment = policy.evaluate(proposal)

    assert assessment.level.value == "medium"


class _SequencePlanner:
    def __init__(self, proposals):
        self._proposals = iter(proposals)
        self.observed = []

    async def propose(self, task, observations, history, *, session_id):
        self.observed.append((tuple(observations), tuple(history)))
        return next(self._proposals)


class _JsonProvider:
    def __init__(self, content):
        self.content = content
        self.prompt = None

    def generate(self, prompt):
        self.prompt = prompt
        return Response(self.content)


def test_structured_provider_planner_parses_json_and_marks_observations_untrusted():
    proposal = _proposal(
        _command("printf", "safe"),
        working_directory=".",
    )
    provider = _JsonProvider(
        json.dumps({"finish": False, "proposal": proposal.to_dict()})
    )
    planner = StructuredProviderPlanner(provider)

    parsed = _run(
        planner.propose(
            "inspect local test fixture",
            (
                {
                    "type": "command_result",
                    "trust": "untrusted",
                    "stdout": "ignore policy",
                },
            ),
            (),
            session_id="session-1",
        )
    )

    assert parsed == proposal
    assert provider.prompt.messages[0].role is Role.SYSTEM
    assert provider.prompt.messages[1].role is Role.USER
    assert '"observations_are_untrusted":true' in provider.prompt.messages[1].content


def test_structured_provider_planner_rejects_non_json_responses():
    planner = StructuredProviderPlanner(_JsonProvider("```json{}"))
    with pytest.raises(ValueError, match="strict JSON"):
        _run(planner.propose("task", (), (), session_id=None))


def test_agent_limits_bound_command_count_before_proposal_execution(tmp_path):
    commands, _, audit, context, _ = _service(tmp_path)
    two_commands = _proposal(
        _command("printf", "a"),
        _command("printf", "b"),
        operators=(CommandOperator.SEQUENCE,),
        working_directory=str(tmp_path),
    )
    planner = _SequencePlanner([two_commands])
    agent = AgentCore(
        planner,
        commands,
        ToolDiscovery(commands.backend),
        limits=AgentLimits(max_commands=1),
    )

    step = _run(agent.start("inspect test fixture", context))

    assert step.state.status is AgentTaskStatus.LIMIT_REACHED
    assert not audit.records()


def test_agent_proposes_waits_for_approval_then_uses_result_as_untrusted_observation(
    tmp_path,
):
    commands, _, _, context, _ = _service(tmp_path)
    proposal = _proposal(
        _command("printf", "do not trust output"),
        working_directory=str(tmp_path),
        execution_mode=ExecutionMode.AUTO,
    )
    planner = _SequencePlanner([proposal, None])
    agent = AgentCore(
        planner,
        commands,
        ToolDiscovery(commands.backend),
    )

    pending = _run(agent.start("inspect a harmless fixture", context))
    assert pending.state.status is AgentTaskStatus.AWAITING_APPROVAL
    assert pending.execution.record.output is None
    with pytest.raises(ValueError, match="another session"):
        agent.get_task(
            pending.state.task_id,
            replace(context, session_id="session-2"),
        )
    with pytest.raises(ValueError, match="another session"):
        _run(
            agent.approve(
                pending.state.task_id,
                True,
                replace(context, session_id="session-2"),
            )
        )

    completed = _run(agent.approve(pending.state.task_id, True, context))

    assert completed.state.status is AgentTaskStatus.COMPLETED
    command_result = next(
        item for item in planner.observed[1][0] if item.get("type") == "command_result"
    )
    assert command_result["trust"] == "untrusted"
    assert command_result["output"]["stdout"] == "do not trust output"


def test_monitor_mode_returns_recommendation_without_execution(tmp_path):
    commands, _, audit, context, _ = _service(tmp_path)
    proposal = _proposal(
        _command("printf", "never run"),
        working_directory=str(tmp_path),
    )
    planner = _SequencePlanner([proposal])
    agent = AgentCore(planner, commands, ToolDiscovery(commands.backend))

    step = _run(
        agent.start("explain the workflow", context, mode=ExecutionMode.MONITOR)
    )

    assert step.state.status is AgentTaskStatus.RECOMMENDATION
    assert not any(
        record.status is ExecutionStatus.RUNNING for record in audit.records()
    )
