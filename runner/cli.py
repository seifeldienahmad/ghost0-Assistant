import asyncio
import shlex
import sys

from agentic.agent import AgentStep, AgentTaskStatus
from core.interfaces import ProviderError
from pipeline import Pipeline
from tools.command_execution import ExecutionMode
from tools.contracts import ExecutionContext

from .session import Session


def run_cli(
    pipeline: Pipeline,
    session: Session | None = None,
    store: object | None = None,
) -> None:
    session = session or Session(pipeline)

    try:
        while True:
            try:
                user_input = input("0xdaphantom)").strip()
            except (EOFError, KeyboardInterrupt):
                break

            if user_input.lower() in {"exit", "quit", "kill"}:
                break

            if not user_input:
                continue

            if user_input.startswith("/agent"):
                try:
                    _run_agent_command(session, user_input)
                except KeyboardInterrupt:
                    sys.stderr.write("\nAgent task interrupted.\n")
                    sys.stderr.flush()
                except (
                    ProviderError,
                    RuntimeError,
                    ValueError,
                    TimeoutError,
                    OSError,
                ) as error:
                    sys.stderr.write(f"\nAgent task failed: {error}\n")
                    sys.stderr.flush()
                continue

            stream = session.send_stream(user_input)
            pending = ""
            sys.stdout.write("\nghost0) ")
            sys.stdout.flush()
            try:
                for chunk in stream:
                    pending += chunk
                    last_boundary = max(
                        (
                            index
                            for index, character in enumerate(pending)
                            if character.isspace()
                        ),
                        default=-1,
                    )
                    if last_boundary >= 0:
                        sys.stdout.write(pending[: last_boundary + 1])
                        sys.stdout.flush()
                        pending = pending[last_boundary + 1 :]
                if pending:
                    sys.stdout.write(pending)
                sys.stdout.write("\n\n")
                sys.stdout.flush()
            except KeyboardInterrupt:
                sys.stderr.write("\nResponse stream interrupted.\n")
                sys.stderr.flush()
            except (
                ProviderError,
                RuntimeError,
                ValueError,
                TimeoutError,
                OSError,
            ) as error:
                sys.stderr.write(f"\nResponse stream failed: {error}\n")
                sys.stderr.flush()
            finally:
                close = getattr(stream, "close", None)
                if callable(close):
                    close()
    finally:
        pipeline.close()
        close_store = getattr(store, "close", None)
        if callable(close_store):
            close_store()


def _run_agent_command(session: Session, user_input: str) -> None:
    parts = user_input.split(maxsplit=2)
    if len(parts) < 2:
        sys.stderr.write("Usage: /agent [manual|monitor] <task>\n")
        return
    mode_text = parts[1].lower()
    if mode_text == "auto":
        sys.stderr.write(
            "Auto Mode is unavailable until trusted bounded grant issuance and revocation are implemented.\n"
        )
        return
    if mode_text in {"manual", "monitor"}:
        if len(parts) != 3 or not parts[2].strip():
            sys.stderr.write("Usage: /agent [manual|monitor] <task>\n")
            return
        mode = ExecutionMode(mode_text)
        task = parts[2]
    else:
        mode = ExecutionMode.MANUAL
        task = user_input[len("/agent") :].strip()
        if not task:
            sys.stderr.write("Usage: /agent [manual|monitor] <task>\n")
            return
    context = ExecutionContext()
    asyncio.run(_interact_with_agent(session, task, mode, context))


async def _interact_with_agent(
    session: Session,
    task: str,
    mode: ExecutionMode,
    context: ExecutionContext,
) -> None:
    step = await session.start_agent_task(task, context, mode=mode)
    _display_agent_step(step)
    while step.state.status is AgentTaskStatus.AWAITING_APPROVAL:
        preview = step.approval_preview or "Approval preview is unavailable."
        sys.stdout.write(f"\n{preview}\n")
        try:
            answer = input("Approve this exact operation? [y/N] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            answer = "n"
        step = await session.approve_agent_task(
            step.state.task_id,
            answer in {"y", "yes"},
            context,
        )
        _display_agent_step(step)


def _display_agent_step(step: AgentStep) -> None:
    sys.stdout.write(f"\nAgent task {step.state.task_id}: {step.state.status.value}\n")
    if step.state.reason:
        sys.stdout.write(f"{step.state.reason}\n")
    for observation in step.state.observations:
        if observation.get("type") == "recommendation":
            proposal = observation.get("proposal", {})
            if isinstance(proposal, dict):
                sys.stdout.write("Suggested operation (not executed):\n")
                for index, command in enumerate(proposal.get("commands", []), 1):
                    if isinstance(command, dict):
                        sys.stdout.write(
                            f"  {index}. {_terminal_safe(shlex.join((command.get('executable', ''), *command.get('arguments', []))))}\n"
                        )
    if step.execution is not None and step.execution.record.output:
        output = step.execution.record.output
        sys.stdout.write("Command output (untrusted):\n")
        for key in ("stdout", "stderr"):
            value = output.get(key)
            if isinstance(value, str) and value:
                sys.stdout.write(f"{key}: {_terminal_safe(value[:8192])}\n")
        sys.stdout.write(f"exit code: {output.get('exit_code')}\n")
    sys.stdout.flush()


def _terminal_safe(value: str) -> str:
    return "".join(
        character
        if character in "\n\t" or 32 <= ord(character) < 127
        else f"\\x{ord(character):02x}"
        for character in value
    )
