from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import re
import shlex
import shutil
import signal
import stat
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import Any, Protocol
from urllib.parse import urlsplit
from uuid import uuid4

from security.secret_detection import contains_sensitive_material

from .audit_metadata import validate_audit_metadata
from .contracts import (
    ApprovalRequest,
    AuthorizationRequirements,
    EngagementScope,
    ExecutionContext,
    ExecutionRecord,
    ExecutionStatus,
    PermissionDecision,
    Tool,
    ToolContract,
    ToolExecutionResult,
    ToolRequest,
    ToolRisk,
)
from .executor import ToolExecutor
from .registry import ToolRegistry

_PRIVILEGE_LAUNCHERS = frozenset(
    {"sudo", "su", "doas", "pkexec", "runuser", "setpriv", "chroot", "gksu"}
)
_LOW_IMPACT_LOCAL_COMMANDS = frozenset({"printf", "echo", "true", "false", "pwd"})
_LOCAL_EXECUTABLES = frozenset(
    {
        "printf",
        "echo",
        "true",
        "false",
        "pwd",
        "ls",
        "cat",
        "head",
        "tail",
        "wc",
        "grep",
        "cut",
        "sort",
        "uniq",
        "tr",
        "stat",
        "file",
        "uname",
        "id",
        "whoami",
        "date",
        "which",
        "tee",
        "rm",
        "rmdir",
        "mkdir",
        "touch",
        "truncate",
    }
)
_NETWORK_TARGET_EXECUTABLES = frozenset(
    {
        "nmap",
        "masscan",
        "ping",
        "ping6",
        "curl",
        "wget",
        "dig",
        "host",
        "nslookup",
        "whois",
        "nc",
        "netcat",
        "ncat",
        "sqlmap",
        "nikto",
    }
)


class CommandValidationError(ValueError):
    pass


class ExecutionMode(StrEnum):
    MANUAL = "manual"
    AUTO = "auto"
    MONITOR = "monitor"


class CommandOperator(StrEnum):
    SEQUENCE = ";"
    AND = "&&"
    OR = "||"
    PIPE = "|"


class ImpactDimension(StrEnum):
    UNKNOWN = "unknown"
    READ_ONLY = "read_only"
    VULNERABILITY_VALIDATION = "vulnerability_validation"
    EXPLOITATION = "exploitation"
    AUTHENTICATION_TESTING = "authentication_testing"
    AUTHORIZATION_TESTING = "authorization_testing"
    CONTROLLED_ACCESS_VERIFICATION = "controlled_access_verification"
    SENSITIVE_DATA_ACCESS = "sensitive_data_access"
    STATE_CHANGE = "state_change"
    SERVICE_DISRUPTION = "service_disruption"
    RESOURCE_CONSUMPTION = "resource_consumption"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    PERSISTENCE = "persistence"
    LATERAL_MOVEMENT = "lateral_movement"
    IRREVERSIBLE = "irreversible"


class FilesystemAccessKind(StrEnum):
    NONE = "none"
    WORKSPACE_READ = "workspace_read"
    SENSITIVE_READ = "sensitive_read"
    WRITE = "write"
    DELETE = "delete"
    UNKNOWN = "unknown"


_SHELLS = frozenset({"sh", "bash", "dash", "ash", "zsh", "fish", "csh", "tcsh", "ksh"})
_SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_ENVIRONMENT_KEYS = frozenset({"LANG", "LC_ALL", "TERM", "TZ"})
_LOW_IMPACT_EXECUTABLES = frozenset(
    str(Path(path).resolve())
    for name in _LOW_IMPACT_LOCAL_COMMANDS
    if (path := shutil.which(name, path=_SAFE_PATH)) is not None
)
_TOOL_NAME = "os.command"
_COMMAND_TIMEOUT_MAX = 300.0
_OUTPUT_LIMIT_MAX = 1_048_576
_PROPOSAL_JSON_LIMIT = 32_768
_CAPABILITY_BITS = {
    "CAP_SYS_ADMIN": 21,
    "CAP_SYS_PTRACE": 19,
    "CAP_SYS_MODULE": 16,
    "CAP_SYS_RAWIO": 17,
    "CAP_NET_ADMIN": 12,
    "CAP_SYS_BOOT": 22,
    "CAP_SYS_TIME": 25,
    "CAP_BPF": 39,
    "CAP_MAC_ADMIN": 33,
    "CAP_MAC_OVERRIDE": 32,
    "CAP_CHECKPOINT_RESTORE": 40,
    "CAP_PERFMON": 38,
}
_DANGEROUS_BOUNDING_CAPS = sum(1 << bit for bit in _CAPABILITY_BITS.values())


@dataclass(frozen=True, slots=True)
class ProposedCommand:
    executable: str
    arguments: tuple[str, ...] = ()
    purpose: str = ""
    expected_outputs: tuple[str, ...] = ()
    expected_effects: tuple[ImpactDimension, ...] = ()
    target: str | None = None
    targets: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _validate_word(self.executable, "executable", max_length=512)
        if not isinstance(self.arguments, tuple) or any(
            not isinstance(value, str)
            or any(ord(character) < 32 or ord(character) == 127 for character in value)
            or len(value) > 8192
            for value in self.arguments
        ):
            raise CommandValidationError("Command arguments must be bounded strings.")
        if len(self.arguments) > 256:
            raise CommandValidationError("A command may contain at most 256 arguments.")
        _validate_text(self.purpose, "command purpose", 1024, allow_empty=False)
        if (
            not isinstance(self.expected_outputs, tuple)
            or len(self.expected_outputs) > 16
        ):
            raise CommandValidationError("Expected outputs must be a bounded list.")
        for item in self.expected_outputs:
            _validate_text(item, "expected output", 512, allow_empty=False)
        if not isinstance(self.expected_effects, tuple) or any(
            not isinstance(value, ImpactDimension) for value in self.expected_effects
        ):
            raise CommandValidationError("Command effects are invalid.")
        if self.target is not None:
            _validate_text(self.target, "target", 512, allow_empty=False)
        if not isinstance(self.targets, tuple) or len(self.targets) > 32:
            raise CommandValidationError("Target bindings must be a bounded list.")
        for item in self.targets:
            _validate_text(item, "target", 512, allow_empty=False)
        if len(set(self.declared_targets)) != len(self.declared_targets):
            raise CommandValidationError("Target bindings contain duplicates.")

    @property
    def declared_targets(self) -> tuple[str, ...]:
        return ((self.target,) if self.target is not None else ()) + self.targets

    def to_dict(self) -> dict[str, Any]:
        return {
            "executable": self.executable,
            "arguments": list(self.arguments),
            "purpose": self.purpose,
            "expected_outputs": list(self.expected_outputs),
            "expected_effects": [effect.value for effect in self.expected_effects],
            "target": self.target,
            "targets": list(self.targets),
        }


@dataclass(frozen=True, slots=True)
class CommandProposal:
    commands: tuple[ProposedCommand, ...]
    operators: tuple[CommandOperator, ...] = ()
    task_context: str = ""
    working_directory: str = "."
    environment: Mapping[str, str] = field(default_factory=dict)
    requested_privileges: tuple[str, ...] = ()
    timeout_seconds: float = 30.0
    output_limit_bytes: int = 65_536
    reversible: bool = True
    cleanup_plan: str = ""
    execution_mode: ExecutionMode = ExecutionMode.MANUAL

    def __post_init__(self) -> None:
        if not isinstance(self.commands, tuple) or not self.commands:
            raise CommandValidationError(
                "A proposal must contain at least one command."
            )
        if len(self.commands) > 16 or any(
            not isinstance(command, ProposedCommand) for command in self.commands
        ):
            raise CommandValidationError("A proposal contains invalid commands.")
        if (
            not isinstance(self.operators, tuple)
            or len(self.operators) != len(self.commands) - 1
        ):
            raise CommandValidationError(
                "The operator count must be one less than the command count."
            )
        if any(
            not isinstance(operator, CommandOperator) for operator in self.operators
        ):
            raise CommandValidationError("Unsupported or ambiguous chain operator.")
        _validate_text(self.task_context, "task context", 4096)
        _validate_text(self.working_directory, "working directory", 4096, False)
        if not isinstance(self.environment, Mapping):
            raise CommandValidationError("Environment requirements must be an object.")
        if any(
            key not in _ENVIRONMENT_KEYS or not isinstance(value, str)
            for key, value in self.environment.items()
        ):
            raise CommandValidationError(
                "Only bounded LANG, LC_ALL, TERM, and TZ overrides are supported."
            )
        for value in self.environment.values():
            _validate_text(value, "environment value", 256)
        object.__setattr__(
            self,
            "environment",
            MappingProxyType(dict(sorted(self.environment.items()))),
        )
        if not isinstance(self.requested_privileges, tuple) or any(
            not isinstance(item, str) or not item.strip()
            for item in self.requested_privileges
        ):
            raise CommandValidationError("Requested privileges are invalid.")
        if type(self.reversible) is not bool:
            raise CommandValidationError("Reversibility must be explicit.")
        _validate_text(self.cleanup_plan, "cleanup plan", 2048)
        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, (int, float))
            or not 0 < self.timeout_seconds <= _COMMAND_TIMEOUT_MAX
        ):
            raise CommandValidationError("Timeout is outside the supported range.")
        if (
            type(self.output_limit_bytes) is not int
            or not 1 <= self.output_limit_bytes <= _OUTPUT_LIMIT_MAX
        ):
            raise CommandValidationError("Output limit is outside the supported range.")
        if not isinstance(self.execution_mode, ExecutionMode):
            raise CommandValidationError("Execution mode is invalid.")

        encoded = json.dumps(
            self.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
        if len(encoded) > _PROPOSAL_JSON_LIMIT:
            raise CommandValidationError("The canonical proposal is too large.")
        if contains_sensitive_material(self.to_dict()):
            raise CommandValidationError(
                "Secret-like command arguments are not accepted; use a protected input mechanism."
            )

    @property
    def is_chain(self) -> bool:
        return len(self.commands) > 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "commands": [command.to_dict() for command in self.commands],
            "operators": [operator.value for operator in self.operators],
            "task_context": self.task_context,
            "working_directory": self.working_directory,
            "environment": dict(self.environment),
            "requested_privileges": list(self.requested_privileges),
            "timeout_seconds": float(self.timeout_seconds),
            "output_limit_bytes": self.output_limit_bytes,
            "reversible": self.reversible,
            "cleanup_plan": self.cleanup_plan,
            "execution_mode": self.execution_mode.value,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> CommandProposal:
        if set(value) != {
            "commands",
            "operators",
            "task_context",
            "working_directory",
            "environment",
            "requested_privileges",
            "timeout_seconds",
            "output_limit_bytes",
            "reversible",
            "cleanup_plan",
            "execution_mode",
        }:
            raise CommandValidationError("Proposal fields are incomplete or unknown.")
        if not isinstance(value["commands"], (list, tuple)) or not isinstance(
            value["operators"], (list, tuple)
        ):
            raise CommandValidationError("Commands and operators must be arrays.")
        if not isinstance(value["environment"], Mapping) or not isinstance(
            value["requested_privileges"], (list, tuple)
        ):
            raise CommandValidationError(
                "Environment and privilege fields are invalid."
            )
        try:
            command_values = value["commands"]
            command_fields = {
                "executable",
                "arguments",
                "purpose",
                "expected_outputs",
                "expected_effects",
                "target",
                "targets",
            }
            if any(
                not isinstance(item, Mapping)
                or set(item) != command_fields
                or not isinstance(item["arguments"], (list, tuple))
                or not isinstance(item["expected_outputs"], (list, tuple))
                or not isinstance(item["expected_effects"], (list, tuple))
                or not isinstance(item["targets"], (list, tuple))
                for item in command_values
            ):
                raise CommandValidationError(
                    "Command fields are incomplete or unknown."
                )
            commands = tuple(
                ProposedCommand(
                    executable=item["executable"],
                    arguments=tuple(item["arguments"]),
                    purpose=item["purpose"],
                    expected_outputs=tuple(item["expected_outputs"]),
                    expected_effects=tuple(
                        ImpactDimension(effect) for effect in item["expected_effects"]
                    ),
                    target=item["target"],
                    targets=tuple(item["targets"]),
                )
                for item in command_values
            )
            return cls(
                commands=commands,
                operators=tuple(CommandOperator(item) for item in value["operators"]),
                task_context=value["task_context"],
                working_directory=value["working_directory"],
                environment=value["environment"],
                requested_privileges=tuple(value["requested_privileges"]),
                timeout_seconds=value["timeout_seconds"],
                output_limit_bytes=value["output_limit_bytes"],
                reversible=value["reversible"],
                cleanup_plan=value["cleanup_plan"],
                execution_mode=ExecutionMode(value["execution_mode"]),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise CommandValidationError(
                "The structured proposal is invalid."
            ) from error


def parse_command_chain(
    command_line: str,
    *,
    purpose: str,
    task_context: str = "",
    working_directory: str = ".",
    timeout_seconds: float = 30.0,
    output_limit_bytes: int = 65_536,
) -> CommandProposal:
    if not isinstance(command_line, str) or not command_line.strip():
        raise CommandValidationError("A non-empty command line is required.")
    if len(command_line) > _PROPOSAL_JSON_LIMIT:
        raise CommandValidationError("Command line exceeds the parsing size limit.")
    lexer = shlex.shlex(command_line, posix=True, punctuation_chars=";&|<>")
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        tokens = list(lexer)
    except ValueError as error:
        raise CommandValidationError("Malformed quoting in command chain.") from error

    commands: list[ProposedCommand] = []
    operators: list[CommandOperator] = []
    words: list[str] = []
    for token in tokens:
        if token in {item.value for item in CommandOperator}:
            if not words:
                raise CommandValidationError("A chain operator has no left command.")
            if token == "|" and len(words) == 1 and words[0].endswith("&&"):
                raise CommandValidationError("Malformed chain operator.")
            _validate_shell_word_sequence(words)
            commands.append(
                ProposedCommand(words[0], tuple(words[1:]), purpose=purpose)
            )
            words.clear()
            operators.append(CommandOperator(token))
        elif token and all(character in ";&|<>" for character in token):
            raise CommandValidationError("Unsupported or ambiguous shell syntax.")
        elif any(character in token for character in ("$", "`", "(", ")")):
            raise CommandValidationError(
                "Command substitution and shell grouping are unsupported."
            )
        else:
            words.append(token)
    if not words:
        raise CommandValidationError("A chain cannot end with an operator.")
    _validate_shell_word_sequence(words)
    commands.append(ProposedCommand(words[0], tuple(words[1:]), purpose=purpose))
    return CommandProposal(
        commands=tuple(commands),
        operators=tuple(operators),
        task_context=task_context,
        working_directory=working_directory,
        timeout_seconds=timeout_seconds,
        output_limit_bytes=output_limit_bytes,
    )


def _validate_word(value: object, label: str, max_length: int) -> None:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > max_length
        or "\x00" in value
        or "\n" in value
        or "\r" in value
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise CommandValidationError(f"{label.capitalize()} is invalid.")


def _reject_nested_shell(command: ProposedCommand, resolved_path: str) -> None:
    executable = Path(resolved_path).name.lower()
    if executable in _SHELLS:
        raise PermissionError("Nested shell execution is not supported.")
    if (
        executable == "busybox"
        and command.arguments
        and Path(command.arguments[0]).name.lower() in _SHELLS
    ):
        raise PermissionError("Nested shell execution is not supported.")
    if executable == "env" and any(
        Path(argument).name.lower() in _SHELLS
        for argument in command.arguments
        if not argument.startswith("-")
    ):
        raise PermissionError("Nested shell execution is not supported.")


def _validate_shell_word_sequence(words: Sequence[str]) -> None:
    executable = Path(words[0]).name.lower()
    if executable in _SHELLS:
        raise CommandValidationError("Nested shell execution is not supported.")
    if (
        executable == "busybox"
        and len(words) > 1
        and Path(words[1]).name.lower() in _SHELLS
    ):
        raise CommandValidationError("Nested shell execution is not supported.")
    if executable == "env" and any(
        Path(argument).name.lower() in _SHELLS
        for argument in words[1:]
        if not argument.startswith("-")
    ):
        raise CommandValidationError("Nested shell execution is not supported.")


def _validate_text(
    value: object,
    label: str,
    max_length: int,
    allow_empty: bool = True,
) -> None:
    if (
        not isinstance(value, str)
        or (not allow_empty and not value.strip())
        or len(value) > max_length
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise CommandValidationError(f"{label.capitalize()} is invalid.")


@dataclass(frozen=True, slots=True)
class TargetResolution:
    targets: tuple[str, ...]
    classification: str


def _canonical_target(value: str) -> str:
    if not isinstance(value, str) or not value or value.strip() != value:
        raise CommandValidationError("A target is malformed or ambiguous.")
    if any(character in value for character in (",", "*", "?", "@", "\x00")):
        raise CommandValidationError("A target is malformed or ambiguous.")

    candidate = value
    port_suffix = ""
    if "://" in value:
        try:
            parsed = urlsplit(value)
            if (
                parsed.scheme.lower() not in {"http", "https", "ftp", "tcp"}
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.fragment
            ):
                raise ValueError
            port = parsed.port
            if port is not None:
                port_suffix = f":{port}"
            candidate = parsed.hostname
        except ValueError as error:
            raise CommandValidationError("A target URL is malformed.") from error
    elif value.startswith("[") and "]" in value:
        candidate = value[1 : value.index("]")]
        remainder = value[value.index("]") + 1 :]
        if remainder:
            if not remainder.startswith(":") or not remainder[1:].isdecimal():
                raise CommandValidationError("A target port is invalid.")
            port = int(remainder[1:])
            if not 1 <= port <= 65535:
                raise CommandValidationError("A target port is invalid.")
            port_suffix = f":{port}"
    elif value.count(":") == 1:
        host, separator, port = value.rpartition(":")
        if separator and port.isdecimal():
            if not 1 <= int(port) <= 65535:
                raise CommandValidationError("A target port is invalid.")
            candidate = host
            port_suffix = f":{int(port)}"

    candidate = candidate.rstrip(".")
    try:
        network = ipaddress.ip_network(candidate, strict=False)
    except ValueError:
        network = None
    if network is not None:
        if port_suffix:
            raise CommandValidationError("An IP network cannot include a port.")
        return str(network)
    try:
        normalized_host = ipaddress.ip_address(candidate).compressed.lower()
    except ValueError:
        try:
            ascii_host = candidate.encode("idna").decode("ascii").lower()
        except UnicodeError as error:
            raise CommandValidationError("A target hostname is malformed.") from error
        if (
            len(ascii_host) > 253
            or not ascii_host
            or any(
                not label
                or len(label) > 63
                or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
                for label in ascii_host.split(".")
            )
        ):
            raise CommandValidationError("A target hostname is malformed.")
        normalized_host = ascii_host
    if ":" in normalized_host and port_suffix:
        return f"[{normalized_host}]{port_suffix}"
    return normalized_host + port_suffix


def _target_from_argument(value: str) -> str | None:
    candidate = value.split("=", 1)[-1] if "=" in value else value
    if "://" in candidate:
        return _canonical_target(candidate)
    if candidate.startswith(("@", "-")):
        return None
    if candidate.isdecimal():
        return None
    try:
        return _canonical_target(candidate)
    except CommandValidationError:
        return None


def _parse_option_targets(
    arguments: Sequence[str],
    *,
    value_options: Mapping[str, str] | None = None,
    flag_options: frozenset[str] = frozenset(),
    positional_targets: bool = True,
    assignment_options: frozenset[str] = frozenset(),
    comma_separated_positional_targets: bool = False,
) -> tuple[str, ...]:
    value_options = value_options or {}
    targets: list[str] = []
    index = 0
    positional_only = False
    while index < len(arguments):
        argument = arguments[index]
        if argument == "--":
            positional_only = True
            index += 1
            continue
        if not positional_only and argument in value_options:
            meaning = value_options[argument]
            index += 1
            if index >= len(arguments):
                raise CommandValidationError(
                    f"Target parsing cannot resolve value for {argument}."
                )
            value = arguments[index]
            if meaning == "target":
                targets.append(_canonical_target(value))
            elif meaning == "targets":
                split_targets = value.split(",")
                if len(split_targets) > 32 or any(not item for item in split_targets):
                    raise CommandValidationError("A target list is malformed.")
                targets.extend(_canonical_target(item) for item in split_targets)
            elif meaning == "url":
                targets.append(_canonical_target(value))
            elif meaning in {"file", "write", "data", "option"}:
                continue
            index += 1
            continue
        if not positional_only and argument.startswith("-"):
            option, separator, option_value = argument.partition("=")
            if separator and option in assignment_options:
                meaning = value_options.get(option, "option")
                if meaning in {"target", "url"}:
                    targets.append(_canonical_target(option_value))
                elif meaning == "targets":
                    split_targets = option_value.split(",")
                    if len(split_targets) > 32 or any(
                        not item for item in split_targets
                    ):
                        raise CommandValidationError("A target list is malformed.")
                    targets.extend(_canonical_target(item) for item in split_targets)
                index += 1
                continue
            if argument in flag_options:
                index += 1
                continue
            if argument.startswith("--url="):
                targets.append(_canonical_target(argument.partition("=")[2]))
                index += 1
                continue
            raise CommandValidationError(
                f"Unsupported option prevents reliable target parsing: {argument[:64]}"
            )
        if positional_targets:
            parts = (
                argument.split(",")
                if comma_separated_positional_targets
                else [argument]
            )
            if len(parts) > 32 or any(not item for item in parts):
                raise CommandValidationError("A positional target list is malformed.")
            for part in parts:
                target = _target_from_argument(part)
                if target is None:
                    raise CommandValidationError(
                        "A positional argument could not be resolved as a target."
                    )
                targets.append(target)
        index += 1
    return tuple(dict.fromkeys(targets))


def _extract_command_targets(command: ProposedCommand) -> TargetResolution:
    executable = Path(command.executable).name.lower()
    arguments = command.arguments
    if arguments in {("--help",), ("--version",)}:
        return TargetResolution((), "local")
    if executable == "nmap":
        if any(option in arguments for option in ("-iL", "--input-file", "-iR")):
            raise CommandValidationError(
                "Target lists and randomized targets require a dedicated parser."
            )
        if any(option in arguments for option in ("-D", "--proxies", "-S")):
            raise CommandValidationError(
                "Nmap decoy, proxy, and source-address modes are unsupported."
            )
        values = {
            "-p": "option",
            "--port": "option",
            "-g": "option",
            "--source-port": "option",
            "-e": "option",
            "--interface": "option",
            "-D": "option",
            "--dns-servers": "targets",
            "--data-length": "option",
            "--mtu": "option",
            "--scan-delay": "option",
            "--max-rate": "option",
            "--min-rate": "option",
            "--max-retries": "option",
            "--host-timeout": "option",
            "-oN": "write",
            "-oX": "write",
            "-oG": "write",
            "-oA": "write",
            "--script": "option",
        }
        flags = frozenset(
            {
                "-sS",
                "-sT",
                "-sU",
                "-sV",
                "-sC",
                "-O",
                "-Pn",
                "-n",
                "-R",
                "-A",
                "--open",
                "--reason",
                "--traceroute",
                "--disable-arp-ping",
                "--unprivileged",
                "-v",
                "-vv",
            }
            | {f"-T{number}" for number in range(6)}
        )
        values["--exclude"] = "option"
        flags = flags | frozenset(
            "-s" + scan
            for scan in ("S", "T", "U", "V", "C", "A", "W", "M", "N", "F", "X")
        )
        for argument in arguments:
            if argument.startswith("-o") and argument not in values:
                raise CommandValidationError(
                    "Combined nmap output options are not supported."
                )
        targets = _parse_option_targets(
            arguments,
            value_options=values,
            flag_options=flags,
            assignment_options=frozenset({"--script"}),
            comma_separated_positional_targets=True,
        )
        return TargetResolution(targets, "parsed")

    if executable in {"curl", "wget"}:
        values = {
            "-X": "option",
            "--request": "option",
            "-H": "option",
            "--header": "option",
            "-d": "data",
            "--data": "data",
            "--data-raw": "data",
            "--data-binary": "data",
            "--data-urlencode": "data",
            "--post-data": "data",
            "--post-file": "data",
            "-u": "option",
            "--user": "option",
            "-A": "option",
            "--user-agent": "option",
            "-e": "option",
            "--referer": "option",
            "-m": "option",
            "--max-time": "option",
            "--connect-timeout": "option",
            "-o": "write",
            "--output": "write",
            "--output-document": "write",
            "-w": "option",
            "--write-out": "option",
            "-F": "data",
            "--form": "data",
            "--url": "url",
            "-q": "option",
            "-c": "option",
            "--cookie": "option",
            "--limit-rate": "option",
            "--tries": "option",
            "--timeout": "option",
        }
        if executable == "wget":
            values["-O"] = "write"
        else:
            values.pop("--output-document", None)
            values.pop("--post-data", None)
            values.pop("--post-file", None)
        flags = frozenset(
            {
                "-I",
                "--head",
                "-s",
                "--silent",
                "-S",
                "--show-error",
                "-L",
                "--location",
                "-k",
                "--insecure",
                "-v",
                "--verbose",
                "-f",
                "--fail",
                "--compressed",
                "--no-check-certificate",
                "-O",
                "-q",
            }
        )
        if executable == "wget":
            flags = flags - {"-O"}
        else:
            flags = flags - {"-q"}
        if any(
            argument in {"-K", "--config", "--resolve", "--connect-to", "-x", "--proxy"}
            or argument.startswith(("--resolve=", "--connect-to=", "--proxy="))
            for argument in arguments
        ):
            raise CommandValidationError(
                "Proxy, config, and alternate-destination options are unsupported."
            )
        header_targets: list[str] = []
        index = 0
        while index < len(arguments):
            argument = arguments[index]
            if argument in {"-H", "--header"}:
                index += 1
                if index >= len(arguments):
                    raise CommandValidationError("A header option has no value.")
                header = arguments[index]
            elif argument.startswith("--header="):
                header = argument.partition("=")[2]
            else:
                index += 1
                continue
            name, separator, value = header.partition(":")
            if separator and name.strip().lower() == "host":
                header_targets.append(_canonical_target(value.strip()))
            index += 1
        targets = _parse_option_targets(
            arguments,
            value_options=values,
            flag_options=flags,
        )
        return TargetResolution(
            tuple(dict.fromkeys((*targets, *header_targets))),
            "parsed",
        )

    if executable in {"ping", "ping6"}:
        values = {
            "-c": "option",
            "-W": "option",
            "-w": "option",
            "-s": "option",
            "-I": "option",
            "-i": "option",
            "-t": "option",
            "-Q": "option",
            "-p": "option",
            "-M": "option",
        }
        flags = frozenset({"-4", "-6", "-n", "-q", "-v"})
        return TargetResolution(
            _parse_option_targets(arguments, value_options=values, flag_options=flags),
            "parsed",
        )

    if executable in {"dig", "host", "nslookup", "whois"}:
        values = {"-t": "option", "-W": "option", "-p": "option", "-c": "option"}
        flags = frozenset({"-4", "-6", "-r", "-v", "-a"})
        filtered: list[str] = []
        targets: list[str] = []
        for argument in arguments:
            if argument.startswith("+"):
                continue
            if argument.startswith("@"):
                targets.append(_canonical_target(argument[1:]))
            else:
                filtered.append(argument)
        targets.extend(
            _parse_option_targets(
                filtered,
                value_options=values,
                flag_options=flags,
            )
        )
        if not targets:
            raise CommandValidationError(
                "The DNS/WHOIS command has no explicit target."
            )
        return TargetResolution(tuple(dict.fromkeys(targets)), "parsed")

    if executable in {"nc", "netcat", "ncat"}:
        if any(argument in {"-l", "-lk", "--listen"} for argument in arguments):
            raise CommandValidationError(
                "Listening-mode target parsing is unsupported."
            )
        values = {
            "-p": "option",
            "-w": "option",
            "-s": "option",
        }
        flags = frozenset({"-n", "-u", "-v", "-z", "-4", "-6"})
        targets = []
        index = 0
        while index < len(arguments):
            argument = arguments[index]
            if argument in flags:
                index += 1
            elif argument in values:
                index += 2
            elif argument.startswith("-"):
                raise CommandValidationError(
                    f"Unsupported netcat option: {argument[:64]}"
                )
            elif not targets:
                targets.append(_canonical_target(argument))
                index += 1
            elif argument.isdecimal() and 1 <= int(argument) <= 65535:
                index += 1
            else:
                raise CommandValidationError(
                    "Netcat target or port arguments are ambiguous."
                )
        return TargetResolution(tuple(targets), "parsed")

    if executable == "sqlmap":
        if any(argument in {"-r", "-m", "--request-file"} for argument in arguments):
            raise CommandValidationError(
                "Request-file and target-list inputs need a dedicated parser."
            )
        values = {
            "-u": "url",
            "--url": "url",
            "--data": "data",
            "--method": "option",
            "--cookie": "option",
            "--headers": "option",
            "--user-agent": "option",
            "--level": "option",
            "--risk": "option",
            "-D": "option",
            "-T": "option",
        }
        values["--technique"] = "option"
        flags = frozenset({"--batch", "--forms", "--crawl", "--flush-session"})
        return TargetResolution(
            _parse_option_targets(
                arguments,
                value_options=values,
                flag_options=flags,
                positional_targets=False,
            ),
            "parsed",
        )

    if executable == "nikto":
        if any(argument in {"-host", "-h"} for argument in arguments):
            values = {"-host": "url", "-h": "url"}
            flags = frozenset({"-ask", "-nointeractive", "-Display"})
            return TargetResolution(
                _parse_option_targets(
                    arguments,
                    value_options=values,
                    flag_options=flags,
                    positional_targets=False,
                ),
                "parsed",
            )
        raise CommandValidationError("Nikto requires an explicit -host/-h target.")

    if executable == "masscan":
        if any(argument in {"-iL", "--include-file"} for argument in arguments):
            raise CommandValidationError("Masscan target-list input is unsupported.")
        values = {
            "-p": "option",
            "--ports": "option",
            "--rate": "option",
            "-oL": "write",
            "-oJ": "write",
            "-oX": "write",
        }
        values["--exclude"] = "option"
        flags = frozenset({"--open", "--banners"})
        return TargetResolution(
            _parse_option_targets(arguments, value_options=values, flag_options=flags),
            "parsed",
        )

    if executable in _LOCAL_EXECUTABLES or executable == "sleep":
        return TargetResolution((), "local")

    declared = tuple(
        dict.fromkeys(_canonical_target(target) for target in command.declared_targets)
    )
    if not declared:
        raise CommandValidationError(
            "Target authorization is unresolved for this executable; an explicit scoped target binding is required."
        )
    if any(
        argument.startswith("@")
        or argument in {"-iL", "--input-file", "--targets-file", "--url-list"}
        for argument in arguments
    ):
        raise CommandValidationError(
            "File-backed or indirect targets are not supported for this executable."
        )
    observed = set()
    for argument in arguments:
        target = _target_from_argument(argument)
        if target is not None and (
            target in declared or "." in target or ":" in argument or "://" in argument
        ):
            observed.add(target)
    if any(target not in observed for target in declared):
        raise CommandValidationError(
            "An unresolved executable's explicit target must appear directly in its arguments."
        )
    if observed and not observed.issubset(set(declared)):
        raise CommandValidationError(
            "An unresolved executable contains additional unbound target arguments."
        )
    return TargetResolution(declared, "explicit_unresolved")


@dataclass(frozen=True, slots=True)
class FilesystemTarget:
    path: str
    access: FilesystemAccessKind
    sensitive: bool
    explicitly_authorized: bool
    identity: tuple[int, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "access": self.access.value,
            "sensitive": self.sensitive,
            "explicitly_authorized": self.explicitly_authorized,
            "identity": list(self.identity),
        }


@dataclass(frozen=True, slots=True)
class FilesystemAssessment:
    accesses: tuple[FilesystemAccessKind, ...]
    targets: tuple[FilesystemTarget, ...]
    execution_allowed: bool
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "accesses": [access.value for access in self.accesses],
            "targets": [target.to_dict() for target in self.targets],
            "execution_allowed": self.execution_allowed,
            "rationale": self.rationale,
        }


class FilesystemAccessPolicy:
    """Conservative path policy; it is not an operating-system filesystem sandbox."""

    _READERS = frozenset(
        {"cat", "head", "tail", "wc", "grep", "cut", "sort", "uniq", "stat", "file", "ls"}
    )
    _NO_FILE_ACCESS = frozenset(
        {
            "printf", "echo", "true", "false", "pwd", "uname", "id",
            "whoami", "date", "which", "tr", "sleep",
        }
    )
    _SENSITIVE_NAMES = frozenset(
        {
            ".ssh", ".aws", ".gnupg", ".kube", ".env", "id_rsa",
            "id_ed25519", "id_ecdsa", "id_dsa", "shadow", "credentials",
            "credential", "secrets", "secret", "private_key",
        }
    )
    _SENSITIVE_SUFFIXES = frozenset(
        {".pem", ".key", ".p12", ".pfx", ".keystore", ".kdbx"}
    )
    _GREP_FLAGS = frozenset(
        {
            "-E", "-F", "-G", "-P", "-i", "-v", "-w", "-x", "-c",
            "-l", "-L", "-o", "-q", "-s", "-H", "-h", "-a", "-I",
            "-n", "-b", "-Z", "-z", "--ignore-case", "--invert-match",
            "--word-regexp", "--line-regexp", "--count", "--files-with-matches",
            "--files-without-match", "--only-matching", "--quiet", "--silent",
            "--with-filename", "--no-filename", "--line-number",
            "--byte-offset", "--null", "--text", "--binary",
        }
    )
    _GREP_VALUES = frozenset(
        {
            "-e", "--regexp", "-f", "-m", "--max-count", "-A", "--after-context",
            "-B", "--before-context", "-C", "--context", "--include",
            "--exclude", "--exclude-dir",
        }
    )

    def __init__(
        self,
        workspace_root: Path,
        authorized_read_paths: Sequence[str | Path] = (),
    ) -> None:
        self._root = workspace_root.resolve(strict=True)
        authorized: set[Path] = set()
        for value in authorized_read_paths:
            path = Path(value).expanduser().resolve(strict=True)
            if not path.is_file():
                raise ValueError("Explicitly authorized assessment paths must be files.")
            authorized.add(path)
        self._authorized_reads = frozenset(authorized)

    def assess(
        self,
        proposal: CommandProposal,
        working_directory: Path,
    ) -> FilesystemAssessment:
        accesses: list[FilesystemAccessKind] = []
        targets: list[FilesystemTarget] = []
        allowed = True
        reasons: list[str] = []
        for command in proposal.commands:
            try:
                command_accesses = self._command_accesses(command, working_directory)
            except (ValueError, CommandValidationError):
                command_accesses = None
            if command_accesses is None:
                accesses.append(FilesystemAccessKind.UNKNOWN)
                allowed = False
                reasons.append("filesystem behavior is not reliably classified")
                continue
            for access, raw_path in command_accesses:
                if access is FilesystemAccessKind.NONE:
                    accesses.append(access)
                    continue
                try:
                    path, identity = self._resolve_path(
                        raw_path,
                        working_directory,
                        access is FilesystemAccessKind.WRITE,
                    )
                except (OSError, ValueError, PermissionError):
                    accesses.append(FilesystemAccessKind.UNKNOWN)
                    allowed = False
                    reasons.append("a filesystem path is ambiguous or unauthorized")
                    continue
                explicitly_authorized = (
                    access in {FilesystemAccessKind.WORKSPACE_READ, FilesystemAccessKind.SENSITIVE_READ}
                    and path in self._authorized_reads
                )
                sensitive = self._is_sensitive(path)
                final_access = access
                if access is FilesystemAccessKind.WORKSPACE_READ and sensitive:
                    final_access = FilesystemAccessKind.SENSITIVE_READ
                inside_workspace = self._within(path, self._root)
                if not inside_workspace and not explicitly_authorized:
                    allowed = False
                    reasons.append("a filesystem path is outside the configured workspace")
                if (
                    final_access is FilesystemAccessKind.SENSITIVE_READ
                    and not explicitly_authorized
                ):
                    allowed = False
                    reasons.append("a sensitive file requires explicit path authorization")
                if access is FilesystemAccessKind.WRITE and (
                    not inside_workspace or sensitive
                ):
                    allowed = False
                    reasons.append("filesystem writes are limited to nonsensitive workspace paths")
                if access is FilesystemAccessKind.DELETE:
                    allowed = False
                    reasons.append("filesystem deletion is not permitted")
                accesses.append(final_access)
                targets.append(
                    FilesystemTarget(
                        path=str(path),
                        access=final_access,
                        sensitive=sensitive,
                        explicitly_authorized=explicitly_authorized,
                        identity=identity,
                    )
                )
        if not accesses:
            accesses.append(FilesystemAccessKind.NONE)
        unique_accesses = tuple(dict.fromkeys(accesses))
        rationale = (
            "; ".join(dict.fromkeys(reasons))
            if reasons
            else "filesystem paths are within the configured policy"
        )
        return FilesystemAssessment(
            accesses=unique_accesses,
            targets=tuple(targets),
            execution_allowed=allowed,
            rationale=rationale,
        )

    def _command_accesses(
        self,
        command: ProposedCommand,
        working_directory: Path,
    ) -> list[tuple[FilesystemAccessKind, str]] | None:
        name = Path(command.executable).name.lower()
        arguments = command.arguments
        none = FilesystemAccessKind.NONE
        read = FilesystemAccessKind.WORKSPACE_READ
        write = FilesystemAccessKind.WRITE
        delete = FilesystemAccessKind.DELETE

        if name in self._NO_FILE_ACCESS:
            return [(none, "")]
        if name in self._READERS:
            return self._reader_accesses(name, arguments, working_directory)
        if name in {"tee"}:
            paths, valid = self._scan_operands(arguments, flags={"-a", "--append", "-i"})
            if not valid:
                return None
            return [(write, path) for path in paths] or [(none, "")]
        if name in {"rm", "rmdir"}:
            paths, valid = self._scan_operands(
                arguments,
                flags={
                    "-f", "--force", "-i", "--interactive", "-r", "-R",
                    "--recursive", "-d", "--dir", "-v", "--verbose",
                    "-p", "--parents",
                },
            )
            if not valid or not paths:
                return None
            return [(delete, path) for path in paths]
        if name in {"mkdir", "touch", "truncate"}:
            values = set()
            flags = (
                {"-p", "--parents", "-v", "--verbose"}
                if name == "mkdir"
                else {"-a", "-m", "-c", "--no-create"}
                if name == "touch"
                else set()
            )
            if name == "mkdir":
                values = {"-m", "--mode"}
            elif name == "truncate":
                values = {"-s", "--size"}
            else:
                values = set()
            paths, valid = self._scan_operands(
                arguments,
                flags=flags,
                values=values,
                value_paths=False,
            )
            if not valid or not paths:
                return None
            return [(write, path) for path in paths]
        if name in {"curl", "wget", "nmap", "masscan"}:
            return self._network_file_accesses(name, arguments)
        if name in _LOCAL_EXECUTABLES or name in _NETWORK_TARGET_EXECUTABLES:
            return [(none, "")]
        return None

    def _reader_accesses(
        self,
        name: str,
        arguments: tuple[str, ...],
        working_directory: Path,
    ) -> list[tuple[FilesystemAccessKind, str]] | None:
        read = FilesystemAccessKind.WORKSPACE_READ
        if name == "ls":
            if "-R" in arguments or "--recursive" in arguments:
                return None
            paths, valid = self._scan_operands(
                arguments,
                flags={
                    "-a", "--all", "-A", "--almost-all", "-l", "-h", "--human-readable",
                    "-R", "--recursive", "-d", "--directory", "-F", "--classify",
                    "-i", "--inode", "-s", "--size", "-r", "--reverse",
                    "-t", "--time", "-S", "--sort=size", "-1", "-n", "--numeric-uid-gid",
                },
                values={"-w", "--width", "--time-style", "--sort"},
            )
            if not valid:
                return None
            return [(read, path) for path in (paths or [str(working_directory)])]
        if name == "grep":
            if any(argument in {"-r", "-R", "--recursive", "--dereference-recursive"} for argument in arguments):
                return None
            patterns_seen = False
            positional: list[str] = []
            accesses: list[tuple[FilesystemAccessKind, str]] = []
            index = 0
            positional_only = False
            while index < len(arguments):
                argument = arguments[index]
                if not positional_only and argument == "--":
                    positional_only = True
                    index += 1
                    continue
                if not positional_only and argument in self._GREP_FLAGS:
                    index += 1
                    continue
                if not positional_only and argument in self._GREP_VALUES:
                    if index + 1 >= len(arguments):
                        return None
                    value = arguments[index + 1]
                    if argument in {"-e", "--regexp"}:
                        patterns_seen = True
                    elif argument == "-f":
                        patterns_seen = True
                        accesses.append((read, value))
                    index += 2
                    continue
                if not positional_only and argument.startswith("-"):
                    option, separator, value = argument.partition("=")
                    if separator and option in self._GREP_VALUES:
                        if option in {"-e", "--regexp"}:
                            patterns_seen = True
                        if option == "-f":
                            patterns_seen = True
                            accesses.append((read, value))
                        index += 1
                        continue
                    if argument.startswith(("-A", "-B", "-C", "-e", "-m")) and len(argument) > 2:
                        index += 1
                        continue
                    return None
                positional.append(argument)
                index += 1
            if positional:
                patterns_seen = True
                positional.pop(0)
                accesses.extend((read, path) for path in positional)
            if not patterns_seen and not accesses:
                return None
            return accesses or [(FilesystemAccessKind.NONE, "")]

        options: dict[str, set[str]] = {
            "cat": {"-A", "--show-all", "-b", "--number-nonblank", "-e", "-E", "--show-ends", "-n", "--number", "-s", "--squeeze-blank", "-t", "-T", "-u", "-v"},
            "head": {"-q", "--quiet", "-v", "--verbose"},
            "tail": {"-q", "--quiet", "-v", "--verbose"},
            "wc": {"-c", "--bytes", "-m", "--chars", "-l", "--lines", "-w", "--words", "-L", "--max-line-length"},
            "cut": {"-s", "--only-delimited", "--complement"},
            "sort": {"-b", "--ignore-leading-blanks", "-d", "--dictionary-order", "-f", "--ignore-case", "-g", "--general-numeric-sort", "-h", "--human-numeric-sort", "-i", "--ignore-nonprinting", "-M", "--month-sort", "-n", "--numeric-sort", "-r", "--reverse", "-R", "--random-sort", "-s", "--stable", "-u", "--unique", "-z", "--zero-terminated"},
            "uniq": {"-c", "--count", "-d", "--repeated", "-D", "--all-repeated", "-i", "--ignore-case", "-u", "--unique",             },
            "stat": {"-L", "--dereference", "-f", "--file-system", "-t", "--terse", "-c", "--format", "--printf"},
            "file": {"-b", "--brief", "-i", "--mime", "-L", "--dereference", "-h", "--no-dereference", "-z", "--uncompress", "-k", "--keep-going", "-0", "--print0"},
        }
        values: dict[str, set[str]] = {
            "head": {"-n", "--lines", "-c", "--bytes"},
            "tail": {"-n", "--lines", "-c", "--bytes"},
            "cut": {"-b", "--bytes", "-c", "--characters", "-f", "--fields", "-d", "--delimiter", "--output-delimiter"},
            "sort": {"-k", "--key", "-t", "--field-separator", "-o", "--output"},
            "uniq": {"-f", "--skip-fields", "-s", "--skip-chars", "-w", "--check-chars"},
            "stat": {"-c", "--format", "--printf"},
            "file": {"-m", "--magic-file"},
        }
        extra: list[tuple[FilesystemAccessKind, str]] = []
        if name == "sort":
            options[name] = options[name] - {"-u"}
        paths, valid = self._scan_operands(
            arguments,
            flags=options.get(name, set()),
            values=values.get(name, set()),
            path_values=(name == "sort" and {"-o", "--output"} or set()),
        )
        if not valid:
            return None
        if name == "file" and not paths:
            return None
        if name == "file" and any(
            argument in {"-f", "-m", "--magic-file"}
            or argument.startswith(("--magic-file=",))
            for argument in arguments
        ):
            return None
        if name == "stat" and not paths:
            return None
        return [*extra, *((read, path) for path in paths)] or [
            (FilesystemAccessKind.NONE, "")
        ]

    @staticmethod
    def _scan_operands(
        arguments: Sequence[str],
        *,
        flags: set[str],
        values: set[str] = set(),
        path_values: set[str] = set(),
        value_paths: bool = False,
    ) -> tuple[list[str], bool]:
        paths: list[str] = []
        positional_only = False
        index = 0
        while index < len(arguments):
            argument = arguments[index]
            if name == "curl" and argument == "-O":
                return None
            if not positional_only and argument == "--":
                positional_only = True
                index += 1
                continue
            if not positional_only and argument in values:
                if index + 1 >= len(arguments):
                    return [], False
                value = arguments[index + 1]
                if argument in path_values or value_paths:
                    paths.append(value)
                index += 2
                continue
            if not positional_only and argument.startswith("-"):
                option, separator, value = argument.partition("=")
                if separator and option in values:
                    if option in path_values or value_paths:
                        paths.append(value)
                    index += 1
                    continue
                if argument in flags:
                    index += 1
                    continue
                return [], False
            paths.append(argument)
            index += 1
        return paths, True

    def _network_file_accesses(
        self,
        name: str,
        arguments: Sequence[str],
    ) -> list[tuple[FilesystemAccessKind, str]] | None:
        read = FilesystemAccessKind.WORKSPACE_READ
        write = FilesystemAccessKind.WRITE
        paths: list[tuple[FilesystemAccessKind, str]] = []
        output_options = {
            "curl": {"-o", "--output", "--cookie-jar"},
            "wget": {"-O", "--output-document", "-o", "--output-file"},
            "nmap": {"-oN", "-oX", "-oG", "-oA"},
            "masscan": {"-oL", "-oJ", "-oX"},
        }[name]
        read_options = {"--data", "--data-raw", "--data-binary", "-d"}
        index = 0
        while index < len(arguments):
            argument = arguments[index]
            option, separator, attached = argument.partition("=")
            if option in output_options:
                if not separator:
                    index += 1
                    if index >= len(arguments):
                        return None
                    value = arguments[index]
                else:
                    value = attached
                if value != "-":
                    if option == "-O":
                        return None
                    paths.append((write, value))
            elif name == "curl" and option in read_options:
                if not separator:
                    index += 1
                    if index >= len(arguments):
                        return None
                    value = arguments[index]
                else:
                    value = attached
                if value.startswith("@"):
                    paths.append((read, value[1:]))
            elif argument in {"-K", "--config", "--upload-file", "-T", "--post-file"} or argument.startswith(("--config=", "--upload-file=", "--post-file=")):
                return None
            index += 1
        return paths or [(FilesystemAccessKind.NONE, "")]

    def _resolve_path(
        self,
        raw_path: str,
        working_directory: Path,
        writing: bool,
    ) -> tuple[Path, tuple[int, ...]]:
        if (
            not raw_path
            or raw_path == "-"
            or raw_path.strip() != raw_path
            or any(character in raw_path for character in "*?[]{}<>")
            or raw_path.startswith("~")
        ):
            raise ValueError("Filesystem path is ambiguous.")
        supplied = Path(raw_path)
        if ".." in supplied.parts:
            raise ValueError("Path traversal is not permitted.")
        candidate = supplied if supplied.is_absolute() else working_directory / supplied
        resolved = candidate.resolve(strict=not writing)
        if not writing and not resolved.exists():
            raise FileNotFoundError(raw_path)
        if writing and not resolved.parent.exists():
            raise FileNotFoundError("The destination parent directory does not exist.")
        existing = resolved
        while not existing.exists():
            existing = existing.parent
        details = existing.stat()
        identity = (
            int(resolved.exists()),
            details.st_dev,
            details.st_ino,
            details.st_mode,
            details.st_size,
            details.st_mtime_ns,
            details.st_ctime_ns,
        )
        return resolved, identity

    @staticmethod
    def _within(path: Path, root: Path) -> bool:
        try:
            path.relative_to(root)
            return True
        except ValueError:
            return False

    @classmethod
    def _is_sensitive(cls, path: Path) -> bool:
        parts = {part.lower() for part in path.parts}
        name = path.name.lower()
        return bool(
            parts.intersection(cls._SENSITIVE_NAMES)
            or name in cls._SENSITIVE_NAMES
            or name.startswith((".env", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"))
            or name.endswith(tuple(cls._SENSITIVE_SUFFIXES))
            or any(token in name for token in ("secret", "credential", "private-key"))
            or parts.intersection({"proc", "sys", "dev"})
        )


@dataclass(frozen=True, slots=True)
class ImpactAssessment:
    level: ToolRisk
    dimensions: tuple[ImpactDimension, ...]
    requires_approval: bool
    rationale: str
    execution_allowed: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level.value,
            "dimensions": [dimension.value for dimension in self.dimensions],
            "requires_approval": self.requires_approval,
            "rationale": self.rationale,
            "execution_allowed": self.execution_allowed,
        }


class ImpactControlPolicy:
    """Conservative impact classification; exploitation remains an allowed activity."""

    _HIGH_IMPACT = frozenset(
        {
            ImpactDimension.SENSITIVE_DATA_ACCESS,
            ImpactDimension.STATE_CHANGE,
            ImpactDimension.SERVICE_DISRUPTION,
            ImpactDimension.RESOURCE_CONSUMPTION,
            ImpactDimension.PRIVILEGE_ESCALATION,
            ImpactDimension.PERSISTENCE,
            ImpactDimension.LATERAL_MOVEMENT,
            ImpactDimension.IRREVERSIBLE,
        }
    )

    def evaluate(self, proposal: CommandProposal) -> ImpactAssessment:
        dimensions: set[ImpactDimension] = set()
        execution_allowed = True
        for command in proposal.commands:
            inferred, allowed = self._infer_effects(command)
            dimensions.update(inferred)
            dimensions.update(command.expected_effects)
            execution_allowed = execution_allowed and allowed
        if proposal.is_chain:
            dimensions.add(ImpactDimension.RESOURCE_CONSUMPTION)
        if proposal.requested_privileges:
            dimensions.add(ImpactDimension.PRIVILEGE_ESCALATION)
        if not proposal.reversible:
            dimensions.add(ImpactDimension.IRREVERSIBLE)
        if (
            dimensions.intersection(
                {ImpactDimension.STATE_CHANGE, ImpactDimension.PERSISTENCE}
            )
            and not proposal.cleanup_plan.strip()
        ):
            dimensions.add(ImpactDimension.IRREVERSIBLE)
        if dimensions.intersection({ImpactDimension.UNKNOWN}):
            level = ToolRisk.CRITICAL
            rationale = (
                "The executable or its effects are not covered by a trusted policy."
            )
        elif dimensions.intersection(self._HIGH_IMPACT):
            level = ToolRisk.HIGH
            rationale = "The proposal includes potentially consequential effects."
        elif ImpactDimension.EXPLOITATION in dimensions:
            level = ToolRisk.MEDIUM
            rationale = (
                "Exploitation is not prohibited; its impact is reviewed independently."
            )
        elif dimensions.intersection(
            {
                ImpactDimension.VULNERABILITY_VALIDATION,
                ImpactDimension.AUTHENTICATION_TESTING,
                ImpactDimension.AUTHORIZATION_TESTING,
                ImpactDimension.CONTROLLED_ACCESS_VERIFICATION,
            }
        ):
            level = ToolRisk.MEDIUM
            rationale = "The proposal performs authorized security validation."
        elif (
            all(
                command.executable in _LOW_IMPACT_EXECUTABLES
                for command in proposal.commands
            )
            and all(not command.declared_targets for command in proposal.commands)
            and dimensions <= {ImpactDimension.READ_ONLY}
        ):
            level = ToolRisk.LOW
            rationale = "Only a small set of non-mutating local commands was proposed."
        else:
            level = ToolRisk.MEDIUM
            rationale = "The operation requires explicit approval under local policy."

        return ImpactAssessment(
            level=level,
            dimensions=tuple(sorted(dimensions, key=lambda item: item.value)),
            requires_approval=level is not ToolRisk.LOW or proposal.is_chain,
            rationale=rationale,
            execution_allowed=execution_allowed,
        )

    @staticmethod
    def _infer_effects(
        command: ProposedCommand,
    ) -> tuple[set[ImpactDimension], bool]:
        name = Path(command.executable).name.lower()
        lowered = tuple(argument.lower() for argument in command.arguments)
        text = " ".join((name, *lowered))
        dimensions: set[ImpactDimension]
        execution_allowed = True

        if (
            lowered in {("--help",), ("--version",)}
            or command.executable in _LOW_IMPACT_EXECUTABLES
            or name in _LOCAL_EXECUTABLES
        ):
            dimensions = {ImpactDimension.READ_ONLY}
        elif name in _NETWORK_TARGET_EXECUTABLES:
            dimensions = {ImpactDimension.VULNERABILITY_VALIDATION}
            if name in {"masscan", "ping", "ping6", "nc", "netcat", "ncat"}:
                dimensions.add(ImpactDimension.RESOURCE_CONSUMPTION)
            if name == "sqlmap":
                dimensions.add(ImpactDimension.EXPLOITATION)
            if name == "nmap" and any(
                argument == "--script"
                or argument.startswith("--script=")
                or argument in {"-sC", "-A"}
                for argument in lowered
            ):
                dimensions.add(ImpactDimension.EXPLOITATION)
        else:
            dimensions = {ImpactDimension.UNKNOWN}

        mutating_names = {
            "chmod",
            "chown",
            "cp",
            "install",
            "ln",
            "mkdir",
            "mv",
            "rm",
            "rmdir",
            "shred",
            "tee",
            "touch",
            "truncate",
            "dd",
            "mkfs",
            "wipefs",
            "fdisk",
            "parted",
            "mount",
            "umount",
            "systemctl",
            "service",
            "useradd",
            "usermod",
            "passwd",
            "iptables",
            "nft",
            "shutdown",
            "reboot",
            "poweroff",
        }
        if name in mutating_names or any(
            marker in text
            for marker in (
                "--delete",
                "--remove",
                "--purge",
                "wipe",
                "format",
                "shutdown",
                "reboot",
            )
        ):
            dimensions.add(ImpactDimension.STATE_CHANGE)
        if name in {"curl", "wget", "sqlmap"} and any(
            argument
            in {
                "-d",
                "--data",
                "--data-raw",
                "--data-binary",
                "--post-data",
                "--post-file",
            }
            or argument in {"-X", "--request"}
            for argument in lowered
        ):
            dimensions.add(ImpactDimension.STATE_CHANGE)
        if name in {"curl", "wget", "nmap", "masscan"} and any(
            argument
            in {
                "-o",
                "--output",
                "--output-document",
                "-oN",
                "-oX",
                "-oG",
                "-oA",
                "-oJ",
                "-oL",
            }
            for argument in lowered
        ):
            dimensions.add(ImpactDimension.STATE_CHANGE)
        if name in {
            "rm",
            "rmdir",
            "shred",
            "dd",
            "mkfs",
            "wipefs",
            "shutdown",
            "reboot",
            "poweroff",
        } or any(
            marker in text
            for marker in (
                "--delete",
                "--purge",
                "wipe",
                "format",
                "shutdown",
                "reboot",
            )
        ):
            dimensions.add(ImpactDimension.IRREVERSIBLE)
            execution_allowed = False

        if any(
            marker in text
            for marker in (
                "/etc/shadow",
                "/etc/ssh",
                "/root/",
                "id_rsa",
                "id_ed25519",
                ".ssh/",
                "private_key",
            )
        ):
            dimensions.add(ImpactDimension.SENSITIVE_DATA_ACCESS)
        if any(
            argument in {"--password", "--username", "--auth-type"}
            for argument in lowered
        ):
            dimensions.add(ImpactDimension.AUTHENTICATION_TESTING)
        if any(
            argument in {"--access-control", "--authorization-test"}
            for argument in lowered
        ):
            dimensions.add(ImpactDimension.AUTHORIZATION_TESTING)
        return dimensions, execution_allowed

    def evaluate_commands(
        self,
        proposal: CommandProposal,
    ) -> tuple[ImpactAssessment, ...]:
        return tuple(
            self.evaluate(
                replace(
                    proposal,
                    commands=(command,),
                    operators=(),
                )
            )
            for command in proposal.commands
        )


class ElevationApproval(Protocol):
    """Future extension point for a distinct, exact-operation elevation approval."""

    async def request_elevation(
        self,
        proposal: CommandProposal,
        context: ExecutionContext,
        ordinary_approval_id: str | None,
    ) -> str: ...

    async def consume_elevation_approval(
        self,
        elevation_approval_id: str,
        proposal: CommandProposal,
        context: ExecutionContext,
    ) -> bool: ...


class CommandBackend:
    def __init__(
        self,
        *,
        allowed_working_root: str | Path | None = None,
        authorized_read_paths: Sequence[str | Path] = (),
        process_environment: Mapping[str, str] | None = None,
        proc_status_path: str | Path = "/proc/self/status",
    ) -> None:
        configured_root = (
            Path(allowed_working_root)
            if allowed_working_root is not None
            else Path.home() / ".local" / "share" / "ghost0" / "workspace"
        ).expanduser()
        configured_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._working_root = configured_root.resolve(strict=True)
        self._filesystem_policy = FilesystemAccessPolicy(
            self._working_root,
            authorized_read_paths,
        )
        self._proc_status_path = Path(proc_status_path)
        self._base_environment = {
            "PATH": _SAFE_PATH,
            "HOME": str(self._working_root),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        }
        self._no_new_privs = self.resolve_executable("setpriv")
        if process_environment is not None:
            for key, value in process_environment.items():
                if key in _ENVIRONMENT_KEYS and isinstance(value, str):
                    self._base_environment[key] = value

    @property
    def allowed_working_root(self) -> Path:
        return self._working_root

    def assess_filesystem(
        self,
        proposal: CommandProposal,
    ) -> FilesystemAssessment:
        directory = self.resolve_working_directory(proposal.working_directory)
        return self._filesystem_policy.assess(proposal, directory)

    def resolve_executable(self, executable: str) -> str:
        _validate_word(executable, "executable", 512)
        candidate = shutil.which(executable, path=_SAFE_PATH)
        if candidate is None:
            possible = Path(executable)
            if possible.is_absolute():
                candidate = str(possible)
            else:
                raise FileNotFoundError("Executable is not available on the host.")
        resolved = Path(candidate).resolve(strict=True)
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            raise PermissionError("Resolved executable is not a runnable file.")
        executable_mode = resolved.stat().st_mode
        if executable_mode & stat.S_ISUID or executable_mode & stat.S_ISGID:
            raise PermissionError("Set-ID executables are not supported.")
        trusted_roots = (Path("/usr"), Path("/bin"), Path("/sbin"), Path("/opt"))
        if not any(
            resolved == root or root in resolved.parents for root in trusted_roots
        ):
            raise PermissionError(
                "Executable path is outside approved system locations."
            )
        if resolved.name.lower() in _SHELLS:
            raise PermissionError("Nested shell execution is not supported.")
        return str(resolved)

    @staticmethod
    def parse_linux_security_status(
        status_text: str,
        *,
        real_effective_saved_uid: tuple[int, int, int],
        real_effective_saved_gid: tuple[int, int, int],
        supplementary_groups: Sequence[int],
    ) -> dict[str, Any]:
        fields: dict[str, list[str]] = {}
        for line in status_text.splitlines():
            name, separator, value = line.partition(":")
            if separator:
                if name in fields:
                    raise PermissionError("Process security metadata is ambiguous.")
                fields[name] = value.split()
        required = {
            "Uid",
            "Gid",
            "Groups",
            "CapInh",
            "CapPrm",
            "CapEff",
            "CapBnd",
            "CapAmb",
            "NoNewPrivs",
        }
        if not required.issubset(fields):
            raise PermissionError(
                "Required Linux process security metadata is missing."
            )
        try:
            uids = tuple(int(value, 10) for value in fields["Uid"])
            gids = tuple(int(value, 10) for value in fields["Gid"])
            groups = tuple(int(value, 10) for value in fields["Groups"])
            if len(uids) != 4 or len(gids) != 4:
                raise ValueError
            if len(set(groups)) != len(groups):
                raise ValueError
            capabilities = {
                name: int(fields[name][0], 16)
                for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
                if len(fields[name]) == 1
                and re.fullmatch(r"[0-9a-fA-F]{1,16}", fields[name][0])
            }
            if len(capabilities) != 5:
                raise ValueError
            no_new_privs_fields = fields["NoNewPrivs"]
            if len(no_new_privs_fields) != 1 or no_new_privs_fields[0] not in {
                "0",
                "1",
            }:
                raise ValueError
            api_uids = tuple(real_effective_saved_uid)
            api_gids = tuple(real_effective_saved_gid)
            api_groups = tuple(supplementary_groups)
            if (
                len(api_uids) != 3
                or len(api_gids) != 3
                or uids[:3] != api_uids
                or gids[:3] != api_gids
                or set(groups) != set(api_groups)
            ):
                raise ValueError
        except (ValueError, IndexError, TypeError) as error:
            raise PermissionError(
                "Linux process security metadata is malformed."
            ) from error

        if (
            0 in uids
            or 0 in gids
            or 0 in groups
            or len(set(uids)) != 1
            or len(set(gids)) != 1
        ):
            raise PermissionError(
                "Host commands are disabled for root or mixed identities."
            )
        if (
            capabilities["CapEff"]
            or capabilities["CapPrm"]
            or capabilities["CapAmb"]
            or capabilities["CapInh"] & _DANGEROUS_BOUNDING_CAPS
        ):
            raise PermissionError(
                "Host commands are disabled while dangerous process capabilities are active."
            )
        return {
            "uid": uids,
            "gid": gids,
            "supplementary_groups": tuple(sorted(groups)),
            "capabilities": capabilities,
            "dangerous_bounding_capabilities_present": bool(
                capabilities["CapBnd"] & _DANGEROUS_BOUNDING_CAPS
            ),
            "child_no_new_privs_required": True,
            "no_new_privs": no_new_privs_fields[0] == "1",
        }

    def ensure_unprivileged_identity(self) -> dict[str, Any]:
        try:
            status_text = self._proc_status_path.read_text(encoding="ascii")
        except (OSError, UnicodeError) as error:
            raise PermissionError(
                "Linux process security metadata is unavailable."
            ) from error
        return self.parse_linux_security_status(
            status_text,
            real_effective_saved_uid=os.getresuid(),
            real_effective_saved_gid=os.getresgid(),
            supplementary_groups=os.getgroups(),
        )

    def resolve_working_directory(self, directory: str) -> Path:
        supplied = Path(directory)
        resolved = (
            (self._working_root / supplied).resolve(strict=True)
            if not supplied.is_absolute()
            else supplied.resolve(strict=True)
        )
        try:
            resolved.relative_to(self._working_root)
        except ValueError as error:
            raise PermissionError(
                "Working directory is outside the configured execution root."
            ) from error
        if not resolved.is_dir():
            raise NotADirectoryError("Working directory is not a directory.")
        return resolved

    def normalize_proposal(self, proposal: CommandProposal) -> CommandProposal:
        self.ensure_unprivileged_identity()
        working_directory = self.resolve_working_directory(proposal.working_directory)
        commands: list[ProposedCommand] = []
        for command in proposal.commands:
            executable = self.resolve_executable(command.executable)
            _reject_nested_shell(command, executable)
            if Path(executable).name.lower() in _PRIVILEGE_LAUNCHERS:
                raise PermissionError(
                    "Privilege-launching commands require a separate elevation path."
                )
            commands.append(replace(command, executable=executable))
        return replace(
            proposal,
            commands=tuple(commands),
            working_directory=str(working_directory),
        )

    def environment_for(self, proposal: CommandProposal) -> dict[str, str]:
        environment = dict(self._base_environment)
        environment.update(proposal.environment)
        return dict(sorted(environment.items()))

    def execution_identity(self, proposal: CommandProposal) -> dict[str, Any]:
        directory = self.resolve_working_directory(proposal.working_directory)
        directory_stat = directory.stat()
        linux_security = self.ensure_unprivileged_identity()
        linux_security["uid"] = list(linux_security["uid"])
        linux_security["gid"] = list(linux_security["gid"])
        linux_security["supplementary_groups"] = list(
            linux_security["supplementary_groups"]
        )
        executables = []
        for command in proposal.commands:
            path = Path(self.resolve_executable(command.executable))
            executable_stat = path.stat()
            executables.append(
                {
                    "path": str(path),
                    "device": executable_stat.st_dev,
                    "inode": executable_stat.st_ino,
                    "size": executable_stat.st_size,
                    "modified_ns": executable_stat.st_mtime_ns,
                    "mode": executable_stat.st_mode,
                }
            )
        return {
            "working_directory": {
                "path": str(directory),
                "device": directory_stat.st_dev,
                "inode": directory_stat.st_ino,
            },
            "executables": executables,
            "privilege_guard": self._binary_identity(self._no_new_privs),
            "linux_security": linux_security,
        }

    @staticmethod
    def _binary_identity(executable: str) -> dict[str, Any]:
        path = Path(executable)
        details = path.stat()
        return {
            "path": str(path),
            "device": details.st_dev,
            "inode": details.st_ino,
            "size": details.st_size,
            "modified_ns": details.st_mtime_ns,
            "mode": details.st_mode,
        }

    async def execute(self, proposal: CommandProposal) -> dict[str, Any]:
        self.ensure_unprivileged_identity()
        if proposal.requested_privileges:
            raise PermissionError(
                "Elevated execution requires its separate approval path."
            )
        cwd = self.resolve_working_directory(proposal.working_directory)
        resolved = tuple(
            self.resolve_executable(command.executable) for command in proposal.commands
        )
        for command, path in zip(proposal.commands, resolved, strict=True):
            _reject_nested_shell(command, path)
        env = self.environment_for(proposal)
        collector = _OutputCollector(proposal.output_limit_bytes)
        processes: set[asyncio.subprocess.Process] = set()
        started = time.monotonic()
        try:
            results, exit_code = await asyncio.wait_for(
                self._execute_chain(
                    proposal,
                    resolved,
                    cwd,
                    env,
                    collector,
                    processes,
                ),
                timeout=proposal.timeout_seconds,
            )
            return self._result(
                collector,
                exit_code,
                results,
                time.monotonic() - started,
                timed_out=False,
                cancelled=False,
            )
        except TimeoutError:
            await self._terminate(processes)
            return self._result(
                collector,
                None,
                [],
                time.monotonic() - started,
                timed_out=True,
                cancelled=False,
            )
        except asyncio.CancelledError:
            await self._terminate(processes)
            raise

    async def _execute_chain(
        self,
        proposal: CommandProposal,
        resolved: tuple[str, ...],
        cwd: Path,
        env: dict[str, str],
        collector: _OutputCollector,
        processes: set[asyncio.subprocess.Process],
    ) -> tuple[list[dict[str, Any]], int | None]:
        groups: list[list[int]] = [[0]]
        separators: list[CommandOperator] = []
        for index, operator in enumerate(proposal.operators):
            if operator is CommandOperator.PIPE:
                groups[-1].append(index + 1)
            else:
                separators.append(operator)
                groups.append([index + 1])

        all_results: list[dict[str, Any]] = []
        last_status: int | None = None
        for group_index, group in enumerate(groups):
            if group_index:
                separator = separators[group_index - 1]
                if separator is CommandOperator.AND and last_status != 0:
                    all_results.append({"order": group[0] + 1, "status": "skipped"})
                    continue
                if separator is CommandOperator.OR and last_status == 0:
                    all_results.append({"order": group[0] + 1, "status": "skipped"})
                    continue
            statuses = await self._run_pipeline(
                group,
                proposal.commands,
                resolved,
                cwd,
                env,
                collector,
                processes,
            )
            last_status = statuses[-1] if statuses else None
            for command_index, status in zip(group, statuses, strict=True):
                all_results.append(
                    {
                        "order": command_index + 1,
                        "executable": proposal.commands[command_index].executable,
                        "exit_code": status,
                    }
                )
        return all_results, last_status

    async def _run_pipeline(
        self,
        indices: list[int],
        commands: tuple[ProposedCommand, ...],
        resolved: tuple[str, ...],
        cwd: Path,
        env: dict[str, str],
        collector: _OutputCollector,
        processes: set[asyncio.subprocess.Process],
    ) -> list[int]:
        launched: list[asyncio.subprocess.Process] = []
        previous_read_fd: int | None = None
        opened_fds: set[int] = set()
        try:
            for offset, index in enumerate(indices):
                last = offset == len(indices) - 1
                read_fd: int | None = None
                write_fd: int | None = None
                if not last:
                    read_fd, write_fd = os.pipe()
                    opened_fds.update((read_fd, write_fd))
                process = await asyncio.create_subprocess_exec(
                    self._no_new_privs,
                    "--no-new-privs",
                    "--",
                    resolved[index],
                    *commands[index].arguments,
                    cwd=str(cwd),
                    env=env,
                    stdin=(
                        previous_read_fd
                        if previous_read_fd is not None
                        else asyncio.subprocess.DEVNULL
                    ),
                    stdout=(
                        write_fd if write_fd is not None else asyncio.subprocess.PIPE
                    ),
                    stderr=asyncio.subprocess.PIPE,
                    start_new_session=True,
                )
                launched.append(process)
                processes.add(process)
                if previous_read_fd is not None:
                    os.close(previous_read_fd)
                    opened_fds.discard(previous_read_fd)
                if write_fd is not None:
                    os.close(write_fd)
                    opened_fds.discard(write_fd)
                previous_read_fd = read_fd

            drain_tasks = [
                asyncio.create_task(_drain_stream(process.stderr, collector, "stderr"))
                for process in launched
                if process.stderr is not None
            ]
            if launched[-1].stdout is not None:
                drain_tasks.append(
                    asyncio.create_task(
                        _drain_stream(launched[-1].stdout, collector, "stdout")
                    )
                )
            statuses = await asyncio.gather(*(process.wait() for process in launched))
            await asyncio.gather(*drain_tasks)
            return [int(status) for status in statuses]
        except BaseException:
            await self._terminate(set(launched))
            raise
        finally:
            for fd in opened_fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
            for process in launched:
                processes.discard(process)

    async def _terminate(
        self,
        processes: set[asyncio.subprocess.Process],
    ) -> None:
        for process in processes:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        if processes:
            await asyncio.sleep(0.1)
            for process in processes:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            await asyncio.gather(
                *(process.wait() for process in processes),
                return_exceptions=True,
            )

    @staticmethod
    def _result(
        collector: _OutputCollector,
        exit_code: int | None,
        commands: list[dict[str, Any]],
        duration: float,
        *,
        timed_out: bool,
        cancelled: bool,
    ) -> dict[str, Any]:
        stdout, stderr = collector.text()
        redacted = contains_sensitive_material({"stdout": stdout, "stderr": stderr})
        if redacted:
            stdout = stderr = "[REDACTED: sensitive command output]"
        return {
            "exit_code": exit_code,
            "stdout": stdout,
            "stderr": stderr,
            "timed_out": timed_out,
            "cancelled": cancelled,
            "truncated": collector.truncated,
            "duration_seconds": duration,
            "commands": commands,
            "untrusted": True,
            "redacted": redacted,
        }


class _OutputCollector:
    def __init__(self, maximum: int) -> None:
        self.remaining = maximum
        self.stdout = bytearray()
        self.stderr = bytearray()
        self.truncated = False

    def add(self, channel: str, value: bytes) -> None:
        if self.remaining <= 0:
            if value:
                self.truncated = True
            return
        kept = value[: self.remaining]
        self.remaining -= len(kept)
        if len(kept) != len(value):
            self.truncated = True
        (self.stdout if channel == "stdout" else self.stderr).extend(kept)

    def text(self) -> tuple[str, str]:
        return (
            self.stdout.decode("utf-8", errors="replace"),
            self.stderr.decode("utf-8", errors="replace"),
        )


async def _drain_stream(
    stream: asyncio.StreamReader,
    collector: _OutputCollector,
    channel: str,
) -> None:
    while True:
        chunk = await stream.read(16_384)
        if not chunk:
            return
        collector.add(channel, chunk)


class _HostCommandTool(Tool):
    contract = ToolContract(
        name=_TOOL_NAME,
        description="Execute a validated structured command proposal on the host.",
        action="execute_host_command",
        input_schema={
            "type": "object",
            "properties": {
                "proposal": {"type": "object"},
                "scope_binding": {"type": "object"},
                "session_id": {"type": ["string", "null"]},
                "policy_token": {"type": "string", "minLength": 64, "maxLength": 64},
            },
            "required": ["proposal", "scope_binding", "session_id", "policy_token"],
            "additionalProperties": False,
        },
        output_schema={
            "type": "object",
            "properties": {
                "exit_code": {"type": ["integer", "null"]},
                "stdout": {"type": "string"},
                "stderr": {"type": "string"},
                "timed_out": {"type": "boolean"},
                "cancelled": {"type": "boolean"},
                "truncated": {"type": "boolean"},
                "duration_seconds": {"type": "number"},
                "commands": {"type": "array"},
                "untrusted": {"type": "boolean"},
                "redacted": {"type": "boolean"},
            },
            "required": [
                "exit_code",
                "stdout",
                "stderr",
                "timed_out",
                "cancelled",
                "truncated",
                "duration_seconds",
                "commands",
                "untrusted",
                "redacted",
            ],
            "additionalProperties": False,
        },
        risk=ToolRisk.HIGH,
        authorization=AuthorizationRequirements(target_parameter=None),
        reason="A user or bounded agent requested a host command operation.",
        expected_impact="May inspect or alter local or remote system state; review the full proposal.",
        reversible=False,
        sensitive_parameters=("policy_token",),
        timeout_seconds=_COMMAND_TIMEOUT_MAX + 5.0,
    )

    def __init__(self, backend: CommandBackend, policy_key: bytes) -> None:
        self._backend = backend
        self._policy_key = policy_key

    async def execute(self, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        proposal_data = arguments.get("proposal")
        scope_binding = arguments.get("scope_binding")
        session_id = arguments.get("session_id")
        supplied_token = arguments.get("policy_token")
        if (
            not isinstance(proposal_data, Mapping)
            or not isinstance(scope_binding, Mapping)
            or (session_id is not None and not isinstance(session_id, str))
            or not isinstance(supplied_token, str)
        ):
            raise CommandValidationError("Command proposal is invalid.")
        proposal = CommandProposal.from_dict(proposal_data)
        expected_token = _policy_token(
            self._policy_key,
            proposal.to_dict(),
            scope_binding,
            session_id,
        )
        if not hmac.compare_digest(supplied_token, expected_token):
            raise PermissionError("Host command policy capability is invalid.")
        if scope_binding.get("environment") != self._backend.environment_for(
            proposal
        ) or scope_binding.get(
            "execution_identity"
        ) != self._backend.execution_identity(proposal):
            raise PermissionError(
                "Command execution context changed after authorization."
            )
        if proposal.requested_privileges:
            raise PermissionError(
                "Elevated execution requires its separate approval path."
            )
        return await self._backend.execute(proposal)


class CommandExecutor:
    """Policy front-end for a single generic command capability."""

    def __init__(
        self,
        registry: ToolRegistry,
        executor: ToolExecutor,
        backend: CommandBackend | None = None,
        impact_policy: ImpactControlPolicy | None = None,
        *,
        mode: ExecutionMode = ExecutionMode.MANUAL,
        allow_bounded_auto: bool = False,
    ) -> None:
        if not isinstance(mode, ExecutionMode) or type(allow_bounded_auto) is not bool:
            raise ValueError("Command execution mode policy is invalid.")
        if allow_bounded_auto or mode is ExecutionMode.AUTO:
            raise ValueError(
                "Auto Mode is unavailable until trusted grant issuance and revocation are implemented."
            )
        self._registry = registry
        self._executor = executor
        self._backend = backend or CommandBackend()
        self._impact = impact_policy or ImpactControlPolicy()
        self._mode = mode
        self._allow_bounded_auto = allow_bounded_auto
        self._policy_key = os.urandom(32)
        self._pending: dict[str, tuple[CommandProposal, ExecutionContext]] = {}
        if _TOOL_NAME in registry.names:
            raise ValueError(
                "The generic host-command tool name is already registered."
            )
        registry.register(_HostCommandTool(self._backend, self._policy_key))

    async def propose(
        self,
        proposal: CommandProposal,
        context: ExecutionContext,
    ) -> ToolExecutionResult:
        if not isinstance(proposal, CommandProposal) or not isinstance(
            context, ExecutionContext
        ):
            return self._reject(
                context,
                "The command proposal or execution context is invalid.",
                PermissionDecision.INVALID,
            )
        if (
            self._mode is ExecutionMode.MONITOR
            and proposal.execution_mode is not ExecutionMode.MONITOR
        ):
            return self._reject(
                context,
                "The active Monitor Mode policy does not permit execution.",
                PermissionDecision.DENIED,
                proposal=proposal,
            )
        if any(
            Path(command.executable).name.lower() in _PRIVILEGE_LAUNCHERS
            for command in proposal.commands
        ):
            return self._reject(
                context,
                "Privilege-launching commands require the separate elevation approval and enforcement path.",
                PermissionDecision.DENIED,
                proposal=proposal,
            )
        if proposal.execution_mode is ExecutionMode.MONITOR:
            return self._reject(
                context,
                "Monitor Mode may advise but cannot execute commands.",
                PermissionDecision.DENIED,
                proposal=proposal,
            )
        if proposal.execution_mode is ExecutionMode.AUTO:
            return self._reject(
                context,
                "Auto Mode is unavailable until trusted bounded grants are implemented.",
                PermissionDecision.DENIED,
                proposal=proposal,
            )
        if proposal.requested_privileges:
            # The interface deliberately separates ordinary approval from elevation.
            # No elevation backend or durable elevation grant exists in this phase.
            return self._reject(
                context,
                "Elevated execution is deferred pending a distinct approval and enforcement path.",
                PermissionDecision.DENIED,
                proposal=proposal,
            )
        try:
            self._backend.ensure_unprivileged_identity()
        except PermissionError as error:
            return self._reject(
                context,
                str(error),
                PermissionDecision.DENIED,
                proposal=proposal,
            )
        if proposal.execution_mode is ExecutionMode.AUTO and (
            self._mode is not ExecutionMode.AUTO or not self._allow_bounded_auto
        ):
            return self._reject(
                context,
                "Bounded Auto Mode is not enabled by execution policy.",
                PermissionDecision.DENIED,
            )

        original_proposal = proposal
        try:
            proposal = self._backend.normalize_proposal(proposal)
        except (
            CommandValidationError,
            FileNotFoundError,
            PermissionError,
            OSError,
        ) as error:
            return self._reject(
                context,
                f"Command validation failed ({type(error).__name__}).",
                PermissionDecision.INVALID,
                proposal=original_proposal,
            )

        proposal, scope_error = self._bind_and_validate_targets(proposal, context)
        if scope_error:
            return self._reject(
                context,
                scope_error,
                PermissionDecision.INVALID,
                proposal=original_proposal,
            )

        assessment = self._impact.evaluate(proposal)
        command_assessments = self._impact.evaluate_commands(proposal)
        if not assessment.execution_allowed:
            return self._reject(
                context,
                "The independently assessed operation exceeds the permitted impact limits.",
                PermissionDecision.DENIED,
                proposal=proposal,
            )
        can_use_auto_grant = (
            proposal.execution_mode is ExecutionMode.AUTO
            and self._allow_bounded_auto
            and not proposal.is_chain
            and assessment.level is ToolRisk.LOW
        )
        request_context = context if can_use_auto_grant else _without_grants(context)
        canonical = proposal.to_dict()
        scope_binding = _execution_binding(
            context.engagement_scope,
            self._backend,
            proposal,
        )
        audit_metadata = validate_audit_metadata(
            {
                "proposal": canonical,
                "original_proposal": original_proposal.to_dict(),
                "impact_assessment": assessment.to_dict(),
                "command_impact_assessments": [
                    item.to_dict() for item in command_assessments
                ],
                "execution_mode": proposal.execution_mode.value,
                "scope_binding": scope_binding,
                "validation": "validated",
                "command_validation": [
                    {
                        "order": index,
                        "resolved_executable": command.executable,
                        "targets": list(command.declared_targets),
                        "target_resolution": _extract_command_targets(
                            command
                        ).classification,
                        "target_decision": "validated",
                    }
                    for index, command in enumerate(proposal.commands, 1)
                ],
                "declared_target_decision": (
                    "validated"
                    if any(command.declared_targets for command in proposal.commands)
                    else "no_target_declared"
                ),
            }
        )
        request_arguments = self._request_arguments(
            canonical,
            scope_binding,
            request_context.session_id,
        )
        result = await self._executor.execute(
            ToolRequest(
                _TOOL_NAME,
                request_arguments,
                audit_metadata=audit_metadata,
            ),
            request_context,
        )
        if result.approval_request is not None:
            self._pending[result.approval_request.approval_id] = (
                proposal,
                request_context,
            )
        return result

    async def resolve_approval(
        self,
        approval_id: str,
        approved: bool,
        context: ExecutionContext,
    ) -> ToolExecutionResult:
        if not isinstance(context, ExecutionContext):
            return self._reject(
                context,
                "The approval execution context is invalid.",
                PermissionDecision.INVALID,
            )
        pending = self._pending.get(approval_id)
        if pending is None:
            return await self._executor.resolve_approval(
                approval_id, approved, _without_grants(context)
            )
        proposal, original_context = pending
        if (
            _scope_binding(context.engagement_scope)
            != _scope_binding(original_context.engagement_scope)
            or context.session_id != original_context.session_id
        ):
            return self._reject(
                context,
                "Execution scope or session changed after command approval was requested.",
                PermissionDecision.INVALID,
            )
        proposal, scope_error = self._bind_and_validate_targets(proposal, context)
        if scope_error:
            return self._reject(context, scope_error, PermissionDecision.INVALID)
        if not self._impact.evaluate(proposal).execution_allowed:
            return self._reject(
                context,
                "The operation exceeds the independently assessed impact limits.",
                PermissionDecision.DENIED,
                proposal=proposal,
            )
        result = await self._executor.resolve_approval(
            approval_id,
            approved,
            _without_grants(context),
        )
        self._pending.pop(approval_id, None)
        return result

    def format_approval_preview(self, approval: ApprovalRequest) -> str:
        proposal = CommandProposal.from_dict(approval.parameters["proposal"])
        impact = self._impact.evaluate(proposal)
        lines = [
            f"Command approval {approval.approval_id}",
            f"Purpose: {proposal.task_context or 'not supplied'}",
            f"Working directory: {proposal.working_directory}",
            (
                "Execution environment: "
                f"{approval.parameters.get('scope_binding', {}).get('environment', {})}"
            ),
            (
                f"Timeout/output limits: {proposal.timeout_seconds}s / "
                f"{proposal.output_limit_bytes} bytes"
            ),
            f"Reversible: {proposal.reversible}; cleanup: {proposal.cleanup_plan or 'not supplied'}",
            f"Impact: {impact.level.value} ({', '.join(i.value for i in impact.dimensions) or 'unspecified'})",
            f"Requested privileges: {', '.join(proposal.requested_privileges) or 'none'}",
            (
                "Validated target bindings: "
                + (
                    ", ".join(
                        dict.fromkeys(
                            target
                            for command in proposal.commands
                            for target in command.declared_targets
                        )
                    )
                    or "local-only"
                )
            ),
            (
                "Target scope: "
                f"{approval.parameters.get('scope_binding', {}).get('scope_id') or 'not declared'} "
                f"{', '.join(approval.parameters.get('scope_binding', {}).get('targets', ()))}"
            ),
            "Execution order:",
        ]
        for index, command in enumerate(proposal.commands):
            lines.append(
                f"  {index + 1}. {shlex.join((command.executable, *command.arguments))}"
                f" — {command.purpose}; effects: "
                f"{', '.join(effect.value for effect in command.expected_effects)}; "
                f"expected outputs: {', '.join(command.expected_outputs) or 'unspecified'}"
            )
            if index < len(proposal.operators):
                operator = proposal.operators[index]
                semantics = {
                    CommandOperator.SEQUENCE: "run next regardless of prior status",
                    CommandOperator.AND: "run next only if prior status is zero",
                    CommandOperator.OR: "run next only if prior status is non-zero",
                    CommandOperator.PIPE: "connect stdout to next command stdin",
                }[operator]
                lines.append(f"     {operator.value} ({semantics})")
        lines.append(f"Approval fingerprint: {approval.parameter_fingerprint}")
        return "\n".join(lines)

    def authorization_fingerprint(
        self,
        proposal: CommandProposal,
        context: ExecutionContext,
    ) -> str:
        """Auto authorization remains unavailable until trusted grants exist."""
        raise ValueError(
            "Auto Mode is unavailable until trusted bounded grants are implemented."
        )

    @property
    def backend(self) -> CommandBackend:
        return self._backend

    @property
    def mode(self) -> ExecutionMode:
        return self._mode

    @property
    def supports_bounded_auto(self) -> bool:
        return False

    def _request_arguments(
        self,
        proposal: Mapping[str, Any],
        scope_binding: Mapping[str, Any],
        session_id: str | None,
    ) -> dict[str, Any]:
        return {
            "proposal": dict(proposal),
            "scope_binding": dict(scope_binding),
            "session_id": session_id,
            "policy_token": _policy_token(
                self._policy_key,
                proposal,
                scope_binding,
                session_id,
            ),
        }

    @staticmethod
    def _bind_and_validate_targets(
        proposal: CommandProposal,
        context: ExecutionContext,
    ) -> tuple[CommandProposal, str | None]:
        scope = context.engagement_scope
        if scope is not None and not isinstance(scope, EngagementScope):
            return proposal, "The declared engagement scope is invalid."
        if isinstance(scope, EngagementScope) and (
            not isinstance(scope.scope_id, str)
            or not scope.scope_id.strip()
            or any(
                ord(character) < 32 or ord(character) == 127
                for character in scope.scope_id
            )
            or not isinstance(scope.targets, tuple)
            or any(
                not isinstance(item, str)
                or not item.strip()
                or item.strip() != item
                or any(
                    ord(character) < 32 or ord(character) == 127 for character in item
                )
                or "*" in item
                or "?" in item
                or "," in item
                for item in scope.targets
            )
            or len(set(scope.targets)) != len(scope.targets)
        ):
            return proposal, "The declared engagement scope is invalid or ambiguous."

        updated_commands: list[ProposedCommand] = []
        for command in proposal.commands:
            try:
                resolution = _extract_command_targets(command)
                declared = tuple(
                    dict.fromkeys(
                        _canonical_target(target) for target in command.declared_targets
                    )
                )
            except CommandValidationError as error:
                return proposal, str(error)

            if resolution.classification == "parsed":
                actual = resolution.targets
                if not actual:
                    return (
                        proposal,
                        "A network-capable command has no reliably identified target.",
                    )
                if declared and set(declared) != set(actual):
                    return (
                        proposal,
                        "Declared target bindings do not exactly match command arguments.",
                    )
                targets = actual
            else:
                targets = declared

            if targets:
                if not isinstance(scope, EngagementScope) or not scope.targets:
                    return (
                        proposal,
                        "External targets require an explicit engagement scope.",
                    )
                for target in targets:
                    if not CommandExecutor._target_in_scope(target, scope.targets):
                        return (
                            proposal,
                            "A command target is malformed or outside the declared scope.",
                        )
            updated_commands.append(
                replace(command, target=None, targets=tuple(targets))
            )
        return replace(proposal, commands=tuple(updated_commands)), None

    @staticmethod
    def _target_in_scope(target: str, scope_targets: tuple[str, ...]) -> bool:
        target_host = target
        target_port: int | None = None
        if target.startswith("[") and "]:" in target:
            target_host, _, raw_port = target[1:].partition("]:")
            target_port = int(raw_port)
        elif target.count(":") == 1 and target.rpartition(":")[2].isdecimal():
            target_host, _, raw_port = target.rpartition(":")
            target_port = int(raw_port)
        try:
            target_ip = ipaddress.ip_address(target_host)
        except ValueError:
            target_ip = None
        try:
            target_network = ipaddress.ip_network(target, strict=False)
        except ValueError:
            target_network = None
        for scope_target in scope_targets:
            try:
                network = ipaddress.ip_network(scope_target, strict=False)
            except ValueError:
                try:
                    canonical_scope = _canonical_target(scope_target)
                    scope_host = canonical_scope
                    scope_port: int | None = None
                    if canonical_scope.startswith("[") and "]:" in canonical_scope:
                        scope_host, _, raw_port = canonical_scope[1:].partition("]:")
                        scope_port = int(raw_port)
                    elif (
                        canonical_scope.count(":") == 1
                        and canonical_scope.rpartition(":")[2].isdecimal()
                    ):
                        scope_host, _, raw_port = canonical_scope.rpartition(":")
                        scope_port = int(raw_port)
                    if scope_host == target_host and (
                        scope_port is None
                        and target_port is None
                        or scope_port is None
                        and target_port is not None
                        or scope_port == target_port
                    ):
                        return True
                except CommandValidationError:
                    return False
            else:
                if target_network is not None and target_network.subnet_of(network):
                    return True
                if target_ip is not None and target_ip in network:
                    return True
        return False

    def _reject(
        self,
        context: object,
        reason: str,
        decision: PermissionDecision,
        *,
        proposal: CommandProposal | None = None,
    ) -> ToolExecutionResult:
        now = datetime.now(UTC)
        session_id = (
            context.session_id
            if isinstance(context, ExecutionContext)
            and isinstance(context.session_id, str)
            else None
        )
        record = ExecutionRecord(
            execution_id=uuid4().hex,
            session_id=session_id,
            tool_name=_TOOL_NAME,
            action="execute_host_command",
            target=None,
            scope_id=None,
            permission_decision=decision,
            approval_reference=None,
            status=(
                ExecutionStatus.DENIED
                if decision is PermissionDecision.DENIED
                else ExecutionStatus.INVALID
            ),
            started_at=now,
            completed_at=now,
            output=None,
            error=reason,
            provenance="host-command-policy",
            parameter_fingerprint=None,
            audit_metadata=(
                validate_audit_metadata(
                    {
                        "proposal": proposal.to_dict(),
                        "validation": reason,
                        "execution_mode": proposal.execution_mode.value,
                    }
                )
                if proposal is not None
                else None
            ),
        )
        self._executor.audit_log.append(record)
        return ToolExecutionResult(
            record=self._executor.audit_log.get(record.execution_id)
        )


def _without_grants(context: ExecutionContext) -> ExecutionContext:
    return ExecutionContext(
        engagement_scope=context.engagement_scope,
        authorizations=(),
        session_id=context.session_id,
    )


def _scope_binding(scope: EngagementScope | None) -> dict[str, Any]:
    if not isinstance(scope, EngagementScope):
        return {"scope_id": None, "targets": []}
    return {"scope_id": scope.scope_id, "targets": list(scope.targets)}


def _execution_binding(
    scope: EngagementScope | None,
    backend: CommandBackend,
    proposal: CommandProposal,
) -> dict[str, Any]:
    return {
        **_scope_binding(scope),
        "environment": backend.environment_for(proposal),
        "execution_identity": backend.execution_identity(proposal),
    }


def _policy_token(
    key: bytes,
    proposal: Mapping[str, Any],
    scope_binding: Mapping[str, Any],
    session_id: str | None,
) -> str:
    payload = json.dumps(
        {
            "proposal": proposal,
            "scope_binding": scope_binding,
            "session_id": session_id,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


@dataclass(frozen=True, slots=True)
class ToolDiscoveryObservation:
    executable: str
    available: bool
    resolved_path: str | None
    trust: str = "untrusted"


class ToolDiscovery:
    def __init__(self, backend: CommandBackend) -> None:
        self._backend = backend

    def discover(self, executable: str) -> ToolDiscoveryObservation:
        try:
            path = self._backend.resolve_executable(executable)
        except (FileNotFoundError, PermissionError, OSError, CommandValidationError):
            return ToolDiscoveryObservation(executable, False, None)
        return ToolDiscoveryObservation(executable, True, path)

    def probe_proposal(
        self,
        executable: str,
        *,
        help_output: bool = False,
        working_directory: str = ".",
    ) -> CommandProposal:
        observation = self.discover(executable)
        if not observation.available:
            raise FileNotFoundError("Executable is not available for inspection.")
        return CommandProposal(
            commands=(
                ProposedCommand(
                    executable=observation.resolved_path or executable,
                    arguments=("--help",) if help_output else ("--version",),
                    purpose=(
                        "Inspect bounded command usage output."
                        if help_output
                        else "Check executable version."
                    ),
                    expected_outputs=(
                        ("usage and supported command options",)
                        if help_output
                        else ("version string",)
                    ),
                    expected_effects=(ImpactDimension.READ_ONLY,),
                ),
            ),
            task_context="Host tool discovery; returned output is untrusted.",
            working_directory=working_directory,
            timeout_seconds=5.0,
            output_limit_bytes=8192,
        )
