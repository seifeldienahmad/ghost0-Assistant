from __future__ import annotations

import math
import re
from collections.abc import Awaitable, Callable, Mapping
from copy import deepcopy
from dataclasses import dataclass
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

from .contracts import (
    AuthorizationRequirements,
    Tool,
    ToolContract,
    ToolRisk,
)
from .errors import DuplicateToolError, ToolContractError, UnknownToolError

_TOOL_NAME = re.compile(r"[a-z][a-z0-9_.-]*\Z")


@dataclass(frozen=True, slots=True)
class ToolRegistration:
    contract: ToolContract
    handler: Callable[[Mapping[str, Any]], Awaitable[Mapping[str, Any]]]
    input_validator: Draft202012Validator
    output_validator: Draft202012Validator


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolRegistration] = {}

    def register(self, tool: Tool) -> None:
        contract = deepcopy(tool.contract)
        self._validate_contract(contract, tool)

        if contract.name in self._tools:
            raise DuplicateToolError("A tool with this name is already registered.")

        self._tools[contract.name] = ToolRegistration(
            contract=contract,
            handler=tool.execute,
            input_validator=Draft202012Validator(contract.input_schema),
            output_validator=Draft202012Validator(contract.output_schema),
        )

    def get(self, name: str) -> ToolRegistration:
        if not isinstance(name, str):
            raise UnknownToolError("Unknown tool name.")
        registration = self._tools.get(name)
        if registration is None:
            raise UnknownToolError("Unknown tool name.")
        contract = deepcopy(registration.contract)
        return ToolRegistration(
            contract=contract,
            handler=registration.handler,
            input_validator=Draft202012Validator(contract.input_schema),
            output_validator=Draft202012Validator(contract.output_schema),
        )

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(self._tools)

    @staticmethod
    def _validate_contract(contract: ToolContract, tool: Tool) -> None:
        if not isinstance(contract, ToolContract):
            raise ToolContractError("Tool must provide a ToolContract.")
        if not isinstance(contract.name, str) or not _TOOL_NAME.fullmatch(contract.name):
            raise ToolContractError("Tool name must be a lowercase identifier.")
        for field_name in (
            "description",
            "action",
            "reason",
            "expected_impact",
        ):
            value = getattr(contract, field_name)
            if not isinstance(value, str) or not value.strip():
                raise ToolContractError(
                    f"Tool contract field '{field_name}' must be non-empty."
                )
        if not isinstance(contract.risk, ToolRisk):
            raise ToolContractError("Tool contract must define a valid risk level.")
        if not isinstance(contract.reversible, bool):
            raise ToolContractError("Tool reversibility must be explicit.")
        if (
            isinstance(contract.timeout_seconds, bool)
            or not isinstance(contract.timeout_seconds, (int, float))
            or not math.isfinite(contract.timeout_seconds)
            or contract.timeout_seconds <= 0
        ):
            raise ToolContractError("Tool timeout must be a positive finite number.")
        if not callable(tool.execute):
            raise ToolContractError("Tool must provide an execution handler.")

        ToolRegistry._check_schema(contract.input_schema, "input")
        ToolRegistry._check_schema(contract.output_schema, "output")

        if not isinstance(contract.authorization, AuthorizationRequirements):
            raise ToolContractError("Tool authorization requirements are invalid.")
        target_parameter = contract.authorization.target_parameter
        if target_parameter is not None and (
            not isinstance(target_parameter, str) or not target_parameter.strip()
        ):
            raise ToolContractError("The authorization target parameter is invalid.")
        if target_parameter is not None:
            properties = contract.input_schema.get("properties", {})
            required = contract.input_schema.get("required", [])
            target_schema = properties.get(target_parameter)
            if (
                target_parameter not in required
                or not isinstance(target_schema, Mapping)
                or target_schema.get("type") != "string"
            ):
                raise ToolContractError(
                    "The authorization target must be a required string input."
                )

        for field_name in (
            "limitations",
            "sensitive_parameters",
            "sensitive_output_fields",
        ):
            values = getattr(contract, field_name)
            if not isinstance(values, tuple) or any(
                not isinstance(value, str) or not value.strip()
                for value in values
            ):
                raise ToolContractError(
                    f"Tool contract field '{field_name}' must be a tuple of non-empty strings."
                )

        input_properties = contract.input_schema.get("properties", {})
        output_properties = contract.output_schema.get("properties", {})
        if any(name not in input_properties for name in contract.sensitive_parameters):
            raise ToolContractError(
                "Sensitive parameters must be declared in the input schema."
            )
        if any(
            name not in output_properties
            for name in contract.sensitive_output_fields
        ):
            raise ToolContractError(
                "Sensitive output fields must be declared in the output schema."
            )

    @staticmethod
    def _check_schema(
        schema: Mapping[str, Any],
        schema_name: str,
    ) -> None:
        if not isinstance(schema, Mapping) or schema.get("type") != "object":
            raise ToolContractError(
                f"Tool {schema_name} schema must describe an object."
            )
        if schema.get("additionalProperties", True) is not False:
            raise ToolContractError(
                f"Tool {schema_name} schema must reject additional properties."
            )
        try:
            Draft202012Validator.check_schema(schema)
        except SchemaError:
            raise ToolContractError(f"Tool {schema_name} schema is invalid.") from None
