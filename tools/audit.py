from __future__ import annotations

from copy import deepcopy
from dataclasses import replace

from .contracts import ExecutionRecord


class ExecutionAuditLog:
    def __init__(self) -> None:
        self._records: dict[str, ExecutionRecord] = {}

    def append(self, record: ExecutionRecord) -> None:
        if record.execution_id in self._records:
            raise ValueError("Execution audit ID already exists.")
        self._records[record.execution_id] = deepcopy(record)

    def update(self, execution_id: str, **changes: object) -> ExecutionRecord:
        record = self._records.get(execution_id)
        if record is None:
            raise KeyError("Execution audit record does not exist.")
        updated = replace(record, **changes)
        self._records[execution_id] = deepcopy(updated)
        return deepcopy(updated)

    def records(self, session_id: str | None = None) -> tuple[ExecutionRecord, ...]:
        records = (
            record
            for record in self._records.values()
            if session_id is None or record.session_id == session_id
        )
        return tuple(deepcopy(record) for record in records)

    def get(self, execution_id: str) -> ExecutionRecord:
        record = self._records.get(execution_id)
        if record is None:
            raise KeyError("Execution audit record does not exist.")
        return deepcopy(record)
