from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from typing import Any

from .audit_metadata import validate_audit_metadata
from .contracts import ExecutionRecord


class ExecutionAuditLog:
    def __init__(self, repository: Any | None = None) -> None:
        self._records: dict[str, ExecutionRecord] = {}
        self._repository = repository
        if repository is not None:
            for record in repository.list_audit_records():
                self._records[record.execution_id] = self._validated(record)

    def append(self, record: ExecutionRecord) -> None:
        if record.execution_id in self._records:
            raise ValueError("Execution audit ID already exists.")
        record = self._validated(record)
        if self._repository is not None:
            self._repository.persist_audit_record(record)
        self._records[record.execution_id] = deepcopy(record)

    def update(self, execution_id: str, **changes: object) -> ExecutionRecord:
        record = self._records.get(execution_id)
        if record is None:
            raise KeyError("Execution audit record does not exist.")
        updated = self._validated(replace(record, **changes))
        if self._repository is not None:
            self._repository.update_audit_record(updated)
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

    @staticmethod
    def _validated(record: ExecutionRecord) -> ExecutionRecord:
        return replace(
            record,
            audit_metadata=validate_audit_metadata(record.audit_metadata) or None,
        )
