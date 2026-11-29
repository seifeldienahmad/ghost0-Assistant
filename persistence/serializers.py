import json
from datetime import datetime
from typing import Any


def datetime_to_text(value: datetime) -> str:
    return value.isoformat(timespec="microseconds")


def datetime_from_text(value: str) -> datetime:
    return datetime.fromisoformat(value)


def json_to_text(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    )


def json_from_text(value: str) -> Any:
    return json.loads(value)
