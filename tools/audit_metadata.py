from __future__ import annotations

import json
import math
from collections.abc import Mapping
from typing import Any

from security.secret_detection import contains_sensitive_material

MAX_AUDIT_METADATA_BYTES = 131_072
_MAX_AUDIT_METADATA_NODES = 8_192
_MAX_AUDIT_METADATA_DEPTH = 16
_MAX_COLLECTION_ITEMS = 2_048
_MAX_STRING_BYTES = 32_768
_MAX_AGGREGATE_STRING_BYTES = 65_536


def validate_audit_metadata(value: object) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise TypeError("Audit metadata must be a string-keyed object.")

    remaining_nodes = _MAX_AUDIT_METADATA_NODES
    serialized_bytes = 0
    aggregate_string_bytes = 0
    ancestors: set[int] = set()

    def consume_serialized(size: int) -> None:
        nonlocal serialized_bytes
        serialized_bytes += size
        if serialized_bytes > MAX_AUDIT_METADATA_BYTES:
            raise ValueError("Audit metadata exceeds the configured size limit.")

    def string_value(item: str) -> str:
        nonlocal aggregate_string_bytes
        byte_length = len(item.encode("utf-8"))
        if byte_length > _MAX_STRING_BYTES:
            raise ValueError("Audit metadata string exceeds the size limit.")
        aggregate_string_bytes += byte_length
        if aggregate_string_bytes > _MAX_AGGREGATE_STRING_BYTES:
            raise ValueError("Audit metadata aggregate strings exceed the size limit.")
        encoded = json.dumps(item, ensure_ascii=True, separators=(",", ":"))
        consume_serialized(len(encoded))
        return item

    def copy_json(item: Any, depth: int = 0) -> Any:
        nonlocal remaining_nodes
        remaining_nodes -= 1
        if remaining_nodes < 0:
            raise ValueError("Audit metadata contains too many values.")
        if depth > _MAX_AUDIT_METADATA_DEPTH:
            raise ValueError("Audit metadata nesting is too deep.")
        if isinstance(item, Mapping):
            if len(item) > _MAX_COLLECTION_ITEMS:
                raise ValueError("Audit metadata object contains too many fields.")
            consume_serialized(2)
            identity = id(item)
            if identity in ancestors:
                raise ValueError("Audit metadata contains a circular reference.")
            ancestors.add(identity)
            copied: dict[str, Any] = {}
            try:
                for count, key in enumerate(item, start=1):
                    if count > _MAX_COLLECTION_ITEMS:
                        raise ValueError(
                            "Audit metadata object contains too many fields."
                        )
                    if not isinstance(key, str):
                        raise TypeError("Audit metadata keys must be strings.")
                    remaining_nodes -= 1
                    if remaining_nodes < 0:
                        raise ValueError("Audit metadata contains too many values.")
                    if count > 1:
                        consume_serialized(1)
                    copied[string_value(key)] = copy_json(item[key], depth + 1)
                    consume_serialized(1)
                return copied
            finally:
                ancestors.remove(identity)
        if isinstance(item, (list, tuple)):
            if len(item) > _MAX_COLLECTION_ITEMS:
                raise ValueError("Audit metadata array contains too many items.")
            consume_serialized(2)
            identity = id(item)
            if identity in ancestors:
                raise ValueError("Audit metadata contains a circular reference.")
            ancestors.add(identity)
            try:
                copied_items = []
                for index, child in enumerate(item):
                    if index:
                        consume_serialized(1)
                    copied_items.append(copy_json(child, depth + 1))
                return copied_items
            finally:
                ancestors.remove(identity)
        if item is None:
            consume_serialized(4)
            return None
        if isinstance(item, bool):
            encoded = "true" if item else "false"
            consume_serialized(len(encoded))
            return item
        if isinstance(item, int):
            if item.bit_length() > 256:
                raise ValueError("Audit metadata integer is too large.")
            consume_serialized(len(str(item)))
            return item
        if isinstance(item, float):
            if not math.isfinite(item):
                raise ValueError("Audit metadata must contain finite numeric values.")
            consume_serialized(len(json.dumps(item, allow_nan=False)))
            return item
        if isinstance(item, str):
            return string_value(item)
        raise ValueError("Audit metadata must contain finite JSON values.")

    # Account for the top-level braces separately; all traversal allocations are
    # bounded before constructing each copied collection or string.
    result = copy_json(value)
    if contains_sensitive_material(result):
        raise ValueError("Audit metadata contains sensitive material.")
    try:
        encoded = json.dumps(
            result,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError, UnicodeEncodeError) as error:
        raise ValueError("Audit metadata cannot be serialized as JSON.") from error
    if len(encoded) > MAX_AUDIT_METADATA_BYTES:
        raise ValueError("Audit metadata exceeds the configured size limit.")
    return result
