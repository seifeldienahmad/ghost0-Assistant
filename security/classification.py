"""Conservative, provenance-aware data classification primitives."""

from __future__ import annotations

import re
import ipaddress
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any
from security.secret_detection import contains_sensitive_material


class DataClassification(StrEnum):
    LEVEL_0 = "level_0"
    LEVEL_1 = "level_1"
    LEVEL_2 = "level_2"
    LEVEL_3 = "level_3"
    LEVEL_4 = "level_4"
    UNKNOWN = "unknown"

    @property
    def numeric_level(self) -> int | None:
        if self is DataClassification.UNKNOWN:
            return None
        return int(self.value[-1])


def deserialize_classification(value: object) -> DataClassification:
    try:
        return DataClassification(value)
    except (ValueError, TypeError):
        return DataClassification.UNKNOWN


def serialize_classification(value: object) -> str:
    return deserialize_classification(value).value


def combine_classifications(*values: object) -> DataClassification:
    parsed = [deserialize_classification(value) for value in values]
    if not parsed or DataClassification.UNKNOWN in parsed:
        return DataClassification.UNKNOWN
    return min(parsed, key=lambda item: item.numeric_level or 0)


@dataclass(frozen=True, slots=True)
class ClassificationResult:
    classification: DataClassification
    confidence: float
    reasons: tuple[str, ...] = ()


class ClassificationEngine:
    """Detects strong signals and preserves classifications inherited from sources."""

    _finding = re.compile(
        r"(?i)\b(?:vulnerabilit(?:y|ies)|exploit evidence|security finding|"
        r"proof of concept|poc|engagement|customer-specific|internal topology|"
        r"reconnaissance|exploitation trace)\b"
    )
    _code = re.compile(
        r"(?m)^\s*(?:def |class |import |from |function |const |let |var |"
        r"package |#include\s|public class )"
    )
    _target_field = re.compile(
        r"(?i)\b(?:target|hostname|host|domain|ip_address|customer_id|"
        r"engagement_id|project_id)\s*[:=]"
    )
    _private_host = re.compile(
        r"(?i)(?:[a-z0-9.-]+\.(?:internal|local|lan|corp|test|localhost))\b"
    )

    def classify(
        self, payload: Any, provenance: Mapping[str, Any] | None = None
    ) -> ClassificationResult:
        explicit: list[DataClassification] = []
        explicit_unknown = False
        reasons: list[str] = []
        texts: list[str] = []

        def visit(value: Any) -> None:
            nonlocal explicit_unknown
            if isinstance(value, Mapping):
                for label in ("classification", "content_classification"):
                    if label in value:
                        parsed = deserialize_classification(value[label])
                        if parsed is DataClassification.UNKNOWN:
                            explicit_unknown = True
                        else:
                            explicit.append(parsed)
                for key, child in value.items():
                    if key not in {"classification", "content_classification"}:
                        if str(key).lower() in {
                            "target", "hostname", "host", "domain", "ip_address",
                            "customer_id", "engagement_id", "project_id",
                        }:
                            texts.append(f"{key}: {child}")
                        visit(child)
            elif isinstance(value, (list, tuple)):
                for child in value:
                    visit(child)
            elif isinstance(value, str):
                texts.append(value)

        visit(payload)
        if provenance:
            visit(provenance)
        text = "\n".join(texts)
        detected = DataClassification.UNKNOWN
        confidence = 0.35
        if contains_sensitive_material(payload) or (provenance and contains_sensitive_material(provenance)):
            detected, confidence = DataClassification.LEVEL_0, 0.98
            reasons.append("credential-like value")
        elif self._finding.search(text):
            detected, confidence = DataClassification.LEVEL_1, 0.9
            reasons.append("target or finding context")
        elif self._target_field.search(text) or self._private_host.search(text) or self._has_private_ip(text):
            detected, confidence = DataClassification.LEVEL_1, 0.86
            reasons.append("target or internal network identifier")
        elif self._code.search(text):
            detected, confidence = DataClassification.LEVEL_1, 0.8
            reasons.append("source code is non-public unless attested")
        elif text.strip():
            detected, confidence = DataClassification.LEVEL_3, 0.55
            reasons.append("unverified non-empty content")
        if provenance and any(
            provenance.get(k) for k in ("target", "engagement_id", "customer_id")
        ):
            detected = combine_classifications(detected, DataClassification.LEVEL_1)
            confidence = max(confidence, 0.85)
            reasons.append("target/customer provenance")
        if explicit:
            explicit_value = combine_classifications(*explicit)
            if (
                DataClassification.UNKNOWN in explicit
                or explicit_value is DataClassification.UNKNOWN
            ):
                return ClassificationResult(
                    DataClassification.UNKNOWN,
                    1.0,
                    ("malformed inherited classification",),
                )
            # An untrusted Level 4 label has no authority to establish public
            # provenance. Until a verifiable source attestation is available,
            # keep it UNKNOWN (strong detections above still raise sensitivity).
            if DataClassification.LEVEL_4 in explicit:
                if detected in (DataClassification.LEVEL_0, DataClassification.LEVEL_1):
                    pass
                else:
                    detected = DataClassification.UNKNOWN
                    reasons.append("unverified public classification")
            else:
                detected = combine_classifications(detected, explicit_value)
            reasons.append("inherited classification")
        if explicit_unknown and detected not in (DataClassification.LEVEL_0, DataClassification.LEVEL_1):
            detected = DataClassification.UNKNOWN
            reasons.append("explicit unknown classification")
        return ClassificationResult(detected, confidence, tuple(reasons))

    @staticmethod
    def _has_private_ip(text: str) -> bool:
        for candidate in re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", text):
            try:
                address = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if address.is_private or address.is_loopback or address.is_link_local:
                return True
        return False


@dataclass(frozen=True, slots=True)
class SanitizedDerivative:
    derivative_id: str
    content: str
    classification: DataClassification
    original_classification: DataClassification
    source_id: str
    transformation: str
    method_version: str
    sanitized_at: datetime
    verified: bool


def create_sanitized_derivative(
    content: str,
    *,
    original_classification: DataClassification,
    source_id: str,
    transformation: str,
    method_version: str,
    verification_passed: bool,
) -> SanitizedDerivative:
    raise NotImplementedError(
        "No deterministic sanitizer is implemented; derivatives cannot be verified or declassified."
    )
