from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

_DOMAIN_PATTERN = re.compile(
    r"(?<![A-Za-z0-9.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)"
    r"+[A-Za-z]{2,63}(?![A-Za-z0-9.-])"
)
_COMPANY_MARKERS = re.compile(
    r"\b(?:company|corporation|corp|inc|llc|ltd|limited|plc|gmbh|organization|organisation|customer|project|engagement)\b",
    re.IGNORECASE,
)
_CREDENTIAL_MARKERS = re.compile(
    r"(?:password|passwd|authorization|bearer\s+[A-Za-z0-9._~-]+|"
    r"-----BEGIN .*PRIVATE KEY-----|(?:AKIA|ghp_|sk-)[A-Za-z0-9_+/-]+|"
    r"ssh-(?:rsa|ed25519)\s+[A-Za-z0-9_+/-]+)",
    re.IGNORECASE,
)

_ENGAGEMENT_MARKERS = re.compile(
    r"(?i)\b(?:engagement|customer|tenant|case|project)[_-]?(?:id|identifier)\b"
    r"|(?:engagement|customer)[#/:-]+\w[\w.-]*",
    re.IGNORECASE,
)
_NAMED_PROJECT_ID = re.compile(
    r"(?i)\b(?:project|customer|engagement|case)\s+[A-Z][A-Za-z0-9_-]*"
    r"(?:\s+(?:id|identifier)\s*[:#-]?\s*[A-Z0-9_-]+)?"
)
_TOKEN_MARKERS = re.compile(
    r"(?i)(?:jwt|bearer|access[_ -]?token|api[_ -]?key|secret[_ -]?key)"
)
_SOURCE_CODE_MARKERS = re.compile(
    r"(?im)(?:```|^\s*(?:import|from)\s+[A-Za-z_]|"
    r"^\s*(?:const|let|var|def|class|function)\s+\w+|"
    r"^\s*[A-Za-z_][A-Za-z0-9_]*\s*[:=]\s*[^\s]+)"
)
_VULNERABILITY_MARKERS = re.compile(
    r"(?i)\b(?:CVE-\d{4}-\d+|vulnerabilit(?:y|ies)|exploit evidence|"
    r"security finding|proof of concept|poc)\b"
)
_TARGET_FIELD_MARKERS = re.compile(
    r'(?i)["\']?(?:target|hostname|host|domain|ip_address|customer_id|'
    r'engagement_id|project_id)["\']?\s*[:=]'
)


@dataclass(frozen=True, slots=True)
class ExternalDataDecision:
    allowed: bool
    reason: str
    categories: tuple[str, ...]


class ExternalDataPolicyEngine:
    def __init__(
        self,
        allow_external_target_data: bool = False,
        explicit_operator_consent: bool = False,
        allowed_categories: Iterable[str] = (),
        authorized_external_operations: Iterable[str] = (),
        allow_level_3_remote: bool = False,
    ) -> None:
        self.allow_external_target_data = (
            isinstance(explicit_operator_consent, bool)
            and explicit_operator_consent
            and isinstance(allow_external_target_data, bool)
            and allow_external_target_data
        )
        self.explicit_operator_consent = explicit_operator_consent is True
        self.allowed_categories = frozenset(allowed_categories)
        self.authorized_external_operations = frozenset(
            authorized_external_operations
        )
        self.allow_level_3_remote = allow_level_3_remote is True

    def validate_ollama_host(
        self,
        host: str,
        operation: str | None = "generate",
    ) -> bool:
        if not isinstance(host, str):
            return False
        try:
            parsed = urlsplit(host)
            hostname = parsed.hostname
            _ = parsed.port
        except (ValueError, AttributeError):
            return False
        if parsed.scheme not in {"http", "https"} or hostname is None:
            return False
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            return False
        if self.is_local_ollama_host(host):
            return True
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            # Hostname validation and HTTP resolution are separate lookups. Reject
            # remote names rather than allowing a rebinding window.
            return False
        if (
            address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_unspecified
            or address.is_reserved
        ):
            return False
        authorized_operation = (
            any(
                f"ollama:{hostname}:{candidate}" in self.authorized_external_operations
                for candidate in ("generate", "stream")
            )
            if operation is None
            else f"ollama:{hostname}:{operation}" in self.authorized_external_operations
        )
        return (
            self.allow_external_target_data
            and self.explicit_operator_consent
            and "remote_ollama" in self.allowed_categories
            and authorized_operation
        )

    @staticmethod
    def is_local_ollama_host(host: str) -> bool:
        try:
            parsed = urlsplit(host)
            hostname = parsed.hostname
            if parsed.scheme not in {"http", "https"} or hostname is None:
                return False
            try:
                return ipaddress.ip_address(hostname).is_loopback
            except ValueError:
                name = hostname.lower().rstrip(".")
                return name in {"localhost", "localhost.localdomain"} or name.endswith(".localhost")
        except (ValueError, AttributeError):
            return False

    def evaluate_text(
        self,
        text: str,
        *,
        destination: str | None = None,
        operation: str | None = None,
    ) -> ExternalDataDecision:
        if not isinstance(text, str):
            return ExternalDataDecision(False, "Unclassified outbound data.", ("unknown",))

        categories: set[str] = set()
        for candidate in re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", text):
            try:
                address = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if address.is_private or address.is_loopback or address.is_link_local:
                categories.add("private_ip")
            else:
                categories.add("public_ip")

        try:
            for candidate in re.findall(r"(?<![\w])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w])", text):
                address = ipaddress.ip_address(candidate)
                if address.is_private or address.is_loopback or address.is_link_local:
                    categories.add("private_ipv6")
                else:
                    categories.add("public_ipv6")
        except ValueError:
            pass

        for match in _DOMAIN_PATTERN.findall(text):
            host = match.lower()
            if host.endswith((".local", ".internal", ".test", ".localhost")):
                categories.add("target_domain")
            else:
                categories.add("public_domain")
        for token in re.findall(r"https?://[^\s]+", text, re.IGNORECASE):
            host = urlsplit(token).hostname
            if host:
                try:
                    address = ipaddress.ip_address(host)
                    if address.is_private or address.is_loopback or address.is_link_local:
                        categories.add("target_url")
                except ValueError:
                    if host.endswith((".local", ".internal", ".test", ".localhost")):
                        categories.add("target_url")
                    else:
                        categories.add("external_url")

        if _COMPANY_MARKERS.search(text):
            categories.add("organization")
        if _ENGAGEMENT_MARKERS.search(text):
            categories.add("engagement_identifier")
        if _NAMED_PROJECT_ID.search(text):
            categories.add("engagement_identifier")
        if _TOKEN_MARKERS.search(text):
            categories.add("credential")
        if _CREDENTIAL_MARKERS.search(text):
            categories.add("sensitive_credential")
        if _SOURCE_CODE_MARKERS.search(text):
            categories.add("source_code")
        if _VULNERABILITY_MARKERS.search(text):
            categories.add("vulnerability_evidence")
        if _TARGET_FIELD_MARKERS.search(text):
            categories.add("target_identifier")

        if _NAMED_PROJECT_ID.search(text):
            categories.add("organization")
        if not categories:
            return ExternalDataDecision(True, "No sensitive target data classified.", ())
        authorized_operation = (
            f"{destination}:{operation}"
            if destination and operation
            else None
        )
        if (
            not self.allow_external_target_data
            or not self.explicit_operator_consent
            or not authorized_operation
            or authorized_operation not in self.authorized_external_operations
        ):
            return ExternalDataDecision(
                False,
                "External target or engagement data is denied by policy.",
                tuple(sorted(categories)),
            )
        unknown_categories = categories - self.allowed_categories
        if unknown_categories or "sensitive_credential" in categories:
            return ExternalDataDecision(
                False,
                "Outbound data contains categories not explicitly authorized.",
                tuple(sorted(categories)),
            )
        return ExternalDataDecision(
            True,
            "Outbound data is permitted by explicit operator policy.",
            tuple(sorted(categories)),
        )

    def evaluate_payload(
        self,
        payload: object,
        *,
        destination: str | None = None,
        operation: str | None = None,
    ) -> ExternalDataDecision:
        if isinstance(payload, str):
            return self.evaluate_text(
                payload, destination=destination, operation=operation
            )
        if isinstance(payload, dict):
            try:
                return self.evaluate_text(
                    json.dumps(payload, sort_keys=True, ensure_ascii=False, allow_nan=False),
                    destination=destination,
                    operation=operation,
                )
            except (TypeError, ValueError, RecursionError):
                return ExternalDataDecision(False, "Unclassified outbound data.", ("unknown",))
        if isinstance(payload, (list, tuple)):
            return self.evaluate_payload(
                {"items": list(payload)},
                destination=destination,
                operation=operation,
            )
        return ExternalDataDecision(False, "Unclassified outbound data.", ("unknown",))
