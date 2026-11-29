from __future__ import annotations

import re
from collections.abc import Mapping


_SENSITIVE_KEY_NAMES = (
    "password", "passwd", "pwd", "credential", "credentials", "secret",
    "token", "session_token", "access_token", "refresh_token", "api_key",
    "authorization", "cookie", "set_cookie", "private_key", "master_key",
    "access_key", "secret_access_key", "aws_secret_access_key", "client_secret",
)
_SECRET_VALUE = re.compile(
    r"(?i)-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|"
    r"\b(?:AKIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"sk-[A-Za-z0-9_-]{12,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"hf_[A-Za-z0-9]{20,}|AIza[A-Za-z0-9_-]{35}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b|"
    r"\bBearer\s+[A-Za-z0-9._~-]{12,}|"
    r"\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp)s?://"
    r"[^/\s:@]+:[^@\s]+@[^\s]+|"
    r"\bssh-(?:rsa|ed25519)\s+[A-Za-z0-9+/]{20,}={0,2}|"
    r"^\s*authorization\s*:\s*(?:basic|bearer)\s+\S{8,}|"
    r"^\s*(?:cookie|set-cookie)\s*:\s*[^;\s=]+=\S{6,}"
,
    re.IGNORECASE | re.MULTILINE,
)
_PLACEHOLDER = re.compile(r"(?i)^(?:example|sample|placeholder|redacted|changeme|null|none|false|true|xxx+|\*+)$")
_ASSIGNMENT = re.compile(
    r"(?i)\b(?:token|session[_ -]?(?:id|token|cookie)|api[_ -]?key|"
    r"access[_ -]?token|refresh[_ -]?token|x-api-key|password|passwd|pwd|"
    r"client_secret|secret_access_key|aws_secret_access_key)\s*[:=]\s*"
    r"['\"]?([^\s,'\";]+)"
)


def _sensitive_key(key: object) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "_", str(key).lower()).strip("_")
    return any(
        normalized == name or normalized.endswith("_" + name)
        or normalized.startswith(name + "_") and name in {"authorization", "cookie", "set_cookie"}
        for name in _SENSITIVE_KEY_NAMES
    )


def contains_sensitive_material(value: object) -> bool:
    """Heuristic local scanner; it intentionally favors safe rejection."""
    if isinstance(value, Mapping):
        for key, child in value.items():
            sensitive_key = _sensitive_key(key)
            placeholder = isinstance(child, str) and _PLACEHOLDER.fullmatch(child.strip())
            if sensitive_key and child not in (None, "") and not placeholder:
                return True
            if contains_sensitive_material(child):
                return True
        return False
    if isinstance(value, (list, tuple, set)):
        return any(contains_sensitive_material(child) for child in value)
    if isinstance(value, str):
        if _SECRET_VALUE.search(value):
            return True
        return any(
            len(match.group(1)) >= 3 and not _PLACEHOLDER.fullmatch(match.group(1))
            for match in _ASSIGNMENT.finditer(value)
        )
    return False
