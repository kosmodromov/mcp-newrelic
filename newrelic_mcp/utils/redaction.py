"""Helpers for removing secrets from logs and user-facing errors."""

import re
from collections.abc import Mapping, Sequence
from typing import Any

_SENSITIVE_KEYS = {
    "api-key",
    "api_key",
    "apikey",
    "authorization",
    "bearer",
    "insert_key",
    "license_key",
    "password",
    "personal_key",
    "secret",
    "token",
    "x-api-key",
}

_SECRET_PATTERNS = (
    re.compile(r"\b(NR(?:AA|AK|AL|II|IK|SP)-)[A-Za-z0-9._-]+\b", re.IGNORECASE),
    re.compile(r"\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}\b", re.IGNORECASE),
    re.compile(
        r"\b(NEW_RELIC_(?:API|INSERT|LICENSE)_KEY\s*=\s*)[^\s'\",}]+",
        re.IGNORECASE,
    ),
)


def redact_sensitive(value: Any) -> Any:
    """Return value with common secret fields and token strings redacted."""
    if isinstance(value, str):
        return _redact_text(value)
    if isinstance(value, Mapping):
        redacted: dict[Any, Any] = {}
        for key, nested_value in value.items():
            if _is_sensitive_key(str(key)):
                redacted[key] = "[REDACTED]"
            else:
                redacted[key] = redact_sensitive(nested_value)
        return redacted
    if isinstance(value, Sequence) and not isinstance(value, bytes | bytearray):
        return [redact_sensitive(item) for item in value]
    return value


def summarize_graphql_errors(errors: Any) -> list[dict[str, Any]]:
    """Summarize GraphQL errors without echoing raw request payloads or variables."""
    if not isinstance(errors, list):
        return [{"message": "GraphQL request failed"}]

    summarized: list[dict[str, Any]] = []
    for error in errors:
        if not isinstance(error, Mapping):
            summarized.append({"message": _redact_text(str(error))})
            continue

        summary: dict[str, Any] = {"message": _redact_text(str(error.get("message", "GraphQL request failed")))}
        extensions = error.get("extensions")
        if isinstance(extensions, Mapping):
            safe_extensions = {
                key: redact_sensitive(extensions[key])
                for key in ("code", "classification", "errorClass", "errorCode")
                if key in extensions
            }
            if safe_extensions:
                summary["extensions"] = safe_extensions
        summarized.append(summary)

    return summarized


def _is_sensitive_key(key: str) -> bool:
    normalized = key.strip().lower().replace(" ", "_")
    return normalized in _SENSITIVE_KEYS


def _redact_text(value: str) -> str:
    redacted = value
    for pattern in _SECRET_PATTERNS:
        redacted = pattern.sub(r"\1[REDACTED]", redacted)
    return redacted
