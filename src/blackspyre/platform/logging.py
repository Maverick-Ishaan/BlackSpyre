"""Structured JSON logging with mandatory secret-sensitive-field redaction."""

import json
import logging
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_PATTERN = re.compile(
    r"(token|secret|password|passwd|api[_-]?key|auth|authorization|cookie|credential|private[_-]?key)",
    re.IGNORECASE,
)

_BEARER_PATTERN = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)

_STANDARD_RECORD_ATTRS = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "module",
        "msecs",
        "message",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "thread",
        "threadName",
        "taskName",
    }
)


def redact_value(value: Any) -> Any:
    """Recursively redact secret-bearing keys and Bearer token strings."""
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _SENSITIVE_KEY_PATTERN.search(key_str):
                sanitized[key_str] = REDACTED
            else:
                sanitized[key_str] = redact_value(v)
        return sanitized
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_value(item) for item in value)
    if isinstance(value, str):
        return _BEARER_PATTERN.sub(rf"\1{REDACTED}", value)
    return value


class JsonRedactingFormatter(logging.Formatter):
    """Formats log records as single-line UTF-8 JSON with secret redaction."""

    def __init__(self, *, process_role: str, component: str) -> None:
        super().__init__()
        self._process_role = process_role
        self._component = component

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp_utc": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "process_role": self._process_role,
            "component": self._component,
            "event": redact_value(record.getMessage()),
        }
        extras: dict[str, Any] = {}
        for key, value in record.__dict__.items():
            if key not in _STANDARD_RECORD_ATTRS and not key.startswith("_"):
                extras[key] = value
        if extras:
            payload["fields"] = redact_value(extras)
        if record.exc_info:
            payload["exception"] = redact_value(self.formatException(record.exc_info))
        return json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)


def configure_logging(
    *,
    process_role: str,
    component: str,
    level: str = "INFO",
    log_dir: Path | None = None,
) -> logging.Logger:
    """Configure a structured JSON logger for a single BlackSpyre process role."""
    logger = logging.getLogger(f"blackspyre.{process_role}.{component}")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False
    logger.handlers.clear()

    formatter = JsonRedactingFormatter(process_role=process_role, component=component)
    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)

    if log_dir is not None:
        log_dir.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_dir / f"{process_role}.jsonl", encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger
