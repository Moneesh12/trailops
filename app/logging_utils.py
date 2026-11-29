"""Logging setup that redacts passwords, JWTs and Authorization headers."""

from __future__ import annotations

import logging
import re

REDACTED = "[REDACTED]"
_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(authorization['\"]?\s*[:=]\s*['\"]?)(bearer\s+)?[^\s'\",}]+"), rf"\1{REDACTED}"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), REDACTED),
    (re.compile(r"(?i)(pass(?:word|wd)?['\"]?\s*[:=]\s*['\"]?)[^\s'\",}&]+"), rf"\1{REDACTED}"),
    (re.compile(r"(?i)(secret['\"]?\s*[:=]\s*['\"]?)[^\s'\",}&]+"), rf"\1{REDACTED}"),
]


def redact(text: str) -> str:
    """Replace secrets in a string."""
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text


class RedactingFilter(logging.Filter):
    """Redacts the formatted message and string args of every record."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = None
        return True


def configure_logging(level: int = logging.INFO) -> None:
    """Configure root logging with redaction on every handler."""
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    for handler in logging.getLogger().handlers:
        if not any(isinstance(f, RedactingFilter) for f in handler.filters):
            handler.addFilter(RedactingFilter())
