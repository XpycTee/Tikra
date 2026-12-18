from __future__ import annotations

import contextvars
from datetime import datetime, timezone
import json
import logging
import re
import sys
import time
import uuid
from typing import Any, Awaitable, Callable

REQUEST_ID_HEADER = "X-Request-ID"
REQUEST_ID_FIELD = "request_id"
LOG_LEVELS = {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}

_request_id: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "tikra_request_id",
    default=None,
)
_configured_overrides: set[str] = set()
_sensitive_fields = {
    "authorization",
    "body",
    "certificate",
    "certificate_pem",
    "contact",
    "csr",
    "csr_pem",
    "envelope",
    "hmac",
    "hmac_key",
    "jwk",
    "key",
    "nonce",
    "password",
    "payload",
    "private_key",
    "secret",
    "signature",
    "token",
}
_logger_name_pattern = re.compile(r"^tikra(?:[.][a-z][a-z0-9_]*)*$")


def get_request_id() -> str | None:
    return _request_id.get()


def normalize_log_level(level: str) -> str:
    normalized = str(level).strip().upper()
    if normalized not in LOG_LEVELS:
        raise ValueError(
            f"Invalid log level '{level}'. Expected one of: "
            + ", ".join(sorted(LOG_LEVELS))
            + "."
        )
    return normalized


def _validate_logger_name(name: str) -> None:
    if not _logger_name_pattern.fullmatch(name):
        raise ValueError(
            f"Invalid logger name '{name}'. Logger names must be 'tikra' or "
            "start with 'tikra.' and use lowercase letters, digits, and underscores."
        )


def parse_log_levels(raw: str | None) -> tuple[tuple[str, str], ...]:
    if raw is None or not raw.strip():
        return ()

    overrides: list[tuple[str, str]] = []
    seen: set[str] = set()
    for item in raw.split(","):
        entry = item.strip()
        if not entry:
            continue
        name, separator, level = entry.partition("=")
        name = name.strip()
        level = level.strip()
        if not separator or not name or not level:
            raise ValueError(
                "TIKRA_LOG_LEVELS entries must use the 'logger=LEVEL' format."
            )
        _validate_logger_name(name)
        if name in seen:
            raise ValueError(f"Duplicate logger '{name}' in TIKRA_LOG_LEVELS.")
        seen.add(name)
        overrides.append((name, normalize_log_level(level)))
    return tuple(overrides)


def normalize_log_levels(
    value: str | tuple[tuple[str, str], ...] | None,
) -> tuple[tuple[str, str], ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return parse_log_levels(value)

    overrides: list[tuple[str, str]] = []
    seen: set[str] = set()
    for name, level in value:
        _validate_logger_name(name)
        if name in seen:
            raise ValueError(f"Duplicate logger '{name}' in log level overrides.")
        seen.add(name)
        overrides.append((name, normalize_log_level(level)))
    return tuple(overrides)


def configure_logging(
    level: str = "INFO",
    overrides: tuple[tuple[str, str], ...] = (),
) -> None:
    logger = logging.getLogger("tikra")
    for name in _configured_overrides:
        logging.getLogger(name).setLevel(logging.NOTSET)
    _configured_overrides.clear()

    logger.setLevel(normalize_log_level(level))
    logger.propagate = False

    for name, override_level in normalize_log_levels(overrides):
        logging.getLogger(name).setLevel(normalize_log_level(override_level))
        _configured_overrides.add(name)

    if not any(getattr(handler, "_tikra_handler", False) for handler in logger.handlers):
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(KeyValueFormatter())
        handler._tikra_handler = True
        logger.addHandler(handler)


class KeyValueFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        timestamp = (
            datetime.fromtimestamp(record.created, timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        )
        request_id = getattr(record, REQUEST_ID_FIELD, None) or get_request_id() or "-"
        line = (
            f"{timestamp} {record.levelname} {record.name} "
            f"{REQUEST_ID_FIELD}={request_id} {record.getMessage()}"
        )
        if record.exc_info:
            line += "\n" + self.formatException(record.exc_info)
        return line


def _format_value(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)

    text = str(value)
    if len(text) > 512:
        text = text[:509] + "..."
    if not text:
        return '""'
    if any(character.isspace() or character in '="\\' for character in text):
        return json.dumps(text, ensure_ascii=True)
    return text


def _safe_key(key: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", key)


def log_event(
    logger: logging.Logger,
    level: int,
    event: str,
    *,
    exc_info: bool | BaseException = False,
    **fields: Any,
) -> None:
    if not logger.isEnabledFor(level):
        return

    parts = [f"event={_format_value(event)}"]
    for key, value in fields.items():
        safe_key = _safe_key(key)
        if safe_key.lower() in _sensitive_fields:
            value = "[redacted]"
        parts.append(f"{safe_key}={_format_value(value)}")
    logger.log(
        level,
        " ".join(parts),
        exc_info=exc_info,
        extra={REQUEST_ID_FIELD: get_request_id() or "-"},
    )


def _request_path(request: Any) -> str:
    route = request.scope.get("route")
    path = getattr(route, "path", None) or request.url.path
    if len(path) > 512:
        return path[:509] + "..."
    return path


async def request_logging_middleware(
    request: Any,
    call_next: Callable[[Any], Awaitable[Any]],
) -> Any:
    request_id = uuid.uuid4().hex
    token = _request_id.set(request_id)
    started_at = time.perf_counter()
    logger = logging.getLogger("tikra.http")
    method = request.method

    try:
        response = await call_next(request)
    except Exception:
        log_event(
            logger,
            logging.ERROR,
            "http.request",
            method=method,
            path=_request_path(request),
            status=500,
            outcome="error",
            duration_ms=round((time.perf_counter() - started_at) * 1000, 1),
            exc_info=True,
        )
        raise
    else:
        status = response.status_code
        outcome = "ok" if status < 400 else "client_error" if status < 500 else "server_error"
        log_event(
            logger,
            logging.INFO,
            "http.request",
            method=method,
            path=_request_path(request),
            status=status,
            outcome=outcome,
            duration_ms=round((time.perf_counter() - started_at) * 1000, 1),
        )
        client_ip = request.client.host if request.client is not None else None
        log_event(
            logger,
            logging.DEBUG,
            "http.request.client",
            client_ip=client_ip,
        )
        response.headers[REQUEST_ID_HEADER] = request_id
        return response
    finally:
        _request_id.reset(token)
