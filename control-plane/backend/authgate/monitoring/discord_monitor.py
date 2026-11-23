from __future__ import annotations

import atexit
import hashlib
import hmac
import json
import logging
import queue
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any, Callable, Literal

from fastapi import Request
from sqlalchemy import event
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from authgate import config
from authgate.monitoring.operational_logging import (
    bind_operation_context,
    current_request_id,
    exception_metadata,
    reset_operation_context,
)
from authgate.monitoring.runtime_config import get_runtime_webhook_resolver
from authgate.monitoring.security_audit_file import write_security_audit_record

logger = logging.getLogger(__name__)

Severity = Literal["info", "warning", "critical"]
Transport = Callable[[dict[str, Any], float], tuple[bool, float | None]]
WebhookUrlProvider = Callable[[], str]

_MAX_EMBEDS = 10
_DISCORD_USER_AGENT = "RageAuth-Monitor/1.0 (+https://api.ragebyte.xyz)"
_MAX_FIELD_VALUE = 1024
_SENSITIVE_NAMES = re.compile(
    r"(?:password|secret|token|authorization|cookie|api[_-]?key|signing|proof|webhook|private[_-]?key)",
    re.IGNORECASE,
)
_LICENSE_NAMES = re.compile(
    r"(?:license|generated[_-]?codes?|^codes?$|^keys?$)", re.IGNORECASE
)
_HARDWARE_NAMES = re.compile(r"(?:gpu|hwid|hardware)", re.IGNORECASE)
_IP_NAMES = re.compile(r"(?:^ip$|ip[_-]?address)", re.IGNORECASE)
_REQUEST_ID = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_UNRESOLVED_ROUTE_PATH = "/_unresolved"


def _log(level: int, message: str, *args: Any) -> None:
    uvicorn_logger = logging.getLogger("uvicorn.error")
    if uvicorn_logger.handlers or logging.getLogger("uvicorn").handlers:
        uvicorn_logger.log(level, message, *args)
        return
    logger.log(level, message, *args)


@dataclass(frozen=True)
class MonitorEvent:
    event_type: str
    code: str
    message: str
    severity: Severity = "info"
    occurred_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    event_id: str = field(default_factory=lambda: secrets.token_urlsafe(12))
    request_id: str | None = None
    method: str | None = None
    path: str | None = None
    ip: str | None = None
    application_id: str | None = None
    actor_type: str | None = None
    actor_id: str | None = None
    target_type: str | None = None
    target_id: str | None = None
    license_fingerprint: str | None = None
    hardware_fingerprint: str | None = None
    gpu_hardware_fingerprint: str | None = None
    user_agent: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


class DiscordMonitor:
    def __init__(
        self,
        *,
        webhook_url: str,
        service_name: str,
        queue_limit: int,
        flush_interval_seconds: float,
        request_timeout_seconds: float,
        max_retries: int,
        transport: Transport | None = None,
        webhook_url_provider: WebhookUrlProvider | None = None,
        start_worker: bool = True,
    ) -> None:
        if webhook_url and not _is_valid_discord_webhook_url(webhook_url):
            _log(
                logging.CRITICAL,
                "Discord monitor disabled because its webhook URL is not an allowed Discord HTTPS endpoint",
            )
            webhook_url = ""
        self.webhook_url = webhook_url
        self.webhook_url_provider = webhook_url_provider
        self.service_name = service_name
        self.flush_interval_seconds = flush_interval_seconds
        self.request_timeout_seconds = request_timeout_seconds
        self.max_retries = max_retries
        self._queue: queue.Queue[MonitorEvent] = queue.Queue(maxsize=queue_limit)
        self._transport = transport or self._send_webhook
        self._stop = threading.Event()
        self._worker: threading.Thread | None = None
        self._dropped = 0
        if (webhook_url or webhook_url_provider) and start_worker:
            self._worker = threading.Thread(
                target=self._run,
                name="rageauth-discord-monitor",
                daemon=True,
            )
            self._worker.start()

    @property
    def enabled(self) -> bool:
        return bool(self._current_webhook_url())

    def _current_webhook_url(self) -> str:
        value = (
            self.webhook_url_provider()
            if self.webhook_url_provider is not None
            else self.webhook_url
        )
        return value if value and _is_valid_discord_webhook_url(value) else ""

    def enqueue(self, monitor_event: MonitorEvent) -> None:
        if not self.enabled or self._stop.is_set():
            return
        try:
            self._queue.put_nowait(monitor_event)
            return
        except queue.Full:
            pass

        try:
            self._queue.get_nowait()
            self._queue.task_done()
        except queue.Empty:
            return
        self._dropped += 1
        if self._dropped == 1 or self._dropped % 100 == 0:
            _log(
                logging.WARNING,
                "Discord monitor queue full; dropped %d oldest event(s)",
                self._dropped,
            )
        try:
            self._queue.put_nowait(monitor_event)
        except queue.Full:
            self._dropped += 1

    def flush_once(self) -> int:
        batch: list[MonitorEvent] = []
        while len(batch) < _MAX_EMBEDS:
            try:
                batch.append(self._queue.get_nowait())
            except queue.Empty:
                break
        if not batch:
            return 0

        payload = build_discord_payload(batch, self.service_name)
        delivered = False
        for attempt in range(self.max_retries + 1):
            try:
                delivered, retry_after = self._transport(
                    payload, self.request_timeout_seconds
                )
            except Exception as exc:  # The monitor must never affect authentication.
                delivered, retry_after = False, None
                _log(
                    logging.WARNING,
                    "Discord monitor transport failed: %s",
                    _sanitize_text(str(exc), 180),
                )
            if delivered:
                break
            if attempt < self.max_retries:
                delay = retry_after or min(0.5 * (2**attempt), 10.0)
                time.sleep(max(0.05, min(delay, 60.0)))

        if not delivered:
            _log(
                logging.WARNING,
                "Discord monitor dropped %d event(s) after delivery retries",
                len(batch),
            )
        for _ in batch:
            self._queue.task_done()
        return len(batch)

    def shutdown(self, timeout_seconds: float = 5.0) -> None:
        if self._worker is None and self._queue.empty():
            return
        self._stop.set()
        if self._worker:
            self._worker.join(timeout=max(0.0, timeout_seconds))
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        while not self._queue.empty() and time.monotonic() < deadline:
            self.flush_once()

    def _run(self) -> None:
        while not self._stop.wait(self.flush_interval_seconds):
            self.flush_once()
        while not self._queue.empty():
            self.flush_once()

    def _send_webhook(
        self, payload: dict[str, Any], timeout_seconds: float
    ) -> tuple[bool, float | None]:
        webhook_url = self._current_webhook_url()
        if not webhook_url:
            return True, None
        request = urllib.request.Request(
            webhook_url,
            data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "User-Agent": _DISCORD_USER_AGENT,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
                return 200 <= response.status < 300, None
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                try:
                    body = json.loads(exc.read(4096).decode("utf-8"))
                    retry_after = float(body.get("retry_after", 1.0))
                except (ValueError, TypeError, json.JSONDecodeError):
                    retry_after = 1.0
                return False, max(0.25, min(retry_after, 60.0))
            if exc.code >= 500:
                return False, None
            _log(
                logging.WARNING,
                "Discord monitor rejected delivery with HTTP %d",
                exc.code,
            )
            return True, None
        except (urllib.error.URLError, TimeoutError, OSError):
            return False, None


class MonitoringMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        started_at = time.perf_counter()
        supplied_request_id = request.headers.get("x-request-id", "")
        request_id = (
            supplied_request_id
            if _REQUEST_ID.fullmatch(supplied_request_id)
            else secrets.token_urlsafe(12)
        )
        request.state.request_id = request_id
        context_token = bind_operation_context(
            request_id=request_id,
            method=request.method,
            path=_audit_request_path(request),
        )
        _emit_http_lifecycle_event(
            request,
            event_type="http_request_started",
            code="http_request_started",
            message="A backend HTTP request started.",
            metadata={
                "request_content_length": _safe_content_length(
                    request.headers.get("content-length")
                ),
            },
        )
        try:
            response: Response = await call_next(request)
        except Exception as exc:
            duration_ms = _duration_ms(started_at)
            emit_request_event(
                request,
                event_type="server_error",
                code="unhandled_server_error",
                message="An unhandled backend error interrupted the request.",
                severity="critical",
                metadata={
                    "status_code": 500,
                    "duration_ms": duration_ms,
                    **exception_metadata(exc),
                },
            )
            request.state.monitor_error_recorded = True
            _emit_http_lifecycle_event(
                request,
                event_type="http_request_failed",
                code="http_500",
                message="A backend HTTP request failed before a response completed.",
                severity="critical",
                metadata={
                    "status_code": 500,
                    "duration_ms": duration_ms,
                    **exception_metadata(exc),
                },
            )
            raise
        else:
            duration_ms = _duration_ms(started_at)
            response_metadata = {
                "status_code": response.status_code,
                "duration_ms": duration_ms,
                "response_content_length": _safe_content_length(
                    response.headers.get("content-length")
                ),
                "route": _request_route(request),
            }
            if response.status_code >= 500 and not getattr(
                request.state, "monitor_error_recorded", False
            ):
                emit_request_event(
                    request,
                    event_type="server_error",
                    code=f"http_{response.status_code}",
                    message="The backend returned a server error response.",
                    severity="critical",
                    metadata=response_metadata,
                )
            elif response.status_code in {401, 403, 429} and not getattr(
                request.state, "monitor_outcome_recorded", False
            ):
                emit_request_event(
                    request,
                    event_type="request_rejected",
                    code=f"http_{response.status_code}",
                    message="A protected backend request was rejected.",
                    severity="warning",
                    metadata=response_metadata,
                )
            _emit_http_lifecycle_event(
                request,
                event_type="http_request_completed",
                code=f"http_{response.status_code}",
                message="A backend HTTP request completed.",
                severity=(
                    "critical"
                    if response.status_code >= 500
                    else "warning" if response.status_code >= 400 else "info"
                ),
                metadata=response_metadata,
            )
            response.headers.setdefault("X-Request-ID", request_id)
            return response
        finally:
            reset_operation_context(context_token)


def _emit_http_lifecycle_event(
    request: Request,
    *,
    event_type: str,
    code: str,
    message: str,
    severity: Severity = "info",
    metadata: dict[str, Any] | None = None,
) -> None:
    if not config.OPERATIONAL_AUDIT_ENABLED or not config.OPERATIONAL_AUDIT_REQUESTS:
        return
    if (
        not config.OPERATIONAL_AUDIT_INCLUDE_HEALTH_CHECKS
        and request.url.path.endswith("/health")
    ):
        return
    emit_monitor_event(
        event_type=event_type,
        code=code,
        message=message,
        severity=severity,
        request_id=getattr(request.state, "request_id", None),
        method=request.method,
        path=_audit_request_path(request),
        ip_address=extract_client_ip(request),
        application_id=_request_application_id(request),
        user_agent=request.headers.get("user-agent"),
        metadata=metadata or {},
        notify_discord=False,
    )


def _request_application_id(request: Request) -> str | None:
    for state_name in (
        "authenticated_application",
        "file_api_application",
    ):
        candidate = getattr(request.state, state_name, None)
        identifier = getattr(candidate, "id", None) or getattr(
            candidate,
            "application_id",
            None,
        )
        if identifier:
            return str(identifier)
    return None


def _request_route(request: Request) -> str | None:
    route = request.scope.get("route")
    route_path = getattr(route, "path", None)
    return str(route_path)[:500] if route_path else None


def _audit_request_path(request: Request) -> str:
    # Raw URLs can contain license codes, usernames, filenames, or tokens.
    # FastAPI exposes the parameterized route only after routing completes.
    return _request_route(request) or _UNRESOLVED_ROUTE_PATH


def _safe_content_length(value: str | None) -> int | None:
    try:
        parsed = int(value) if value is not None else None
    except ValueError:
        return None
    return parsed if parsed is not None and 0 <= parsed <= 1_000_000_000 else None


def _duration_ms(started_at: float) -> float:
    return round((time.perf_counter() - started_at) * 1000, 3)


def build_discord_payload(
    events: list[MonitorEvent], service_name: str
) -> dict[str, Any]:
    return {
        "username": "RageAuth Monitor",
        "allowed_mentions": {"parse": []},
        "embeds": [
            _event_embed(monitor_event, service_name)
            for monitor_event in events[:_MAX_EMBEDS]
        ],
    }


def _is_valid_discord_webhook_url(value: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(value)
    except ValueError:
        return False
    hostname = (parsed.hostname or "").lower()
    trusted_host = hostname in {"discord.com", "discordapp.com"} or hostname.endswith(
        (".discord.com", ".discordapp.com")
    )
    return bool(
        parsed.scheme == "https"
        and trusted_host
        and re.fullmatch(r"/api/webhooks/\d+/[A-Za-z0-9._-]+/?", parsed.path)
        and not parsed.username
        and not parsed.password
        and not parsed.query
        and not parsed.fragment
    )


def emit_monitor_event(
    *,
    event_type: str,
    code: str,
    message: str,
    severity: Severity = "info",
    request_id: str | None = None,
    method: str | None = None,
    path: str | None = None,
    ip_address: str | None = None,
    application_id: str | None = None,
    actor_type: str | None = None,
    actor_id: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    license_code: str | None = None,
    hardware_id: str | None = None,
    gpu_hardware_id: str | None = None,
    user_agent: str | None = None,
    metadata: dict[str, Any] | None = None,
    notify_discord: bool = True,
    service_name: str | None = None,
) -> None:
    monitor_event = make_monitor_event(
        event_type=event_type,
        code=code,
        message=message,
        severity=severity,
        request_id=request_id,
        method=method,
        path=path,
        ip_address=ip_address,
        application_id=application_id,
        actor_type=actor_type,
        actor_id=actor_id,
        target_type=target_type,
        target_id=target_id,
        license_code=license_code,
        hardware_id=hardware_id,
        gpu_hardware_id=gpu_hardware_id,
        user_agent=user_agent,
        metadata=metadata,
    )
    _write_structured_log(
        monitor_event,
        service_name=service_name or config.LOG_MONITOR_SERVICE_NAME,
        log_to_standard=notify_discord,
    )
    if not notify_discord:
        return
    monitor = _get_monitor()
    if not monitor.enabled:
        return
    monitor.enqueue(monitor_event)


def make_monitor_event(
    *,
    event_type: str,
    code: str,
    message: str,
    severity: Severity = "info",
    request_id: str | None = None,
    method: str | None = None,
    path: str | None = None,
    ip_address: str | None = None,
    application_id: str | None = None,
    actor_type: str | None = None,
    actor_id: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    license_code: str | None = None,
    hardware_id: str | None = None,
    gpu_hardware_id: str | None = None,
    user_agent: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> MonitorEvent:
    return MonitorEvent(
        event_type=_sanitize_text(event_type, 80),
        code=_sanitize_text(code, 120),
        message=_sanitize_text(message, 1000),
        severity=severity,
        request_id=_optional_text(request_id or current_request_id(), 80),
        method=_optional_text(method, 16),
        path=_optional_text(_strip_query(path), 500),
        ip=_display_ip(ip_address),
        application_id=_optional_text(application_id, 80),
        actor_type=_optional_text(actor_type, 80),
        actor_id=_optional_text(actor_id, 120),
        target_type=_optional_text(target_type, 80),
        target_id=_optional_text(target_id, 120),
        license_fingerprint=_fingerprint_optional("license", license_code),
        hardware_fingerprint=_fingerprint_optional("hwid", hardware_id),
        gpu_hardware_fingerprint=_fingerprint_optional("gpu", gpu_hardware_id),
        user_agent=_optional_text(user_agent, 500),
        metadata=_sanitize_metadata(metadata or {}),
    )


def emit_request_event(request: Request, **kwargs: Any) -> None:
    request.state.monitor_outcome_recorded = True
    emit_monitor_event(
        request_id=getattr(request.state, "request_id", None),
        method=request.method,
        path=_audit_request_path(request),
        ip_address=extract_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        **kwargs,
    )


def queue_audit_monitor_event(
    uow,
    *,
    application_id: str,
    actor_type: str,
    actor_id: str | None,
    action: str,
    target_type: str,
    target_id: str | None,
    ip_address: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    pending = uow.session.info.setdefault("rageauth_monitor_audits", [])
    pending.append(
        {
            "event_type": "audit_action",
            "code": action,
            "message": f"{actor_type} completed {action} on {target_type}.",
            "severity": "info",
            "application_id": application_id,
            "actor_type": actor_type,
            "actor_id": actor_id,
            "target_type": target_type,
            "target_id": target_id,
            "ip_address": ip_address,
            "metadata": metadata or {},
        }
    )


def extract_client_ip(request: Request) -> str:
    if config.TRUST_PROXY_HEADERS:
        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            return forwarded_for.split(",", 1)[0].strip()
        real_ip = request.headers.get("x-real-ip")
        if real_ip:
            return real_ip.strip()
    return request.client.host if request.client else "unknown"


def monitor_fingerprint(namespace: str, value: str) -> str:
    key = (config.LOG_MONITOR_HASH_KEY or config.SECRET_KEY).encode("utf-8")
    digest = hmac.new(
        key,
        f"{namespace}:{value}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"{namespace}_{digest[:16]}"


def _event_embed(monitor_event: MonitorEvent, service_name: str) -> dict[str, Any]:
    fields = [
        _field("Event", monitor_event.event_type, True),
        _field("Code", monitor_event.code, True),
    ]
    request_line = " ".join(
        value for value in (monitor_event.method, monitor_event.path) if value
    )
    _append_field(fields, "Request", request_line, False)
    _append_field(fields, "Request ID", monitor_event.request_id, True)
    _append_field(fields, "IP", monitor_event.ip, True)
    _append_field(fields, "Application", monitor_event.application_id, True)
    _append_field(
        fields, "Actor", _joined(monitor_event.actor_type, monitor_event.actor_id), True
    )
    _append_field(
        fields,
        "Target",
        _joined(monitor_event.target_type, monitor_event.target_id),
        True,
    )
    _append_field(fields, "License", monitor_event.license_fingerprint, True)
    _append_field(fields, "HWID", monitor_event.hardware_fingerprint, True)
    _append_field(fields, "GPU HWID", monitor_event.gpu_hardware_fingerprint, True)
    _append_field(fields, "User agent", monitor_event.user_agent, False)
    if monitor_event.metadata:
        _append_field(
            fields,
            "Metadata",
            json.dumps(monitor_event.metadata, separators=(",", ":"), sort_keys=True),
            False,
        )
    return {
        "title": _sanitize_text(
            f"{monitor_event.severity.upper()} | {monitor_event.code}", 256
        ),
        "description": _sanitize_text(monitor_event.message, 4096),
        "color": _severity_color(monitor_event.severity),
        "fields": fields[:25],
        "footer": {
            "text": _sanitize_text(f"{service_name} | {monitor_event.event_type}", 2048)
        },
        "timestamp": monitor_event.occurred_at.isoformat().replace("+00:00", "Z"),
    }


def _write_structured_log(
    monitor_event: MonitorEvent,
    *,
    service_name: str,
    log_to_standard: bool = True,
) -> None:
    try:
        record = asdict(monitor_event)
        record["occurred_at"] = monitor_event.occurred_at.isoformat().replace(
            "+00:00", "Z"
        )
        if log_to_standard:
            _log(
                logging.INFO,
                "rageauth_monitor_event %s",
                json.dumps(record, separators=(",", ":"), sort_keys=True),
            )
        write_security_audit_record(
            record,
            service_name=service_name,
            source="core",
        )
    except Exception:
        _log(
            logging.WARNING,
            "Failed to serialize a sanitized RageAuth monitor event",
        )


def _sanitize_metadata(value: Any, key: str = "") -> Any:
    if _SENSITIVE_NAMES.search(key):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {
            _sanitize_text(str(child_key), 80): _sanitize_metadata(
                child_value, str(child_key)
            )
            for child_key, child_value in list(value.items())[:30]
        }
    if _LICENSE_NAMES.search(key):
        if isinstance(value, str):
            return monitor_fingerprint("license", value)
        if isinstance(value, (list, tuple, set)):
            return f"[{len(value)} license identifiers redacted]"
    if _HARDWARE_NAMES.search(key) and isinstance(value, str):
        return monitor_fingerprint("hardware", value)
    if _IP_NAMES.search(key) and isinstance(value, str):
        return _display_ip(value)
    if isinstance(value, (list, tuple, set)):
        return [_sanitize_metadata(item, key) for item in list(value)[:30]]
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, (int, float)):
        return value
    return _sanitize_text(str(value), 500)


def _display_ip(value: str | None) -> str | None:
    if not value:
        return None
    if config.LOG_MONITOR_INCLUDE_IP:
        return _sanitize_text(value, 80)
    return monitor_fingerprint("ip", value)


def _fingerprint_optional(namespace: str, value: str | None) -> str | None:
    return monitor_fingerprint(namespace, value) if value else None


def _field(name: str, value: str, inline: bool) -> dict[str, Any]:
    return {
        "name": _sanitize_text(name, 256),
        "value": _sanitize_text(value, _MAX_FIELD_VALUE),
        "inline": inline,
    }


def _append_field(
    fields: list[dict[str, Any]], name: str, value: str | None, inline: bool
) -> None:
    if value:
        fields.append(_field(name, value, inline))


def _joined(left: str | None, right: str | None) -> str | None:
    values = [value for value in (left, right) if value]
    return ": ".join(values) if values else None


def _severity_color(severity: Severity) -> int:
    return {"info": 0x5865F2, "warning": 0xFEE75C, "critical": 0xED4245}[severity]


def _optional_text(value: Any, max_length: int) -> str | None:
    if value is None:
        return None
    return _sanitize_text(str(value), max_length)


def _strip_query(path: str | None) -> str | None:
    return path.split("?", 1)[0] if path else None


def _sanitize_text(value: str, max_length: int) -> str:
    sanitized = re.sub(r"[\x00-\x1f\x7f]", " ", value)
    sanitized = re.sub(
        r"https://(?:[^\s/]+\.)?discord(?:app)?\.com/api/webhooks/[^\s]+",
        "[REDACTED_WEBHOOK]",
        sanitized,
        flags=re.IGNORECASE,
    )
    sanitized = re.sub(
        r"\bBearer\s+[A-Za-z0-9._~+/-]+=*",
        "Bearer [REDACTED]",
        sanitized,
        flags=re.IGNORECASE,
    )
    sanitized = re.sub(
        r"((?:api[_ -]?key|secret|password|token|signature|proof|cookie)\s*[:=]\s*)\S+",
        r"\1[REDACTED]",
        sanitized,
        flags=re.IGNORECASE,
    )
    return (sanitized.strip() or "n/a")[:max_length]


_monitor_lock = threading.Lock()
_monitor: DiscordMonitor | None = None


def _get_monitor() -> DiscordMonitor:
    global _monitor
    if _monitor is None:
        with _monitor_lock:
            if _monitor is None:
                runtime_webhook_resolver = get_runtime_webhook_resolver()
                _monitor = DiscordMonitor(
                    webhook_url=config.LOG_MONITOR_DISCORD_WEBHOOK_URL,
                    service_name=config.LOG_MONITOR_SERVICE_NAME,
                    queue_limit=config.LOG_MONITOR_QUEUE_LIMIT,
                    flush_interval_seconds=config.LOG_MONITOR_FLUSH_INTERVAL_SECONDS,
                    request_timeout_seconds=config.LOG_MONITOR_REQUEST_TIMEOUT_SECONDS,
                    max_retries=config.LOG_MONITOR_MAX_RETRIES,
                    webhook_url_provider=runtime_webhook_resolver,
                )
    return _monitor


def _shutdown_global_monitor() -> None:
    if _monitor is not None:
        _monitor.shutdown()


@event.listens_for(Session, "after_commit")
def _emit_committed_audits(session: Session) -> None:
    pending = session.info.pop("rageauth_monitor_audits", [])
    for audit_event in pending:
        emit_monitor_event(**audit_event)


@event.listens_for(Session, "after_rollback")
def _discard_rolled_back_audits(session: Session) -> None:
    session.info.pop("rageauth_monitor_audits", None)


@event.listens_for(Session, "after_soft_rollback")
def _discard_soft_rolled_back_audits(session: Session, _previous_transaction) -> None:
    session.info.pop("rageauth_monitor_audits", None)


atexit.register(_shutdown_global_monitor)
