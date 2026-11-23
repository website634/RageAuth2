from __future__ import annotations

import json
import threading
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from time import monotonic, perf_counter
from typing import Any, Callable, Literal, Sequence

import redis
from fastapi import FastAPI, Response
from pydantic import BaseModel
from sqlalchemy import text

from authgate import config

ComponentStatus = Literal["operational", "maintenance", "outage"]
OverallStatus = Literal["operational", "maintenance", "degraded", "major_outage"]

_STATUS_USER_AGENT = "RageAuth-Status/1.0 (+https://api.ragebyte.xyz)"
_MAX_UPSTREAM_RESPONSE_BYTES = 32 * 1024


class PublicStatusComponent(BaseModel):
    id: str
    name: str
    description: str
    status: ComponentStatus
    latency_ms: int


class PublicStatusResponse(BaseModel):
    version: Literal["rageauth.status.v1"] = "rageauth.status.v1"
    status: OverallStatus
    message: str
    checked_at: datetime
    refresh_after_seconds: int
    components: list[PublicStatusComponent]


@dataclass(frozen=True)
class StatusCheck:
    id: str
    name: str
    description: str
    check: Callable[[], ComponentStatus]
    critical: bool = False


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class PublicStatusService:
    def __init__(
        self,
        checks: Sequence[StatusCheck],
        cache_seconds: int,
    ) -> None:
        if not checks:
            raise ValueError("At least one public status check is required")
        if cache_seconds < 1:
            raise ValueError("Public status cache must be at least one second")
        self._checks = tuple(checks)
        self.cache_seconds = cache_seconds
        self._lock = threading.Lock()
        self._cached: PublicStatusResponse | None = None
        self._cached_until = 0.0

    def get_status(self) -> PublicStatusResponse:
        now = monotonic()
        if self._cached is not None and now < self._cached_until:
            return self._cached.model_copy(deep=True)

        with self._lock:
            now = monotonic()
            if self._cached is not None and now < self._cached_until:
                return self._cached.model_copy(deep=True)
            status = self._collect()
            self._cached = status
            self._cached_until = monotonic() + self.cache_seconds
            return status.model_copy(deep=True)

    def _collect(self) -> PublicStatusResponse:
        with ThreadPoolExecutor(max_workers=len(self._checks)) as executor:
            futures = [
                executor.submit(self._run_check, check) for check in self._checks
            ]
            components = [future.result() for future in futures]

        component_by_id = {component.id: component for component in components}
        critical_outage = any(
            check.critical and component_by_id[check.id].status == "outage"
            for check in self._checks
        )
        gateway_outage = all(
            component_by_id.get(component_id) is not None
            and component_by_id[component_id].status == "outage"
            for component_id in ("ragebyte_gateway", "cod_gateway")
        )

        if critical_outage or gateway_outage:
            overall: OverallStatus = "major_outage"
            message = "Authentication services are currently unavailable."
        elif any(component.status == "outage" for component in components):
            overall = "degraded"
            message = "Some RageAuth services are currently unavailable."
        elif any(component.status == "maintenance" for component in components):
            overall = "maintenance"
            message = "RageAuth is operational with maintenance in progress."
        else:
            overall = "operational"
            message = "All RageAuth systems are operational."

        return PublicStatusResponse(
            status=overall,
            message=message,
            checked_at=datetime.now(UTC),
            refresh_after_seconds=self.cache_seconds,
            components=components,
        )

    @staticmethod
    def _run_check(check: StatusCheck) -> PublicStatusComponent:
        started = perf_counter()
        try:
            status = check.check()
            if status not in {"operational", "maintenance", "outage"}:
                status = "outage"
        except Exception:
            status = "outage"
        latency_ms = max(0, round((perf_counter() - started) * 1000))
        return PublicStatusComponent(
            id=check.id,
            name=check.name,
            description=check.description,
            status=status,
            latency_ms=latency_ms,
        )


def build_public_status_service(
    session_factory: Callable[[], Any],
    session_redis: Any,
) -> PublicStatusService:
    job_queue_redis = redis.Redis.from_url(
        config.EVENT_QUEUE_REDIS_URL,
        socket_connect_timeout=config.PUBLIC_STATUS_CHECK_TIMEOUT_SECONDS,
        socket_timeout=config.PUBLIC_STATUS_CHECK_TIMEOUT_SECONDS,
    )
    checks = [
        StatusCheck(
            id="core_api",
            name="Core API",
            description="License validation and authentication API",
            check=lambda: "operational",
            critical=True,
        ),
        StatusCheck(
            id="database",
            name="Database",
            description="License, application, and membership records",
            check=_database_check(session_factory),
            critical=True,
        ),
        StatusCheck(
            id="session_store",
            name="Session Store",
            description="Authentication sessions and replay protection",
            check=_redis_check(session_redis),
            critical=True,
        ),
        StatusCheck(
            id="job_queue",
            name="Background Jobs",
            description="Queued audit and background processing",
            check=_redis_check(job_queue_redis),
        ),
        StatusCheck(
            id="dashboard",
            name="Dashboard",
            description="RageAuth admin and reseller web interface",
            check=_json_health_check(config.PUBLIC_STATUS_FRONTEND_HEALTH_URL),
        ),
        StatusCheck(
            id="ragebyte_gateway",
            name="Ragebyte Loader Gateway",
            description="Ragebyte license login and protected sessions",
            check=_gateway_check(config.PUBLIC_STATUS_RAGEBYTE_GATEWAY_URL),
        ),
        StatusCheck(
            id="cod_gateway",
            name="COD Loader Gateway",
            description="COD license login and protected sessions",
            check=_gateway_check(config.PUBLIC_STATUS_COD_GATEWAY_URL),
        ),
    ]
    return PublicStatusService(checks, config.PUBLIC_STATUS_CACHE_SECONDS)


def install_public_status_endpoint(
    app: FastAPI,
    service: PublicStatusService,
) -> None:
    @app.get(
        "/status",
        response_model=PublicStatusResponse,
        summary="Get live RageAuth service status",
    )
    def public_status(response: Response) -> PublicStatusResponse:
        response.headers["Cache-Control"] = (
            f"public, max-age={service.cache_seconds}, "
            f"s-maxage={service.cache_seconds}, stale-if-error=30"
        )
        response.headers["Access-Control-Allow-Origin"] = "*"
        response.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
        return service.get_status()


def _database_check(
    session_factory: Callable[[], Any],
) -> Callable[[], ComponentStatus]:
    def check() -> ComponentStatus:
        session = session_factory()
        try:
            session.execute(text("SELECT 1"))
        finally:
            session.close()
        return "operational"

    return check


def _redis_check(client: Any) -> Callable[[], ComponentStatus]:
    def check() -> ComponentStatus:
        return "operational" if client.ping() else "outage"

    return check


def _json_health_check(url: str) -> Callable[[], ComponentStatus]:
    validated_url = _validate_status_url(url)

    def check() -> ComponentStatus:
        payload = _request_json(validated_url, method="GET")
        healthy = payload.get("ok") is True or payload.get("status") == "ok"
        return "operational" if healthy else "outage"

    return check


def _gateway_check(base_url: str) -> Callable[[], ComponentStatus]:
    validated_base_url = _validate_status_url(base_url).rstrip("/")

    def check() -> ComponentStatus:
        health = _request_json(f"{validated_base_url}/health", method="GET")
        if health.get("ok") is not True:
            return "outage"
        if health.get("loader_status") == "update":
            return "maintenance"
        return "operational" if health.get("loader_status") == "online" else "outage"

    return check


def _request_json(url: str, method: Literal["GET", "POST"]) -> dict[str, Any]:
    body = b"{}" if method == "POST" else None
    headers = {
        "Accept": "application/json",
        "User-Agent": _STATUS_USER_AGENT,
    }
    if body is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        url,
        data=body,
        headers=headers,
        method=method,
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    with opener.open(
        request,
        timeout=config.PUBLIC_STATUS_CHECK_TIMEOUT_SECONDS,
    ) as response:
        if not 200 <= response.status < 300:
            raise RuntimeError("Status dependency returned a non-success response")
        raw = response.read(_MAX_UPSTREAM_RESPONSE_BYTES + 1)
    if len(raw) > _MAX_UPSTREAM_RESPONSE_BYTES:
        raise RuntimeError("Status dependency response is too large")
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise RuntimeError("Status dependency response is invalid")
    return payload


def _validate_status_url(value: str) -> str:
    normalized = value.strip()
    parsed = urllib.parse.urlparse(normalized)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Public status dependency URL is invalid")
    return normalized
