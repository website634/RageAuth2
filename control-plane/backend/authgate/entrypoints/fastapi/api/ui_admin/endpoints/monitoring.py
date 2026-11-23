from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, SecretStr
from starlette.concurrency import run_in_threadpool

from authgate import config
from authgate.monitoring import emit_request_event
from authgate.monitoring.runtime_config import (
    RuntimeWebhookConfigurationError,
    RuntimeWebhookStatus,
    RuntimeWebhookStoreUnavailable,
    get_runtime_webhook_store,
)

router = APIRouter()

_DISCORD_USER_AGENT = "RageAuth-Monitor/1.0 (+https://api.ragebyte.xyz)"


class MonitoringWebhookUpdate(BaseModel):
    webhook_url: SecretStr


class MonitoringWebhookStatus(BaseModel):
    configured: bool
    enabled: bool
    source: Literal["dashboard", "environment", "none"]
    masked_url: str | None
    updated_at: datetime | None


class MonitoringWebhookTestResult(BaseModel):
    delivered: bool
    message: str


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _status_payload(status: RuntimeWebhookStatus) -> MonitoringWebhookStatus:
    return MonitoringWebhookStatus.model_validate(status.__dict__)


def _store():
    try:
        return get_runtime_webhook_store()
    except RuntimeWebhookStoreUnavailable as exc:
        raise HTTPException(
            status_code=503,
            detail="Secure monitoring configuration is unavailable",
        ) from exc


def _storage_unavailable(exc: RuntimeWebhookStoreUnavailable) -> HTTPException:
    return HTTPException(
        status_code=503,
        detail="Secure monitoring configuration is temporarily unavailable",
    )


def _send_test_webhook(webhook_url: str) -> int:
    payload = {
        "username": "RageAuth Monitor",
        "allowed_mentions": {"parse": []},
        "embeds": [
            {
                "title": "Monitoring webhook connected",
                "description": "RageAuth can deliver protected security and audit events.",
                "color": 0x7C3AED,
                "footer": {"text": "rageauth-core | secure configuration test"},
                "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            }
        ],
    }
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
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(
            request, timeout=config.LOG_MONITOR_REQUEST_TIMEOUT_SECONDS
        ) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeWebhookStoreUnavailable("Discord webhook delivery failed") from exc


@router.get("/webhook", response_model=MonitoringWebhookStatus)
async def get_monitoring_webhook(response: Response) -> MonitoringWebhookStatus:
    response.headers["Cache-Control"] = "no-store"
    try:
        return _status_payload(_store().status())
    except RuntimeWebhookStoreUnavailable as exc:
        raise _storage_unavailable(exc) from exc
    except RuntimeWebhookConfigurationError as exc:
        raise HTTPException(
            status_code=500,
            detail="Stored monitoring configuration is invalid",
        ) from exc


@router.put("/webhook", response_model=MonitoringWebhookStatus)
async def update_monitoring_webhook(
    data: MonitoringWebhookUpdate,
    request: Request,
    response: Response,
) -> MonitoringWebhookStatus:
    response.headers["Cache-Control"] = "no-store"
    try:
        status = _store().set_url(data.webhook_url.get_secret_value())
    except RuntimeWebhookStoreUnavailable as exc:
        raise _storage_unavailable(exc) from exc
    except RuntimeWebhookConfigurationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    emit_request_event(
        request,
        event_type="monitoring_configuration_updated",
        code="monitoring_webhook_updated",
        message="The encrypted Discord monitoring webhook was updated.",
        severity="info",
        actor_type="admin",
    )
    return _status_payload(status)


@router.delete("/webhook", response_model=MonitoringWebhookStatus)
async def delete_monitoring_webhook(
    request: Request,
    response: Response,
) -> MonitoringWebhookStatus:
    response.headers["Cache-Control"] = "no-store"
    try:
        status = _store().disable()
    except RuntimeWebhookStoreUnavailable as exc:
        raise _storage_unavailable(exc) from exc
    emit_request_event(
        request,
        event_type="monitoring_configuration_updated",
        code="monitoring_webhook_disabled",
        message="Discord monitoring delivery was disabled.",
        severity="warning",
        actor_type="admin",
    )
    return _status_payload(status)


@router.post("/webhook/test", response_model=MonitoringWebhookTestResult)
async def test_monitoring_webhook(request: Request) -> MonitoringWebhookTestResult:
    store = _store()
    try:
        allowed, retry_after = store.consume_test_rate_limit(
            config.LOG_MONITOR_TEST_RATE_LIMIT_PER_MINUTE
        )
    except RuntimeWebhookStoreUnavailable as exc:
        raise _storage_unavailable(exc) from exc
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Webhook tests are temporarily rate limited",
            headers={"Retry-After": str(retry_after)},
        )
    try:
        webhook_url = store.resolve_url()
    except RuntimeWebhookStoreUnavailable as exc:
        raise _storage_unavailable(exc) from exc
    except RuntimeWebhookConfigurationError as exc:
        raise HTTPException(
            status_code=500,
            detail="Stored monitoring configuration is invalid",
        ) from exc
    if not webhook_url:
        raise HTTPException(
            status_code=409, detail="No monitoring webhook is configured"
        )

    try:
        status_code = await run_in_threadpool(_send_test_webhook, webhook_url)
    except RuntimeWebhookStoreUnavailable as exc:
        raise HTTPException(
            status_code=502,
            detail="Discord webhook delivery failed",
        ) from exc
    if status_code == 429:
        raise HTTPException(
            status_code=429, detail="Discord rate limited the webhook test"
        )
    if status_code in {401, 403, 404}:
        raise HTTPException(
            status_code=422,
            detail="Discord rejected the configured webhook; replace it and try again",
        )
    if not 200 <= status_code < 300:
        raise HTTPException(
            status_code=502,
            detail="Discord webhook delivery failed",
        )

    emit_request_event(
        request,
        event_type="monitoring_webhook_tested",
        code="monitoring_webhook_test_succeeded",
        message="A Discord monitoring webhook test was delivered.",
        severity="info",
        actor_type="admin",
    )
    return MonitoringWebhookTestResult(
        delivered=True,
        message="Test event delivered",
    )
