from __future__ import annotations

import hashlib
import hmac
import json
import time
from datetime import UTC, datetime
from urllib.parse import parse_qsl

from fastapi import FastAPI, Request
from redis.exceptions import RedisError
from sqlalchemy import text
from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse

from authgate import config
from authgate.domain import protection
from authgate.entrypoints.fastapi.api.integration.dependencies._utils import (
    extract_ip_address,
)
from authgate.monitoring import emit_monitor_event

MAX_FORM_BYTES = 512
MAX_LICENSE_KEY_LENGTH = 64
MAX_HARDWARE_ID_LENGTH = 255


class DllPresenceService:
    def __init__(self, uow_factory, redis_client):
        self._uow_factory = uow_factory
        self._redis = redis_client
        self._application_id = config.DLL_PRESENCE_APPLICATION_ID
        self._fingerprint_key = hmac.new(
            config.SECRET_KEY.encode("utf-8"),
            b"rageauth/dll-presence/v1",
            hashlib.sha256,
        ).digest()

    def check(self, license_key: str, hardware_id: str, ip_address: str) -> str:
        license_fingerprint = self._fingerprint("license", license_key)
        ip_fingerprint = self._fingerprint("ip", ip_address)
        try:
            if self._is_rate_limited(license_fingerprint, ip_fingerprint):
                return "rate_limited"
        except RedisError:
            return "service_unavailable"

        with self._uow_factory() as uow:
            application = uow.applications.get(self._application_id)
            if application is None:
                return "service_unavailable"

            license_obj = uow.licenses.get_by_code(license_key, self._application_id)
            if license_obj is None:
                return "unknown_key"
            if application.is_license_gate_frozen or license_obj.is_frozen:
                return "paused"
            if getattr(license_obj, "is_banned", False):
                return "banned"
            if not license_obj.activated:
                return "inactive"

            user = uow.users.get_by_license_id(license_obj.id, self._application_id)
            if user is None:
                credentials = protection.model.LicenseCodeCredentials(license_obj.code)
                user = uow.users.get_by_credentials(credentials, self._application_id)
            if user is None:
                return "inactive"
            if user.membership.is_frozen:
                return "paused"
            if not user.membership.is_active:
                return "expired"

            if not self._is_whitelisted(
                uow, ip_address, hardware_id, user.id, license_obj.id
            ):
                bans = uow.bans.get_bans_for_cross_ban(
                    self._application_id,
                    ip_address,
                    hardware_id,
                    user.id,
                    license_obj.id,
                )
                if any(ban.is_active for ban in bans):
                    return "banned"

            device = user.get_registered_device_by_hardware_id(hardware_id)
            if device is None:
                return "hwid_mismatch"

            try:
                self._record_presence(
                    license_fingerprint=license_fingerprint,
                    ip_fingerprint=ip_fingerprint,
                    user_id=str(user.id),
                    device_id=str(device.id),
                )
            except RedisError:
                return "service_unavailable"
            return "ok"

    def _fingerprint(self, kind: str, value: str) -> str:
        return hmac.new(
            self._fingerprint_key,
            f"{kind}\0{value}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def _is_rate_limited(self, license_fingerprint: str, ip_fingerprint: str) -> bool:
        window = int(time.time() // 60)
        license_key = f"dll_presence:rate:license:{window}:{license_fingerprint}"
        ip_key = f"dll_presence:rate:ip:{window}:{ip_fingerprint}"
        pipeline = self._redis.pipeline(transaction=True)
        pipeline.incr(license_key)
        pipeline.expire(license_key, 90)
        pipeline.incr(ip_key)
        pipeline.expire(ip_key, 90)
        results = pipeline.execute()
        return bool(
            int(results[0]) > config.DLL_PRESENCE_LICENSE_RATE_LIMIT_PER_MINUTE
            or int(results[2]) > config.DLL_PRESENCE_IP_RATE_LIMIT_PER_MINUTE
        )

    def _record_presence(
        self,
        *,
        license_fingerprint: str,
        ip_fingerprint: str,
        user_id: str,
        device_id: str,
    ) -> None:
        now = datetime.now(UTC).isoformat()
        value = json.dumps(
            {
                "application_id": self._application_id,
                "user_id": user_id,
                "device_id": device_id,
                "last_seen_at": now,
                "ip_fingerprint": ip_fingerprint,
            },
            separators=(",", ":"),
            sort_keys=True,
        )
        pipeline = self._redis.pipeline(transaction=True)
        pipeline.set(
            f"dll_presence:license:{self._application_id}:{license_fingerprint}",
            value,
            ex=config.DLL_PRESENCE_LEASE_SECONDS,
        )
        pipeline.set(
            f"dll_presence:user:{self._application_id}:{user_id}",
            value,
            ex=config.DLL_PRESENCE_LEASE_SECONDS,
        )
        pipeline.execute()

    def _is_whitelisted(
        self, uow, ip_address: str, hardware_id: str, user_id, license_id
    ) -> bool:
        identifiers = (
            (protection.model.BanType.IP_ADDRESS.value, ip_address),
            (protection.model.BanType.HARDWARE_ID.value, hardware_id),
            (protection.model.BanType.USER.value, str(user_id)),
            (protection.model.BanType.LICENSE.value, str(license_id)),
        )
        for identifier_type, identifier in identifiers:
            match = uow.session.execute(
                text("""
                    SELECT 1
                    FROM whitelist_entry
                    WHERE application_id = :application_id
                      AND type = :type
                      AND identifier = :identifier
                      AND is_active = true
                    LIMIT 1
                    """),
                {
                    "application_id": self._application_id,
                    "type": identifier_type,
                    "identifier": identifier,
                },
            ).scalar_one_or_none()
            if match is not None:
                return True
        return False


def install_dll_presence_endpoint(app: FastAPI, uow_factory, redis_client) -> None:
    if not config.DLL_PRESENCE_ENABLED:
        return

    service = DllPresenceService(uow_factory, redis_client)

    @app.post("/arc-raiders/dll-presence")
    async def dll_presence(request: Request):
        ip_address = extract_ip_address(request)
        parsed = await _parse_form(request)
        if parsed is None:
            return _response(False, "invalid_request", status_code=400)

        license_key, hardware_id = parsed
        result = await run_in_threadpool(
            service.check,
            license_key,
            hardware_id,
            ip_address,
        )
        if result != "ok":
            emit_monitor_event(
                event_type="dll_presence_rejected",
                code=result,
                message="An Arc DLL presence request was rejected.",
                severity=(
                    "warning"
                    if result not in {"expired", "paused", "inactive"}
                    else "info"
                ),
                method="POST",
                path="/arc-raiders/dll-presence",
                ip_address=ip_address,
                application_id=config.DLL_PRESENCE_APPLICATION_ID,
                license_code=license_key,
                hardware_id=hardware_id,
                notify_discord=False,
            )
        if result == "rate_limited":
            return _response(False, result, status_code=429, retry_after="60")
        if result == "service_unavailable":
            return _response(False, result, status_code=503, retry_after="5")
        return _response(result == "ok", result)


async def _parse_form(request: Request) -> tuple[str, str] | None:
    content_type = request.headers.get("content-type", "")
    if content_type.split(";", 1)[0].strip().lower() != (
        "application/x-www-form-urlencoded"
    ):
        return None

    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_FORM_BYTES:
                return None
        except ValueError:
            return None

    body = await request.body()
    if not body or len(body) > MAX_FORM_BYTES:
        return None
    try:
        pairs = parse_qsl(
            body.decode("utf-8"),
            keep_blank_values=True,
            strict_parsing=True,
            max_num_fields=2,
            encoding="utf-8",
            errors="strict",
            separator="&",
        )
    except (UnicodeDecodeError, ValueError):
        return None
    if len(pairs) != 2 or {name for name, _ in pairs} != {"key", "hwid"}:
        return None

    values = dict(pairs)
    license_key = values["key"]
    hardware_id = values["hwid"]
    if not _valid_field(license_key, MAX_LICENSE_KEY_LENGTH):
        return None
    if not _valid_field(hardware_id, MAX_HARDWARE_ID_LENGTH):
        return None
    return license_key, hardware_id


def _valid_field(value: str, maximum_length: int) -> bool:
    return bool(
        value
        and value == value.strip()
        and len(value) <= maximum_length
        and all(ord(character) >= 0x20 and character != "\x7f" for character in value)
    )


def _response(
    success: bool,
    message: str,
    *,
    status_code: int = 200,
    retry_after: str | None = None,
) -> JSONResponse:
    headers = {"Cache-Control": "no-store"}
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return JSONResponse(
        {"success": success, "message": message},
        status_code=status_code,
        headers=headers,
    )
