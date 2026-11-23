from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import http.client
import json
import os
import secrets
import ssl
import stat
import time
from dataclasses import dataclass
from typing import Any, Mapping
from urllib.parse import urlencode, urlparse

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography import x509

from authgate import config
from authgate.entrypoints.fastapi.api.ui_admin.admin_accounts import (
    authenticate_admin_account,
    authenticate_scoped_approver,
)
from authgate.service_layer.interfaces import PasswordHasher


@dataclass
class GatewayAdminError(Exception):
    status_code: int
    code: str
    message: str


def verify_approver_credentials(
    *,
    username: str,
    password: str,
    application_id: str,
    actor_username: str,
    password_hasher: PasswordHasher,
) -> bool:
    username = username.strip()
    actor_username = actor_username.strip()
    application_matches = hmac.compare_digest(
        application_id.lower(), config.V2_APPLICATION_ID
    )
    if not application_matches:
        return False

    primary_username_matches = hmac.compare_digest(
        username.casefold(), config.ADMIN_USERNAME.casefold()
    )
    if primary_username_matches:
        primary_account = authenticate_admin_account(
            username=config.ADMIN_USERNAME,
            password=password,
            password_hasher=password_hasher,
        )
        if primary_account is not None and primary_account.scope == "global":
            return True

    if hmac.compare_digest(username.casefold(), actor_username.casefold()):
        return False
    if authenticate_scoped_approver(
        username=username,
        password=password,
        application_id=application_id,
        actor_username=actor_username,
        password_hasher=password_hasher,
    ):
        return True
    password_hash = _read_text_secret(
        config.V2_APPROVER_PASSWORD_HASH_FILE,
        minimum_bytes=32,
        maximum_bytes=1024,
    )
    username_matches = hmac.compare_digest(username, config.V2_APPROVER_USERNAME)
    password_matches = password_hasher.check_password(password, password_hash)
    return username_matches and application_matches and password_matches


class V2GatewayAdminClient:
    def __init__(self) -> None:
        if not config.V2_CONTROL_PLANE_ENABLED:
            raise GatewayAdminError(404, "v2_control_plane_disabled", "Not found.")
        self._base_url = urlparse(config.V2_GATEWAY_ADMIN_BASE_URL)

    async def request(
        self,
        *,
        method: str,
        path: str,
        query: Mapping[str, str | int] | None = None,
        payload: Mapping[str, Any] | None = None,
        require_approval: bool = False,
    ) -> dict[str, Any]:
        method = method.upper()
        if method not in {"GET", "POST", "PUT", "DELETE"}:
            raise GatewayAdminError(
                500, "gateway_method_rejected", "Invalid operation."
            )
        if (
            not path.startswith("/")
            or ".." in path
            or any(character in path for character in "\r\n?#")
        ):
            raise GatewayAdminError(500, "gateway_path_rejected", "Invalid operation.")

        query_text = ""
        if query:
            query_text = urlencode(
                sorted((key, str(value)) for key, value in query.items()),
                doseq=False,
                safe="",
            )
        request_target = f"{self._base_url.path}{path}"
        if query_text:
            request_target = f"{request_target}?{query_text}"

        body = bytearray(
            json.dumps(
                payload,
                ensure_ascii=True,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
            if payload is not None
            else b""
        )
        body_hash = hashlib.sha256(body).hexdigest()
        timestamp = str(int(time.time()))
        nonce = secrets.token_urlsafe(18)
        admin_key = _read_binary_secret(
            config.V2_GATEWAY_ADMIN_KEY_FILE,
            minimum_bytes=32,
            maximum_bytes=256,
        )
        signing_key = _read_binary_secret(
            config.V2_GATEWAY_ADMIN_SIGNING_KEY_FILE,
            minimum_bytes=32,
            maximum_bytes=256,
        )
        if hmac.compare_digest(admin_key, signing_key):
            _wipe(admin_key)
            _wipe(signing_key)
            raise GatewayAdminError(
                503,
                "gateway_secret_separation_failed",
                "V2 administration is temporarily unavailable.",
            )

        canonical = bytearray(
            "\n".join([method, request_target, body_hash, timestamp, nonce]).encode(
                "utf-8"
            )
        )
        try:
            signature = _base64url(
                hmac.new(signing_key, canonical, hashlib.sha256).digest()
            )
            headers = {
                "Accept": "application/json",
                "Accept-Encoding": "identity",
                "Cache-Control": "no-store",
                "Content-Length": str(len(body)),
                "User-Agent": "RageAuth-V2-Control-Plane/1.0",
                "x-admin-api-key": admin_key.decode("ascii"),
                "x-admin-timestamp": timestamp,
                "x-admin-nonce": nonce,
                "x-admin-signature": f"v1,hmac-sha256,{signature}",
            }
            if payload is not None:
                headers["Content-Type"] = "application/json"
            if require_approval:
                headers.update(
                    _approval_headers(
                        method=method,
                        request_target=request_target,
                        body_hash=body_hash,
                        admin_timestamp=timestamp,
                        admin_nonce=nonce,
                    )
                )
            return await asyncio.to_thread(
                self._send,
                method,
                request_target,
                bytes(body),
                headers,
            )
        finally:
            _wipe(admin_key)
            _wipe(signing_key)
            _wipe(canonical)
            _wipe(body)

    def _send(
        self,
        method: str,
        request_target: str,
        body: bytes,
        headers: Mapping[str, str],
    ) -> dict[str, Any]:
        hostname = self._base_url.hostname
        if not hostname:
            raise GatewayAdminError(
                503, "gateway_unavailable", "V2 administration is unavailable."
            )
        port = self._base_url.port or (443 if self._base_url.scheme == "https" else 80)
        connection: http.client.HTTPConnection
        if self._base_url.scheme == "https":
            context = _gateway_ssl_context()
            connection = http.client.HTTPSConnection(
                hostname,
                port,
                timeout=config.V2_GATEWAY_REQUEST_TIMEOUT_SECONDS,
                context=context,
            )
        else:
            connection = http.client.HTTPConnection(
                hostname,
                port,
                timeout=config.V2_GATEWAY_REQUEST_TIMEOUT_SECONDS,
            )
        try:
            if isinstance(connection, http.client.HTTPSConnection):
                connection.connect()
                _verify_gateway_tls_pin(connection)
            connection.request(
                method,
                request_target,
                body=body,
                headers=dict(headers),
            )
            response = connection.getresponse()
            content_length = response.getheader("Content-Length")
            if content_length is not None:
                try:
                    if int(content_length) > config.V2_GATEWAY_MAX_RESPONSE_BYTES:
                        raise GatewayAdminError(
                            502,
                            "gateway_response_too_large",
                            "V2 gateway returned an invalid response.",
                        )
                except ValueError as error:
                    raise GatewayAdminError(
                        502,
                        "gateway_response_invalid",
                        "V2 gateway returned an invalid response.",
                    ) from error
            raw = response.read(config.V2_GATEWAY_MAX_RESPONSE_BYTES + 1)
        except (OSError, TimeoutError, http.client.HTTPException) as error:
            raise GatewayAdminError(
                503,
                "gateway_unavailable",
                "V2 administration is temporarily unavailable.",
            ) from error
        finally:
            connection.close()

        if len(raw) > config.V2_GATEWAY_MAX_RESPONSE_BYTES:
            raise GatewayAdminError(
                502,
                "gateway_response_too_large",
                "V2 gateway returned an invalid response.",
            )
        content_type = response.getheader("Content-Type", "")
        if "application/json" not in content_type.lower():
            raise GatewayAdminError(
                502,
                "gateway_response_invalid",
                "V2 gateway returned an invalid response.",
            )
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise GatewayAdminError(
                502,
                "gateway_response_invalid",
                "V2 gateway returned an invalid response.",
            ) from error
        if not isinstance(value, dict):
            raise GatewayAdminError(
                502,
                "gateway_response_invalid",
                "V2 gateway returned an invalid response.",
            )
        if response.status < 200 or response.status >= 300:
            code = value.get("code")
            message = value.get("error")
            raise GatewayAdminError(
                response.status if 400 <= response.status <= 599 else 502,
                (
                    code
                    if isinstance(code, str) and len(code) <= 120
                    else "gateway_rejected"
                ),
                (
                    message
                    if isinstance(message, str) and len(message) <= 512
                    else "The V2 gateway rejected the operation."
                ),
            )
        return value


def _approval_headers(
    *,
    method: str,
    request_target: str,
    body_hash: str,
    admin_timestamp: str,
    admin_nonce: str,
) -> dict[str, str]:
    approval_timestamp = str(int(time.time()))
    approval_nonce = secrets.token_urlsafe(18)
    canonical = bytearray(
        "\n".join(
            [
                "rageauth-admin-dual-control/v1",
                method,
                request_target,
                body_hash,
                admin_timestamp,
                admin_nonce,
                approval_timestamp,
                approval_nonce,
            ]
        ).encode("utf-8")
    )
    private_key_data = _read_binary_secret(
        config.V2_GATEWAY_APPROVAL_PRIVATE_KEY_FILE,
        minimum_bytes=64,
        maximum_bytes=8192,
    )
    try:
        key = serialization.load_pem_private_key(bytes(private_key_data), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("approval key must be Ed25519")
        signature = key.sign(canonical)
        if len(signature) != 64:
            raise ValueError("approval signature has an invalid size")
        return {
            "x-admin-approval-timestamp": approval_timestamp,
            "x-admin-approval-nonce": approval_nonce,
            "x-admin-approval-signature": f"v1,ed25519,{_base64url(signature)}",
        }
    except (TypeError, ValueError) as error:
        raise GatewayAdminError(
            503,
            "gateway_approval_unavailable",
            "Independent approval is temporarily unavailable.",
        ) from error
    finally:
        _wipe(private_key_data)
        _wipe(canonical)


def _gateway_ssl_context() -> ssl.SSLContext:
    for path in (
        config.V2_GATEWAY_ADMIN_CA_FILE,
        config.V2_GATEWAY_ADMIN_CLIENT_CERT_FILE,
        config.V2_GATEWAY_ADMIN_CLIENT_KEY_FILE,
    ):
        _assert_safe_tls_file(path)
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.options |= ssl.OP_NO_COMPRESSION
        context.load_verify_locations(cafile=config.V2_GATEWAY_ADMIN_CA_FILE)
        context.load_cert_chain(
            certfile=config.V2_GATEWAY_ADMIN_CLIENT_CERT_FILE,
            keyfile=config.V2_GATEWAY_ADMIN_CLIENT_KEY_FILE,
        )
        return context
    except (OSError, ssl.SSLError) as error:
        raise GatewayAdminError(
            503,
            "gateway_tls_unavailable",
            "V2 administration is temporarily unavailable.",
        ) from error


def _verify_gateway_tls_pin(connection: http.client.HTTPSConnection) -> None:
    sock = connection.sock
    if sock is None:
        raise GatewayAdminError(
            503,
            "gateway_tls_unavailable",
            "V2 administration is temporarily unavailable.",
        )
    certificate = sock.getpeercert(binary_form=True)
    try:
        public_key = x509.load_der_x509_certificate(certificate).public_key()
        spki = public_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        actual = base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii")
    except (TypeError, ValueError) as error:
        raise GatewayAdminError(
            503,
            "gateway_tls_identity_invalid",
            "V2 administration is temporarily unavailable.",
        ) from error
    allowed = (
        config.V2_GATEWAY_ADMIN_TLS_SPKI_SHA256_B64,
        config.V2_GATEWAY_ADMIN_TLS_BACKUP_SPKI_SHA256_B64,
    )
    if not any(pin and hmac.compare_digest(actual, pin) for pin in allowed):
        raise GatewayAdminError(
            503,
            "gateway_tls_identity_invalid",
            "V2 administration is temporarily unavailable.",
        )


def _assert_safe_tls_file(path: str) -> None:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
        try:
            details = os.fstat(descriptor)
            if (
                not stat.S_ISREG(details.st_mode)
                or details.st_size < 32
                or details.st_size > 64 * 1024
                or _has_unsafe_permissions(details.st_mode, 0o027)
            ):
                raise ValueError("unsafe TLS file")
        finally:
            os.close(descriptor)
    except (OSError, ValueError) as error:
        raise GatewayAdminError(
            503,
            "gateway_tls_unavailable",
            "V2 administration is temporarily unavailable.",
        ) from error


def _read_text_secret(path: str, *, minimum_bytes: int, maximum_bytes: int) -> str:
    value = _read_binary_secret(
        path,
        minimum_bytes=minimum_bytes,
        maximum_bytes=maximum_bytes,
    )
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError as error:
        raise GatewayAdminError(
            503,
            "control_plane_secret_invalid",
            "V2 administration is temporarily unavailable.",
        ) from error
    finally:
        _wipe(value)


def _read_binary_secret(
    path: str,
    *,
    minimum_bytes: int,
    maximum_bytes: int,
) -> bytearray:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
        try:
            details = os.fstat(descriptor)
            if (
                not stat.S_ISREG(details.st_mode)
                or details.st_size < minimum_bytes
                or details.st_size > maximum_bytes + 2
                or _has_unsafe_permissions(details.st_mode, 0o027)
            ):
                raise ValueError("unsafe secret file")
            value = bytearray(os.read(descriptor, maximum_bytes + 3))
        finally:
            os.close(descriptor)
    except (OSError, ValueError) as error:
        raise GatewayAdminError(
            503,
            "control_plane_secret_unavailable",
            "V2 administration is temporarily unavailable.",
        ) from error
    while value.endswith(b"\n") or value.endswith(b"\r"):
        value.pop()
    if len(value) < minimum_bytes or len(value) > maximum_bytes or b"\x00" in value:
        _wipe(value)
        raise GatewayAdminError(
            503,
            "control_plane_secret_invalid",
            "V2 administration is temporarily unavailable.",
        )
    return value


def _base64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _wipe(value: bytearray) -> None:
    for index in range(len(value)):
        value[index] = 0


def _has_unsafe_permissions(mode: int, mask: int) -> bool:
    return os.name != "nt" and bool(mode & mask)
