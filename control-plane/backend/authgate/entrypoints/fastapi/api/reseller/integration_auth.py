import base64
import binascii
import hashlib
import ipaddress
import json
import re
import secrets
import time
from dataclasses import dataclass
from urllib.parse import urlparse
from uuid import UUID

import redis
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from fastapi import HTTPException, Request
from sqlalchemy import text
from starlette._utils import get_route_path
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from authgate import config
from authgate.adapters.secret_crypto import SecretCrypto
from authgate.entrypoints.fastapi.api.integration.dependencies._utils import (
    extract_ip_address,
)

from . import access_tokens

INTEGRATION_REQUEST_CONTEXT = "rageauth-reseller-integration-v1"
INTEGRATION_RESPONSE_CONTEXT = "rageauth-reseller-integration-response-v1"
INTEGRATION_PATH_PATTERN = re.compile(
    r"^/instances/(?P<endpoint_id>[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-"
    r"[89ab][0-9a-f]{3}-[0-9a-f]{12})(?P<suffix>/.*)?$"
)
BASE64URL_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")
RESPONSE_SIGNATURE_HEADERS = {
    b"x-rageauth-response-signature",
    b"x-rageauth-response-timestamp",
    b"x-rageauth-response-nonce",
    b"x-rageauth-response-key-id",
}
MAX_CAPTURED_RESPONSE_MESSAGES = 4096

_secret_crypto = SecretCrypto(config.SECRET_CRYPTO_MASTER_KEY_B64)
_expected_authority = urlparse(
    config.RESELLER_INTEGRATION_PUBLIC_BASE_URL
).netloc.lower()


@dataclass(frozen=True)
class IntegrationKeyMaterial:
    request_private_key_pkcs8_b64url: str
    request_public_key: bytes
    request_key_fingerprint: str
    response_private_key_encrypted: str
    response_public_key: bytes
    response_public_key_spki_b64url: str
    response_key_fingerprint: str


@dataclass(frozen=True)
class AuthenticatedIntegration:
    integration_id: UUID
    reseller_id: UUID
    application_id: UUID
    scopes: set[str]


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str, *, expected_bytes: int | None = None) -> bytes:
    if not value or not BASE64URL_PATTERN.fullmatch(value):
        raise ValueError("Invalid base64url value")
    try:
        decoded = base64.b64decode(
            value + "=" * (-len(value) % 4),
            altchars=b"-_",
            validate=True,
        )
    except (binascii.Error, ValueError) as error:
        raise ValueError("Invalid base64url value") from error
    if expected_bytes is not None and len(decoded) != expected_bytes:
        raise ValueError("Invalid decoded length")
    if _b64url_encode(decoded) != value:
        raise ValueError("Non-canonical base64url value")
    return decoded


def _fingerprint(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()


def generate_integration_key_material() -> IntegrationKeyMaterial:
    request_private_key = Ed25519PrivateKey.generate()
    request_private_der = request_private_key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    request_public_key = request_private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )

    response_private_key = Ed25519PrivateKey.generate()
    response_private_raw = response_private_key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    response_public_key = response_private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    response_public_spki = response_private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    return IntegrationKeyMaterial(
        request_private_key_pkcs8_b64url=_b64url_encode(request_private_der),
        request_public_key=request_public_key,
        request_key_fingerprint=_fingerprint(request_public_key),
        response_private_key_encrypted=_secret_crypto.encrypt(
            _b64url_encode(response_private_raw)
        ),
        response_public_key=response_public_key,
        response_public_key_spki_b64url=_b64url_encode(response_public_spki),
        response_key_fingerprint=_fingerprint(response_public_key),
    )


def response_public_key_spki_b64url(raw_public_key: bytes) -> str:
    public_key = Ed25519PublicKey.from_public_bytes(raw_public_key)
    return _b64url_encode(
        public_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def build_request_canonical(
    *,
    method: str,
    authority: str,
    public_path: str,
    raw_query: bytes,
    body: bytes,
    timestamp: str,
    nonce: str,
) -> bytes:
    return "\n".join(
        (
            INTEGRATION_REQUEST_CONTEXT,
            method.upper(),
            authority.lower(),
            public_path,
            hashlib.sha256(raw_query).hexdigest(),
            hashlib.sha256(body).hexdigest(),
            timestamp,
            nonce,
        )
    ).encode("utf-8")


def build_response_canonical(
    *,
    status_code: int,
    authority: str,
    public_path: str,
    body: bytes,
    request_timestamp: str,
    request_nonce: str,
    response_timestamp: str,
    response_nonce: str,
) -> bytes:
    return "\n".join(
        (
            INTEGRATION_RESPONSE_CONTEXT,
            str(status_code),
            authority.lower(),
            public_path,
            hashlib.sha256(body).hexdigest(),
            request_timestamp,
            request_nonce,
            response_timestamp,
            response_nonce,
        )
    ).encode("utf-8")


def _authentication_error(detail: str) -> HTTPException:
    return HTTPException(
        status_code=401,
        detail=detail,
        headers={"WWW-Authenticate": "RageAuth-Ed25519"},
    )


def _allowed_client_ip(client_ip: str, allowed_cidrs: list[str]) -> bool:
    if not allowed_cidrs:
        return True
    try:
        address = ipaddress.ip_address(client_ip)
        return any(address in ipaddress.ip_network(cidr) for cidr in allowed_cidrs)
    except ValueError:
        return False


def _consume_nonce_and_rate_limit(
    redis_client,
    *,
    endpoint_id: UUID,
    nonce: str,
    rate_limit_per_minute: int,
) -> None:
    nonce_digest = hashlib.sha256(nonce.encode("ascii")).hexdigest()
    nonce_key = f"rageauth:reseller-integration:nonce:{endpoint_id}:{nonce_digest}"
    window = int(time.time() // 60)
    rate_key = f"rageauth:reseller-integration:rate:{endpoint_id}:{window}"
    try:
        nonce_created = redis_client.set(
            nonce_key,
            "1",
            nx=True,
            ex=config.RESELLER_INTEGRATION_SIGNATURE_WINDOW_SECONDS * 2 + 30,
        )
        if not nonce_created:
            raise _authentication_error("Integration nonce has already been used")
        pipeline = redis_client.pipeline(transaction=True)
        pipeline.incr(rate_key)
        pipeline.expire(rate_key, 90)
        request_count, _ = pipeline.execute()
    except redis.RedisError as error:
        raise HTTPException(
            status_code=503,
            detail="Reseller integration replay protection is unavailable",
        ) from error

    if int(request_count) > rate_limit_per_minute:
        raise HTTPException(
            status_code=429,
            detail="Reseller integration rate limit exceeded",
            headers={"Retry-After": "60"},
        )


async def authenticate_integration_request(
    request: Request,
    uow,
) -> AuthenticatedIntegration:
    endpoint_id = getattr(request.state, "reseller_integration_endpoint_id", None)
    public_path = getattr(request.state, "reseller_integration_public_path", None)
    if not isinstance(endpoint_id, UUID) or not isinstance(public_path, str):
        raise _authentication_error("Invalid reseller integration endpoint")
    if request.headers.get("authorization"):
        raise _authentication_error(
            "Bearer credentials are not accepted on reseller integration endpoints"
        )

    supplied_endpoint_id = request.headers.get("x-rageauth-integration-id", "")
    timestamp = request.headers.get("x-rageauth-timestamp", "")
    nonce = request.headers.get("x-rageauth-nonce", "")
    signature_value = request.headers.get("x-rageauth-signature", "")
    authority = request.headers.get("host", "").lower()
    try:
        header_endpoint_id = UUID(supplied_endpoint_id)
        if not re.fullmatch(r"\d{10}", timestamp):
            raise ValueError("Invalid timestamp")
        timestamp_value = int(timestamp)
        nonce_bytes = _b64url_decode(nonce)
        signature = _b64url_decode(signature_value, expected_bytes=64)
    except (ValueError, OverflowError):
        raise _authentication_error(
            "Invalid or missing reseller integration signature headers"
        )

    if header_endpoint_id != endpoint_id or supplied_endpoint_id != str(endpoint_id):
        raise _authentication_error("Integration endpoint identity mismatch")
    if authority != _expected_authority:
        raise _authentication_error("Integration endpoint authority mismatch")
    if len(nonce_bytes) < 16 or len(nonce_bytes) > 32:
        raise _authentication_error("Invalid reseller integration nonce")
    if abs(int(time.time()) - timestamp_value) > (
        config.RESELLER_INTEGRATION_SIGNATURE_WINDOW_SECONDS
    ):
        raise _authentication_error(
            "Integration signature timestamp is outside the valid window"
        )

    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > config.RESELLER_INTEGRATION_MAX_BODY_BYTES:
                raise HTTPException(413, "Reseller integration request is too large")
        except ValueError:
            raise HTTPException(400, "Invalid Content-Length header")
    body = await request.body()
    if len(body) > config.RESELLER_INTEGRATION_MAX_BODY_BYTES:
        raise HTTPException(413, "Reseller integration request is too large")

    with uow:
        row = (
            uow.session.execute(
                text("""
                    SELECT
                        rie.id,
                        rie.application_id,
                        rie.reseller_id,
                        rie.request_public_key,
                        rie.response_private_key_encrypted,
                        rie.response_key_fingerprint,
                        rie.scopes,
                        rie.allowed_ip_cidrs,
                        rie.rate_limit_per_minute
                    FROM reseller_integration_endpoint rie
                    JOIN reseller r
                      ON r.application_id = rie.application_id
                     AND r.id = rie.reseller_id
                    WHERE rie.endpoint_id = :endpoint_id
                      AND rie.revoked_at IS NULL
                      AND (rie.expires_at IS NULL OR rie.expires_at > now())
                      AND r.is_active = true
                      AND r.is_token_only = true
                    """),
                {"endpoint_id": endpoint_id},
            )
            .mappings()
            .one_or_none()
        )
        if not row:
            raise _authentication_error("Invalid reseller integration credential")
        try:
            scopes = set(access_tokens.effective_scopes(row["scopes"]))
        except ValueError:
            raise _authentication_error("Invalid reseller integration credential")
        if not _allowed_client_ip(
            extract_ip_address(request), list(row["allowed_ip_cidrs"] or [])
        ):
            raise HTTPException(403, "Client IP is not allowed for this integration")

        canonical = build_request_canonical(
            method=request.method,
            authority=authority,
            public_path=public_path,
            raw_query=request.scope.get("query_string", b""),
            body=body,
            timestamp=timestamp,
            nonce=nonce,
        )
        try:
            Ed25519PublicKey.from_public_bytes(bytes(row["request_public_key"])).verify(
                signature, canonical
            )
        except (InvalidSignature, ValueError):
            raise _authentication_error("Invalid reseller integration signature")

        _consume_nonce_and_rate_limit(
            uow.redis_client,
            endpoint_id=endpoint_id,
            nonce=nonce,
            rate_limit_per_minute=int(row["rate_limit_per_minute"]),
        )
        try:
            response_private_key = Ed25519PrivateKey.from_private_bytes(
                _b64url_decode(
                    _secret_crypto.decrypt(row["response_private_key_encrypted"]),
                    expected_bytes=32,
                )
            )
        except (ValueError, binascii.Error, InvalidTag) as error:
            raise HTTPException(
                status_code=503,
                detail="Reseller integration response signing is unavailable",
            ) from error

        uow.session.execute(
            text("""
                UPDATE reseller_integration_endpoint
                SET last_used_at = now(), updated_at = now()
                WHERE application_id = :application_id
                  AND id = :integration_id
                  AND (
                      last_used_at IS NULL
                      OR last_used_at < now() - interval '1 minute'
                  )
                """),
            {
                "application_id": row["application_id"],
                "integration_id": row["id"],
            },
        )
        uow.commit()

    request.state.reseller_integration_response_signing = {
        "private_key": response_private_key,
        "key_id": row["response_key_fingerprint"],
        "authority": authority,
        "public_path": public_path,
        "request_timestamp": timestamp,
        "request_nonce": nonce,
    }
    request.state.reseller_integration_application_id = row["application_id"]
    request.state.reseller_integration_reseller_id = row["reseller_id"]
    return AuthenticatedIntegration(
        integration_id=row["id"],
        reseller_id=row["reseller_id"],
        application_id=row["application_id"],
        scopes=scopes,
    )


class ResellerIntegrationMiddleware:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_path = scope.get("path", "")
        route_path = get_route_path(scope)
        match = INTEGRATION_PATH_PATTERN.fullmatch(route_path)
        if not match:
            await self.app(scope, receive, send)
            return

        endpoint_id = UUID(match.group("endpoint_id"))
        root_path = scope.get("root_path", "").rstrip("/")
        public_path = (
            request_path
            if not root_path
            or request_path == root_path
            or request_path.startswith(f"{root_path}/")
            else f"{root_path}{request_path}"
        )
        suffix = match.group("suffix")
        if suffix in {None, "/"}:
            suffix = "/me"
        child_scope = dict(scope)
        child_scope["path"] = suffix
        child_scope["raw_path"] = suffix.encode("ascii")
        state = dict(scope.get("state") or {})
        state["reseller_integration_endpoint_id"] = endpoint_id
        state["reseller_integration_public_path"] = public_path
        child_scope["state"] = state

        messages: list[Message] = []
        captured_body_bytes = 0
        capture_failure: str | None = None

        async def capture(message: Message) -> None:
            nonlocal captured_body_bytes, capture_failure
            if capture_failure is not None:
                return
            if len(messages) >= MAX_CAPTURED_RESPONSE_MESSAGES:
                capture_failure = "Integration response has too many chunks"
                messages.clear()
                return
            if message["type"] == "http.response.body":
                captured_body_bytes += len(message.get("body", b""))
                if captured_body_bytes > config.RESELLER_INTEGRATION_MAX_RESPONSE_BYTES:
                    capture_failure = "Integration response is too large"
                    messages.clear()
                    return
            messages.append(message)

        await self.app(child_scope, receive, capture)
        if capture_failure is not None:
            await self._send_signing_failure(send, capture_failure)
            return
        signing = state.get("reseller_integration_response_signing")
        if not signing:
            for message in messages:
                await send(message)
            return

        starts = [
            message for message in messages if message["type"] == "http.response.start"
        ]
        bodies = [
            message for message in messages if message["type"] == "http.response.body"
        ]
        if len(starts) != 1 or not bodies or bodies[-1].get("more_body", False):
            await self._send_signing_failure(send)
            return
        body = b"".join(message.get("body", b"") for message in bodies)
        start = starts[0]
        status_code = int(start["status"])
        response_timestamp = str(int(time.time()))
        response_nonce = _b64url_encode(secrets.token_bytes(16))
        canonical = build_response_canonical(
            status_code=status_code,
            authority=signing["authority"],
            public_path=signing["public_path"],
            body=body,
            request_timestamp=signing["request_timestamp"],
            request_nonce=signing["request_nonce"],
            response_timestamp=response_timestamp,
            response_nonce=response_nonce,
        )
        signature = _b64url_encode(signing["private_key"].sign(canonical))
        headers = [
            (name, value)
            for name, value in start.get("headers", [])
            if name.lower()
            not in RESPONSE_SIGNATURE_HEADERS | {b"content-length", b"cache-control"}
        ]
        headers.extend(
            [
                (b"content-length", str(len(body)).encode("ascii")),
                (b"cache-control", b"no-store"),
                (b"x-rageauth-response-signature", signature.encode("ascii")),
                (
                    b"x-rageauth-response-timestamp",
                    response_timestamp.encode("ascii"),
                ),
                (b"x-rageauth-response-nonce", response_nonce.encode("ascii")),
                (
                    b"x-rageauth-response-key-id",
                    signing["key_id"].encode("ascii"),
                ),
            ]
        )
        await send({**start, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    @staticmethod
    async def _send_signing_failure(
        send: Send,
        detail: str = "Integration response signing failed",
    ) -> None:
        body = json.dumps({"detail": detail}, separators=(",", ":")).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 500,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"cache-control", b"no-store"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})
