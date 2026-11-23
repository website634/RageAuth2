import asyncio
import json
import secrets
import time
from uuid import uuid4

import fakeredis
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import HTTPException
from pydantic import ValidationError

from authgate import config
from authgate.adapters.secret_crypto import SecretCrypto
from authgate.entrypoints.fastapi.api.admin import create_app as create_admin_app
from authgate.entrypoints.fastapi.api.admin.reseller_integration_endpoints import (
    ResellerIntegrationCreate,
    ResellerIntegrationRotate,
)
from authgate.entrypoints.fastapi.api.reseller.integration_auth import (
    ResellerIntegrationMiddleware,
    _b64url_decode,
    _b64url_encode,
    _consume_nonce_and_rate_limit,
    build_request_canonical,
    build_response_canonical,
    generate_integration_key_material,
)


def test_integration_keys_are_separate_and_client_private_key_is_usable():
    material = generate_integration_key_material()
    request_private_key = serialization.load_der_private_key(
        _b64url_decode(material.request_private_key_pkcs8_b64url),
        password=None,
    )
    assert isinstance(request_private_key, Ed25519PrivateKey)

    canonical = build_request_canonical(
        method="POST",
        authority="api.ragebyte.xyz",
        public_path="/v2-control-api/reseller/instances/test/licenses/generate",
        raw_query=b"",
        body=b'{"count":1}',
        timestamp="1785960000",
        nonce=_b64url_encode(secrets.token_bytes(16)),
    )
    signature = request_private_key.sign(canonical)
    request_private_key.public_key().verify(signature, canonical)

    encrypted_response_key = material.response_private_key_encrypted
    assert material.request_private_key_pkcs8_b64url not in encrypted_response_key
    response_private_raw = _b64url_decode(
        SecretCrypto(config.SECRET_CRYPTO_MASTER_KEY_B64).decrypt(
            encrypted_response_key
        ),
        expected_bytes=32,
    )
    response_private_key = Ed25519PrivateKey.from_private_bytes(response_private_raw)
    response_public_raw = response_private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    assert response_public_raw == material.response_public_key
    assert material.request_public_key != material.response_public_key


def test_request_canonical_binds_method_path_query_body_timestamp_and_nonce():
    canonical = build_request_canonical(
        method="post",
        authority="api.ragebyte.xyz",
        public_path="/v2-control-api/reseller/instances/id/licenses/generate",
        raw_query=b"offset=0&limit=25",
        body=b'{"count":1}',
        timestamp="1785960000",
        nonce="AAAAAAAAAAAAAAAAAAAAAA",
    ).decode("utf-8")

    lines = canonical.split("\n")
    assert lines[0] == "rageauth-reseller-integration-v1"
    assert lines[1] == "POST"
    assert lines[2] == "api.ragebyte.xyz"
    assert lines[3].endswith("/licenses/generate")
    assert len(lines[4]) == 64
    assert len(lines[5]) == 64
    assert lines[6:] == ["1785960000", "AAAAAAAAAAAAAAAAAAAAAA"]


def test_nonce_replay_and_per_integration_rate_limit_fail_closed():
    redis_client = fakeredis.FakeRedis()
    endpoint_id = uuid4()
    first_nonce = _b64url_encode(secrets.token_bytes(16))
    _consume_nonce_and_rate_limit(
        redis_client,
        endpoint_id=endpoint_id,
        nonce=first_nonce,
        rate_limit_per_minute=2,
    )

    with pytest.raises(HTTPException) as replay:
        _consume_nonce_and_rate_limit(
            redis_client,
            endpoint_id=endpoint_id,
            nonce=first_nonce,
            rate_limit_per_minute=2,
        )
    assert replay.value.status_code == 401

    _consume_nonce_and_rate_limit(
        redis_client,
        endpoint_id=endpoint_id,
        nonce=_b64url_encode(secrets.token_bytes(16)),
        rate_limit_per_minute=2,
    )
    with pytest.raises(HTTPException) as limited:
        _consume_nonce_and_rate_limit(
            redis_client,
            endpoint_id=endpoint_id,
            nonce=_b64url_encode(secrets.token_bytes(16)),
            rate_limit_per_minute=2,
        )
    assert limited.value.status_code == 429


def test_integration_policy_models_normalize_and_reject_unsafe_values():
    request = ResellerIntegrationCreate(
        allowed_ip_cidrs=["203.0.113.9", "2001:db8::1/64"],
        rate_limit_per_minute=240,
    )
    assert request.allowed_ip_cidrs == ["203.0.113.9/32", "2001:db8::/64"]
    assert request.rate_limit_per_minute == 240

    rotate = ResellerIntegrationRotate()
    assert rotate.rotate_endpoint_id is False

    with pytest.raises(ValidationError):
        ResellerIntegrationCreate(allowed_ip_cidrs=["not-an-ip"])
    with pytest.raises(ValidationError):
        ResellerIntegrationCreate(scopes=["admin:all"])
    with pytest.raises(ValidationError):
        ResellerIntegrationCreate(rate_limit_per_minute=0)


def test_admin_openapi_exposes_integration_lifecycle_without_private_key_reads():
    paths = create_admin_app().openapi()["paths"]
    integration_path = "/reseller-spaces/{reseller_id}/integration"
    assert integration_path in paths
    assert set(paths[integration_path]) >= {"get", "post", "delete"}
    assert "/reseller-spaces/{reseller_id}/integration/rotate-key" in paths


def test_custom_endpoint_rewrites_to_reseller_route_and_signs_response():
    endpoint_id = uuid4()
    response_private_key = Ed25519PrivateKey.generate()
    response_public_key = response_private_key.public_key()
    request_timestamp = str(int(time.time()))
    request_nonce = _b64url_encode(secrets.token_bytes(16))
    seen = {}

    async def inner_app(scope, receive, send):
        seen["path"] = scope["path"]
        seen["public_path"] = scope["state"]["reseller_integration_public_path"]
        scope["state"]["reseller_integration_response_signing"] = {
            "private_key": response_private_key,
            "key_id": "a" * 64,
            "authority": "api.ragebyte.xyz",
            "public_path": seen["public_path"],
            "request_timestamp": request_timestamp,
            "request_nonce": request_nonce,
        }
        body = json.dumps({"ok": True}, separators=(",", ":")).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": body})

    app = ResellerIntegrationMiddleware(inner_app)
    messages = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "https",
        "path": f"/instances/{endpoint_id}/licenses",
        "raw_path": f"/instances/{endpoint_id}/licenses".encode(),
        "root_path": "/v2-control-api/reseller",
        "query_string": b"",
        "headers": [],
        "client": ("203.0.113.9", 50000),
        "server": ("api.ragebyte.xyz", 443),
        "state": {},
    }
    asyncio.run(app(scope, receive, send))

    assert seen["path"] == "/licenses"
    assert seen["public_path"] == (
        f"/v2-control-api/reseller/instances/{endpoint_id}/licenses"
    )
    start, body_message = messages
    headers = {name.decode(): value.decode() for name, value in start["headers"]}
    body = body_message["body"]
    canonical = build_response_canonical(
        status_code=200,
        authority="api.ragebyte.xyz",
        public_path=seen["public_path"],
        body=body,
        request_timestamp=request_timestamp,
        request_nonce=request_nonce,
        response_timestamp=headers["x-rageauth-response-timestamp"],
        response_nonce=headers["x-rageauth-response-nonce"],
    )
    response_public_key.verify(
        _b64url_decode(headers["x-rageauth-response-signature"], expected_bytes=64),
        canonical,
    )
    assert headers["cache-control"] == "no-store"
    assert headers["x-rageauth-response-key-id"] == "a" * 64


@pytest.mark.parametrize("mounted_path", [False, True])
def test_custom_endpoint_normalizes_relative_and_mounted_asgi_paths(mounted_path):
    endpoint_id = uuid4()
    root_path = "/v2-control-api/reseller"
    route_path = f"/instances/{endpoint_id}"
    seen = {}

    async def inner_app(scope, receive, send):
        seen["path"] = scope["path"]
        seen["public_path"] = scope["state"][
            "reseller_integration_public_path"
        ]
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    app = ResellerIntegrationMiddleware(inner_app)
    messages = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    request_path = f"{root_path}{route_path}" if mounted_path else route_path
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "https",
        "path": request_path,
        "raw_path": request_path.encode(),
        "root_path": root_path,
        "query_string": b"",
        "headers": [],
        "client": ("203.0.113.9", 50000),
        "server": ("api.ragebyte.xyz", 443),
        "state": {},
    }
    asyncio.run(app(scope, receive, send))

    assert seen["path"] == "/me"
    assert seen["public_path"] == f"{root_path}{route_path}"
    assert messages[0]["status"] == 204


def test_custom_endpoint_bounds_response_while_capturing(monkeypatch):
    endpoint_id = uuid4()
    monkeypatch.setattr(config, "RESELLER_INTEGRATION_MAX_RESPONSE_BYTES", 8)

    async def inner_app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send(
            {
                "type": "http.response.body",
                "body": b"12345",
                "more_body": True,
            }
        )
        await send({"type": "http.response.body", "body": b"6789"})

    app = ResellerIntegrationMiddleware(inner_app)
    messages = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    path = f"/instances/{endpoint_id}"
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "https",
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "query_string": b"",
        "headers": [],
        "client": ("203.0.113.9", 50000),
        "server": ("api.ragebyte.xyz", 443),
        "state": {},
    }
    asyncio.run(app(scope, receive, send))

    assert messages[0]["status"] == 500
    assert json.loads(messages[1]["body"]) == {
        "detail": "Integration response is too large"
    }
