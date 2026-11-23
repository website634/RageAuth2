import hashlib
from datetime import UTC, datetime
from types import SimpleNamespace

from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient

from authgate.adapters.signature_provider import HmacSha256SignatureProvider
from authgate.domain import protection
from authgate.entrypoints.fastapi.api.integration.dependencies._02_verify_signature import (
    _verify_request_signature,
)
from authgate.entrypoints.fastapi.api.integration.middleware.response_signing import (
    create_response_signing_middleware,
)


class MemoryNonceManager:
    def __init__(self):
        self.used = set()

    def is_nonce_used(self, key):
        return key in self.used

    def store_nonce(self, key, expires_at):
        if key in self.used:
            return False
        self.used.add(key)
        return True


class SigningExecutor:
    def __init__(self, provider, nonce_manager):
        self.provider = provider
        self.nonce_manager = nonce_manager

    def handle(self, command):
        if isinstance(command, protection.commands.VerifyRequestSignature):
            return protection.model.verify_request_signature(
                command.identified_application,
                command.signature_data,
                command.canonical_request,
                self.provider,
                self.nonce_manager,
            )
        if isinstance(command, protection.commands.GenerateResponseSignature):
            return protection.model.generate_response_signature(
                command.authenticated_application,
                command.canonical_response,
                self.provider,
            )
        raise AssertionError(f"Unexpected command: {type(command).__name__}")


def build_signed_test_app():
    provider = HmacSha256SignatureProvider()
    nonce_manager = MemoryNonceManager()
    executor = SigningExecutor(provider, nonce_manager)
    application = SimpleNamespace(
        id="00000000-0000-4000-8000-000000000123",
        settings=SimpleNamespace(
            enable_request_signing=True,
            enable_response_signing=True,
        ),
        keys=SimpleNamespace(
            request_signing_key=bytes(range(32)),
            response_signing_key=bytes(range(32, 64)),
        ),
    )

    async def verify(request: Request):
        request.state.authenticated_application = application
        await _verify_request_signature(request, executor, application)

    app = FastAPI()
    app.add_middleware(create_response_signing_middleware(executor))

    @app.post("/admin/licenses", dependencies=[Depends(verify)])
    async def endpoint():
        return {"success": True}

    return app, application, provider


def signed_headers(application, provider, body, timestamp, nonce):
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = protection.model.CanonicalRequest(
        http_method="POST",
        request_path="/admin/licenses",
        query_string="tag=a&tag=b",
        sorted_headers="\n".join(
            [
                "accept:application/json",
                "authorization:Bearer ak_abcdefghijklmnopqrstuvwxyz123",
                "content-type:application/json",
                "host:testserver",
                "x-request-id:test-request-1",
            ]
        ),
        body_hash=body_hash,
        timestamp=datetime.fromtimestamp(timestamp, tz=UTC),
        nonce=nonce,
    )
    return {
        "accept": "application/json",
        "authorization": "Bearer ak_abcdefghijklmnopqrstuvwxyz123",
        "content-type": "application/json",
        "x-request-id": "test-request-1",
        "x-timestamp": str(timestamp),
        "x-nonce": nonce,
        "x-signature": provider.generate_signature(
            canonical.to_canonical_string(),
            application.keys.request_signing_key,
        ),
    }


def test_node_and_python_core_request_signature_vector_matches():
    provider = HmacSha256SignatureProvider()
    canonical = protection.model.CanonicalRequest(
        http_method="POST",
        request_path="/api/integration/auth/login",
        query_string="a=1&b=2",
        sorted_headers="\n".join(
            [
                "accept:application/json",
                "content-type:application/json",
                "host:core.example",
                "x-api-key:api-key",
                "x-api-secret:api-secret",
                "x-request-id:request-id-00000001",
            ]
        ),
        body_hash=hashlib.sha256(b'{"value":1}').hexdigest(),
        timestamp=datetime.fromtimestamp(1_785_499_200, tz=UTC),
        nonce="AAAAAAAAAAAAAAAAAAAAAA",
    )

    assert provider.generate_signature(
        canonical.to_canonical_string(), bytes(range(32))
    ) == "v1,hmac-sha256,S3tC-Nmr_Uk_JNS5VxcYR_G20FA5xgqJLPHT_JBjwJ4"


def test_v2_admin_request_and_response_are_bound_and_replay_protected():
    app, application, provider = build_signed_test_app()
    body = b'{"amount":2}'
    timestamp = int(datetime.now(UTC).timestamp())
    headers = signed_headers(application, provider, body, timestamp, "nonce-unique-1")

    with TestClient(app) as client:
        response = client.post(
            "/admin/licenses?tag=b&tag=a",
            content=body,
            headers=headers,
        )
        replay = client.post(
            "/admin/licenses?tag=b&tag=a",
            content=body,
            headers=headers,
        )

    assert response.status_code == 200
    response_timestamp = response.headers["x-timestamp"]
    canonical_response = protection.model.CanonicalResponse(
        status_code=200,
        body_hash=hashlib.sha256(response.content).hexdigest(),
        timestamp=datetime.fromtimestamp(int(response_timestamp), tz=UTC),
        request_signature_data=protection.model.RequestSignatureData(
            signature=headers["x-signature"],
            timestamp=datetime.fromtimestamp(timestamp, tz=UTC),
            nonce=headers["x-nonce"],
        ),
    )
    expected = provider.generate_signature(
        canonical_response.to_canonical_string(),
        application.keys.response_signing_key,
    )
    assert response.headers["x-signature"] == expected

    assert replay.status_code == 401
    assert replay.headers["x-response-signing"] == (
        "unavailable-no-valid-request-signature"
    )
    assert "replay" in replay.text.lower()


def test_invalid_signature_response_remains_a_401_not_a_500():
    app, application, provider = build_signed_test_app()
    body = b"{}"
    timestamp = int(datetime.now(UTC).timestamp())
    headers = signed_headers(application, provider, body, timestamp, "nonce-unique-2")
    headers["x-signature"] = "v1,hmac-sha256," + "A" * 43

    with TestClient(app) as client:
        response = client.post(
            "/admin/licenses?tag=b&tag=a",
            content=body,
            headers=headers,
        )

    assert response.status_code == 401
    assert response.headers["x-response-signing"] == (
        "unavailable-no-valid-request-signature"
    )
