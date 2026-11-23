import asyncio
import base64
import hashlib
import hmac
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from authgate import config
from authgate.adapters.password_hasher import PasslibHasher
from authgate.entrypoints.fastapi.api.ui_admin import v2_gateway_client
from authgate.entrypoints.fastapi.api.ui_admin.endpoints import application, v2_control
from authgate.entrypoints.fastapi.api.ui_admin.v2_gateway_client import (
    GatewayAdminError,
    V2GatewayAdminClient,
    verify_approver_credentials,
)
from authgate.entrypoints.fastapi.api.ui_admin.dependencies.auth import AuthUser
from authgate.entrypoints.scripts.bootstrap_v2_control_plane import _write_once
from authgate.entrypoints.scripts.hash_password_file import _read_password


def _secret(path: Path, value: bytes) -> str:
    path.write_bytes(value)
    os.chmod(path, 0o600)
    return str(path)


def _configure_http_client(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "V2_CONTROL_PLANE_ENABLED", True)
    monkeypatch.setattr(
        config, "V2_GATEWAY_ADMIN_BASE_URL", "http://gateway:3000/admin"
    )
    monkeypatch.setattr(
        config, "V2_GATEWAY_ADMIN_KEY_FILE", _secret(tmp_path / "admin", b"A" * 32)
    )
    monkeypatch.setattr(
        config,
        "V2_GATEWAY_ADMIN_SIGNING_KEY_FILE",
        _secret(tmp_path / "signing", b"B" * 32),
    )


def test_gateway_request_signature_binds_sorted_query_and_exact_body(
    monkeypatch, tmp_path
):
    _configure_http_client(monkeypatch, tmp_path)
    monkeypatch.setattr(v2_gateway_client.time, "time", lambda: 1_700_000_000)
    monkeypatch.setattr(
        v2_gateway_client.secrets, "token_urlsafe", lambda _size: "admin-nonce"
    )
    captured = {}
    client = V2GatewayAdminClient()

    def capture(method, target, body, headers):
        captured.update(method=method, target=target, body=body, headers=headers)
        return {"success": True}

    monkeypatch.setattr(client, "_send", capture)
    result = asyncio.run(
        client.request(
            method="post",
            path="/v2/test",
            query={"z": 2, "a": 1},
            payload={"z": 2, "a": 1},
        )
    )

    body = b'{"a":1,"z":2}'
    target = "/admin/v2/test?a=1&z=2"
    canonical = "\n".join(
        [
            "POST",
            target,
            hashlib.sha256(body).hexdigest(),
            "1700000000",
            "admin-nonce",
        ]
    ).encode()
    signature = (
        base64.urlsafe_b64encode(
            hmac.new(b"B" * 32, canonical, hashlib.sha256).digest()
        )
        .rstrip(b"=")
        .decode()
    )

    assert result == {"success": True}
    assert captured["method"] == "POST"
    assert captured["target"] == target
    assert captured["body"] == body
    assert captured["headers"]["x-admin-signature"] == f"v1,hmac-sha256,{signature}"
    assert captured["headers"]["Accept-Encoding"] == "identity"
    assert "x-admin-approval-signature" not in captured["headers"]


def test_dual_control_signature_is_bound_to_the_admin_transcript(monkeypatch, tmp_path):
    _configure_http_client(monkeypatch, tmp_path)
    private_key = Ed25519PrivateKey.generate()
    pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    monkeypatch.setattr(
        config,
        "V2_GATEWAY_APPROVAL_PRIVATE_KEY_FILE",
        _secret(tmp_path / "approval.pem", pem),
    )
    monkeypatch.setattr(v2_gateway_client.time, "time", lambda: 1_700_000_001)
    nonces = iter(["admin-nonce", "approval-nonce"])
    monkeypatch.setattr(
        v2_gateway_client.secrets, "token_urlsafe", lambda _size: next(nonces)
    )
    captured = {}
    client = V2GatewayAdminClient()

    def capture(method, target, body, headers):
        captured.update(method=method, target=target, body=body, headers=headers)
        return {"success": True}

    monkeypatch.setattr(client, "_send", capture)
    asyncio.run(
        client.request(
            method="DELETE",
            path="/v2/device-bindings/user-1",
            require_approval=True,
        )
    )
    headers = captured["headers"]
    encoded_signature = headers["x-admin-approval-signature"].split(",", 2)[2]
    signature = base64.urlsafe_b64decode(encoded_signature + "==")
    canonical = "\n".join(
        [
            "rageauth-admin-dual-control/v1",
            "DELETE",
            "/admin/v2/device-bindings/user-1",
            hashlib.sha256(b"").hexdigest(),
            "1700000001",
            "admin-nonce",
            "1700000001",
            "approval-nonce",
        ]
    ).encode()
    private_key.public_key().verify(signature, canonical)

    with pytest.raises(Exception):
        private_key.public_key().verify(signature, canonical + b"\nsubstituted")


@pytest.mark.parametrize(
    ("method", "path"),
    [("PATCH", "/v2/sessions"), ("GET", "https://evil.example/"), ("GET", "/../admin")],
)
def test_gateway_client_rejects_method_and_path_substitution(
    monkeypatch, tmp_path, method, path
):
    _configure_http_client(monkeypatch, tmp_path)
    client = V2GatewayAdminClient()
    with pytest.raises(GatewayAdminError) as error:
        asyncio.run(client.request(method=method, path=path))
    assert error.value.code in {"gateway_method_rejected", "gateway_path_rejected"}


def test_gateway_client_rejects_reused_admin_secrets(monkeypatch, tmp_path):
    _configure_http_client(monkeypatch, tmp_path)
    shared = _secret(tmp_path / "shared", b"S" * 32)
    monkeypatch.setattr(config, "V2_GATEWAY_ADMIN_KEY_FILE", shared)
    monkeypatch.setattr(config, "V2_GATEWAY_ADMIN_SIGNING_KEY_FILE", shared)
    with pytest.raises(GatewayAdminError) as error:
        asyncio.run(V2GatewayAdminClient().request(method="GET", path="/loader-status"))
    assert error.value.code == "gateway_secret_separation_failed"


def test_independent_approver_requires_both_username_and_password(
    monkeypatch, tmp_path
):
    hasher = PasslibHasher()
    password_hash = hasher.get_password_hash("a-separate-long-password")
    monkeypatch.setattr(config, "V2_APPROVER_USERNAME", "v2-approver")
    monkeypatch.setattr(
        config, "V2_APPLICATION_ID", "00000000-0000-4000-8000-000000000001"
    )
    monkeypatch.setattr(config, "V2_SCOPED_ADMIN_ACCOUNTS_FILE", "")
    monkeypatch.setattr(
        config,
        "V2_APPROVER_PASSWORD_HASH_FILE",
        _secret(tmp_path / "approver-hash", password_hash.encode()),
    )
    assert verify_approver_credentials(
        username="v2-approver",
        password="a-separate-long-password",
        application_id=config.V2_APPLICATION_ID,
        actor_username="primary-admin",
        password_hasher=hasher,
    )
    assert not verify_approver_credentials(
        username="v2-approver",
        password="wrong-password",
        application_id=config.V2_APPLICATION_ID,
        actor_username="primary-admin",
        password_hasher=hasher,
    )
    assert not verify_approver_credentials(
        username="primary-admin",
        password="a-separate-long-password",
        application_id=config.V2_APPLICATION_ID,
        actor_username="primary-admin",
        password_hasher=hasher,
    )


def _certificate_and_pin():
    key = Ed25519PrivateKey.generate()
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "admin-bridge")]
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(minutes=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=1))
        .sign(key, algorithm=None)
    )
    der = certificate.public_bytes(serialization.Encoding.DER)
    spki = key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pin = base64.b64encode(hashlib.sha256(spki).digest()).decode()
    return der, pin


def test_gateway_tls_spki_pin_accepts_rotation_pair_and_rejects_substitution(
    monkeypatch,
):
    certificate, pin = _certificate_and_pin()

    class Socket:
        def getpeercert(self, binary_form=False):
            assert binary_form is True
            return certificate

    class Connection:
        sock = Socket()

    monkeypatch.setattr(config, "V2_GATEWAY_ADMIN_TLS_SPKI_SHA256_B64", "wrong")
    monkeypatch.setattr(config, "V2_GATEWAY_ADMIN_TLS_BACKUP_SPKI_SHA256_B64", pin)
    v2_gateway_client._verify_gateway_tls_pin(Connection())

    monkeypatch.setattr(
        config, "V2_GATEWAY_ADMIN_TLS_BACKUP_SPKI_SHA256_B64", "also-wrong"
    )
    with pytest.raises(GatewayAdminError) as error:
        v2_gateway_client._verify_gateway_tls_pin(Connection())
    assert error.value.code == "gateway_tls_identity_invalid"


def test_bootstrap_export_is_write_once_and_never_overwrites_mismatch(tmp_path):
    target = tmp_path / "core-api-key"
    _write_once(target, "first-value")
    assert target.read_text().strip() == "first-value"
    if os.name != "nt":
        assert target.stat().st_mode & 0o077 == 0
    _write_once(target, "first-value")
    with pytest.raises(RuntimeError, match="does not match"):
        _write_once(target, "substituted-value")
    assert target.read_text().strip() == "first-value"


def test_v2_control_plane_production_requires_https_and_two_canonical_pins(monkeypatch):
    monkeypatch.setattr(config, "V2_CONTROL_PLANE_ENABLED", True)
    monkeypatch.setattr(config, "ENVIRONMENT", "production")
    monkeypatch.setattr(
        config, "V2_APPLICATION_ID", "00000000-0000-4000-8000-000000000001"
    )
    monkeypatch.setattr(config, "V2_APPROVER_USERNAME", "independent-approver")
    monkeypatch.setattr(config, "ADMIN_USERNAME", "primary-admin")
    paths = [f"/run/v2-secret-{index}" for index in range(7)]
    for name, value in zip(
        [
            "V2_GATEWAY_ADMIN_KEY_FILE",
            "V2_GATEWAY_ADMIN_SIGNING_KEY_FILE",
            "V2_GATEWAY_APPROVAL_PRIVATE_KEY_FILE",
            "V2_APPROVER_PASSWORD_HASH_FILE",
            "V2_GATEWAY_ADMIN_CA_FILE",
            "V2_GATEWAY_ADMIN_CLIENT_CERT_FILE",
            "V2_GATEWAY_ADMIN_CLIENT_KEY_FILE",
        ],
        paths,
    ):
        monkeypatch.setattr(config, name, value)
    pin_a = base64.b64encode(b"A" * 32).decode()
    pin_b = base64.b64encode(b"B" * 32).decode()
    monkeypatch.setattr(config, "V2_GATEWAY_ADMIN_TLS_SPKI_SHA256_B64", pin_a)
    monkeypatch.setattr(config, "V2_GATEWAY_ADMIN_TLS_BACKUP_SPKI_SHA256_B64", pin_b)
    monkeypatch.setattr(
        config, "V2_GATEWAY_ADMIN_BASE_URL", "http://admin-bridge/admin"
    )
    with pytest.raises(RuntimeError, match="V2_GATEWAY_ADMIN_BASE_URL"):
        config._validate_v2_control_plane_config()

    monkeypatch.setattr(
        config, "V2_GATEWAY_ADMIN_BASE_URL", "https://admin-bridge/admin"
    )
    config._validate_v2_control_plane_config()
    monkeypatch.setattr(config, "V2_GATEWAY_ADMIN_TLS_BACKUP_SPKI_SHA256_B64", pin_a)
    with pytest.raises(RuntimeError, match="V2_GATEWAY_ADMIN_TLS_SPKI_SHA256_B64"):
        config._validate_v2_control_plane_config()


def test_v2_admin_models_reject_unexpected_fields():
    with pytest.raises(ValidationError):
        v2_control.LoaderStatusUpdate(
            approver_username="approver",
            approver_password="long-password",
            status="online",
            unexpected="substitution",
        )


def test_v2_routes_are_application_scoped_and_cover_every_portal_operation(monkeypatch):
    application_id = "00000000-0000-4000-8000-000000000001"
    monkeypatch.setattr(config, "V2_CONTROL_PLANE_ENABLED", True)
    monkeypatch.setattr(config, "V2_APPLICATION_ID", application_id)
    paths = {route.path for route in v2_control.router.routes}
    assert {
        "/{application_id}/v2/overview",
        "/{application_id}/v2/sessions",
        "/{application_id}/v2/sessions/{session_id}/revoke",
        "/{application_id}/v2/device-bindings",
        "/{application_id}/v2/device-bindings/{user_id}/reset",
        "/{application_id}/v2/hardware-inventory",
        "/{application_id}/v2/hardware-inventory/{user_id}/read",
        "/{application_id}/v2/hardware-inventory/{user_id}/delete",
        "/{application_id}/v2/installed-software/read",
        "/{application_id}/v2/security-events",
        "/{application_id}/v2/maintenance-restarts",
        "/{application_id}/v2/maintenance-restarts/{command_id}/cancel",
        "/{application_id}/v2/loader-status",
    } <= paths
    v2_control._assert_application(application_id.upper())
    with pytest.raises(HTTPException) as error:
        v2_control._assert_application("00000000-0000-4000-8000-000000000002")
    assert error.value.status_code == 404


@pytest.mark.asyncio
async def test_loader_update_requires_approval_and_exact_gateway_operation(monkeypatch):
    application_id = "00000000-0000-4000-8000-000000000001"
    monkeypatch.setattr(config, "V2_CONTROL_PLANE_ENABLED", True)
    monkeypatch.setattr(config, "V2_APPLICATION_ID", application_id)
    monkeypatch.setattr(
        v2_control, "verify_approver_credentials", lambda **_kwargs: True
    )
    captured = {}

    async def request(**kwargs):
        captured.update(kwargs)
        return {"success": True, "status": "update"}

    monkeypatch.setattr(v2_control, "_request", request)
    data = v2_control.LoaderStatusUpdate(
        approver_username="independent",
        approver_password="long-password",
        status="update",
        title="Maintenance",
        message="Try again later",
    )
    result = await v2_control.update_loader_status(
        application_id,
        data,
        PasslibHasher(),
        AuthUser(username="primary-admin"),
    )
    assert result["status"] == "update"
    assert captured == {
        "method": "PUT",
        "path": "/loader-status",
        "payload": {
            "status": "update",
            "title": "Maintenance",
            "message": "Try again later",
        },
        "require_approval": True,
    }


@pytest.mark.asyncio
async def test_sensitive_inventory_read_encodes_user_and_requires_approval(monkeypatch):
    application_id = "00000000-0000-4000-8000-000000000001"
    monkeypatch.setattr(config, "V2_CONTROL_PLANE_ENABLED", True)
    monkeypatch.setattr(config, "V2_APPLICATION_ID", application_id)
    monkeypatch.setattr(
        v2_control, "verify_approver_credentials", lambda **_kwargs: True
    )
    captured = {}

    async def request(**kwargs):
        captured.update(kwargs)
        return {"success": True}

    monkeypatch.setattr(v2_control, "_request", request)
    approval = v2_control.ApprovalInput(
        approver_username="independent",
        approver_password="long-password",
    )
    await v2_control.read_hardware_inventory(
        application_id,
        "device:user",
        approval,
        PasslibHasher(),
        AuthUser(username="primary-admin"),
    )
    assert captured == {
        "method": "GET",
        "path": "/v2/hardware-inventory/device%3Auser",
        "require_approval": True,
    }


@pytest.mark.asyncio
async def test_installed_software_read_filters_sensitive_hardware(monkeypatch):
    application_id = "00000000-0000-4000-8000-000000000001"
    user_id = "10000000-0000-4000-8000-000000000001"
    monkeypatch.setattr(config, "V2_CONTROL_PLANE_ENABLED", True)
    monkeypatch.setattr(config, "V2_APPLICATION_ID", application_id)
    monkeypatch.setattr(
        v2_control, "verify_approver_credentials", lambda **_kwargs: True
    )
    monkeypatch.setattr(
        v2_control,
        "_resolve_installed_software_user",
        lambda *_args: (
            user_id,
            "license_code",
            "20000000-0000-4000-8000-000000000001",
        ),
    )
    captured = {}

    async def request(**kwargs):
        captured.update(kwargs)
        return {
            "success": True,
            "inventory": {
                "inventory_digest": "a" * 64,
                "collection_profile": "extended",
                "last_collected_at": "2026-08-05T12:00:00Z",
                "retained_until": "2026-09-05T12:00:00Z",
                "items": [
                    {
                        "category": "bios",
                        "instance": "bios_0",
                        "name": "serial_number",
                        "value": "private-bios-serial",
                    },
                    {
                        "category": "application",
                        "instance": "app_0",
                        "name": "summary",
                        "value": "name=FACEIT Anti-cheat | version=2.0 | publisher=FACEIT Ltd. | scope=machine_x64",
                    },
                    {
                        "category": "application",
                        "instance": "summary",
                        "name": "reported_count",
                        "value": "1",
                    },
                ],
            },
        }

    monkeypatch.setattr(v2_control, "_request", request)
    data = v2_control.InstalledSoftwareLookup(
        lookup="test-license",
        approver_username="primary-admin",
        approver_password="long-password",
    )
    result = await v2_control.read_installed_software(
        application_id,
        data,
        None,
        PasslibHasher(),
        AuthUser(username="primary-admin"),
    )

    assert captured == {
        "method": "GET",
        "path": f"/v2/hardware-inventory/{user_id}",
        "require_approval": True,
    }
    assert result.user_id == user_id
    assert result.reported_count == 1
    assert result.software[0].categories == ["anti_cheat"]
    assert "private-bios-serial" not in result.model_dump_json()


@pytest.mark.asyncio
async def test_v2_database_application_creation_is_disabled(monkeypatch):
    monkeypatch.setattr(config, "V2_CONTROL_PLANE_ENABLED", True)
    with pytest.raises(HTTPException) as error:
        await application.create_application(
            None,
            None,
            application.CreateApplicationRequest(name="unexpected"),
        )
    assert error.value.status_code == 403


def test_backend_file_backed_setting_rejects_inline_secret_substitution(
    monkeypatch, tmp_path
):
    secret_file = tmp_path / "database-uri"
    secret_file.write_text("postgresql+psycopg://user:password@database/v2")
    monkeypatch.setenv("TEST_V2_SECRET", "inline-value")
    monkeypatch.setenv("TEST_V2_SECRET_FILE", str(secret_file.resolve()))
    with pytest.raises(RuntimeError, match="cannot both be configured"):
        config._file_backed_setting("TEST_V2_SECRET")

    monkeypatch.delenv("TEST_V2_SECRET")
    assert config._file_backed_setting("TEST_V2_SECRET") == secret_file.read_text()
    assert "TEST_V2_SECRET" in config._FILE_BACKED_SETTINGS


def test_v2_storage_requires_verified_tls_and_separate_redis_databases(monkeypatch):
    monkeypatch.setattr(config, "V2_CONTROL_PLANE_ENABLED", True)
    monkeypatch.setattr(config, "ENVIRONMENT", "production")
    monkeypatch.setattr(
        config,
        "DATABASE_URI",
        "postgresql+psycopg://rageauth:long-password@postgres-v2/rageauth_v2"
        "?connect_timeout=5&sslmode=verify-full&sslrootcert=/run/v2/ca.pem"
        "&sslcert=/run/v2/client.pem&sslkey=/run/v2/client.key",
    )
    redis_base = (
        "rediss://backend:0123456789abcdef0123456789abcdef@redis-v2:6379/{}"
        "?ssl_cert_reqs=required&ssl_ca_certs=/run/v2/ca.pem"
    )
    monkeypatch.setattr(config, "REDIS_URL", redis_base.format(8))
    monkeypatch.setattr(config, "EVENT_QUEUE_REDIS_URL", redis_base.format(9))
    monkeypatch.setattr(config, "RATE_LIMIT_REDIS_URL", redis_base.format(8))
    monkeypatch.setattr(config, "LOG_MONITOR_CONFIG_REDIS_URL", redis_base.format(10))
    config._validate_v2_storage_config()

    monkeypatch.setattr(config, "EVENT_QUEUE_REDIS_URL", redis_base.format(8))
    with pytest.raises(RuntimeError, match="V2_REDIS_DATABASE_SEPARATION"):
        config._validate_v2_storage_config()

    monkeypatch.setattr(config, "DATABASE_URI", "postgresql://plain@postgres-v2/v2")
    with pytest.raises(RuntimeError, match="DATABASE_URI"):
        config._validate_v2_storage_config()

    monkeypatch.setattr(
        config,
        "DATABASE_URI",
        (
            "postgresql+psycopg://rageauth:long-password@postgres-v2/rageauth_v2"
            "?connect_timeout=5&sslmode=verify-full&sslrootcert=/run/v2/ca.pem"
            "&sslcert=/run/v2/client.pem&sslkey=/run/v2/client.key"
        ),
    )
    monkeypatch.setattr(config, "EVENT_QUEUE_REDIS_URL", redis_base.format(9))
    monkeypatch.setattr(config, "RATE_LIMIT_REDIS_URL", "redis://redis-v2:6379/8")
    with pytest.raises(RuntimeError, match="RATE_LIMIT_REDIS_URL"):
        config._validate_v2_storage_config()

    monkeypatch.setattr(config, "RATE_LIMIT_REDIS_URL", redis_base.format(8))
    monkeypatch.setattr(config, "LOG_MONITOR_CONFIG_REDIS_URL", redis_base.format(9))
    with pytest.raises(RuntimeError, match="V2_REDIS_DATABASE_SEPARATION"):
        config._validate_v2_storage_config()


def test_password_hash_provisioner_rejects_short_or_multiline_inputs(tmp_path):
    short = tmp_path / "short"
    short.write_text("short")
    os.chmod(short, 0o600)
    with pytest.raises(RuntimeError, match="unsafe"):
        _read_password(short)

    multiline = tmp_path / "multiline"
    multiline.write_text("long-enough-password\nsubstitution")
    os.chmod(multiline, 0o600)
    with pytest.raises(RuntimeError, match="unsafe"):
        _read_password(multiline)
