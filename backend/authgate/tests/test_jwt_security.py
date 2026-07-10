import asyncio
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import jwt
import pytest
from fastapi import HTTPException

from authgate.config import ADMIN_USERNAME
from authgate.entrypoints.fastapi.api.reseller.endpoints import (
    _create_access_token as create_reseller_access_token,
    get_reseller_claims,
)
from authgate.entrypoints.fastapi.api.ui_admin.dependencies.auth import (
    create_access_token,
    get_current_user,
    validate_refresh_token,
)
from authgate.entrypoints.fastapi.jwt_security import (
    ADMIN_JWT_AUDIENCE,
    ADMIN_JWT_SIGNING_KEY,
    JWT_ISSUER,
)


def test_admin_access_token_has_scoped_required_claims():
    token = create_access_token({"sub": ADMIN_USERNAME}, timedelta(minutes=5))
    payload = jwt.decode(
        token,
        ADMIN_JWT_SIGNING_KEY,
        algorithms=["HS256"],
        audience=ADMIN_JWT_AUDIENCE,
        issuer=JWT_ISSUER,
    )

    assert payload["sub"] == ADMIN_USERNAME
    assert payload["token_type"] == "access"
    assert payload["jti"]
    user = asyncio.run(get_current_user(token))
    assert user.username == ADMIN_USERNAME


def test_admin_validator_rejects_another_subject_even_with_admin_key():
    token = _encode(
        ADMIN_JWT_SIGNING_KEY,
        ADMIN_JWT_AUDIENCE,
        "not-the-admin",
        "access",
    )
    with pytest.raises(HTTPException) as exc:
        asyncio.run(get_current_user(token))
    assert exc.value.status_code == 401


def test_admin_validator_rejects_reseller_token():
    reseller_token, _ = create_reseller_access_token(uuid4(), uuid4())
    with pytest.raises(HTTPException) as exc:
        asyncio.run(get_current_user(reseller_token))
    assert exc.value.status_code == 401


def test_reseller_validator_rejects_admin_token():
    admin_token = create_access_token({"sub": ADMIN_USERNAME}, timedelta(minutes=5))
    with pytest.raises(HTTPException) as exc:
        asyncio.run(get_reseller_claims(admin_token))
    assert exc.value.status_code == 401


def test_refresh_validator_rejects_access_token():
    access_token = create_access_token({"sub": ADMIN_USERNAME}, timedelta(minutes=5))
    with pytest.raises(HTTPException) as exc:
        asyncio.run(validate_refresh_token(access_token))
    assert exc.value.status_code == 401


def _encode(key: bytes, audience: str, subject: str, token_type: str) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": subject,
            "token_type": token_type,
            "iss": JWT_ISSUER,
            "aud": audience,
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=5)).timestamp()),
            "jti": str(uuid4()),
        },
        key,
        algorithm="HS256",
    )
