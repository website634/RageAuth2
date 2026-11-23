from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jwt.exceptions import InvalidTokenError
from pydantic import BaseModel, Field

from authgate.entrypoints.fastapi.api.ui_admin.admin_accounts import (
    AdminAccount,
    ScopedAdminStoreError,
    authenticate_admin_account,
    resolve_admin_account,
)
from authgate.entrypoints.fastapi.dependencies import PasswordHasher
from authgate.entrypoints.fastapi.jwt_security import (
    ADMIN_JWT_AUDIENCE,
    ADMIN_JWT_SIGNING_KEY,
    JWT_ISSUER,
    JWT_REQUIRED_CLAIMS,
)
from authgate.monitoring import emit_request_event
from authgate.service_layer.interfaces import PasswordHasher as PasswordHasherInterface

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 5
REFRESH_TOKEN_EXPIRE_DAYS = 30
_APPLICATION_LIST_PATH = re.compile(r"(?:^|/)applications/?$")
_APPLICATION_PATH = re.compile(
    r"(?:^|/)applications/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?:/|$)"
)
_FILE_STORAGE_OPTIONS_PATH = re.compile(
    r"^(?:/api|/v2-control-api)?/ui/admin/applications/files/storage-status-options/?$"
)


class Token(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str


class TokenData(BaseModel):
    username: str
    token_type: str
    admin_scope: Literal["global", "application"] = "global"
    application_ids: list[str] = Field(default_factory=list)
    can_approve: bool = False
    account_version: str | None = None
    admin_role: Literal["admin", "developer"] = "admin"


class AuthUser(BaseModel):
    username: str
    admin_scope: Literal["global", "application"] = "global"
    application_ids: list[str] = Field(default_factory=list)
    can_approve: bool = False
    admin_role: Literal["admin", "developer"] = "admin"


class RefreshRequest(BaseModel):
    refresh_token: str


oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

credentials_exception = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Could not validate credentials",
    headers={"WWW-Authenticate": "Bearer"},
)

admin_store_exception = HTTPException(
    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
    detail="V2 administrator authentication is temporarily unavailable",
)

router = APIRouter()


def authenticate_user(
    username: str, password: str, password_hasher: PasswordHasherInterface
) -> AdminAccount | None:
    return authenticate_admin_account(
        username=username,
        password=password,
        password_hasher=password_hasher,
    )


def create_token(
    data: dict, expires_delta: timedelta | None = None, token_type: str = "access"
):
    to_encode = data.copy()
    to_encode.update({"token_type": token_type})
    to_encode.update({"iss": JWT_ISSUER, "aud": ADMIN_JWT_AUDIENCE})
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    to_encode.update(
        {"jti": str(uuid.uuid4()), "iat": datetime.now(timezone.utc).timestamp()}
    )
    return jwt.encode(to_encode, ADMIN_JWT_SIGNING_KEY, algorithm=ALGORITHM)


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    return create_token(data, expires_delta, "access")


def create_refresh_token(data: dict, expires_delta: timedelta | None = None):
    return create_token(data, expires_delta, "refresh")


def _account_token_data(account: AdminAccount) -> dict:
    return {
        "sub": account.username,
        "admin_scope": account.scope,
        "application_ids": list(account.application_ids),
        "can_approve": account.can_approve,
        "account_version": account.credential_version,
        "admin_role": account.role,
    }


def _auth_user(account: AdminAccount) -> AuthUser:
    return AuthUser(
        username=account.username,
        admin_scope=account.scope,
        application_ids=list(account.application_ids),
        can_approve=account.can_approve,
        admin_role=account.role,
    )


def _validate_token_payload(
    payload: dict, expected_type: str
) -> tuple[AdminAccount, TokenData]:
    username = payload.get("sub")
    token_type = payload.get("token_type")
    if not isinstance(username, str) or token_type != expected_type:
        raise credentials_exception
    try:
        account = resolve_admin_account(username)
    except ScopedAdminStoreError as error:
        raise admin_store_exception from error
    if account is None or not account.enabled:
        raise credentials_exception

    claimed_scope = payload.get("admin_scope", "global")
    claimed_applications = payload.get("application_ids", [])
    claimed_approval = payload.get("can_approve", False)
    claimed_version = payload.get("account_version")
    expected_applications = list(account.application_ids)
    if (
        claimed_scope != account.scope
        or claimed_applications != expected_applications
        or claimed_approval is not account.can_approve
        or payload.get("admin_role", "admin") != account.role
    ):
        raise credentials_exception
    if account.scope == "application" and claimed_version != account.credential_version:
        raise credentials_exception
    if claimed_version is not None and claimed_version != account.credential_version:
        raise credentials_exception

    token_data = TokenData(
        username=account.username,
        token_type=token_type,
        admin_scope=account.scope,
        application_ids=expected_applications,
        can_approve=account.can_approve,
        account_version=account.credential_version,
        admin_role=account.role,
    )
    return account, token_data


async def get_current_user(token: Annotated[str, Depends(oauth2_scheme)]):
    try:
        payload = jwt.decode(
            token,
            ADMIN_JWT_SIGNING_KEY,
            algorithms=[ALGORITHM],
            audience=ADMIN_JWT_AUDIENCE,
            issuer=JWT_ISSUER,
            options={"require": JWT_REQUIRED_CLAIMS},
        )
        account, _ = _validate_token_payload(payload, "access")
    except InvalidTokenError as error:
        raise credentials_exception from error
    return _auth_user(account)


async def authorize_admin_request(
    request: Request,
    current_user: Annotated[AuthUser, Depends(get_current_user)],
) -> AuthUser:
    if current_user.admin_scope == "global" and current_user.admin_role == "admin":
        return current_user

    path = request.url.path
    if request.method == "GET" and _APPLICATION_LIST_PATH.search(path):
        return current_user
    if request.method == "GET" and _FILE_STORAGE_OPTIONS_PATH.fullmatch(path):
        return current_user
    matches = _APPLICATION_PATH.findall(path)
    requested_application = matches[0].lower() if len(matches) == 1 else None
    if any(segment in {".", ".."} for segment in path.split("/")):
        requested_application = None
    if requested_application in current_user.application_ids:
        match = _APPLICATION_PATH.search(path)
        tail = path[match.end():].strip("/") if match else ""
        if current_user.admin_role == "admin" or developer_operation_allowed(request.method, tail):
            return current_user
    # Task routes enforce the stored task's application and type before returning data.
    if re.fullmatch(r"(?:/api|/v2-control-api)?/ui/admin/tasks(?:/[0-9a-fA-F-]{36}(?:/dismiss)?)?/?", path):
        if request.method == "GET" or (request.method == "POST" and path.rstrip("/").endswith("/dismiss")):
            return current_user

    emit_request_event(
        request,
        event_type="admin_authorization_rejected",
        code="scoped_admin_application_rejected",
        message="A scoped V2 administrator attempted an unauthorized operation.",
        severity="warning",
        application_id=requested_application,
        actor_type="v2_scoped_admin",
        actor_id=current_user.username,
        metadata={"admin_scope": current_user.admin_scope},
    )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Administrator is not authorized for this application or operation",
    )


def developer_operation_allowed(method: str, tail: str) -> bool:
    resource_id = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
    if method == "GET":
        return tail in {
            "",
            "files",
            "licenses",
            "license_types",
            "license-generation-defaults",
            "v2/public-configuration",
        } or bool(
            re.fullmatch(rf"licenses/{resource_id}", tail)
            or re.fullmatch(rf"files/{resource_id}(?:/download)?", tail)
        )
    if method == "POST":
        return tail in {"files", "licenses/tasks/generate_bulk"} or bool(
            re.fullmatch(rf"licenses/{resource_id}/reset_hwid", tail)
        )
    if method == "PUT":
        return tail == "license-generation-defaults" or bool(
            re.fullmatch(rf"files/{resource_id}", tail)
        )
    return method == "DELETE" and bool(
        re.fullmatch(rf"files/{resource_id}", tail)
    )


async def validate_refresh_token(refresh_token: str):
    try:
        payload = jwt.decode(
            refresh_token,
            ADMIN_JWT_SIGNING_KEY,
            algorithms=[ALGORITHM],
            audience=ADMIN_JWT_AUDIENCE,
            issuer=JWT_ISSUER,
            options={"require": JWT_REQUIRED_CLAIMS},
        )
        _, token_data = _validate_token_payload(payload, "refresh")
        return token_data
    except InvalidTokenError as error:
        raise credentials_exception from error


@router.post("/token")
async def login_for_access_token(
    form_data: Annotated[OAuth2PasswordRequestForm, Depends()],
    password_hasher: PasswordHasher,
    request: Request,
) -> Token:
    try:
        account = authenticate_user(
            form_data.username, form_data.password, password_hasher
        )
    except ScopedAdminStoreError as error:
        raise admin_store_exception from error
    if not account:
        emit_request_event(
            request,
            event_type="admin_login_rejected",
            code="invalid_admin_credentials",
            message="An admin dashboard login attempt was rejected.",
            severity="warning",
            actor_type="admin",
            actor_id=form_data.username,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    refresh_token_expires = timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    token_data = _account_token_data(account)

    access_token = create_access_token(
        data=token_data, expires_delta=access_token_expires
    )
    refresh_token = create_refresh_token(
        data=token_data, expires_delta=refresh_token_expires
    )

    emit_request_event(
        request,
        event_type="admin_login_succeeded",
        code="admin_login_succeeded",
        message="An admin dashboard session was issued.",
        severity="info",
        application_id=(
            account.application_ids[0] if len(account.application_ids) == 1 else None
        ),
        actor_type="v2_scoped_admin" if account.application_ids else "admin",
        actor_id=account.username,
        metadata={
            "admin_scope": account.scope,
            "application_ids": list(account.application_ids),
        },
    )

    return Token(
        access_token=access_token, refresh_token=refresh_token, token_type="bearer"
    )


@router.post("/refresh")
async def refresh_access_token(
    refresh_request: RefreshRequest, request: Request
) -> Token:
    token_data = await validate_refresh_token(refresh_request.refresh_token)

    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    refresh_token_expires = timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    claims = token_data.model_dump(exclude={"token_type"})
    claims["sub"] = claims.pop("username")

    access_token = create_access_token(data=claims, expires_delta=access_token_expires)
    new_refresh_token = create_refresh_token(
        data=claims, expires_delta=refresh_token_expires
    )

    emit_request_event(
        request,
        event_type="admin_session_refreshed",
        code="admin_session_refreshed",
        message="An admin dashboard session was refreshed.",
        severity="info",
        application_id=(
            token_data.application_ids[0]
            if len(token_data.application_ids) == 1
            else None
        ),
        actor_type=(
            "v2_scoped_admin" if token_data.admin_scope == "application" else "admin"
        ),
        actor_id=token_data.username,
        metadata={
            "admin_scope": token_data.admin_scope,
            "application_ids": token_data.application_ids,
        },
    )

    return Token(
        access_token=access_token,
        refresh_token=new_refresh_token,
        token_type="bearer",
    )


@router.get("/users/me/")
async def read_users_me(
    current_user: Annotated[AuthUser, Depends(get_current_user)],
) -> AuthUser:
    return current_user


CurrentAdmin = Annotated[AuthUser, Depends(get_current_user)]
