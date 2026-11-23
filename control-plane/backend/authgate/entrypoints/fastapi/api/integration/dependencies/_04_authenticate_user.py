from typing import Annotated
from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, Field, ValidationError, model_validator
from authgate.domain import protection
from authgate.entrypoints.fastapi.dependencies import Executor
from authgate.service_layer import exceptions as service_exceptions
from .. import errors
from ._03_authenticate_application import AuthenticatedApplication
from ._utils import extract_ip_address


class TokenAuthRequest(BaseModel):

    authorization: str = Field(
        min_length=50,
        max_length=50,
        pattern=r"^Bearer [A-Za-z0-9_-]+$",
    )


class LegacyAuthRequest(BaseModel):
    x_api_username: str | None = Field(None, min_length=1, max_length=255)
    x_api_password: str | None = Field(None, min_length=1, max_length=255)
    x_api_license_code: str | None = Field(None, min_length=1, max_length=64)
    x_hardware_id: str | None = Field(None, min_length=1, max_length=255)
    x_gpu_hardware_id: str | None = Field(None, min_length=1, max_length=255)

    @model_validator(mode="after")
    def check_auth_schemes(self):
        username = self.x_api_username
        password = self.x_api_password
        license_code = self.x_api_license_code

        if license_code and not (username or password):
            return self

        raise ValueError("Provide x-api-license-code only")


def _legacy_auth_shim(
    authenticated_application: AuthenticatedApplication,
    request: Request,
    executor: Executor,
) -> str:
    x_api_username = request.headers.get("x-api-username", None)
    x_api_password = request.headers.get("x-api-password", None)
    x_api_license_code = request.headers.get("x-api-license-code", None)
    x_hardware_id = request.headers.get("x-hardware-id", None)
    x_gpu_hardware_id = request.headers.get("x-gpu-hardware-id", None)

    if x_api_username is None and x_api_password is None and x_api_license_code is None:
        return
    if x_api_username is not None or x_api_password is not None:
        raise HTTPException(
            401,
            "Username/password authentication is disabled. Use x-api-license-code.",
        )

    try:
        LegacyAuthRequest(
            x_api_username=x_api_username,
            x_api_password=x_api_password,
            x_api_license_code=x_api_license_code,
            x_hardware_id=x_hardware_id,
            x_gpu_hardware_id=x_gpu_hardware_id,
        )
    except ValidationError:
        raise HTTPException(401, "Invalid request")

    credentials = protection.model.LicenseCodeCredentials(x_api_license_code)

    user_agent = request.headers.get("user-agent")
    ip_address = extract_ip_address(request)

    try:
        status, session = executor.handle(
            protection.commands.Login(
                application_id=authenticated_application.id,
                credentials=credentials,
                duration_in_seconds=10,
                ip_address=ip_address,
                user_agent=user_agent,
                auth_method=protection.model.AuthMethod.LEGACY_AUTH,
                hardware_id=x_hardware_id,
                gpu_hardware_id=x_gpu_hardware_id,
            )
        )
    except service_exceptions.InvalidCredentials:
        raise HTTPException(401, "Invalid credentials")
    except protection.exceptions.InactiveMembership:
        raise errors.error_403_inactive_membership()
    except protection.exceptions.BannedLicense:
        raise errors.error_403_banned()
    except protection.exceptions.FrozenMembership:
        raise errors.error_403_license_frozen()
    except protection.exceptions.DeviceAuthenticationRequired:
        raise HTTPException(401, "Device authentication is required")
    except protection.exceptions.MaximumNumberOfDevicesReached:
        raise HTTPException(401, "Maximum number of devices reached")
    except protection.exceptions.MaximumNumberOfSimultaneousSessionsReached:
        raise HTTPException(401, "Maximum number of simultaneous sessions reached")

    if status == "banned":
        raise errors.error_403_banned()

    mutable_headers = request.headers.mutablecopy()
    mutable_headers["authorization"] = f"Bearer {session}"

    for h in (
        "x-api-username",
        "x-api-password",
        "x-api-license-code",
        "x-hardware-id",
        "x-gpu-hardware-id",
    ):
        try:
            del mutable_headers[h]
        except KeyError:
            pass

    request._headers = mutable_headers


LegacyAuthShim = Annotated[None, Depends(_legacy_auth_shim)]


def _authenticate_user(
    authenticated_application: AuthenticatedApplication,
    request: Request,
    executor: Executor,
) -> protection.model.Session | None:
    authorization = request.headers.get("authorization", None)

    if authorization is None:
        if authenticated_application.settings.allow_anonymous_access:
            return None
        else:
            raise HTTPException(
                401,
                "No authentication detected and anonymous users are not allowed to access.",
            )

    try:
        TokenAuthRequest(authorization=authorization)
    except ValidationError:
        raise HTTPException(401, "Invalid request")

    session_token = authorization[7:]

    ip_address = extract_ip_address(request)

    try:
        status, session = executor.handle(
            protection.commands.AuthenticateUser(
                authenticated_application=authenticated_application,
                session_token=session_token,
                ip_address=ip_address,
            )
        )
    except service_exceptions.NotFoundException:
        raise HTTPException(401, "Invalid or expired session token")
    except protection.exceptions.InvalidSessionToken:
        raise HTTPException(401, "Invalid or expired session token")
    except protection.exceptions.SessionExpired:
        raise HTTPException(401, "Invalid or expired session token")
    except protection.exceptions.AuthMethodDisabled:
        raise HTTPException(401, "Attempted authentication method is disabled")
    except protection.exceptions.BannedLicense:
        raise errors.error_403_banned()
    except protection.exceptions.FrozenMembership:
        raise errors.error_403_license_frozen()
    except protection.exceptions.InactiveMembership:
        raise errors.error_403_inactive_membership()

    if status == "banned":
        raise errors.error_403_banned()

    return session


def _optional_authenticated_user(
    authenticated_application: AuthenticatedApplication,
    request: Request,
    executor: Executor,
    _: LegacyAuthShim,
) -> protection.model.Session | None:
    return _authenticate_user(authenticated_application, request, executor)


def _required_authenticated_user(
    authenticated_application: AuthenticatedApplication,
    request: Request,
    executor: Executor,
    _: LegacyAuthShim,
) -> protection.model.Session:
    session = _authenticate_user(authenticated_application, request, executor)
    if session is None:
        raise HTTPException(
            401, "Only logged in users are allowed to access this resource."
        )
    return session


OptionalAuthenticatedUser = Annotated[
    protection.model.Session | None, Depends(_optional_authenticated_user)
]
RequiredAuthenticatedUser = Annotated[
    protection.model.Session, Depends(_required_authenticated_user)
]
