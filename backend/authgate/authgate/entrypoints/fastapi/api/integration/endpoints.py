from datetime import UTC, datetime
from typing import Literal
from uuid import UUID
from fastapi import APIRouter, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from authgate import config, views
from authgate.domain.protection import commands
from authgate.domain.protection import exceptions as domain_exceptions
from authgate.domain.protection import model
from authgate.entrypoints.fastapi import pydantic_models
from authgate.entrypoints.fastapi.dependencies import (
    Executor,
    FileStorage,
    SqlAlchemyUnitOfWork,
)
from authgate.service_layer import exceptions as service_exceptions
from . import errors
from .dependencies import (
    AuthenticatedApplication,
    CheckAnonymousIpBan,
    OptionalAuthenticatedUser,
    RecordIpAddress,
    RequiredAuthenticatedUser,
    extract_ip_address,
)

DEVICE_AUTHENTICATION_REQUIRED_MESSAGE = "Device authentication required"
USERNAME_ALREADY_TAKEN_MESSAGE = "This username is already taken"
LICENSE_CODE_INVALID_MESSAGE = "The license code you entered is invalid"
LICENSE_ALREADY_ACTIVATED_MESSAGE = "This license has already been activated"
NO_UPGRADE_POSSIBLE_MESSAGE = (
    "No upgrade possible. You already have a lifetime membership"
)
INVALID_CREDENTIALS_MESSAGE = "Invalid username or password"
LICENSE_CANNOT_CREATE_USER_MESSAGE = (
    "This license is not a credentials license and cannot be used for sign up"
)


class Membership(BaseModel):
    is_active: bool
    is_lifetime: bool

    active_until: datetime | None


class User(BaseModel):
    id: UUID
    username: str
    membership: Membership


class Variable(BaseModel):
    name: str
    value: str


class File(BaseModel):
    id: UUID
    name: str
    mime_type: str
    is_encrypted: bool


class Application(BaseModel):
    id: UUID
    name: str
    variables: list[Variable]
    files: list[File]


class AppContext(BaseModel):
    application: Application
    user: User | None

    server_time: datetime


class SignUpWithUsernamePasswordRequest(BaseModel):
    username: str
    password: str
    hardware_id: str | None


class SignUpWithLicenseCodeRequest(BaseModel):
    code: str
    hardware_id: str | None


class ActivateLicenseRequest(BaseModel):
    code: str
    username: str
    password: str


class UsernamePasswordCredentials(BaseModel):
    username: str
    password: str


class LicenseCodeCredentials(BaseModel):
    code: str


class LoginRequest(BaseModel):
    credentials: UsernamePasswordCredentials | LicenseCodeCredentials
    hardware_id: str | None


class SessionToken(BaseModel):
    session_token: str


class MembershipLicenseAdjustment(BaseModel):
    id: UUID
    occurred_at: datetime
    minutes: int | None
    grants_lifetime_access: bool
    revokes_lifetime_access: bool
    license_id: UUID
    type: Literal["license"]


router = APIRouter()


@router.post("/auth/login", status_code=200)
async def auth_login(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    data: LoginRequest,
    executor: Executor,
    request: Request,
) -> SessionToken:
    if isinstance(data.credentials, UsernamePasswordCredentials):
        credentials = model.UsernamePasswordCredentials(
            username=data.credentials.username,
            password=data.credentials.password,
        )
    else:
        credentials = model.LicenseCodeCredentials(license_code=data.credentials.code)

    user_agent = request.headers.get("user-agent")
    ip_address = extract_ip_address(request)

    try:
        result = executor.handle(
            commands.Login(
                application_id=authenticated_application.id,
                credentials=credentials,
                duration_in_seconds=config.SESSION_EXPIRY_SECONDS,
                ip_address=ip_address,
                user_agent=user_agent,
                auth_method=model.AuthMethod.TOKEN_AUTH,
                hardware_id=data.hardware_id,
            )
        )
    except (
        service_exceptions.InvalidCredentials,
        domain_exceptions.DeviceAuthenticationRequired,
        domain_exceptions.MaximumNumberOfDevicesReached,
        domain_exceptions.MaximumNumberOfSimultaneousSessionsReached,
    ):
        raise HTTPException(status_code=401, detail="Authentication failed")
    except domain_exceptions.InactiveMembership:
        raise HTTPException(status_code=403, detail="Inactive membership")

    status, session_token = result
    if status == "banned":
        raise errors.error_403_banned()

    return SessionToken(session_token=session_token)


@router.get("/app_context", status_code=200)
async def get_app_context(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    authenticated_user: OptionalAuthenticatedUser,
    _record_ip: RecordIpAddress,
    _check_ip_ban: CheckAnonymousIpBan,
) -> AppContext:
    if authenticated_user:
        user = views.integration.get_user(
            authenticated_application.id,
            authenticated_user.user_id,
            uow,
        )
        only_public_variables = False
        only_public_files = False
    else:
        user = None
        only_public_variables = True
        only_public_files = True

    application = views.integration.get_application(
        authenticated_application.id,
        only_public_variables,
        only_public_files,
        uow,
    )

    return {
        "application": application,
        "user": user,
        "server_time": datetime.now(UTC),
    }


@router.post("/sign_up", status_code=200)
async def sign_up(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    sign_up_data: SignUpWithUsernamePasswordRequest,
    request: Request,
) -> User:
    if views.common.is_username_taken(
        authenticated_application.id, sign_up_data.username, uow
    ):
        raise RequestValidationError(
            [{"loc": ["body", "username"], "msg": USERNAME_ALREADY_TAKEN_MESSAGE}]
        )

    try:
        status, result = executor.handle(
            commands.SignUpWithUsernamePassword(
                application_id=authenticated_application.id,
                username=sign_up_data.username,
                password=sign_up_data.password,
                ip_address=extract_ip_address(request),
                hardware_id=sign_up_data.hardware_id,
            ),
        )
    except service_exceptions.InvalidCredentials:
        raise RequestValidationError(
            [
                {
                    "loc": ["body", "hardware_id"],
                    "msg": DEVICE_AUTHENTICATION_REQUIRED_MESSAGE,
                }
            ]
        )

    if status == "banned":
        raise errors.error_403_banned()

    obj_id, _ = result

    return views.integration.get_user(authenticated_application.id, obj_id, uow)


@router.post("/sign_up_with_license_code", status_code=200)
async def sign_up_with_license_code(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    data: SignUpWithLicenseCodeRequest,
    request: Request,
) -> User:
    try:
        status, result = executor.handle(
            commands.SignUpWithLicenseCode(
                application_id=authenticated_application.id,
                code=data.code,
                ip_address=extract_ip_address(request),
                hardware_id=data.hardware_id,
            )
        )
    except service_exceptions.InvalidCredentials:
        raise RequestValidationError(
            [
                {
                    "loc": ["body", "hardware_id"],
                    "msg": DEVICE_AUTHENTICATION_REQUIRED_MESSAGE,
                }
            ]
        )
    except service_exceptions.LicenseCodeInvalid:
        raise RequestValidationError(
            [{"loc": ["body", "code"], "msg": LICENSE_CODE_INVALID_MESSAGE}]
        )
    except domain_exceptions.LicenseAlreadyActivated:
        raise RequestValidationError(
            [{"loc": ["body", "code"], "msg": LICENSE_ALREADY_ACTIVATED_MESSAGE}]
        )
    except domain_exceptions.LicenseCannotCreateUser:
        raise RequestValidationError(
            [{"loc": ["body", "code"], "msg": LICENSE_CANNOT_CREATE_USER_MESSAGE}]
        )

    if status == "banned":
        raise errors.error_403_banned()

    user_id, _ = result

    return views.integration.get_user(authenticated_application.id, user_id, uow)


@router.post("/activate_license", status_code=200)
async def activate_license(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    data: ActivateLicenseRequest,
    request: Request,
) -> MembershipLicenseAdjustment:
    try:
        status, result = executor.handle(
            commands.ActivateLicenseAsUser(
                application_id=authenticated_application.id,
                username=data.username,
                password=data.password,
                code=data.code,
                ip_address=extract_ip_address(request),
            )
        )
    except service_exceptions.LicenseCodeInvalid:
        raise RequestValidationError(
            [{"loc": ["body", "code"], "msg": LICENSE_CODE_INVALID_MESSAGE}]
        )
    except service_exceptions.InvalidCredentials:
        raise RequestValidationError(
            [{"loc": ["body", "username"], "msg": INVALID_CREDENTIALS_MESSAGE}]
        )
    except domain_exceptions.LicenseAlreadyActivated:
        raise RequestValidationError(
            [{"loc": ["body", "code"], "msg": LICENSE_ALREADY_ACTIVATED_MESSAGE}]
        )
    except domain_exceptions.NoUpgradePossible:
        raise RequestValidationError(
            [{"loc": ["body", "code"], "msg": NO_UPGRADE_POSSIBLE_MESSAGE}]
        )

    if status == "banned":
        raise errors.error_403_banned()

    ext_id, ext_app_id = result

    return views.integration.get_membership_license_adjustment(ext_app_id, ext_id, uow)


@router.get(
    "/files/{file_id}/download",
    status_code=200,
    response_class=StreamingResponse,
    responses={
        200: {"content": {"application/octet-stream": {}}},
        404: {"model": pydantic_models.HTTPExceptionResponse},
    },
)
async def download_file(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    authenticated_user: OptionalAuthenticatedUser,
    _record_ip: RecordIpAddress,
    _check_ip_ban: CheckAnonymousIpBan,
    file_storage: FileStorage,
    file_id: UUID,
):

    if authenticated_user:
        only_public_files = False
    else:
        only_public_files = True

    file_data = views.integration.get_file(
        authenticated_application.id, file_id, only_public_files, uow
    )
    if not file_data:
        raise HTTPException(404, detail="File not found")

    if file_data["storage_status"] not in [
        model.StorageStatus.STORED_PLAIN,
        model.StorageStatus.STORED_ENCRYPTED,
    ]:
        raise HTTPException(404, detail="File not ready for download")

    if not file_data["storage_path"]:
        raise HTTPException(404, detail="File not available for download")

    storage_file_path = file_storage._resolve_storage_path(file_data["storage_path"])

    if not storage_file_path.exists():
        raise HTTPException(404, detail="File not found in storage")

    def generate_chunks():
        chunk_size = 8192
        with open(storage_file_path, "rb") as file:
            while chunk := file.read(chunk_size):
                yield chunk

    filename = file_data["original_filename"]
    if file_data["storage_status"] == model.StorageStatus.STORED_ENCRYPTED:
        filename = f"{filename}.enc"

    return StreamingResponse(
        generate_chunks(),
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Length": (
                str(file_data["size_bytes"]) if file_data["size_bytes"] else ""
            ),
        },
        media_type=file_data["mime_type"],
    )


class UserVariable(BaseModel):
    name: str
    value: str


class SetUserVariableRequest(BaseModel):
    value: str


@router.get(
    "/user_variables/{name}",
    status_code=200,
    responses={
        200: {"model": UserVariable},
        404: {"model": pydantic_models.HTTPExceptionResponse},
    },
)
async def get_user_variable(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    authenticated_user: RequiredAuthenticatedUser,
    _record_ip: RecordIpAddress,
    name: str,
) -> UserVariable:

    user_variable = views.integration.get_user_variable(
        authenticated_application.id,
        authenticated_user.user_id,
        name,
        uow,
    )
    if not user_variable:
        raise HTTPException(404, detail="User variable not found")

    return UserVariable(name=user_variable["name"], value=user_variable["value"])


@router.put(
    "/user_variables/{name}",
    status_code=200,
)
async def set_user_variable(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    authenticated_user: RequiredAuthenticatedUser,
    _record_ip: RecordIpAddress,
    executor: Executor,
    name: str,
    data: SetUserVariableRequest,
) -> UserVariable:

    executor.handle(
        commands.SetUserVariable(
            application_id=authenticated_application.id,
            user_id=authenticated_user.user_id,
            name=name,
            value=data.value,
        )
    )

    return UserVariable(name=name, value=data.value)


@router.get(
    "/user_variables",
    status_code=200,
)
async def list_user_variables(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    authenticated_user: RequiredAuthenticatedUser,
    _record_ip: RecordIpAddress,
) -> list[UserVariable]:

    user_variables = views.integration.get_user_variables(
        authenticated_application.id,
        authenticated_user.user_id,
        uow,
    )

    return [UserVariable(name=uv["name"], value=uv["value"]) for uv in user_variables]
