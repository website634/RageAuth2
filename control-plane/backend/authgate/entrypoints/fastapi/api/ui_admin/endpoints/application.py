from uuid import UUID
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from authgate import views
from authgate import config
from authgate.domain.protection import commands
from authgate.entrypoints.fastapi import pydantic_models
from authgate.entrypoints.fastapi.api.ui_admin.dependencies.auth import CurrentAdmin
from authgate.entrypoints.fastapi.dependencies import Executor, SqlAlchemyUnitOfWork


class CreateApplicationRequest(BaseModel):
    name: str


class UpdateApplicationRequest(BaseModel):
    class ApplicationSettingsUpdate(BaseModel):
        allow_anonymous_access: bool
        enable_token_auth: bool
        enable_request_signing: bool
        enable_response_signing: bool
        enable_legacy_auth: bool
        use_device_authentication: bool

    name: str
    settings: ApplicationSettingsUpdate


class ApplicationSettings(BaseModel):
    allow_anonymous_access: bool
    enable_token_auth: bool
    enable_request_signing: bool
    enable_response_signing: bool
    enable_legacy_auth: bool
    use_device_authentication: bool


class Application(BaseModel):
    id: UUID
    name: str
    api_key: str
    api_secret: str
    admin_api_key: str
    files_encryption_key: str
    request_signing_key: str
    response_signing_key: str
    settings: ApplicationSettings


class CompactApplication(BaseModel):
    id: UUID
    name: str


router = APIRouter()


@router.post("/", status_code=200)
async def create_application(
    uow: SqlAlchemyUnitOfWork,
    executor: Executor,
    application_data: CreateApplicationRequest,
) -> Application:
    if config.V2_CONTROL_PLANE_ENABLED:
        raise HTTPException(403, "The V2 application is provisioned by the control plane")
    obj_id = executor.handle(
        commands.CreateApplication(name=application_data.name),
    )

    return await _read_application(uow, obj_id)

async def _read_application(uow, id):
    rv = views.ui_admin.get_application(id, uow)
    if not rv:
        raise HTTPException(404)
    return rv


def developer_application_view(application: dict) -> dict:
    result = dict(application)
    for field in ("api_secret", "admin_api_key", "files_encryption_key", "request_signing_key", "response_signing_key"):
        result[field] = ""
    return result


@router.get(
    "/{id}",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def get_application(
    uow: SqlAlchemyUnitOfWork,
    id: UUID,
    current_admin: CurrentAdmin,
) -> Application:
    rv = await _read_application(uow, id)
    return developer_application_view(rv) if current_admin.admin_role == "developer" else rv


@router.get("/", status_code=200)
async def list_applications(
    uow: SqlAlchemyUnitOfWork,
    current_admin: CurrentAdmin,
) -> list[CompactApplication]:
    applications = views.ui_admin.list_applications(uow)
    if current_admin.admin_scope == "global":
        return applications
    allowed = set(current_admin.application_ids)
    return [
        application
        for application in applications
        if str(application["id"]) in allowed
    ]


@router.put(
    "/{application_id}",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def update_application(
    uow: SqlAlchemyUnitOfWork,
    executor: Executor,
    application_data: UpdateApplicationRequest,
    application_id: str,
) -> Application:
    obj_id = executor.handle(
        commands.UpdateApplication(
            application_id,
            application_data.name,
            commands.UpdateApplication.ApplicationSettings(
                allow_anonymous_access=application_data.settings.allow_anonymous_access,
                enable_token_auth=application_data.settings.enable_token_auth,
                enable_request_signing=application_data.settings.enable_request_signing,
                enable_response_signing=application_data.settings.enable_response_signing,
                enable_legacy_auth=application_data.settings.enable_legacy_auth,
                use_device_authentication=application_data.settings.use_device_authentication,
            ),
        ),
    )

    return await _read_application(uow, obj_id)


@router.post(
    "/{application_id}/regenerate_api_secret",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def regenerate_api_secret(
    uow: SqlAlchemyUnitOfWork,
    executor: Executor,
    application_id: str,
) -> Application:
    obj_id = executor.handle(commands.RegenerateApiSecret(application_id))

    return await _read_application(uow, obj_id)


@router.post(
    "/{application_id}/regenerate_files_encryption_key",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def regenerate_files_encryption_key(
    uow: SqlAlchemyUnitOfWork,
    executor: Executor,
    application_id: str,
) -> Application:
    obj_id = executor.handle(commands.RegenerateFilesEncryptionKey(application_id))

    return await _read_application(uow, obj_id)


@router.post(
    "/{application_id}/regenerate_request_signing_key",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def regenerate_request_signing_key(
    uow: SqlAlchemyUnitOfWork,
    executor: Executor,
    application_id: str,
) -> Application:
    obj_id = executor.handle(commands.RegenerateRequestSigningKey(application_id))

    return await _read_application(uow, obj_id)


@router.post(
    "/{application_id}/regenerate_response_signing_key",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def regenerate_response_signing_key(
    uow: SqlAlchemyUnitOfWork,
    executor: Executor,
    application_id: str,
) -> Application:
    obj_id = executor.handle(commands.RegenerateResponseSigningKey(application_id))

    return await _read_application(uow, obj_id)


@router.post(
    "/{application_id}/regenerate_admin_api_key",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def regenerate_admin_api_key(
    uow: SqlAlchemyUnitOfWork,
    executor: Executor,
    application_id: str,
) -> Application:
    obj_id = executor.handle(commands.RegenerateAdminApiKey(application_id))

    return await _read_application(uow, obj_id)
