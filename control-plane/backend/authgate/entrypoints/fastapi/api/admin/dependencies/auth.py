from typing import Annotated
from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field, ValidationError
from authgate import config
from authgate.domain import protection
from authgate.entrypoints.fastapi.dependencies import Executor, SqlAlchemyUnitOfWork
from authgate.entrypoints.fastapi.api.integration.dependencies._02_verify_signature import (
    _verify_request_signature,
)

security = HTTPBearer()


class AdminApiKeyCredentials(BaseModel):
    token: str = Field(
        min_length=32,
        max_length=32,
        pattern=r"^ak_[A-Za-z0-9\-_]{29}$",
    )


async def _authenticate_admin_api_key(
    request: Request,
    uow: SqlAlchemyUnitOfWork,
    credentials: HTTPAuthorizationCredentials = Security(security),
):

    if not credentials:
        raise HTTPException(status_code=401, detail="Missing authorization credentials")

    admin_api_key = credentials.credentials
    try:
        AdminApiKeyCredentials(token=admin_api_key)
    except ValidationError:
        raise HTTPException(status_code=401, detail="Invalid Admin API Key")

    with uow:

        application = uow.applications.get_by_admin_api_key(admin_api_key)

        if not application:
            raise HTTPException(status_code=401, detail="Invalid Admin API Key")

        request.state.authenticated_application = application


def _authenticated_application(request: Request):
    authenticated_application = getattr(
        request.state, "authenticated_application", None
    )
    if not authenticated_application:
        raise HTTPException(401)

    return authenticated_application


async def _verify_v2_admin_request_signature(
    request: Request,
    executor: Executor,
    authenticated_application: protection.model.Application = Depends(
        _authenticated_application
    ),
) -> None:
    if not config.V2_CONTROL_PLANE_ENABLED:
        return
    await _verify_request_signature(
        request,
        executor,
        authenticated_application,
    )


AuthenticateAdminApiKey = Depends(_authenticate_admin_api_key)
AuthenticatedApplication = Annotated[
    protection.model.Application, Depends(_authenticated_application)
]
VerifyV2AdminRequestSignature = Depends(_verify_v2_admin_request_signature)
