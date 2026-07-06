from typing import Annotated
from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field, ValidationError
from authgate.domain import protection
from authgate.entrypoints.fastapi.dependencies import SqlAlchemyUnitOfWork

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


AuthenticateAdminApiKey = Depends(_authenticate_admin_api_key)
AuthenticatedApplication = Annotated[
    protection.model.Application, Depends(_authenticated_application)
]
