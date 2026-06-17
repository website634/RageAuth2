from typing import Annotated
from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from authgate.domain import protection
from authgate.entrypoints.fastapi.dependencies import SqlAlchemyUnitOfWork

security = HTTPBearer()


async def _authenticate_admin_api_key(
    request: Request,
    uow: SqlAlchemyUnitOfWork,
    credentials: HTTPAuthorizationCredentials = Security(security),
):

    if not credentials:
        raise HTTPException(status_code=401, detail="Missing authorization credentials")

    admin_api_key = credentials.credentials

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
