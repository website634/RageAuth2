from typing import Annotated
from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, Field, ValidationError
from authgate.domain import protection
from authgate.entrypoints.fastapi.dependencies import Executor
from ._01_identify_application import IdentifiedApplication


class AuthenticateApplicationRequest(BaseModel):

    x_api_secret: str = Field(
        min_length=32,
        max_length=32,
        pattern=r"^sk_[A-Za-z\-_]{29}$",
        description="API secret with format 'sk_' followed by 29 letters/hyphens/underscores",
    )


def _authenticate_application(
    request: Request, executor: Executor, identified_application: IdentifiedApplication
):

    x_api_secret = request.headers.get("x-api-secret", None)

    try:
        AuthenticateApplicationRequest(x_api_secret=x_api_secret)
    except ValidationError:
        raise HTTPException(401, "Invalid API secret")

    try:
        authenticated_application = executor.handle(
            protection.commands.AuthenticateApplication(
                identified_application=identified_application, api_secret=x_api_secret
            )
        )
    except protection.exceptions.InvalidApplicationKeys:
        raise HTTPException(401, "Invalid API secret")

    request.state.authenticated_application = authenticated_application


def _authenticated_application(request: Request):

    authenticated_application = getattr(
        request.state, "authenticated_application", None
    )
    if not authenticated_application:
        raise HTTPException(401)

    return authenticated_application


AuthenticateApplication = Depends(_authenticate_application)
AuthenticatedApplication = Annotated[
    protection.model.Application, Depends(_authenticated_application)
]
