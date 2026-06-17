from typing import Annotated
from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, Field, ValidationError
from authgate.domain import protection
from authgate.entrypoints.fastapi.dependencies import Executor
from authgate.service_layer import exceptions as service_exceptions


class IdentifyApplicationRequest(BaseModel):
    x_api_key: str = Field(
        min_length=32,
        max_length=32,
        pattern=r"^AG[a-z0-9]{30}$",
        description="API key with format 'AG' followed by 30 lowercase letters/digits",
    )


def _identify_application(
    request: Request, executor: Executor
) -> protection.model.Application:
    x_api_key = request.headers.get("x-api-key", None)
    try:
        IdentifyApplicationRequest(x_api_key=x_api_key)
    except ValidationError:
        raise HTTPException(401, "Invalid API key")

    try:
        return executor.handle(
            protection.commands.IdentifyApplication(api_key=x_api_key)
        )
    except service_exceptions.NotFoundException:
        raise HTTPException(401, "Invalid API key")


IdentifyApplication = Depends(_identify_application)
IdentifiedApplication = Annotated[
    protection.model.Application, Depends(_identify_application)
]
