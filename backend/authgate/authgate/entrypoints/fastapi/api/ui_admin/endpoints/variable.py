from uuid import UUID
from fastapi import APIRouter, HTTPException
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel
from authgate import views
from authgate.domain.protection import commands
from authgate.domain.protection import exceptions as domain_exceptions
from authgate.entrypoints.fastapi import pydantic_models
from authgate.entrypoints.fastapi.dependencies import Executor, SqlAlchemyUnitOfWork
from authgate.service_layer import exceptions as service_exceptions

NAME_ALREADY_TAKEN_MESSAGE = "The variable name is already taken"


class CreateVariableRequest(BaseModel):
    name: str
    value: str
    is_public: bool


class UpdateVariableRequest(BaseModel):
    name: str
    value: str
    is_public: bool


class Variable(BaseModel):
    application_id: UUID
    name: str
    value: str
    is_public: bool


router = APIRouter()


@router.post(
    "/{application_id}/variables",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def create_variable(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    variable_data: CreateVariableRequest,
    application_id: str,
) -> Variable:
    is_variable_name_taken = views.ui_admin.is_variable_name_taken(
        application_id, variable_data.name, uow
    )
    if is_variable_name_taken:
        raise RequestValidationError(
            [{"loc": ["body", "name"], "msg": NAME_ALREADY_TAKEN_MESSAGE}]
        )

    obj_name, obj_application_id = executor.handle(
        commands.CreateVariable(
            application_id=application_id,
            name=variable_data.name,
            value=variable_data.value,
            is_public=variable_data.is_public,
        ),
    )

    return await get_variable(uow, obj_name, obj_application_id)


@router.put(
    "/{application_id}/variables/{name}",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def update_variable(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    variable_data: UpdateVariableRequest,
    application_id: str,
    name: str,
) -> Variable:
    try:
        obj_name, obj_application_id = executor.handle(
            commands.UpdateVariable(
                application_id=application_id,
                current_name=name,
                name=variable_data.name,
                value=variable_data.value,
                is_public=variable_data.is_public,
            ),
        )
    except domain_exceptions.VariableNameTaken:
        raise RequestValidationError(
            [{"loc": ["body", "name"], "msg": NAME_ALREADY_TAKEN_MESSAGE}]
        )

    return await get_variable(uow, obj_name, obj_application_id)


@router.get(
    "/{application_id}/variables/{name}",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def get_variable(
    uow: SqlAlchemyUnitOfWork,
    name: str,
    application_id: str,
) -> Variable:
    rv = views.ui_admin.get_variable(application_id, name, uow)
    if not rv:
        raise HTTPException(404)
    return rv


@router.get(
    "/{application_id}/variables",
    status_code=200,
)
async def list_variables(
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
) -> list[Variable]:
    return views.ui_admin.list_variables(application_id, uow)


@router.delete(
    "/{application_id}/variables/{name}",
    status_code=204,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def delete_variable(
    executor: Executor,
    name: str,
    application_id: str,
) -> None:
    try:
        executor.handle(
            commands.DeleteVariable(application_id=application_id, name=name),
        )
    except service_exceptions.NotFoundException:
        raise RequestValidationError(
            [{"loc": ["body"], "msg": "The variable has not been found"}]
        )

    return None
