from fastapi import FastAPI, HTTPException, Request
from authgate.service_layer import exceptions as service_exceptions


def not_found_handler(request: Request, exc: service_exceptions.NotFoundException):
    raise HTTPException(404)


def user_variable_name_taken_handler(
    request: Request, exc: service_exceptions.UserVariableNameTaken
):
    raise HTTPException(409, "A variable with this name already exists for this user")


def setup_exception_handlers(app: FastAPI):
    app.add_exception_handler(service_exceptions.NotFoundException, not_found_handler)
    app.add_exception_handler(
        service_exceptions.UserVariableNameTaken, user_variable_name_taken_handler
    )
