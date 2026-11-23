from fastapi import FastAPI, HTTPException, Request
from authgate.domain.protection import exceptions as protection_exceptions
from authgate.service_layer import exceptions as service_exceptions


def not_found_handler(request: Request, exc: service_exceptions.NotFoundException):
    raise HTTPException(404)


def user_variable_name_taken_handler(
    request: Request, exc: service_exceptions.UserVariableNameTaken
):
    raise HTTPException(409, "A variable with this name already exists for this user")


def license_user_deletion_not_allowed_handler(
    request: Request,
    exc: service_exceptions.LicenseUserDeletionNotAllowed,
):
    raise HTTPException(
        409,
        "License-authenticated users cannot be deleted independently; manage the license instead",
    )


def license_gate_adjustment_not_allowed_handler(
    request: Request,
    exc: protection_exceptions.LicenseGateAdjustmentNotAllowed,
):
    raise HTTPException(
        409,
        "Only memberships active when the application gate froze can receive time",
    )


def license_gate_mutation_not_allowed_handler(
    request: Request,
    exc: protection_exceptions.LicenseGateMutationNotAllowed,
):
    raise HTTPException(
        409,
        "This license change is disabled while the application gate is frozen",
    )


def setup_exception_handlers(app: FastAPI):
    app.add_exception_handler(service_exceptions.NotFoundException, not_found_handler)
    app.add_exception_handler(
        service_exceptions.UserVariableNameTaken, user_variable_name_taken_handler
    )
    app.add_exception_handler(
        service_exceptions.LicenseUserDeletionNotAllowed,
        license_user_deletion_not_allowed_handler,
    )
    app.add_exception_handler(
        protection_exceptions.LicenseGateAdjustmentNotAllowed,
        license_gate_adjustment_not_allowed_handler,
    )
    app.add_exception_handler(
        protection_exceptions.LicenseGateMutationNotAllowed,
        license_gate_mutation_not_allowed_handler,
    )
