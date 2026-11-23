from enum import Enum
from fastapi import HTTPException, Request, Response
from fastapi.exception_handlers import (
    http_exception_handler as fastapi_http_exception_handler,
)
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException


class ErrorCode(str, Enum):

    BANNED = "BANNED"
    INACTIVE_MEMBERSHIP = "INACTIVE_MEMBERSHIP"
    LICENSE_FROZEN = "LICENSE_FROZEN"
    LICENSE_NOT_FOUND = "LICENSE_NOT_FOUND"
    HWID_MISMATCH = "HWID_MISMATCH"
    GPU_HWID_MISMATCH = "GPU_HWID_MISMATCH"
    SESSION_LIMIT_REACHED = "SESSION_LIMIT_REACHED"


async def http_exception_handler(
    request: Request, exc: StarletteHTTPException
) -> Response:

    detail = exc.detail

    if isinstance(detail, dict) and "error_code" in detail and "message" in detail:
        flattened = {k: v for k, v in detail.items()}
        return JSONResponse(content=flattened, status_code=exc.status_code)

    return await fastapi_http_exception_handler(request, exc)


def error_403_banned(message: str | None = None) -> HTTPException:

    return HTTPException(
        status_code=403,
        detail={
            "error_code": ErrorCode.BANNED.value,
            "message": message or "Access denied due to ban",
        },
    )


def error_403_inactive_membership(message: str | None = None) -> HTTPException:

    return HTTPException(
        status_code=403,
        detail={
            "error_code": ErrorCode.INACTIVE_MEMBERSHIP.value,
            "message": message or "Inactive membership",
        },
    )


def error_403_license_frozen(message: str | None = None) -> HTTPException:
    return HTTPException(
        status_code=403,
        detail={
            "error_code": ErrorCode.LICENSE_FROZEN.value,
            "message": message or "License is frozen",
        },
    )


def error_401_gpu_hwid_mismatch(message: str | None = None) -> HTTPException:
    return HTTPException(
        status_code=401,
        detail={
            "error_code": ErrorCode.GPU_HWID_MISMATCH.value,
            "message": message or "GPU hardware ID does not match this license",
        },
    )


def error_401_license_not_found(message: str | None = None) -> HTTPException:
    return HTTPException(
        status_code=401,
        detail={
            "error_code": ErrorCode.LICENSE_NOT_FOUND.value,
            "message": message or "License not found",
        },
    )


def error_401_hwid_mismatch(message: str | None = None) -> HTTPException:
    return HTTPException(
        status_code=401,
        detail={
            "error_code": ErrorCode.HWID_MISMATCH.value,
            "message": message or "Machine hardware ID does not match this license",
        },
    )


def error_401_session_limit_reached(message: str | None = None) -> HTTPException:
    return HTTPException(
        status_code=401,
        detail={
            "error_code": ErrorCode.SESSION_LIMIT_REACHED.value,
            "message": message or "Maximum number of active sessions reached",
        },
    )
