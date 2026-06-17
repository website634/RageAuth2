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
