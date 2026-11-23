from typing import Annotated
from fastapi import Depends, Request
from authgate.domain import protection
from authgate.entrypoints.fastapi.dependencies import Executor
from ._03_authenticate_application import AuthenticatedApplication
from ._04_authenticate_user import OptionalAuthenticatedUser
from ._utils import extract_ip_address


def _record_ip_address(
    authenticated_application: AuthenticatedApplication,
    authenticated_user: OptionalAuthenticatedUser,
    request: Request,
    executor: Executor,
) -> None:

    if authenticated_user is None:
        return

    ip_address = extract_ip_address(request)

    executor.handle(
        protection.commands.RecordIpAddress(
            application_id=authenticated_application.id,
            user_id=authenticated_user.user_id,
            ip_address=ip_address,
        )
    )


RecordIpAddress = Annotated[None, Depends(_record_ip_address)]
