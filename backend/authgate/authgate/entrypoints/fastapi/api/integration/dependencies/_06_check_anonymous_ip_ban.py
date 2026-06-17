from typing import Annotated
from fastapi import Depends, Request
from authgate.domain import protection
from authgate.entrypoints.fastapi.dependencies import Executor
from .. import errors
from ._03_authenticate_application import AuthenticatedApplication
from ._04_authenticate_user import OptionalAuthenticatedUser
from ._utils import extract_ip_address


def _check_anonymous_ip_ban(
    authenticated_application: AuthenticatedApplication,
    optional_authenticated_user: OptionalAuthenticatedUser,
    request: Request,
    executor: Executor,
) -> None:

    if optional_authenticated_user is not None:
        return

    ip_address = extract_ip_address(request)

    is_banned = executor.handle(
        protection.commands.CheckAnonymousIpBan(
            application_id=authenticated_application.id,
            ip_address=ip_address,
        )
    )

    if is_banned:
        raise errors.error_403_banned()


CheckAnonymousIpBan = Annotated[None, Depends(_check_anonymous_ip_ban)]
