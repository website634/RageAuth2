from uuid import UUID
from sqlalchemy import text
from authgate.adapters import unit_of_work


def is_username_taken(application_id, username, uow):
    with uow:
        result = uow.session.execute(
            text(
                "SELECT EXISTS (SELECT 1 FROM \"user\" WHERE application_id = :application_id AND credentials_type = 'username_password' AND username = :username AND is_deleted = false)"
            ),
            dict(application_id=application_id, username=username),
        )
        return result.scalar()
