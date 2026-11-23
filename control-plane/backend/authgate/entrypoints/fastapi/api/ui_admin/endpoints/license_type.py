from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, PositiveInt
from sqlalchemy import text

from authgate.domain.protection import license_codes
from authgate.entrypoints.fastapi.dependencies import SqlAlchemyUnitOfWork


class LicenseTypeIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str | None = Field(None, max_length=500)
    limited_to_minutes: PositiveInt | None = Field(
        le=license_codes.MAX_LICENSE_DURATION_MINUTES
    )
    is_credentials_license: bool
    is_active: bool = True


class LicenseType(LicenseTypeIn):
    id: UUID
    application_id: UUID


router = APIRouter()


@router.get("/{application_id}/license_types", status_code=200)
async def list_license_types(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
) -> list[LicenseType]:
    with uow:
        rows = (
            uow.session.execute(
                text(
                    """
                    SELECT id, application_id, name, description, limited_to_minutes,
                           is_credentials_license, is_active
                    FROM license_type
                    WHERE application_id = :application_id
                    ORDER BY is_active DESC, created_at DESC
                    """
                ),
                dict(application_id=application_id),
            )
            .mappings()
            .all()
        )
    return [dict(row) for row in rows]


@router.post("/{application_id}/license_types", status_code=200)
async def create_license_type(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    data: LicenseTypeIn,
) -> LicenseType:
    obj_id = uuid4()
    with uow:
        result = uow.session.execute(
            text(
                """
                INSERT INTO license_type (
                    id, application_id, name, description, limited_to_minutes,
                    is_credentials_license, is_active
                )
                VALUES (
                    :id, :application_id, :name, :description, :limited_to_minutes,
                    :is_credentials_license, :is_active
                )
                ON CONFLICT (application_id, name)
                DO UPDATE SET
                    description = EXCLUDED.description,
                    limited_to_minutes = EXCLUDED.limited_to_minutes,
                    is_credentials_license = EXCLUDED.is_credentials_license,
                    is_active = EXCLUDED.is_active,
                    updated_at = now()
                RETURNING id
                """
            ),
            dict(id=obj_id, application_id=application_id, **data.model_dump()),
        )
        license_type_id = result.scalar_one()
        uow.commit()
    return await get_license_type(uow, application_id, license_type_id)


@router.get("/{application_id}/license_types/{id}", status_code=200)
async def get_license_type(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    id: UUID,
) -> LicenseType:
    with uow:
        row = (
            uow.session.execute(
                text(
                    """
                    SELECT id, application_id, name, description, limited_to_minutes,
                           is_credentials_license, is_active
                    FROM license_type
                    WHERE application_id = :application_id AND id = :id
                    """
                ),
                dict(application_id=application_id, id=id),
            )
            .mappings()
            .one_or_none()
        )
    if not row:
        raise HTTPException(404, "License type not found")
    return dict(row)


@router.put("/{application_id}/license_types/{id}", status_code=200)
async def update_license_type(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    id: UUID,
    data: LicenseTypeIn,
) -> LicenseType:
    with uow:
        result = uow.session.execute(
            text(
                """
                UPDATE license_type
                SET name = :name,
                    description = :description,
                    limited_to_minutes = :limited_to_minutes,
                    is_credentials_license = :is_credentials_license,
                    is_active = :is_active,
                    updated_at = now()
                WHERE application_id = :application_id AND id = :id
                """
            ),
            dict(id=id, application_id=application_id, **data.model_dump()),
        )
        if result.rowcount == 0:
            raise HTTPException(404, "License type not found")
        uow.commit()
    return await get_license_type(uow, application_id, id)


@router.delete("/{application_id}/license_types/{id}", status_code=204)
async def delete_license_type(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    id: UUID,
) -> None:
    with uow:
        result = uow.session.execute(
            text(
                """
                UPDATE license_type
                SET is_active = false, updated_at = now()
                WHERE application_id = :application_id AND id = :id
                """
            ),
            dict(application_id=application_id, id=id),
        )
        if result.rowcount == 0:
            raise HTTPException(404, "License type not found")
        uow.commit()
    return None
