from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, PositiveInt
from sqlalchemy import text

from authgate.entrypoints.fastapi.dependencies import PasswordHasher, SqlAlchemyUnitOfWork


class ResellerIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    username: str = Field(min_length=3, max_length=100)
    password: str = Field(min_length=6, max_length=255)
    is_active: bool = True
    max_keys_total: PositiveInt | None = None


class ResellerUpdate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    username: str = Field(min_length=3, max_length=100)
    is_active: bool = True
    max_keys_total: PositiveInt | None = None


class ResellerPasswordUpdate(BaseModel):
    password: str = Field(min_length=6, max_length=255)


class Reseller(BaseModel):
    id: UUID
    application_id: UUID
    name: str
    username: str
    is_active: bool
    max_keys_total: int | None
    generated_licenses: int
    activated_licenses: int


router = APIRouter()


@router.get("/{application_id}/resellers", status_code=200)
async def list_resellers(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
) -> list[Reseller]:
    with uow:
        rows = (
            uow.session.execute(
                text(
                    """
                    SELECT
                      r.id,
                      r.application_id,
                      r.name,
                      r.username,
                      r.is_active,
                      r.max_keys_total,
                      count(l.id)::int AS generated_licenses,
                      count(l.id) FILTER (WHERE l.activated)::int AS activated_licenses
                    FROM reseller r
                    LEFT JOIN license l ON l.application_id = r.application_id AND l.reseller_id = r.id AND l.is_deleted = false
                    WHERE r.application_id = :application_id
                    GROUP BY r.id, r.application_id, r.name, r.username, r.is_active, r.max_keys_total, r.created_at
                    ORDER BY r.created_at DESC
                    """
                ),
                dict(application_id=application_id),
            )
            .mappings()
            .all()
        )
    return [dict(row) for row in rows]


@router.post("/{application_id}/resellers", status_code=200)
async def create_reseller(
    uow: SqlAlchemyUnitOfWork,
    password_hasher: PasswordHasher,
    application_id: UUID,
    data: ResellerIn,
) -> Reseller:
    obj_id = uuid4()
    with uow:
        uow.session.execute(
            text(
                """
                INSERT INTO reseller (
                    id, application_id, name, username, password, is_active, max_keys_total
                )
                VALUES (
                    :id, :application_id, :name, :username, :password, :is_active, :max_keys_total
                )
                """
            ),
            dict(
                id=obj_id,
                application_id=application_id,
                name=data.name,
                username=data.username,
                password=password_hasher.get_password_hash(data.password),
                is_active=data.is_active,
                max_keys_total=data.max_keys_total,
            ),
        )
        uow.commit()
    return await get_reseller(uow, application_id, obj_id)


@router.get("/{application_id}/resellers/{id}", status_code=200)
async def get_reseller(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    id: UUID,
) -> Reseller:
    with uow:
        row = (
            uow.session.execute(
                text(
                    """
                    SELECT
                      r.id,
                      r.application_id,
                      r.name,
                      r.username,
                      r.is_active,
                      r.max_keys_total,
                      count(l.id)::int AS generated_licenses,
                      count(l.id) FILTER (WHERE l.activated)::int AS activated_licenses
                    FROM reseller r
                    LEFT JOIN license l ON l.application_id = r.application_id AND l.reseller_id = r.id AND l.is_deleted = false
                    WHERE r.application_id = :application_id AND r.id = :id
                    GROUP BY r.id, r.application_id, r.name, r.username, r.is_active, r.max_keys_total
                    """
                ),
                dict(application_id=application_id, id=id),
            )
            .mappings()
            .one_or_none()
        )
    if not row:
        raise HTTPException(404, "Reseller not found")
    return dict(row)


@router.put("/{application_id}/resellers/{id}", status_code=200)
async def update_reseller(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    id: UUID,
    data: ResellerUpdate,
) -> Reseller:
    with uow:
        result = uow.session.execute(
            text(
                """
                UPDATE reseller
                SET name = :name,
                    username = :username,
                    is_active = :is_active,
                    max_keys_total = :max_keys_total,
                    updated_at = now()
                WHERE application_id = :application_id AND id = :id
                """
            ),
            dict(id=id, application_id=application_id, **data.model_dump()),
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Reseller not found")
        uow.commit()
    return await get_reseller(uow, application_id, id)


@router.post("/{application_id}/resellers/{id}/password", status_code=204)
async def update_reseller_password(
    uow: SqlAlchemyUnitOfWork,
    password_hasher: PasswordHasher,
    application_id: UUID,
    id: UUID,
    data: ResellerPasswordUpdate,
) -> None:
    with uow:
        result = uow.session.execute(
            text(
                """
                UPDATE reseller
                SET password = :password, updated_at = now()
                WHERE application_id = :application_id AND id = :id
                """
            ),
            dict(
                id=id,
                application_id=application_id,
                password=password_hasher.get_password_hash(data.password),
            ),
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Reseller not found")
        uow.commit()
    return None


@router.delete("/{application_id}/resellers/{id}", status_code=204)
async def disable_reseller(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    id: UUID,
) -> None:
    with uow:
        result = uow.session.execute(
            text(
                """
                UPDATE reseller
                SET is_active = false, updated_at = now()
                WHERE application_id = :application_id AND id = :id
                """
            ),
            dict(application_id=application_id, id=id),
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Reseller not found")
        uow.commit()
    return None
