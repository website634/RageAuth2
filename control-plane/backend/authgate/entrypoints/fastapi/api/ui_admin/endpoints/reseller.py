from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, PositiveInt
from sqlalchemy import text

from authgate.entrypoints.fastapi.dependencies import (
    PasswordHasher,
    SqlAlchemyUnitOfWork,
)


class ResellerIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    username: str = Field(min_length=3, max_length=100)
    password: str = Field(min_length=6, max_length=255)
    is_active: bool = True
    max_keys_total: PositiveInt | None = None
    initial_balance_cents: int = Field(default=0, ge=0)


class ResellerUpdate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    username: str = Field(min_length=3, max_length=100)
    is_active: bool = True
    max_keys_total: PositiveInt | None = None


class ResellerPasswordUpdate(BaseModel):
    password: str = Field(min_length=6, max_length=255)


class ResellerBalanceAdd(BaseModel):
    amount_cents: PositiveInt


class Reseller(BaseModel):
    id: UUID
    application_id: UUID
    name: str
    username: str
    is_active: bool
    max_keys_total: int | None
    balance_cents: int
    total_balance_added_cents: int
    generated_licenses: int
    activated_licenses: int


class SellerSettings(BaseModel):
    application_id: UUID
    default_license_type_id: UUID | None
    max_keys_per_generation: int | None
    license_generation_cost_cents: int
    allow_hwid_reset: bool
    allow_add_time: bool
    allow_view_user_hwid: bool
    allow_view_user_ips: bool


class SellerSettingsUpdate(BaseModel):
    default_license_type_id: UUID | None = None
    max_keys_per_generation: PositiveInt | None = None
    license_generation_cost_cents: int = Field(default=0, ge=0)
    allow_hwid_reset: bool = True
    allow_add_time: bool = True
    allow_view_user_hwid: bool = True
    allow_view_user_ips: bool = True


router = APIRouter()


def _default_seller_settings(application_id: UUID) -> dict:
    return {
        "application_id": application_id,
        "default_license_type_id": None,
        "max_keys_per_generation": None,
        "license_generation_cost_cents": 0,
        "allow_hwid_reset": True,
        "allow_add_time": True,
        "allow_view_user_hwid": True,
        "allow_view_user_ips": True,
    }


async def _get_seller_settings(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
) -> SellerSettings:
    with uow:
        row = (
            uow.session.execute(
                text("""
                    SELECT application_id,
                           default_license_type_id,
                           max_keys_per_generation,
                           license_generation_cost_cents,
                           allow_hwid_reset,
                           allow_add_time,
                           allow_view_user_hwid,
                           allow_view_user_ips
                    FROM seller_settings
                    WHERE application_id = :application_id
                    """),
                dict(application_id=application_id),
            )
            .mappings()
            .one_or_none()
        )
    return SellerSettings(
        **(dict(row) if row else _default_seller_settings(application_id))
    )


@router.get("/{application_id}/seller_settings", status_code=200)
async def get_seller_settings(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
) -> SellerSettings:
    return await _get_seller_settings(uow, application_id)


@router.put("/{application_id}/seller_settings", status_code=200)
async def update_seller_settings(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    data: SellerSettingsUpdate,
) -> SellerSettings:
    with uow:
        if data.default_license_type_id is not None:
            exists = uow.session.execute(
                text("""
                    SELECT 1
                    FROM license_type
                    WHERE application_id = :application_id
                      AND id = :license_type_id
                      AND is_active = true
                    """),
                dict(
                    application_id=application_id,
                    license_type_id=data.default_license_type_id,
                ),
            ).first()
            if not exists:
                raise HTTPException(404, "Default license type not found")

        uow.session.execute(
            text("""
                INSERT INTO seller_settings (
                  application_id,
                  default_license_type_id,
                  max_keys_per_generation,
                  license_generation_cost_cents,
                  allow_hwid_reset,
                  allow_add_time,
                  allow_view_user_hwid,
                  allow_view_user_ips
                )
                VALUES (
                  :application_id,
                  :default_license_type_id,
                  :max_keys_per_generation,
                  :license_generation_cost_cents,
                  :allow_hwid_reset,
                  :allow_add_time,
                  :allow_view_user_hwid,
                  :allow_view_user_ips
                )
                ON CONFLICT (application_id) DO UPDATE
                SET default_license_type_id = excluded.default_license_type_id,
                    max_keys_per_generation = excluded.max_keys_per_generation,
                    license_generation_cost_cents = excluded.license_generation_cost_cents,
                    allow_hwid_reset = excluded.allow_hwid_reset,
                    allow_add_time = excluded.allow_add_time,
                    allow_view_user_hwid = excluded.allow_view_user_hwid,
                    allow_view_user_ips = excluded.allow_view_user_ips,
                    updated_at = now()
                """),
            dict(application_id=application_id, **data.model_dump()),
        )
        uow.commit()
    return await _get_seller_settings(uow, application_id)


@router.get("/{application_id}/resellers", status_code=200)
async def list_resellers(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
) -> list[Reseller]:
    with uow:
        rows = (
            uow.session.execute(
                text("""
                    SELECT
                      r.id,
                      r.application_id,
                      r.name,
                      r.username,
                      r.is_active,
                      r.max_keys_total,
                      r.balance_cents,
                      r.total_balance_added_cents,
                      count(l.id)::int AS generated_licenses,
                      count(l.id) FILTER (WHERE l.activated)::int AS activated_licenses
                    FROM reseller r
                    LEFT JOIN license l ON l.application_id = r.application_id AND l.reseller_id = r.id AND l.is_deleted = false
                    WHERE r.application_id = :application_id
                    GROUP BY r.id, r.application_id, r.name, r.username, r.is_active, r.max_keys_total, r.balance_cents, r.total_balance_added_cents, r.created_at
                    ORDER BY r.created_at DESC
                    """),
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
            text("""
                INSERT INTO reseller (
                    id, application_id, name, username, password, is_active, max_keys_total, balance_cents, total_balance_added_cents
                )
                VALUES (
                    :id, :application_id, :name, :username, :password, :is_active, :max_keys_total, :balance_cents, :total_balance_added_cents
                )
                """),
            dict(
                id=obj_id,
                application_id=application_id,
                name=data.name,
                username=data.username,
                password=password_hasher.get_password_hash(data.password),
                is_active=data.is_active,
                max_keys_total=data.max_keys_total,
                balance_cents=data.initial_balance_cents,
                total_balance_added_cents=data.initial_balance_cents,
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
                text("""
                    SELECT
                      r.id,
                      r.application_id,
                      r.name,
                      r.username,
                      r.is_active,
                      r.max_keys_total,
                      r.balance_cents,
                      r.total_balance_added_cents,
                      count(l.id)::int AS generated_licenses,
                      count(l.id) FILTER (WHERE l.activated)::int AS activated_licenses
                    FROM reseller r
                    LEFT JOIN license l ON l.application_id = r.application_id AND l.reseller_id = r.id AND l.is_deleted = false
                    WHERE r.application_id = :application_id AND r.id = :id
                    GROUP BY r.id, r.application_id, r.name, r.username, r.is_active, r.max_keys_total, r.balance_cents, r.total_balance_added_cents
                    """),
                dict(application_id=application_id, id=id),
            )
            .mappings()
            .one_or_none()
        )
    if not row:
        raise HTTPException(404, "Reseller not found")
    return dict(row)


@router.get("/{application_id}/resellers/{id}/balance", status_code=200)
async def get_reseller_balance(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    id: UUID,
) -> dict:
    reseller = await get_reseller(uow, application_id, id)
    return {
        "reseller_id": reseller.id,
        "balance_cents": reseller.balance_cents,
        "total_balance_added_cents": reseller.total_balance_added_cents,
    }


@router.post("/{application_id}/resellers/{id}/balance", status_code=200)
async def add_reseller_balance(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    id: UUID,
    data: ResellerBalanceAdd,
) -> Reseller:
    with uow:
        result = uow.session.execute(
            text("""
                UPDATE reseller
                SET balance_cents = balance_cents + :amount_cents,
                    total_balance_added_cents = total_balance_added_cents + :amount_cents,
                    updated_at = now()
                WHERE application_id = :application_id AND id = :id
                """),
            dict(
                application_id=application_id,
                id=id,
                amount_cents=data.amount_cents,
            ),
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Reseller not found")
        uow.commit()
    return await get_reseller(uow, application_id, id)


@router.put("/{application_id}/resellers/{id}", status_code=200)
async def update_reseller(
    uow: SqlAlchemyUnitOfWork,
    application_id: UUID,
    id: UUID,
    data: ResellerUpdate,
) -> Reseller:
    with uow:
        result = uow.session.execute(
            text("""
                UPDATE reseller
                SET name = :name,
                    username = :username,
                    is_active = :is_active,
                    max_keys_total = :max_keys_total,
                    updated_at = now()
                WHERE application_id = :application_id AND id = :id
                """),
            dict(id=id, application_id=application_id, **data.model_dump()),
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Reseller not found")
        if not data.is_active:
            uow.session.execute(
                text("""
                    UPDATE reseller_access_token
                    SET revoked_at = COALESCE(revoked_at, now()), updated_at = now()
                    WHERE application_id = :application_id
                      AND reseller_id = :id
                    """),
                {"application_id": application_id, "id": id},
            )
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
            text("""
                UPDATE reseller
                SET password = :password, updated_at = now()
                WHERE application_id = :application_id AND id = :id
                """),
            dict(
                id=id,
                application_id=application_id,
                password=password_hasher.get_password_hash(data.password),
            ),
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Reseller not found")
        uow.session.execute(
            text("""
                UPDATE reseller_access_token
                SET revoked_at = COALESCE(revoked_at, now()), updated_at = now()
                WHERE application_id = :application_id
                  AND reseller_id = :id
                """),
            {"application_id": application_id, "id": id},
        )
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
            text("""
                UPDATE reseller
                SET is_active = false, updated_at = now()
                WHERE application_id = :application_id AND id = :id
                """),
            dict(application_id=application_id, id=id),
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Reseller not found")
        uow.session.execute(
            text("""
                UPDATE reseller_access_token
                SET revoked_at = COALESCE(revoked_at, now()), updated_at = now()
                WHERE application_id = :application_id
                  AND reseller_id = :id
                """),
            {"application_id": application_id, "id": id},
        )
        uow.commit()
    return None
