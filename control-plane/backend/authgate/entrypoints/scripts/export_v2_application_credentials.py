from __future__ import annotations

import os
from pathlib import Path

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from authgate import config
from authgate.adapters import orm
from authgate.domain.protection import model
from authgate.entrypoints.scripts.bootstrap_v2_control_plane import (
    _EXPORTS,
    _application_specs,
    _assert_export_root,
    _canonical_application_id,
    _write_once,
)


def main() -> None:
    if not config.V2_CONTROL_PLANE_ENABLED:
        raise RuntimeError("V2 control plane is disabled")
    primary_id = _canonical_application_id(config.V2_APPLICATION_ID)
    primary_name = os.environ.get("V2_APPLICATION_NAME", "RageAuth V2").strip()
    application_id = _canonical_application_id(
        os.environ["V2_EXPORT_APPLICATION_ID"]
    )
    declared = {
        item.id: item for item in _application_specs(primary_id, primary_name)
    }
    specification = declared.get(application_id)
    if specification is None:
        raise RuntimeError("Refusing to export an undeclared V2 application")

    export_root = Path(os.environ["V2_CORE_CREDENTIAL_EXPORT_DIR"])
    _assert_export_root(export_root)
    orm.start_mappers()
    engine = create_engine(config.DATABASE_URI, echo=False, pool_pre_ping=True)
    session_factory = sessionmaker(engine, expire_on_commit=False)
    try:
        with session_factory() as session:
            application = session.scalars(
                select(model.Application).where(model.Application.id == application_id)
            ).unique().one_or_none()
            if application is None or application.name != specification.name:
                raise RuntimeError("The declared V2 application is not provisioned")
            for filename, resolve in _EXPORTS.items():
                _write_once(export_root / filename, resolve(application))
    finally:
        engine.dispose()
    print(f"Exported credentials for declared V2 application {application_id}.")


if __name__ == "__main__":
    main()
