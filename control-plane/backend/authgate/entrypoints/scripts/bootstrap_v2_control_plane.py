from __future__ import annotations

import base64
import hmac
import json
import os
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID, uuid4

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from authgate import config
from authgate.adapters import orm
from authgate.domain import admin as admin_domain
from authgate.domain.protection import factories, model


_EXPORTS = {
    "application-id": lambda application: str(application.id),
    "core-api-key": lambda application: application.keys.api_key,
    "core-api-secret": lambda application: application.keys.api_secret,
    "core-request-signing-key-b64": lambda application: base64.b64encode(
        application.keys.request_signing_key
    ).decode("ascii"),
    "core-response-signing-key-b64": lambda application: base64.b64encode(
        application.keys.response_signing_key
    ).decode("ascii"),
}

_ADDITIONAL_APPLICATIONS_MAX_BYTES = 65536
_ADDITIONAL_APPLICATIONS_MAX_COUNT = 16


@dataclass(frozen=True)
class ApplicationSpec:
    id: UUID
    name: str


def main() -> None:
    if not config.V2_CONTROL_PLANE_ENABLED:
        raise RuntimeError("V2 control plane is disabled")
    application_id = _canonical_application_id(config.V2_APPLICATION_ID)
    application_name = os.environ.get("V2_APPLICATION_NAME", "RageAuth V2").strip()
    _assert_application_name(application_name)
    application_specs = _application_specs(application_id, application_name)
    declared_applications = {item.id: item for item in application_specs}
    export_root = Path(os.environ["V2_CORE_CREDENTIAL_EXPORT_DIR"])
    _assert_export_root(export_root)

    orm.start_mappers()
    engine = create_engine(config.DATABASE_URI, echo=False, pool_pre_ping=True)
    session_factory = sessionmaker(engine, expire_on_commit=False)
    try:
        with session_factory() as session:
            changed = False
            applications = session.scalars(select(model.Application)).unique().all()
            unexpected = [
                item for item in applications if item.id not in declared_applications
            ]
            if unexpected:
                raise RuntimeError(
                    "The isolated V2 database contains an unexpected application"
                )
            applications_by_id = {item.id: item for item in applications}
            for specification in application_specs:
                application = applications_by_id.get(specification.id)
                if application is None:
                    application = factories.application_factory(
                        specification.id, specification.name, []
                    )
                    session.add(application)
                    applications_by_id[specification.id] = application
                    changed = True
                elif application.name != specification.name:
                    raise RuntimeError("The V2 application identity does not match")

            admins = session.scalars(select(admin_domain.model.Admin)).unique().all()
            admin_to_add = _missing_admin(admins)
            if admin_to_add is not None:
                session.add(admin_to_add)
                changed = True
            if changed:
                session.commit()
            primary_application = applications_by_id[application_id]
            for filename, resolve in _EXPORTS.items():
                _write_once(export_root / filename, resolve(primary_application))
    finally:
        engine.dispose()
    print(
        "RageAuth V2 control plane is initialized with one admin and "
        f"{len(application_specs)} declared application(s)."
    )


def _application_specs(
    primary_id: UUID,
    primary_name: str,
    manifest_path: str | None = None,
) -> tuple[ApplicationSpec, ...]:
    _assert_application_name(primary_name)
    path_value = (
        os.environ.get("V2_ADDITIONAL_APPLICATIONS_FILE", "")
        if manifest_path is None
        else manifest_path
    ).strip()
    specifications = [ApplicationSpec(primary_id, primary_name)]
    if path_value:
        specifications.extend(_read_additional_application_specs(Path(path_value)))

    ids: set[UUID] = set()
    names: set[str] = set()
    for specification in specifications:
        normalized_name = specification.name.casefold()
        if specification.id in ids:
            raise RuntimeError("V2 application IDs must be unique")
        if normalized_name in names:
            raise RuntimeError("V2 application names must be unique")
        ids.add(specification.id)
        names.add(normalized_name)
    return tuple(specifications)


def _read_additional_application_specs(path: Path) -> tuple[ApplicationSpec, ...]:
    raw = _read_configuration_file(path)
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RuntimeError("V2 additional application manifest is invalid") from error
    if not isinstance(value, dict) or set(value) != {"version", "applications"}:
        raise RuntimeError("V2 additional application manifest has an invalid schema")
    if value["version"] != 1 or isinstance(value["version"], bool):
        raise RuntimeError("V2 additional application manifest version is unsupported")
    entries = value["applications"]
    if not isinstance(entries, list) or len(entries) > _ADDITIONAL_APPLICATIONS_MAX_COUNT:
        raise RuntimeError("V2 additional application manifest has an invalid count")

    specifications = []
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"id", "name"}:
            raise RuntimeError("V2 additional application entry has an invalid schema")
        application_id = _canonical_application_id(entry["id"])
        application_name = entry["name"]
        _assert_application_name(application_name)
        specifications.append(ApplicationSpec(application_id, application_name))
    return tuple(specifications)


def _read_configuration_file(path: Path) -> bytes:
    if not path.is_absolute():
        raise RuntimeError("V2 additional application manifest path must be absolute")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(
        os, "O_NOFOLLOW", 0
    )
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise RuntimeError("V2 additional application manifest cannot be opened") from error
    try:
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode) or _has_unsafe_permissions(
            details.st_mode, 0o022
        ):
            raise RuntimeError("V2 additional application manifest is unsafe")
        if not 1 <= details.st_size <= _ADDITIONAL_APPLICATIONS_MAX_BYTES:
            raise RuntimeError("V2 additional application manifest has an invalid size")
        chunks = []
        remaining = _ADDITIONAL_APPLICATIONS_MAX_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) != details.st_size:
            raise RuntimeError("V2 additional application manifest changed while reading")
        return raw
    finally:
        os.close(descriptor)


def _canonical_application_id(value: object) -> UUID:
    if not isinstance(value, str):
        raise RuntimeError("V2 application ID must be a canonical UUIDv4")
    try:
        application_id = UUID(value)
    except ValueError as error:
        raise RuntimeError("V2 application ID must be a canonical UUIDv4") from error
    if str(application_id) != value or application_id.version != 4:
        raise RuntimeError("V2 application ID must be a canonical UUIDv4")
    return application_id


def _assert_application_name(value: object) -> None:
    if (
        not isinstance(value, str)
        or value != value.strip()
        or not 1 <= len(value) <= 255
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise RuntimeError("V2 application name is invalid")


def _missing_admin(existing_admins):
    if len(existing_admins) > 1:
        raise RuntimeError("The isolated V2 database contains multiple admins")
    if existing_admins:
        return None
    return admin_domain.factories.admin_factory(uuid4())


def _assert_export_root(path: Path) -> None:
    if not path.is_absolute():
        raise RuntimeError("V2 credential export directory must be absolute")
    details = path.lstat()
    if not stat.S_ISDIR(details.st_mode) or _has_unsafe_permissions(
        details.st_mode, 0o022
    ):
        raise RuntimeError("V2 credential export directory is unsafe")


def _write_once(path: Path, value: str) -> None:
    if not value or "\n" in value or "\r" in value or "\x00" in value:
        raise RuntimeError("Refusing to export an invalid V2 credential")
    encoded = value.encode("ascii")
    if path.exists():
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(
            os, "O_NOFOLLOW", 0
        )
        descriptor = os.open(path, flags)
        try:
            details = os.fstat(descriptor)
            existing = os.read(descriptor, 4097).rstrip(b"\r\n")
            if (
                not stat.S_ISREG(details.st_mode)
                or _has_unsafe_permissions(details.st_mode, 0o077)
                or len(existing) > 4096
                or not hmac.compare_digest(existing, encoded)
            ):
                raise RuntimeError(f"Existing V2 credential does not match: {path.name}")
        finally:
            os.close(descriptor)
        return

    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        descriptor = os.open(temporary, flags, 0o600)
        try:
            os.write(descriptor, encoded + b"\n")
            os.fsync(descriptor)
            if hasattr(os, "fchmod"):
                os.fchmod(descriptor, 0o400)
            else:
                os.chmod(temporary, stat.S_IREAD)
        finally:
            os.close(descriptor)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    os.replace(temporary, path)


def _has_unsafe_permissions(mode: int, mask: int) -> bool:
    return os.name != "nt" and bool(mode & mask)


if __name__ == "__main__":
    main()
