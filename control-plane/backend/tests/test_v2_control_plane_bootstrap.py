import json
import os
from uuid import UUID

import pytest

from authgate.domain import admin as admin_domain
from authgate.entrypoints.scripts import bootstrap_v2_control_plane


def test_missing_admin_builds_one_default_admin():
    admin = bootstrap_v2_control_plane._missing_admin([])

    assert isinstance(admin, admin_domain.model.Admin)
    assert isinstance(admin.id, UUID)
    assert admin.is_onboarded is False
    assert admin.settings.time_zone == "Etc/UTC"
    assert admin.settings.date_format == "MM/DD/YYYY"
    assert admin.settings.time_format == "1:00pm"


def test_existing_admin_is_preserved():
    existing = admin_domain.factories.admin_factory(
        UUID("00000000-0000-4000-8000-000000000001")
    )

    assert bootstrap_v2_control_plane._missing_admin([existing]) is None


def test_duplicate_admins_are_rejected():
    admins = [
        admin_domain.factories.admin_factory(
            UUID("00000000-0000-4000-8000-000000000001")
        ),
        admin_domain.factories.admin_factory(
            UUID("00000000-0000-4000-8000-000000000002")
        ),
    ]

    with pytest.raises(RuntimeError, match="multiple admins"):
        bootstrap_v2_control_plane._missing_admin(admins)


def _manifest(tmp_path, applications, **extra):
    path = tmp_path / "applications.json"
    value = {"version": 1, "applications": applications, **extra}
    path.write_text(json.dumps(value), encoding="utf-8")
    os.chmod(path, 0o400)
    return path


def test_additional_applications_are_strictly_declared(tmp_path):
    primary_id = UUID("00000000-0000-4000-8000-000000000001")
    secondary_id = "00000000-0000-4000-8000-000000000002"
    path = _manifest(
        tmp_path,
        [{"id": secondary_id, "name": "Call of Duty"}],
    )

    specifications = bootstrap_v2_control_plane._application_specs(
        primary_id, "RageAuth V2", str(path.resolve())
    )

    assert [(str(item.id), item.name) for item in specifications] == [
        (str(primary_id), "RageAuth V2"),
        (secondary_id, "Call of Duty"),
    ]


@pytest.mark.parametrize(
    "applications,match",
    [
        (
            [{"id": "00000000-0000-4000-8000-000000000001", "name": "Other"}],
            "IDs must be unique",
        ),
        (
            [{"id": "00000000-0000-4000-8000-000000000002", "name": "rageauth v2"}],
            "names must be unique",
        ),
        (
            [{"id": "00000000-0000-4000-8000-000000000002", "name": " Call of Duty"}],
            "name is invalid",
        ),
    ],
)
def test_additional_application_identity_collisions_are_rejected(
    tmp_path, applications, match
):
    path = _manifest(tmp_path, applications)
    with pytest.raises(RuntimeError, match=match):
        bootstrap_v2_control_plane._application_specs(
            UUID("00000000-0000-4000-8000-000000000001"),
            "RageAuth V2",
            str(path.resolve()),
        )


def test_additional_application_manifest_rejects_unknown_fields(tmp_path):
    path = _manifest(tmp_path, [], unexpected=True)
    with pytest.raises(RuntimeError, match="invalid schema"):
        bootstrap_v2_control_plane._application_specs(
            UUID("00000000-0000-4000-8000-000000000001"),
            "RageAuth V2",
            str(path.resolve()),
        )


def test_additional_application_manifest_rejects_noncanonical_uuid(tmp_path):
    path = _manifest(
        tmp_path,
        [{"id": "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", "name": "COD"}],
    )
    with pytest.raises(RuntimeError, match="canonical UUIDv4"):
        bootstrap_v2_control_plane._application_specs(
            UUID("00000000-0000-4000-8000-000000000001"),
            "RageAuth V2",
            str(path.resolve()),
        )


def test_additional_application_manifest_must_be_absolute(tmp_path):
    path = _manifest(tmp_path, [])
    with pytest.raises(RuntimeError, match="must be absolute"):
        bootstrap_v2_control_plane._application_specs(
            UUID("00000000-0000-4000-8000-000000000001"),
            "RageAuth V2",
            path.name,
        )
