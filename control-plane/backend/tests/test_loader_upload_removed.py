from types import SimpleNamespace
from unittest.mock import MagicMock

from authgate.entrypoints.fastapi import app_factory
from authgate.entrypoints.fastapi.api.admin import create_app as create_admin_app
from authgate.entrypoints.fastapi.api.ui_admin import create_app as create_ui_admin_app
from authgate.entrypoints.fastapi.api.ui_admin.endpoints.application import Application


def route_methods(app):
    return {
        (path, method.upper())
        for path, operations in app.openapi()["paths"].items()
        for method in operations
    }


def test_developer_file_api_is_not_mounted():
    uow_factory = SimpleNamespace(
        session_factory=MagicMock(),
        redis_client=MagicMock(),
    )
    app = app_factory(
        executor=MagicMock(),
        uow_factory=uow_factory,
        password_hasher=MagicMock(),
        task_repository_factory=MagicMock(),
        temp_file_handler=MagicMock(),
        file_crypto=MagicMock(),
        file_storage=MagicMock(),
        start_mappers=False,
        root_path="/api",
        ui_admin_app_auth_dependency=lambda: None,
        enable_response_signing_middleware=False,
    )

    mounts = {(route.path, route.name) for route in app.routes}
    assert ("/file", "File API") not in mounts


def test_admin_api_preserves_downloads_without_upload_verbs():
    methods = route_methods(create_admin_app())

    assert ("/files", "POST") not in methods
    assert not any(
        method == "PUT" and path.startswith("/files")
        for path, method in methods
    )
    assert ("/files", "GET") in methods
    assert ("/files/{file_id}/download", "GET") in methods


def test_portal_no_longer_exposes_file_api_credentials():
    methods = route_methods(create_ui_admin_app(auth_dependency=lambda: None))

    assert not any("regenerate_file_api_credentials" in path for path, _ in methods)
    assert "file_api_key" not in Application.model_fields
    assert "file_api_signing_key" not in Application.model_fields
