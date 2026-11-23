from types import SimpleNamespace
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from authgate.entrypoints.fastapi import app_factory


def test_app_factory_registers_service_lifecycle_handlers():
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

    startup_handlers = {handler.__name__ for handler in app.router.on_startup}
    shutdown_handlers = {handler.__name__ for handler in app.router.on_shutdown}

    assert "service_started" in startup_handlers
    assert "service_stopped" in shutdown_handlers


def test_readiness_requires_database_and_redis():
    uow_factory = SimpleNamespace(
        session_factory=MagicMock(),
        redis_client=MagicMock(),
    )
    uow_factory.redis_client.ping.return_value = True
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
    client = TestClient(app)

    assert client.get("/health/ready").json() == {"status": "ready"}
    uow_factory.redis_client.ping.return_value = False
    response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json() == {"status": "unavailable"}
