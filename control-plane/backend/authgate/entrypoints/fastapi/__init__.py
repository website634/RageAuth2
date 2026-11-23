from typing import Callable
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from sqlalchemy import text
from fastapi.middleware.cors import CORSMiddleware
from authgate.adapters import orm
from authgate import config
from authgate.adapters.background_tasks.repository import AbstractTaskRepositoryFactory
from authgate.adapters.temp_file_handler import TempFileHandler
from authgate.adapters.unit_of_work import SqlAlchemyUnitOfWorkFactory
from authgate.domain.protection.interfaces import FileCrypto, FileStorage
from authgate.entrypoints.fastapi import dependencies
from authgate.entrypoints.fastapi.api.admin import create_app as create_admin_app
from authgate.entrypoints.fastapi.api.discord_bot import (
    create_app as create_discord_bot_app,
)
from authgate.entrypoints.fastapi.api.integration import (
    create_app as create_integration_app,
)
from authgate.entrypoints.fastapi.api.reseller import create_app as create_reseller_app
from authgate.entrypoints.fastapi.api.ui_admin import create_app as create_ui_admin_app
from authgate.entrypoints.fastapi.api.website_hwid import (
    create_app as create_website_hwid_app,
)
from authgate.entrypoints.fastapi.exception_handlers import setup_exception_handlers
from authgate.entrypoints.fastapi.public_status import (
    build_public_status_service,
    install_public_status_endpoint,
)
from authgate.entrypoints.fastapi.dll_presence import install_dll_presence_endpoint
from authgate.entrypoints.fastapi.security import install_security_middleware
from authgate.service_layer import interfaces
from authgate.service_layer.executor import Executor
from authgate.monitoring.security_audit_file import initialize_security_audit_file
from authgate.monitoring import (
    MonitoringMiddleware,
    emit_monitor_event,
    install_operational_log_handler,
)


def app_factory(
    executor: Executor,
    uow_factory: SqlAlchemyUnitOfWorkFactory,
    password_hasher: interfaces.PasswordHasher,
    task_repository_factory: AbstractTaskRepositoryFactory,
    temp_file_handler: TempFileHandler,
    file_crypto: FileCrypto,
    file_storage: FileStorage,
    start_mappers: bool,
    root_path: str,
    ui_admin_app_auth_dependency: Callable,
    enable_response_signing_middleware: bool,
):
    initialize_security_audit_file()
    install_operational_log_handler(
        service_name=config.LOG_MONITOR_SERVICE_NAME,
        source="core",
    )
    app = FastAPI(root_path=root_path)

    public_status_service = build_public_status_service(
        uow_factory.session_factory,
        uow_factory.redis_client,
    )
    install_public_status_endpoint(app, public_status_service)
    install_dll_presence_endpoint(
        app,
        uow_factory,
        uow_factory.redis_client,
    )

    install_security_middleware(app)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.CORS_ALLOWED_ORIGINS,
        allow_credentials="*" not in config.CORS_ALLOWED_ORIGINS,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(MonitoringMiddleware)

    setup_exception_handlers(app)

    ui_admin_app = create_ui_admin_app(auth_dependency=ui_admin_app_auth_dependency)
    setup_exception_handlers(ui_admin_app)
    ui_admin_app.dependency_overrides[dependencies._executor] = lambda: executor
    ui_admin_app.dependency_overrides[dependencies._sql_alchemy_unit_of_work] = (
        lambda: uow_factory()
    )
    ui_admin_app.dependency_overrides[dependencies._password_hasher] = (
        lambda: password_hasher
    )
    ui_admin_app.dependency_overrides[dependencies._task_repository] = (
        lambda: task_repository_factory()
    )
    ui_admin_app.dependency_overrides[dependencies._temp_file_handler] = (
        lambda: temp_file_handler
    )
    ui_admin_app.dependency_overrides[dependencies._file_crypto] = lambda: file_crypto
    ui_admin_app.dependency_overrides[dependencies._file_storage] = lambda: file_storage
    app.mount("/ui/admin", ui_admin_app, "Admin UI")

    reseller_app = create_reseller_app()
    setup_exception_handlers(reseller_app)
    reseller_app.dependency_overrides[dependencies._executor] = lambda: executor
    reseller_app.dependency_overrides[dependencies._sql_alchemy_unit_of_work] = (
        lambda: uow_factory()
    )
    reseller_app.dependency_overrides[dependencies._password_hasher] = (
        lambda: password_hasher
    )
    app.mount("/reseller", reseller_app, "Reseller")

    integration_app = create_integration_app(
        executor=executor,
        enable_response_signing_middleware=enable_response_signing_middleware,
    )
    setup_exception_handlers(integration_app)

    integration_app.dependency_overrides[dependencies._executor] = lambda: executor
    integration_app.dependency_overrides[dependencies._sql_alchemy_unit_of_work] = (
        lambda: uow_factory()
    )
    integration_app.dependency_overrides[dependencies._password_hasher] = (
        lambda: password_hasher
    )
    integration_app.dependency_overrides[dependencies._file_crypto] = (
        lambda: file_crypto
    )
    integration_app.dependency_overrides[dependencies._file_storage] = (
        lambda: file_storage
    )
    app.mount("/integration", integration_app, "Integration")

    admin_app = create_admin_app(executor=executor)
    setup_exception_handlers(admin_app)
    admin_app.dependency_overrides[dependencies._executor] = lambda: executor
    admin_app.dependency_overrides[dependencies._sql_alchemy_unit_of_work] = (
        lambda: uow_factory()
    )
    admin_app.dependency_overrides[dependencies._password_hasher] = (
        lambda: password_hasher
    )
    admin_app.dependency_overrides[dependencies._task_repository] = (
        lambda: task_repository_factory()
    )
    admin_app.dependency_overrides[dependencies._temp_file_handler] = (
        lambda: temp_file_handler
    )
    admin_app.dependency_overrides[dependencies._file_crypto] = lambda: file_crypto
    admin_app.dependency_overrides[dependencies._file_storage] = lambda: file_storage
    app.mount("/admin", admin_app, "Admin API")

    discord_bot_app = create_discord_bot_app()
    setup_exception_handlers(discord_bot_app)
    discord_bot_app.dependency_overrides[dependencies._executor] = lambda: executor
    discord_bot_app.dependency_overrides[dependencies._sql_alchemy_unit_of_work] = (
        lambda: uow_factory()
    )
    app.mount("/bot", discord_bot_app, "Discord Bot Internal API")

    website_hwid_app = create_website_hwid_app()
    setup_exception_handlers(website_hwid_app)
    website_hwid_app.dependency_overrides[dependencies._sql_alchemy_unit_of_work] = (
        lambda: uow_factory()
    )
    app.mount("/website", website_hwid_app, "Website HWID Reset API")

    if start_mappers:
        orm.start_mappers()

    @app.get("/health")
    def healthcheck():
        return {"status": "ok"}

    @app.get("/health/ready")
    def readinesscheck():
        try:
            with uow_factory.session_factory() as session:
                session.execute(text("SELECT 1"))
            if not uow_factory.redis_client.ping():
                raise RuntimeError("Redis readiness check failed")
        except Exception:
            return JSONResponse(
                {"status": "unavailable"},
                status_code=503,
                headers={"Cache-Control": "no-store"},
            )
        return {"status": "ready"}

    async def service_started():
        emit_monitor_event(
            event_type="service_lifecycle",
            code="core_started",
            message="The RageAuth core API started.",
            notify_discord=False,
        )

    async def service_stopped():
        emit_monitor_event(
            event_type="service_lifecycle",
            code="core_stopped",
            message="The RageAuth core API stopped.",
            notify_discord=False,
        )

    app.router.add_event_handler("startup", service_started)
    app.router.add_event_handler("shutdown", service_stopped)

    return app
