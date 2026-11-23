from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from authgate import views
from authgate.domain.protection import commands, model
from authgate.entrypoints.fastapi import pydantic_models
from authgate.entrypoints.fastapi.dependencies import Executor, FileStorage, SqlAlchemyUnitOfWork
from authgate.entrypoints.fastapi.downloads import attachment_headers
from authgate.service_layer import exceptions as service_exceptions

from .dependencies.auth import AuthenticatedApplication

router = APIRouter()


class File(BaseModel):
    id: UUID
    application_id: UUID
    name: str
    is_public: bool
    processing_status: model.ProcessingStatus
    storage_status: model.StorageStatus
    mime_type: str
    size_bytes: int | None
    storage_path: str | None
    original_filename: str
    store_encrypted: bool
    source: model.FileSource
    created_at: datetime


@router.get("/files", status_code=200)
async def list_files(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
) -> list[File]:
    return views.admin.list_files(authenticated_application.id, uow)


@router.get(
    "/files/{file_id}",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def get_file(
    uow: SqlAlchemyUnitOfWork,
    authenticated_application: AuthenticatedApplication,
    file_id: UUID,
) -> File:
    return _get_file_or_404(authenticated_application.id, file_id, uow)


@router.get(
    "/files/{file_id}/download",
    status_code=200,
    response_class=StreamingResponse,
    responses={
        200: {"content": {"application/octet-stream": {}}},
        404: {"model": pydantic_models.HTTPExceptionResponse},
    },
)
async def download_file(
    uow: SqlAlchemyUnitOfWork,
    file_storage: FileStorage,
    authenticated_application: AuthenticatedApplication,
    file_id: UUID,
):
    file_data = views.admin.get_file(authenticated_application.id, file_id, uow)
    if not file_data:
        raise HTTPException(404, detail="File not found")
    if file_data["storage_status"] not in [
        model.StorageStatus.STORED_PLAIN,
        model.StorageStatus.STORED_ENCRYPTED,
    ]:
        raise HTTPException(404, detail="File not ready for download")
    if not file_data["storage_path"]:
        raise HTTPException(404, detail="File not available for download")

    try:
        storage_file_path = file_storage._resolve_storage_path(file_data["storage_path"])
    except ValueError:
        raise HTTPException(404, detail="File not found in storage")
    if not storage_file_path.exists() or not storage_file_path.is_file():
        raise HTTPException(404, detail="File not found in storage")

    def generate_chunks():
        with storage_file_path.open("rb") as file_handle:
            while chunk := file_handle.read(8192):
                yield chunk

    filename = file_data["original_filename"]
    if file_data["storage_status"] == model.StorageStatus.STORED_ENCRYPTED:
        filename = f"{filename}.enc"
    return StreamingResponse(
        generate_chunks(),
        headers=attachment_headers(filename, file_data["size_bytes"]),
        media_type=file_data["mime_type"],
    )


@router.delete(
    "/files/{file_id}",
    status_code=204,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def delete_file(
    executor: Executor,
    authenticated_application: AuthenticatedApplication,
    file_id: UUID,
) -> None:
    try:
        executor.handle(
            commands.DeleteFile(
                file_id=file_id,
                application_id=authenticated_application.id,
            )
        )
    except service_exceptions.NotFoundException:
        raise HTTPException(404, detail="File not found")


def _get_file_or_404(
    application_id: UUID, file_id: UUID, uow: SqlAlchemyUnitOfWork
) -> File:
    result = views.admin.get_file(application_id, file_id, uow)
    if not result:
        raise HTTPException(404, detail="File not found")
    return result
