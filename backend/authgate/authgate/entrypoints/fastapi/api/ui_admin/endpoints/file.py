import mimetypes
import os
from datetime import datetime
from uuid import UUID
from fastapi import APIRouter
from fastapi import File as FastAPIFile
from fastapi import Form, HTTPException, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from authgate import config
from authgate import views
from authgate.adapters.background_tasks import create_and_run_task
from authgate.domain.protection import commands, model
from authgate.entrypoints.fastapi import pydantic_models
from authgate.entrypoints.fastapi.dependencies import (
    Executor,
    FileStorage,
    SqlAlchemyUnitOfWork,
    TaskBackend,
    TaskRepository,
    TempFileHandler,
)
from authgate.entrypoints.fastapi.downloads import attachment_headers
from authgate.service_layer import exceptions as service_exceptions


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


router = APIRouter()


@router.post(
    "/{application_id}/files",
    status_code=201,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def create_file(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    task_backend: TaskBackend,
    task_repository: TaskRepository,
    temp_file_handler: TempFileHandler,
    application_id: str,
    file: UploadFile,
    name: str = Form(...),
    is_public: bool = Form(...),
    store_encrypted: bool = Form(...),
) -> File:

    if not file or not file.filename:
        raise RequestValidationError(
            [{"loc": ["body", "file"], "msg": "File is required"}]
        )

    tmp_file, tmp_file_path = temp_file_handler.create_temp_file()

    try:

        chunk_size = 8192
        size_bytes = 0
        while chunk := await file.read(chunk_size):
            size_bytes += len(chunk)
            if size_bytes > config.MAX_REQUEST_BODY_BYTES:
                raise HTTPException(413, "File too large")
            tmp_file.write(chunk)

        tmp_file.close()

        file_id = executor.handle(
            commands.CreateFile(
                application_id=UUID(application_id),
                name=name,
                mime_type=mimetypes.guess_type(file.filename)[0]
                or "application/octet-stream",
                is_public=is_public,
                original_filename=file.filename,
                store_encrypted=store_encrypted,
                source=model.FileSource.DASHBOARD,
            )
        )

        create_and_run_task(
            commands.ProcessFile(
                file_id=file_id,
                application_id=UUID(application_id),
                temp_file_path=tmp_file_path,
            ),
            task_backend,
            task_repository,
        )

        return await get_file(uow, file_id, application_id)
    except service_exceptions.FilenameAlreadyTaken:

        tmp_file.close()
        os.unlink(tmp_file_path)
        raise RequestValidationError(
            [{"loc": ["body", "name"], "msg": "Filename already taken"}]
        )
    except Exception:

        tmp_file.close()
        os.unlink(tmp_file_path)
        raise


@router.get(
    "/{application_id}/files/{file_id}",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def get_file(
    uow: SqlAlchemyUnitOfWork,
    file_id: UUID,
    application_id: str,
) -> File:
    rv = views.ui_admin.get_file(UUID(application_id), file_id, uow)
    if not rv:
        raise HTTPException(404)
    return rv


@router.put(
    "/{application_id}/files/{file_id}",
    status_code=200,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def update_file(
    executor: Executor,
    uow: SqlAlchemyUnitOfWork,
    task_backend: TaskBackend,
    task_repository: TaskRepository,
    temp_file_handler: TempFileHandler,
    application_id: str,
    file_id: UUID,
    file: UploadFile | None = FastAPIFile(default=None),
    name: str = Form(...),
    is_public: bool = Form(...),
    store_encrypted: bool = Form(...),
) -> File:

    tmp_file_path = None
    new_mime_type = None

    if file and file.filename:

        tmp_file, tmp_file_path = temp_file_handler.create_temp_file()

        try:

            chunk_size = 8192
            while chunk := await file.read(chunk_size):
                tmp_file.write(chunk)

            tmp_file.close()

            new_mime_type = (
                mimetypes.guess_type(file.filename)[0] or "application/octet-stream"
            )

        except Exception:

            os.unlink(tmp_file_path)
            raise

    try:

        new_file = None
        if file and file.filename and new_mime_type:
            new_file = commands.UpdateFile.NewFile(
                new_original_filename=file.filename,
                new_mime_type=new_mime_type,
            )

        executor.handle(
            commands.UpdateFile(
                file_id=file_id,
                application_id=UUID(application_id),
                name=name,
                is_public=is_public,
                new_file=new_file,
                store_encrypted=store_encrypted,
                source=model.FileSource.DASHBOARD,
            )
        )

        create_and_run_task(
            commands.ProcessFile(
                file_id=file_id,
                application_id=UUID(application_id),
                temp_file_path=tmp_file_path,
            ),
            task_backend,
            task_repository,
        )

        return await get_file(uow, file_id, application_id)
    except service_exceptions.FilenameAlreadyTaken:

        if tmp_file_path:
            os.unlink(tmp_file_path)

        raise RequestValidationError(
            [{"loc": ["body", "name"], "msg": "Filename already taken"}]
        )
    except Exception:

        if tmp_file_path:
            os.unlink(tmp_file_path)

        raise


@router.get(
    "/{application_id}/files",
    status_code=200,
)
async def list_files(
    uow: SqlAlchemyUnitOfWork,
    application_id: str,
) -> list[File]:
    return views.ui_admin.list_files(application_id, uow)


@router.delete(
    "/{application_id}/files/{file_id}",
    status_code=204,
    responses={404: {"model": pydantic_models.HTTPExceptionResponse}},
)
async def delete_file(
    executor: Executor,
    file_id: UUID,
    application_id: str,
) -> None:
    executor.handle(
        commands.DeleteFile(file_id=file_id, application_id=application_id),
    )
    return None


@router.get(
    "/{application_id}/files/{file_id}/download",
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
    file_id: UUID,
    application_id: str,
):

    file_data = views.ui_admin.get_file(application_id, file_id, uow)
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

    if not storage_file_path.exists():
        raise HTTPException(404, detail="File not found in storage")

    def generate_chunks():
        chunk_size = 8192
        with open(storage_file_path, "rb") as file:
            while chunk := file.read(chunk_size):
                yield chunk

    filename = file_data["original_filename"]
    if file_data["storage_status"] == model.StorageStatus.STORED_ENCRYPTED:
        filename = f"{filename}.enc"

    return StreamingResponse(
        generate_chunks(),
        headers=attachment_headers(filename, file_data["size_bytes"]),
        media_type=file_data["mime_type"],
    )


@router.get(
    "/files/storage-status-options",
    status_code=200,
)
async def get_storage_status_options() -> list[str]:

    return [status.value for status in model.StorageStatus]
