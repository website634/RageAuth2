import enum
import mimetypes
import os
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from fastapi import APIRouter
from fastapi import File as FastAPIFile
from fastapi import Form, HTTPException, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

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
from authgate.entrypoints.fastapi.remote_file_import import (
    RemoteFileImportError,
    import_remote_file,
)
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


class FileIdMode(str, enum.Enum):
    PRESERVE = "preserve"
    NEW = "new"


@dataclass(frozen=True)
class StagedFile:
    path: str
    original_filename: str
    mime_type: str


def _validation_error(field: str, message: str) -> RequestValidationError:
    return RequestValidationError([{"loc": ["body", field], "msg": message}])


def _safe_unlink(path: str | None) -> None:
    if not path:
        return
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def _safe_filename(value: str) -> str:
    filename = value.replace("\\", "/").rsplit("/", 1)[-1].strip()
    return filename[:255] or "upload.bin"


async def _stage_file(
    *,
    temp_file_handler,
    file: UploadFile | None,
    direct_url: str | None,
    required: bool,
) -> StagedFile | None:
    has_upload = bool(file and file.filename)
    normalized_url = (direct_url or "").strip()
    has_direct_url = bool(normalized_url)

    if has_upload and has_direct_url:
        raise _validation_error(
            "file", "Choose either a file upload or a direct download URL"
        )
    if not has_upload and not has_direct_url:
        if required:
            raise _validation_error("file", "A file or direct download URL is required")
        return None

    tmp_file, tmp_file_path = temp_file_handler.create_temp_file()
    try:
        if has_direct_url:
            tmp_file.close()
            try:
                metadata = await run_in_threadpool(
                    import_remote_file,
                    normalized_url,
                    tmp_file_path,
                    max_bytes=config.MAX_REQUEST_BODY_BYTES,
                )
            except RemoteFileImportError as error:
                raise _validation_error("direct_url", str(error)) from error
            return StagedFile(
                path=tmp_file_path,
                original_filename=metadata.original_filename,
                mime_type=metadata.mime_type,
            )

        size_bytes = 0
        while chunk := await file.read(64 * 1024):
            size_bytes += len(chunk)
            if size_bytes > config.MAX_REQUEST_BODY_BYTES:
                raise HTTPException(413, "File too large")
            tmp_file.write(chunk)
        if size_bytes == 0:
            raise _validation_error("file", "File cannot be empty")
        tmp_file.close()
        original_filename = _safe_filename(file.filename or "upload.bin")
        return StagedFile(
            path=tmp_file_path,
            original_filename=original_filename,
            mime_type=mimetypes.guess_type(original_filename)[0]
            or "application/octet-stream",
        )
    except Exception:
        if not tmp_file.closed:
            tmp_file.close()
        _safe_unlink(tmp_file_path)
        raise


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
    file: UploadFile | None = FastAPIFile(default=None),
    direct_url: str | None = Form(default=None, max_length=4096),
    name: str = Form(...),
    is_public: bool = Form(...),
    store_encrypted: bool = Form(...),
) -> File:
    staged_file = await _stage_file(
        temp_file_handler=temp_file_handler,
        file=file,
        direct_url=direct_url,
        required=True,
    )
    assert staged_file is not None

    try:
        file_id = executor.handle(
            commands.CreateFile(
                application_id=UUID(application_id),
                name=name,
                mime_type=staged_file.mime_type,
                is_public=is_public,
                original_filename=staged_file.original_filename,
                store_encrypted=store_encrypted,
                source=model.FileSource.DASHBOARD,
            )
        )

        create_and_run_task(
            commands.ProcessFile(
                file_id=file_id,
                application_id=UUID(application_id),
                temp_file_path=staged_file.path,
            ),
            task_backend,
            task_repository,
        )

        return await get_file(uow, file_id, application_id)
    except service_exceptions.FilenameAlreadyTaken:
        _safe_unlink(staged_file.path)
        raise RequestValidationError(
            [{"loc": ["body", "name"], "msg": "Filename already taken"}]
        )
    except Exception:
        _safe_unlink(staged_file.path)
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
    direct_url: str | None = Form(default=None, max_length=4096),
    file_id_mode: FileIdMode = Form(default=FileIdMode.PRESERVE),
    name: str = Form(...),
    is_public: bool = Form(...),
    store_encrypted: bool = Form(...),
) -> File:
    staged_file = await _stage_file(
        temp_file_handler=temp_file_handler,
        file=file,
        direct_url=direct_url,
        required=False,
    )
    if file_id_mode == FileIdMode.NEW and not staged_file:
        raise _validation_error(
            "file_id_mode", "A replacement file or direct download URL is required"
        )

    try:
        new_file = None
        if staged_file:
            new_file = commands.UpdateFile.NewFile(
                new_original_filename=staged_file.original_filename,
                new_mime_type=staged_file.mime_type,
            )

        updated_file_id, _ = executor.handle(
            commands.UpdateFile(
                file_id=file_id,
                application_id=UUID(application_id),
                name=name,
                is_public=is_public,
                new_file=new_file,
                store_encrypted=store_encrypted,
                source=model.FileSource.DASHBOARD,
                rotate_file_id=file_id_mode == FileIdMode.NEW,
            )
        )

        create_and_run_task(
            commands.ProcessFile(
                file_id=updated_file_id,
                application_id=UUID(application_id),
                temp_file_path=staged_file.path if staged_file else None,
            ),
            task_backend,
            task_repository,
        )

        return await get_file(uow, updated_file_id, application_id)
    except service_exceptions.FilenameAlreadyTaken:
        _safe_unlink(staged_file.path if staged_file else None)
        raise RequestValidationError(
            [{"loc": ["body", "name"], "msg": "Filename already taken"}]
        )
    except Exception:
        _safe_unlink(staged_file.path if staged_file else None)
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
        storage_file_path = file_storage._resolve_storage_path(
            file_data["storage_path"]
        )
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
