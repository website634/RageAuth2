import inspect
from uuid import UUID

from authgate.domain.protection import commands, factories, model
from authgate.entrypoints.fastapi.api.ui_admin.endpoints.file import (
    FileIdMode,
    update_file as update_file_endpoint,
)
from authgate.service_layer.handlers import update_file as handle_update_file

APPLICATION_ID = UUID("00000000-0000-4000-8000-000000000001")
CURRENT_FILE_ID = UUID("00000000-0000-4000-8000-000000000002")
ROTATED_FILE_ID = UUID("00000000-0000-4000-8000-000000000003")


class Repository:
    def __init__(self, file_obj):
        self.file_obj = file_obj
        self.added = []

    def get(self, file_id, application_id):
        if application_id != APPLICATION_ID or file_id != self.file_obj.id:
            return None
        return self.file_obj

    def get_by_name(self, name, application_id):
        if application_id == APPLICATION_ID and name == self.file_obj.name:
            return self.file_obj
        return None

    def get_next_id(self):
        return ROTATED_FILE_ID

    def add(self, file_obj):
        self.added.append(file_obj)


class UnitOfWork:
    def __init__(self, file_obj):
        self.files = Repository(file_obj)
        self.commits = 0

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def commit(self):
        self.commits += 1


def make_file():
    file_obj = factories.file_factory(
        CURRENT_FILE_ID,
        APPLICATION_ID,
        "loader.bin",
        "application/octet-stream",
        False,
        "loader.bin",
        True,
    )
    file_obj.mark_stored_plain("storage/loader.bin", 128)
    return file_obj


def make_command(*, rotate_file_id=None):
    arguments = dict(
        file_id=CURRENT_FILE_ID,
        application_id=APPLICATION_ID,
        name="loader.bin",
        is_public=False,
        new_file=commands.UpdateFile.NewFile(
            new_original_filename="loader-v2.bin",
            new_mime_type="application/octet-stream",
        ),
        store_encrypted=True,
        source=model.FileSource.DASHBOARD,
    )
    if rotate_file_id is not None:
        arguments["rotate_file_id"] = rotate_file_id
    return commands.UpdateFile(**arguments)


def test_replacement_preserves_file_id_by_default():
    file_obj = make_file()
    uow = UnitOfWork(file_obj)
    command = make_command()

    updated_id, application_id = handle_update_file(command, uow)

    assert command.rotate_file_id is False
    assert updated_id == CURRENT_FILE_ID
    assert application_id == APPLICATION_ID
    assert file_obj.id == CURRENT_FILE_ID
    assert file_obj.processing_status == model.ProcessingStatus.PENDING
    assert uow.commits == 1


def test_replacement_can_rotate_file_id():
    file_obj = make_file()
    uow = UnitOfWork(file_obj)

    updated_id, application_id = handle_update_file(
        make_command(rotate_file_id=True),
        uow,
    )

    assert updated_id == ROTATED_FILE_ID
    assert application_id == APPLICATION_ID
    assert file_obj.id == ROTATED_FILE_ID
    assert file_obj.processing_status == model.ProcessingStatus.PENDING
    assert uow.commits == 1


def test_update_endpoint_defaults_to_preserving_file_id():
    parameter = inspect.signature(update_file_endpoint).parameters["file_id_mode"]

    assert parameter.default.default == FileIdMode.PRESERVE
