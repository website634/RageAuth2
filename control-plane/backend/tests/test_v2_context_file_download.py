import base64
import hashlib
from types import SimpleNamespace
from uuid import UUID

import pytest
from fastapi import HTTPException

from authgate.domain.protection import model
from authgate.entrypoints.fastapi.api.integration.endpoints import (
    _read_v2_context_file,
)


APPLICATION_ID = UUID("00000000-0000-4000-8000-000000000001")
FILE_ID = UUID("00000000-0000-4000-8000-000000000099")
FILE_KEY = b"f" * 32


class Repository:
    def __init__(self, value):
        self.value = value

    def get(self, *_args):
        return self.value


class UnitOfWork:
    def __init__(self, file_obj, application):
        self.files = Repository(file_obj)
        self.applications = Repository(application)

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class Storage:
    def __init__(self, payload):
        self.payload = payload
        self.paths = []

    def retrieve(self, path):
        self.paths.append(path)
        return self.payload


class Crypto:
    def __init__(self, plaintext, *, fails=False):
        self.plaintext = plaintext
        self.fails = fails
        self.calls = []

    def decrypt_file(self, payload, key):
        self.calls.append((payload, key))
        if self.fails:
            raise ValueError("authentication failed")
        return self.plaintext


def file_record(status):
    return SimpleNamespace(
        storage_status=status,
        storage_path="application/file.bin",
        name="file.bin",
        mime_type="application/octet-stream",
    )


def application_record():
    return SimpleNamespace(
        keys=SimpleNamespace(files_encryption_key=FILE_KEY)
    )


def test_plain_file_is_scoped_hashed_and_canonically_encoded(monkeypatch):
    plaintext = b"plain V2 context file"
    monkeypatch.setattr(
        "authgate.config.V2_CLIENT_FILE_MAX_BYTES",
        1024,
    )
    storage = Storage(plaintext)
    crypto = Crypto(b"must not be used")

    result = _read_v2_context_file(
        application_id=APPLICATION_ID,
        file_id=FILE_ID,
        uow=UnitOfWork(
            file_record(model.StorageStatus.STORED_PLAIN),
            application_record(),
        ),
        file_storage=storage,
        file_crypto=crypto,
    )

    assert result.success is True
    assert result.file_id == FILE_ID
    assert result.size_bytes == len(plaintext)
    assert result.sha256 == hashlib.sha256(plaintext).hexdigest()
    assert base64.urlsafe_b64decode(result.data + "==") == plaintext
    assert "=" not in result.data
    assert storage.paths == ["application/file.bin"]
    assert crypto.calls == []


def test_encrypted_file_is_decrypted_only_inside_the_core(monkeypatch):
    encrypted = b"encrypted-at-rest-value"
    plaintext = b"verified plaintext returned to the V2 gateway"
    monkeypatch.setattr(
        "authgate.config.V2_CLIENT_FILE_MAX_BYTES",
        1024,
    )
    storage = Storage(encrypted)
    crypto = Crypto(plaintext)

    result = _read_v2_context_file(
        application_id=APPLICATION_ID,
        file_id=FILE_ID,
        uow=UnitOfWork(
            file_record(model.StorageStatus.STORED_ENCRYPTED),
            application_record(),
        ),
        file_storage=storage,
        file_crypto=crypto,
    )

    assert result.size_bytes == len(plaintext)
    assert base64.urlsafe_b64decode(result.data + "==") == plaintext
    assert crypto.calls == [(encrypted, FILE_KEY)]


@pytest.mark.parametrize(
    ("file_obj", "application"),
    [
        (None, application_record()),
        (file_record(model.StorageStatus.STORED_PLAIN), None),
    ],
)
def test_missing_or_cross_application_file_is_not_disclosed(
    file_obj,
    application,
):
    with pytest.raises(HTTPException) as failure:
        _read_v2_context_file(
            application_id=APPLICATION_ID,
            file_id=FILE_ID,
            uow=UnitOfWork(file_obj, application),
            file_storage=Storage(b"secret"),
            file_crypto=Crypto(b"secret"),
        )
    assert failure.value.status_code == 404


def test_oversized_and_failed_decryption_are_contained(monkeypatch):
    monkeypatch.setattr(
        "authgate.config.V2_CLIENT_FILE_MAX_BYTES",
        1024,
    )
    with pytest.raises(HTTPException) as oversized:
        _read_v2_context_file(
            application_id=APPLICATION_ID,
            file_id=FILE_ID,
            uow=UnitOfWork(
                file_record(model.StorageStatus.STORED_PLAIN),
                application_record(),
            ),
            file_storage=Storage(b"x" * 1025),
            file_crypto=Crypto(b"unused"),
        )
    assert oversized.value.status_code == 413

    with pytest.raises(HTTPException) as unavailable:
        _read_v2_context_file(
            application_id=APPLICATION_ID,
            file_id=FILE_ID,
            uow=UnitOfWork(
                file_record(model.StorageStatus.STORED_ENCRYPTED),
                application_record(),
            ),
            file_storage=Storage(b"encrypted"),
            file_crypto=Crypto(b"unused", fails=True),
        )
    assert unavailable.value.status_code == 503
