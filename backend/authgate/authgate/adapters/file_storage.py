import shutil
from pathlib import Path
from uuid import uuid4
from authgate.domain.protection.interfaces import FileStorage


class LocalFileStorage(FileStorage):
    def __init__(self, storage_path):
        self.storage_path = Path(storage_path).resolve()
        self.storage_path.mkdir(parents=True, exist_ok=True)

    def move_to_storage(self, tmp_path):
        tmp_file = Path(tmp_path)
        if not tmp_file.exists():
            raise FileNotFoundError(f"Temporary file not found: {tmp_path}")
        original_name = tmp_file.name
        if "." in original_name:
            name, ext = original_name.rsplit(".", 1)
            unique_filename = f"{uuid4()}.{ext}"
        else:
            unique_filename = str(uuid4())
        storage_file = self.storage_path / unique_filename
        counter = 1
        while storage_file.exists():
            if "." in unique_filename:
                name, ext = unique_filename.rsplit(".", 1)
                storage_file = self.storage_path / f"{name}_{counter}.{ext}"
            else:
                storage_file = self.storage_path / f"{unique_filename}_{counter}"
            counter += 1
        shutil.move(str(tmp_file), str(storage_file))
        size_bytes = storage_file.stat().st_size
        relative_path = storage_file.relative_to(self.storage_path)
        return str(relative_path), size_bytes

    def retrieve(self, storage_path):
        storage_file = self._resolve_storage_path(storage_path)
        if not storage_file.exists():
            raise FileNotFoundError(f"File not found in storage: {storage_path}")
        return storage_file.read_bytes()

    def replace(self, storage_path, file_bytes):
        storage_file = self._resolve_storage_path(storage_path)
        storage_file.write_bytes(file_bytes)

    def delete(self, storage_path):
        storage_file = self._resolve_storage_path(storage_path)
        if storage_file.exists():
            storage_file.unlink()

    def _resolve_storage_path(self, storage_path):
        candidate = (self.storage_path / storage_path).resolve()
        if candidate != self.storage_path and self.storage_path not in candidate.parents:
            raise ValueError("Storage path escapes configured storage directory")
        return candidate
