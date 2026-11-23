from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from authgate import config
from authgate.domain.protection import license_codes


class GenerationDefaults(BaseModel):
    model_config = ConfigDict(extra="forbid")

    number_of_licenses: int = Field(default=1, ge=1, le=license_codes.MAX_BULK_LICENSE_GENERATION_COUNT)
    license_type_id: UUID | None = None
    custom_duration_value: int = Field(default=1, ge=1, le=license_codes.MAX_LICENSE_DURATION_MINUTES)
    custom_duration_unit: Literal["minutes", "hours", "days", "weeks", "months", "years"] = "months"
    custom_duration_lifetime: bool = False
    code_pattern: str = Field(default="xxxxxx-xxxxxx-xxxxxx-xxxxxx-xxxxxx-xxxxxx", min_length=1, max_length=64)
    code_character_set: Literal["upper_alnum", "lower_alnum", "mixed_alnum", "letters", "lower_letters", "mixed_letters", "numbers", "hex"] = "lower_alnum"

    @model_validator(mode="after")
    def validate_options(self):
        factors = {"minutes": 1, "hours": 60, "days": 1440, "weeks": 10080, "months": 43200, "years": 525600}
        if not self.custom_duration_lifetime and self.custom_duration_value * factors[self.custom_duration_unit] > license_codes.MAX_LICENSE_DURATION_MINUTES:
            raise ValueError("Duration cannot exceed 10 years")
        license_codes.validate_license_code_generation_options(
            prefix="", pattern=self.code_pattern, character_set_name=self.code_character_set,
            count=self.number_of_licenses,
        )
        return self


def _path(application_id: UUID) -> Path:
    return Path(config.LOCAL_FILE_STORAGE_PATH) / ".admin" / "license-generation-defaults" / f"{UUID(str(application_id))}.json"


def load_defaults(application_id: UUID) -> GenerationDefaults:
    path = _path(application_id)
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return GenerationDefaults()
    with os.fdopen(fd, "rb") as stream:
        data = stream.read(8193)
    if len(data) > 8192:
        raise ValueError("Generator preferences exceed the size limit")
    return GenerationDefaults.model_validate_json(data)


def save_defaults(application_id: UUID, defaults: GenerationDefaults) -> None:
    path = _path(application_id)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temporary = tempfile.mkstemp(prefix=".defaults-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(defaults.model_dump(mode="json"), stream, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        if os.name != "nt":
            parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
