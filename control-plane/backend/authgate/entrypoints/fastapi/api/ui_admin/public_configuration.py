from __future__ import annotations

import json
from pathlib import Path
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, model_validator

from authgate import config


class PublicDeploymentConfiguration(BaseModel):
    model_config = ConfigDict(extra="forbid")
    application_id: UUID
    gateway_url: HttpUrl
    loader_version: str = Field(min_length=1, max_length=64)
    secondary_signing_key_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,32}$")
    secondary_server_public_key: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")
    tls_spki_pins: list[str] = Field(min_length=1, max_length=4)
    tls_ca_cert_file: str = Field(
        default="v2-public-edge-ca.pem",
        min_length=5,
        max_length=255,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*\.pem$",
    )

    @model_validator(mode="after")
    def validate_transport(self):
        import re
        if self.gateway_url.scheme != "https" or self.gateway_url.username or self.gateway_url.password or self.gateway_url.query or self.gateway_url.fragment:
            raise ValueError("Public gateway must be a clean HTTPS URL")
        if any(not re.fullmatch(r"sha256//[A-Za-z0-9+/]{43}=", pin) for pin in self.tls_spki_pins):
            raise ValueError("Invalid TLS public-key pin")
        return self


def read_public_deployment(application_id: str) -> dict:
    # The deployment exporter writes only allowlisted public fields beside the account store.
    path = Path(config.V2_SCOPED_ADMIN_ACCOUNTS_FILE).parent / "public-sdk-configuration.json"
    with path.open("rb") as stream:
        raw = stream.read(8193)
    if len(raw) > 8192:
        raise ValueError("Public configuration exceeds the size limit")
    data = PublicDeploymentConfiguration.model_validate_json(raw)
    if str(data.application_id) != str(UUID(application_id)):
        raise ValueError("Public configuration belongs to another application")
    return data.model_dump(mode="json")
