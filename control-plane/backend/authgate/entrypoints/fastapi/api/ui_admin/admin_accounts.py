from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from authgate import config
from authgate.service_layer.interfaces import PasswordHasher

_USERNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._+-]{2,127}$")
_MAX_FILE_BYTES = 64 * 1024
_MAX_ADMINISTRATORS = 32
_ACCOUNT_KEYS_V1 = {
    "username",
    "password_hash",
    "application_id",
    "can_approve",
    "enabled",
}
_ACCOUNT_KEYS_V2 = {
    "username",
    "password_hash",
    "application_ids",
    "can_approve",
    "enabled",
}
_MAX_APPLICATIONS_PER_ADMINISTRATOR = 16


class ScopedAdminStoreError(RuntimeError):
    pass


@dataclass(frozen=True)
class AdminAccount:
    username: str
    password_hash: str
    application_ids: tuple[str, ...]
    can_approve: bool
    enabled: bool
    role: str = "admin"

    @property
    def scope(self) -> str:
        return "application" if self.application_ids else "global"

    @property
    def application_id(self) -> str | None:
        """Return the first application for legacy single-scope call sites."""
        return self.application_ids[0] if self.application_ids else None

    @property
    def credential_version(self) -> str:
        canonical = "\n".join(
            [
                "rageauth-v2-admin-account/v1",
                self.username,
                self.password_hash,
                ",".join(self.application_ids) or "*",
                "approve" if self.can_approve else "no-approve",
                "enabled" if self.enabled else "disabled",
            ]
        ).encode("utf-8")
        if self.role != "admin":
            canonical += ("\nrole:" + self.role).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()


def primary_admin_account() -> AdminAccount:
    return AdminAccount(
        username=config.ADMIN_USERNAME,
        password_hash=config.ADMIN_PASSWORD,
        application_ids=(),
        can_approve=False,
        enabled=True,
    )


def resolve_admin_account(username: str) -> AdminAccount | None:
    if hmac.compare_digest(username, config.ADMIN_USERNAME):
        return primary_admin_account()
    return load_scoped_admin_accounts().get(username)


def authenticate_admin_account(
    *, username: str, password: str, password_hasher: PasswordHasher
) -> AdminAccount | None:
    if len(username) > 128 or len(password) > 256:
        return None
    account = resolve_admin_account(username)
    if account is None or not account.enabled:
        return None
    if not password_hasher.check_password(password, account.password_hash):
        return None
    return account


def authenticate_scoped_approver(
    *,
    username: str,
    password: str,
    application_id: str,
    actor_username: str,
    password_hasher: PasswordHasher,
) -> bool:
    if hmac.compare_digest(username.casefold(), actor_username.casefold()):
        return False
    account = load_scoped_admin_accounts().get(username)
    if (
        account is None
        or not account.enabled
        or not account.can_approve
        or account.role != "admin"
        or not any(
            hmac.compare_digest(allowed, application_id.lower())
            for allowed in account.application_ids
        )
    ):
        return False
    return password_hasher.check_password(password, account.password_hash)


def load_scoped_admin_accounts() -> dict[str, AdminAccount]:
    path = config.V2_SCOPED_ADMIN_ACCOUNTS_FILE
    if not path:
        return {}
    raw = _read_secure_json_file(path)
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as error:
        raise ScopedAdminStoreError(
            "Scoped administrator file is not valid JSON"
        ) from error
    if not isinstance(document, dict) or set(document) != {"version", "administrators"}:
        raise ScopedAdminStoreError("Scoped administrator file has an invalid schema")
    version = document["version"]
    if version not in {1, 2} or not isinstance(document["administrators"], list):
        raise ScopedAdminStoreError("Scoped administrator file has an invalid version")
    if len(document["administrators"]) > _MAX_ADMINISTRATORS:
        raise ScopedAdminStoreError(
            "Scoped administrator file contains too many accounts"
        )

    allowed_application_ids = _load_allowed_application_ids()
    accounts: dict[str, AdminAccount] = {}
    casefolded_usernames: set[str] = set()
    for value in document["administrators"]:
        account = _parse_account(value, allowed_application_ids, version)
        folded = account.username.casefold()
        if folded in casefolded_usernames:
            raise ScopedAdminStoreError("Scoped administrator usernames must be unique")
        casefolded_usernames.add(folded)
        accounts[account.username] = account
    return accounts


def _parse_account(
    value: Any, allowed_application_ids: set[str], document_version: int
) -> AdminAccount:
    expected_keys = _ACCOUNT_KEYS_V1 if document_version == 1 else _ACCOUNT_KEYS_V2
    if not isinstance(value, dict) or set(value) not in (expected_keys, expected_keys | {"role"}):
        raise ScopedAdminStoreError("Scoped administrator entry has an invalid schema")
    username = value["username"]
    password_hash = value["password_hash"]
    can_approve = value["can_approve"]
    enabled = value["enabled"]
    role = value.get("role", "admin")
    if role not in ("admin", "developer") or (role == "developer" and can_approve):
        raise ScopedAdminStoreError("Scoped administrator role is invalid")
    if not isinstance(username, str) or not _USERNAME.fullmatch(username):
        raise ScopedAdminStoreError("Scoped administrator username is invalid")
    if username.casefold() in {
        config.ADMIN_USERNAME.casefold(),
        config.V2_APPROVER_USERNAME.casefold(),
    }:
        raise ScopedAdminStoreError(
            "Scoped administrator username conflicts with a reserved identity"
        )
    if (
        not isinstance(password_hash, str)
        or len(password_hash) < 32
        or len(password_hash) > 512
        or any(character in password_hash for character in "\x00\r\n")
        or not password_hash.startswith(("$argon2id$", "$2a$", "$2b$", "$2y$"))
    ):
        raise ScopedAdminStoreError("Scoped administrator password hash is invalid")
    raw_application_ids = (
        [value["application_id"]] if document_version == 1 else value["application_ids"]
    )
    if (
        not isinstance(raw_application_ids, list)
        or not raw_application_ids
        or len(raw_application_ids) > _MAX_APPLICATIONS_PER_ADMINISTRATOR
        or any(
            not isinstance(application_id, str)
            for application_id in raw_application_ids
        )
    ):
        raise ScopedAdminStoreError("Scoped administrator applications are invalid")
    canonical_application_ids: list[str] = []
    for application_id in raw_application_ids:
        try:
            canonical_application_id = str(UUID(application_id))
        except ValueError as error:
            raise ScopedAdminStoreError(
                "Scoped administrator application is invalid"
            ) from error
        if canonical_application_id != application_id.lower():
            raise ScopedAdminStoreError(
                "Scoped administrator application is not canonical"
            )
        if canonical_application_id not in allowed_application_ids:
            raise ScopedAdminStoreError(
                "Scoped administrator application is outside this V2 control plane"
            )
        canonical_application_ids.append(canonical_application_id)
    if canonical_application_ids != sorted(set(canonical_application_ids)):
        raise ScopedAdminStoreError(
            "Scoped administrator applications must be unique and sorted"
        )
    if not isinstance(can_approve, bool) or not isinstance(enabled, bool):
        raise ScopedAdminStoreError("Scoped administrator flags are invalid")
    return AdminAccount(
        username=username,
        password_hash=password_hash,
        application_ids=tuple(canonical_application_ids),
        can_approve=can_approve,
        enabled=enabled,
        role=role,
    )


def _load_allowed_application_ids() -> set[str]:
    allowed = {config.V2_APPLICATION_ID}
    path = config.V2_ADDITIONAL_APPLICATIONS_FILE
    if not path:
        return allowed
    raw = _read_secure_json_file(path)
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as error:
        raise ScopedAdminStoreError(
            "V2 application manifest is not valid JSON"
        ) from error
    if not isinstance(document, dict) or set(document) != {"version", "applications"}:
        raise ScopedAdminStoreError("V2 application manifest has an invalid schema")
    applications = document["applications"]
    if (
        document["version"] != 1
        or not isinstance(applications, list)
        or len(applications) > 16
    ):
        raise ScopedAdminStoreError("V2 application manifest has an invalid version")
    for entry in applications:
        if not isinstance(entry, dict) or set(entry) != {"id", "name"}:
            raise ScopedAdminStoreError("V2 application manifest entry is invalid")
        application_id = entry["id"]
        try:
            canonical_application_id = str(UUID(application_id))
        except (TypeError, ValueError) as error:
            raise ScopedAdminStoreError(
                "V2 application manifest ID is invalid"
            ) from error
        if canonical_application_id != application_id:
            raise ScopedAdminStoreError("V2 application manifest ID is not canonical")
        allowed.add(canonical_application_id)
    return allowed


def _read_secure_json_file(path: str) -> str:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = None
    try:
        descriptor = os.open(path, flags)
        details = os.fstat(descriptor)
        if (
            not stat.S_ISREG(details.st_mode)
            or details.st_size < 16
            or details.st_size > _MAX_FILE_BYTES
            or (os.name != "nt" and bool(details.st_mode & 0o027))
        ):
            raise ScopedAdminStoreError(
                "Scoped administrator file permissions are unsafe"
            )
        raw = os.read(descriptor, _MAX_FILE_BYTES + 1)
    except (OSError, ValueError) as error:
        raise ScopedAdminStoreError(
            "Scoped administrator file is unavailable"
        ) from error
    finally:
        if descriptor is not None:
            os.close(descriptor)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ScopedAdminStoreError("Scoped administrator file is not UTF-8") from error
