#!/usr/bin/env python3
"""Export allowlisted SDK metadata after validating it against live V2 gateways."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path


APPLICATIONS = (
    ("isolated", Path(".")),
    ("cod", Path("applications/call-of-duty")),
    ("r6", Path("applications/r6")),
    ("arc", Path("applications/arc")),
)
PIN_PATTERN = re.compile(r"sha256//[A-Za-z0-9+/]{43}=")
PEM_FILENAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.pem")


def read_environment(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def read_live_gateway(container: str) -> dict:
    source = (
        'import {env,allowedLoaderVersions} from "./dist/config/env.js";'
        "console.log(JSON.stringify({"
        "application_id:env.V2_APPLICATION_ID,"
        "signing_key_id:env.V2_SIGNING_KEY_ID,"
        "server_public_key:env.V2_SIGNING_PUBLIC_KEY_B64URL,"
        "allowed_loader_versions:[...allowedLoaderVersions]}))"
    )
    output = subprocess.check_output(
        ["docker", "exec", container, "node", "--input-type=module", "-e", source],
        text=True,
    )
    return json.loads(output)


def atomic_json(path: Path, document: dict, owner_source: Path) -> None:
    stat = owner_source.stat()
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=".public-config-")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(document, stream, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(temporary, stat.st_uid, stat.st_gid)
        os.chmod(temporary, 0o400)
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--root",
        type=Path,
        default=Path("/opt/rageauth-v2-isolated-rc7-final"),
    )
    args = parser.parse_args()
    root = args.root.resolve(strict=True)

    for slug, relative_root in APPLICATIONS:
        application_root = (root / relative_root).resolve(strict=True)
        if application_root != root and root not in application_root.parents:
            raise RuntimeError("Application root escaped the V2 deployment")
        values = read_environment(application_root / "public-sdk-config.env")
        live = read_live_gateway(f"rageauth-v2-{slug}-gateway-a")
        pins = values["RAGEAUTH_V2_TLS_SPKI_PIN"].split(";")
        ca_file = values["RAGEAUTH_V2_TLS_CA_CERT_FILE"]
        if live["application_id"] != values["RAGEAUTH_V2_APPLICATION_ID"]:
            raise RuntimeError(f"{slug}: application ID does not match the gateway")
        if live["signing_key_id"] != values["RAGEAUTH_V2_SIGNING_KEY_ID"]:
            raise RuntimeError(f"{slug}: signing key ID does not match the gateway")
        if live["server_public_key"] != values["RAGEAUTH_V2_SERVER_PUBLIC_KEY"]:
            raise RuntimeError(f"{slug}: public signing key does not match the gateway")
        if values["RAGEAUTH_V2_LOADER_VERSION"] not in live["allowed_loader_versions"]:
            raise RuntimeError(f"{slug}: loader version is not accepted by the gateway")
        if not pins or any(not PIN_PATTERN.fullmatch(pin) for pin in pins):
            raise RuntimeError(f"{slug}: TLS SPKI pin is invalid")
        if not PEM_FILENAME_PATTERN.fullmatch(ca_file):
            raise RuntimeError(f"{slug}: TLS CA certificate filename is invalid")

        document = {
            "application_id": live["application_id"],
            "gateway_url": values["RAGEAUTH_V2_GATEWAY_URL"],
            "loader_version": values["RAGEAUTH_V2_LOADER_VERSION"],
            "secondary_signing_key_id": values[
                "RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID"
            ],
            "secondary_server_public_key": values[
                "RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY"
            ],
            "tls_spki_pins": pins,
            "tls_ca_cert_file": ca_file,
        }
        account_store = application_root / "secrets/control/scoped-admin-accounts.json"
        atomic_json(
            application_root / "secrets/control/public-sdk-configuration.json",
            document,
            account_store,
        )
        print(f"{slug}: public SDK configuration validated and exported")


if __name__ == "__main__":
    main()
