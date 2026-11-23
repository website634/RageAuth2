import base64
import importlib.util
from pathlib import Path

import pytest


VERSIONS = Path(__file__).parents[1] / "alembic" / "versions"


def _load_migration(filename):
    path = VERSIONS / filename
    spec = importlib.util.spec_from_file_location(f"test_{path.stem}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    ("filename", "setting"),
    [
        ("0040_encrypt_webhook_secrets.py", "SECRET_CRYPTO_MASTER_KEY_B64"),
        (
            "0042_add_file_api_credentials.py",
            "REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64",
        ),
    ],
)
def test_migration_master_key_accepts_file_backed_secret(
    filename, setting, monkeypatch, tmp_path
):
    migration = _load_migration(filename)
    key = bytes(range(32))
    secret_file = tmp_path / "master-key"
    secret_file.write_text(base64.b64encode(key).decode("ascii") + "\n")
    secret_file.chmod(0o600)
    monkeypatch.delenv(setting, raising=False)
    monkeypatch.setenv(f"{setting}_FILE", str(secret_file.resolve()))
    monkeypatch.setenv("ENVIRONMENT", "production")

    assert migration._master_key() == key


@pytest.mark.parametrize(
    ("filename", "setting"),
    [
        ("0040_encrypt_webhook_secrets.py", "SECRET_CRYPTO_MASTER_KEY_B64"),
        (
            "0042_add_file_api_credentials.py",
            "REQUEST_SIGNING_KEY_CRYPTO_MASTER_KEY_B64",
        ),
    ],
)
def test_migration_rejects_ambiguous_inline_and_file_secrets(
    filename, setting, monkeypatch, tmp_path
):
    migration = _load_migration(filename)
    secret = base64.b64encode(b"K" * 32).decode("ascii")
    secret_file = tmp_path / "master-key"
    secret_file.write_text(secret)
    secret_file.chmod(0o600)
    monkeypatch.setenv(setting, secret)
    monkeypatch.setenv(f"{setting}_FILE", str(secret_file.resolve()))

    with pytest.raises(RuntimeError, match="cannot both be configured"):
        migration._master_key()


def test_webhook_migration_rejects_missing_production_key(monkeypatch):
    migration = _load_migration("0040_encrypt_webhook_secrets.py")
    monkeypatch.delenv("SECRET_CRYPTO_MASTER_KEY_B64", raising=False)
    monkeypatch.delenv("SECRET_CRYPTO_MASTER_KEY_B64_FILE", raising=False)
    monkeypatch.setenv("ENVIRONMENT", "production")

    with pytest.raises(RuntimeError, match="required before encrypting"):
        migration._master_key()
