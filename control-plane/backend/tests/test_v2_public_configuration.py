import asyncio
import json

import pytest
from fastapi import HTTPException, Response

from authgate import config
from authgate.entrypoints.fastapi.api.ui_admin.endpoints import v2_control
from authgate.entrypoints.fastapi.api.ui_admin.public_configuration import PublicDeploymentConfiguration, read_public_deployment

APP = "00000000-0000-4000-8000-000000000001"
DOCUMENT = dict(application_id=APP, gateway_url="https://api.example.test/v2-cod-loader-gateway", loader_version="2.0.0", secondary_signing_key_id="backup", secondary_server_public_key="B"*43, tls_spki_pins=["sha256//"+"C"*43+"="], tls_ca_cert_file="v2-public-edge-ca.pem")


def test_public_config_strict_schema_and_app_binding(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "V2_SCOPED_ADMIN_ACCOUNTS_FILE", str(tmp_path/'accounts.json'))
    (tmp_path/'public-sdk-configuration.json').write_text(json.dumps(DOCUMENT))
    assert read_public_deployment(APP)['gateway_url'] == DOCUMENT['gateway_url']
    with pytest.raises(ValueError):
        read_public_deployment("00000000-0000-4000-8000-000000000002")
    for change in [{'gateway_url': 'http://example.test'}, {'gateway_url': 'https://user:password@example.test'}, {'tls_spki_pins': ['unverified']}, {'tls_ca_cert_file': '../private.pem'}, {'tls_ca_cert_file': 'not-a-pem.txt'}, {'admin_api_key': 'private'}]:
        with pytest.raises(ValueError):
            PublicDeploymentConfiguration(**{**DOCUMENT, **change})


def test_public_config_uses_live_signing_key_and_loader_state(monkeypatch):
    monkeypatch.setattr(config, "V2_CONTROL_PLANE_ENABLED", True)
    monkeypatch.setattr(config, "V2_APPLICATION_ID", APP)
    monkeypatch.setattr(v2_control, "read_public_deployment", lambda _: DOCUMENT.copy())
    async def request(**kwargs):
        if kwargs['path'] == '/loader-status': return dict(status='update', title='Maintenance', message='Please retry later')
        return dict(application_id=APP, signing_key_id='rotated-live-key', server_public_key='D'*43, allowed_loader_versions=['2.0.0'])
    monkeypatch.setattr(v2_control, '_request', request)
    response = Response()
    result = asyncio.run(v2_control.get_public_configuration(APP, response))
    assert response.headers['cache-control'] == 'no-store'
    assert result['signing_key_id'] == 'rotated-live-key'
    assert result['loader_status']['status'] == 'update'
    assert result['checked_at']


def test_public_config_rejects_wrong_gateway_application(monkeypatch):
    monkeypatch.setattr(config, "V2_CONTROL_PLANE_ENABLED", True)
    monkeypatch.setattr(config, "V2_APPLICATION_ID", APP)
    monkeypatch.setattr(v2_control, "read_public_deployment", lambda _: DOCUMENT.copy())
    async def request(**_): return dict(application_id='wrong-app')
    monkeypatch.setattr(v2_control, '_request', request)
    with pytest.raises(HTTPException) as failure:
        asyncio.run(v2_control.get_public_configuration(APP, Response()))
    assert failure.value.status_code == 502
