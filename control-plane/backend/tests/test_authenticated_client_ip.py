from fastapi import HTTPException
from starlette.requests import Request

from authgate import config
from authgate.entrypoints.fastapi.api.integration.dependencies._utils import (
    extract_ip_address,
)


def _request(
    headers: dict[str, str],
    *,
    signed: bool,
    client: tuple[str, int] = ("10.66.6.10", 443),
) -> Request:
    request = Request(
        {
            "type": "http",
            "method": "GET",
            "scheme": "https",
            "path": "/api/integration/app_context",
            "raw_path": b"/api/integration/app_context",
            "query_string": b"",
            "headers": [
                (name.lower().encode("ascii"), value.encode("ascii"))
                for name, value in headers.items()
            ],
            "client": client,
            "server": ("api.ragebyte.xyz", 443),
        }
    )
    if signed:
        request.state.request_signature_data = object()
    return request


def _enable_v2_proxy_trust(monkeypatch) -> None:
    monkeypatch.setattr(config, "V2_CONTROL_PLANE_ENABLED", True)
    monkeypatch.setattr(config, "TRUST_PROXY_HEADERS", True)


def test_authenticated_v2_client_ip_wins_and_normalizes_ipv4_mapping(monkeypatch):
    _enable_v2_proxy_trust(monkeypatch)
    request = _request(
        {
            "x-rageauth-client-ip": "::ffff:203.0.113.24",
            "x-real-ip": "10.66.6.10",
        },
        signed=True,
    )

    assert extract_ip_address(request) == "203.0.113.24"


def test_unsigned_custom_client_ip_is_ignored(monkeypatch):
    _enable_v2_proxy_trust(monkeypatch)
    request = _request(
        {
            "x-rageauth-client-ip": "203.0.113.24",
            "x-real-ip": "198.51.100.8",
        },
        signed=False,
    )

    assert extract_ip_address(request) == "198.51.100.8"


def test_invalid_authenticated_client_ip_fails_closed(monkeypatch):
    _enable_v2_proxy_trust(monkeypatch)
    request = _request(
        {"x-rageauth-client-ip": "not-an-ip"},
        signed=True,
    )

    try:
        extract_ip_address(request)
    except HTTPException as error:
        assert error.status_code == 400
    else:
        raise AssertionError("Invalid authenticated client IP was accepted")


def test_direct_client_ip_is_canonicalized_without_proxy_trust(monkeypatch):
    monkeypatch.setattr(config, "V2_CONTROL_PLANE_ENABLED", True)
    monkeypatch.setattr(config, "TRUST_PROXY_HEADERS", False)
    request = _request({}, signed=False, client=("::ffff:192.0.2.44", 443))

    assert extract_ip_address(request) == "192.0.2.44"
