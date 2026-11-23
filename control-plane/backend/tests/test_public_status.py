import json

from fastapi import FastAPI
from fastapi.testclient import TestClient

from authgate.entrypoints.fastapi import public_status as status_module
from authgate.entrypoints.fastapi.public_status import (
    PublicStatusService,
    StatusCheck,
    install_public_status_endpoint,
)


def _service(states, *, critical=()):
    calls = {component_id: 0 for component_id in states}

    def make_check(component_id):
        def check():
            calls[component_id] += 1
            state = states[component_id]
            if isinstance(state, Exception):
                raise state
            return state

        return check

    checks = [
        StatusCheck(
            id=component_id,
            name=component_id.replace("_", " ").title(),
            description=f"{component_id} status",
            check=make_check(component_id),
            critical=component_id in critical,
        )
        for component_id in states
    ]
    return PublicStatusService(checks, cache_seconds=15), calls


def test_public_status_is_operational_and_cached():
    service, calls = _service(
        {
            "core_api": "operational",
            "database": "operational",
            "session_store": "operational",
            "ragebyte_gateway": "operational",
            "cod_gateway": "operational",
        },
        critical={"core_api", "database", "session_store"},
    )

    first = service.get_status()
    second = service.get_status()

    assert first.status == "operational"
    assert first.message == "All RageAuth systems are operational."
    assert first.checked_at == second.checked_at
    assert all(count == 1 for count in calls.values())


def test_public_status_distinguishes_maintenance_degraded_and_major_outage():
    maintenance, _ = _service(
        {
            "database": "operational",
            "session_store": "operational",
            "ragebyte_gateway": "maintenance",
            "cod_gateway": "operational",
        },
        critical={"database", "session_store"},
    )
    degraded, _ = _service(
        {
            "database": "operational",
            "session_store": "operational",
            "dashboard": RuntimeError("private failure detail"),
            "ragebyte_gateway": "operational",
            "cod_gateway": "operational",
        },
        critical={"database", "session_store"},
    )
    critical, _ = _service(
        {
            "database": "outage",
            "session_store": "operational",
            "ragebyte_gateway": "operational",
            "cod_gateway": "operational",
        },
        critical={"database", "session_store"},
    )
    gateways, _ = _service(
        {
            "database": "operational",
            "session_store": "operational",
            "ragebyte_gateway": "outage",
            "cod_gateway": "outage",
        },
        critical={"database", "session_store"},
    )

    assert maintenance.get_status().status == "maintenance"
    assert degraded.get_status().status == "degraded"
    assert critical.get_status().status == "major_outage"
    assert gateways.get_status().status == "major_outage"
    assert "private failure detail" not in degraded.get_status().model_dump_json()


def test_public_status_endpoint_is_public_cacheable_and_cross_origin():
    service, _ = _service(
        {
            "core_api": "operational",
            "ragebyte_gateway": "operational",
            "cod_gateway": "operational",
        }
    )
    app = FastAPI()
    install_public_status_endpoint(app, service)
    response = TestClient(app).get("/status", headers={"Origin": "https://store.test"})

    assert response.status_code == 200
    assert response.json()["version"] == "rageauth.status.v1"
    assert response.headers["access-control-allow-origin"] == "*"
    assert response.headers["cross-origin-resource-policy"] == "cross-origin"
    assert response.headers["cache-control"].startswith("public, max-age=15")


def test_gateway_check_reads_health_and_loader_maintenance(monkeypatch):
    requests = []

    class Response:
        status = 200

        def __init__(self, payload):
            self.payload = payload

        def read(self, _limit):
            return json.dumps(self.payload).encode()

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    class Opener:
        def open(self, request, timeout):
            requests.append((request, timeout))
            return Response({"ok": True, "loader_status": "update"})

    monkeypatch.setattr(
        status_module.urllib.request,
        "build_opener",
        lambda *_handlers: Opener(),
    )

    assert status_module._gateway_check("http://gateway.test:3000")() == "maintenance"
    assert [request.method for request, _timeout in requests] == ["GET"]
    for request, _timeout in requests:
        headers = {name.lower(): value for name, value in request.header_items()}
        assert headers["user-agent"].startswith("RageAuth-Status/")
