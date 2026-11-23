import asyncio

import pytest

from authgate.entrypoints.fastapi.api.ui_admin.endpoints import v2_control


@pytest.mark.parametrize("rob_run", [True, False])
def test_overview_fetches_only_supported_sections(monkeypatch, rob_run):
    app_id = (
        "9f043da8-ad1e-4418-bff9-2e088d03e0a9"
        if rob_run
        else "233c615d-3697-46d2-aef4-3d4a90c8483e"
    )
    optional = {"/v2/hardware-inventory", "/v2/maintenance-restarts"}
    calls = set()

    async def request(*, method, path, **kwargs):
        assert method == "GET"
        assert not rob_run or path not in optional
        calls.add(path)
        return {"status": "online"} if path == "/loader-status" else {}

    monkeypatch.setattr(v2_control, "_assert_application", lambda value: None)
    monkeypatch.setattr(v2_control, "_request", request)
    result = asyncio.run(v2_control.get_overview(app_id))
    assert result["success"] and result["loader"]["status"] == "online"
    assert calls & optional == (set() if rob_run else optional)
