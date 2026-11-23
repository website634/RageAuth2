from authgate.entrypoints.fastapi.api.ui_admin.installed_software import (
    classify_installed_software,
    extract_installed_software,
)


def _application(
    instance: str,
    name: str,
    *,
    version: str = "1.0",
    publisher: str = "Vendor",
    scope: str = "machine_x64",
):
    return {
        "category": "application",
        "instance": instance,
        "name": "summary",
        "value": (
            f"name={name} | version={version} | publisher={publisher} | scope={scope}"
        ),
        "identifier": False,
        "source": "uninstall_registry",
    }


def _summary(name: str, value: str):
    return {
        "category": "application",
        "instance": "summary",
        "name": name,
        "value": value,
        "identifier": False,
        "source": "uninstall_registry",
    }


def test_extract_installed_software_filters_hardware_and_classifies_products():
    result = extract_installed_software(
        [
            {
                "category": "bios",
                "instance": "bios_0",
                "name": "serial_number",
                "value": "must-not-leak",
                "identifier": True,
                "source": "smbios",
            },
            _application(
                "app_0",
                "Riot Vanguard",
                version="1.2.3",
                publisher="Riot Games, Inc.",
            ),
            _application("app_1", "NordVPN", publisher="Nord Security"),
            _application(
                "app_2", "Bitdefender Total Security", publisher="Bitdefender"
            ),
            _application("app_3", "Visual Studio Code", publisher="Microsoft"),
            _summary("discovered_count", "4"),
            _summary("reported_count", "4"),
            _summary("truncated", "false"),
        ]
    )

    assert result.discovered_count == 4
    assert result.reported_count == 4
    assert result.truncated is False
    assert [item.name for item in result.software] == [
        "Bitdefender Total Security",
        "NordVPN",
        "Riot Vanguard",
        "Visual Studio Code",
    ]
    by_name = {item.name: item for item in result.software}
    assert by_name["Riot Vanguard"].categories == ["anti_cheat"]
    assert by_name["NordVPN"].categories == ["vpn"]
    assert by_name["Bitdefender Total Security"].categories == ["antivirus"]
    assert by_name["Visual Studio Code"].categories == []
    serialized = result.model_dump_json()
    assert "must-not-leak" not in serialized
    assert "serial_number" not in serialized


def test_classification_uses_product_boundaries_and_supports_multiple_categories():
    assert classify_installed_software("Vanguard Funds Client", "Finance Vendor") == (
        [],
        [],
    )
    categories, matches = classify_installed_software(
        "FortiClient VPN with Endpoint Security", "Fortinet"
    )
    assert categories == ["antivirus", "vpn"]
    assert "Endpoint protection" in matches
    assert "FortiClient" in matches


def test_extraction_is_defensive_and_marks_inconsistent_or_truncated_results():
    result = extract_installed_software(
        [
            _application("app_0", "FACEIT Anti-cheat", publisher="FACEIT Ltd."),
            _summary("discovered_count", "12"),
            _summary("reported_count", "11"),
            _summary("truncated", "false"),
            {
                "category": "application",
                "instance": "app_1",
                "name": "summary",
                "value": "malformed",
            },
            "unexpected",
        ]
    )

    assert result.discovered_count == 12
    assert result.reported_count == 1
    assert result.truncated is True
    assert result.software[0].matched_products == ["FACEIT"]


def test_non_list_inventory_returns_an_empty_software_view():
    result = extract_installed_software({"category": "application"})
    assert result.software == []
    assert result.reported_count == 0
    assert result.truncated is False
