from authgate.entrypoints.fastapi.api.integration import errors


def test_login_error_codes_are_specific_and_stable():
    cases = [
        (errors.error_401_license_not_found(), "LICENSE_NOT_FOUND"),
        (errors.error_401_hwid_mismatch(), "HWID_MISMATCH"),
        (errors.error_401_gpu_hwid_mismatch(), "GPU_HWID_MISMATCH"),
        (errors.error_401_session_limit_reached(), "SESSION_LIMIT_REACHED"),
    ]

    for exception, expected_code in cases:
        assert exception.status_code == 401
        assert exception.detail["error_code"] == expected_code
        assert exception.detail["message"]
