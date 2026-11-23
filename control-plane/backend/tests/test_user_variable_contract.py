import pytest
from pydantic import ValidationError

from authgate.entrypoints.fastapi.api.integration.endpoints import (
    SetUserVariableRequest,
    UserVariable,
    _is_valid_user_variable_name,
)


def test_user_variable_contract_accepts_bounded_safe_values():
    assert UserVariable(name="ui theme", value="dark\nmode").model_dump() == {
        "name": "ui theme",
        "value": "dark\nmode",
    }
    assert SetUserVariableRequest(value="").value == ""


@pytest.mark.parametrize(
    "name",
    ["", ".", "..", "nested/name", "nested\\name", "hidden\u202ename"],
)
def test_user_variable_contract_rejects_unsafe_names(name):
    assert _is_valid_user_variable_name(name) is False
    with pytest.raises(ValidationError):
        UserVariable(name=name, value="value")


def test_user_variable_contract_rejects_oversized_or_unsafe_values():
    for value in ("x" * 4097, "hidden\u202evalue", "nul\x00value"):
        with pytest.raises(ValidationError):
            SetUserVariableRequest(value=value)
