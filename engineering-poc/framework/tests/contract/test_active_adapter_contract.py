import pytest
from veracode_adapter_v2 import (
    require_object,
    require_array,
    require_string,
    detect_version,
)

@pytest.mark.parametrize("value", [
    None, True, False, 0, 1, 1.5, "", "text", [], [1]
])
def test_object_contract(value):
    with pytest.raises((ValueError, TypeError)):
        require_object(value, "test")

@pytest.mark.parametrize("value", [
    None, True, False, 0, 1, 1.5, "", "text", {}, {"a":1}
])
def test_array_contract(value):
    with pytest.raises((ValueError, TypeError)):
        require_array(value, "test")

@pytest.mark.parametrize("value", [
    None, True, False, 0, 1, 1.5, [], {}, [1]
])
def test_string_contract(value):
    with pytest.raises((ValueError, TypeError)):
        require_string(value, "test")

@pytest.mark.parametrize("value", [
    "hello", "Unicode-测试", "emoji-🔒",
    "path/with/spaces", "a" * 4096
])
def test_valid_strings(value):
    assert require_string(value, "test") == value

@pytest.mark.parametrize("value", [
    {},
    {"schemaVersion":"v99"},
    {"policy-passed":"true", "policyPassed":"true"},
])
def test_unknown_or_ambiguous_schema(value):
    with pytest.raises((ValueError, TypeError)):
        detect_version(value)
