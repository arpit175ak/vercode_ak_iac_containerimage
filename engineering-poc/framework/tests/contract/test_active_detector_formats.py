import pytest

from artifact_detector_v2 import detect_format

def veracode():
    return {
        "vulnerabilities": {"matches": [{}]},
        "configs": [{}],
        "secrets": [{}],
    }

def trivy():
    return {
        "ArtifactName": "test",
        "ArtifactType": "container_image",
        "SchemaVersion": 2,
        "Results": [
            {
                "Vulnerabilities": [{}],
                "Misconfigurations": [{}],
                "Secrets": [{}],
            }
        ],
    }

def test_veracode_detection():
    result = detect_format(veracode())

    assert result["format"] == "veracode-cli-json"
    assert result["record_counts"] == {
        "configurations": 1,
        "secrets": 1,
        "vulnerabilities": 1,
    }

def test_trivy_detection():
    result = detect_format(trivy())

    assert result["native_data_type"] == "TR"
    assert result["schema_version"] == 2

def test_checkov_detection():
    data = [
        {
            "check_type": "terraform",
            "results": {"failed_checks": [{}]},
        },
        {
            "details": {"repo": "synthetic"}
        },
    ]

    result = detect_format(data)

    assert result["native_data_type"] == "IAC"
    assert result["record_counts"]["terraform"] == 1

def test_legacy_veracode_detection():
    data = [{"finding_details": {"cwe": {}}}]

    assert detect_format(data)["native_data_type"] == "VERA"

def test_ambiguous_format_rejected():
    with pytest.raises(ValueError):
        detect_format({**veracode(), **trivy()})

@pytest.mark.parametrize("data", [
    None,
    True,
    False,
    0,
    "",
    [],
    {},
    [None],
    {"configs": []},
    {"Results": []},
    {
        "configs": [],
        "secrets": [],
        "vulnerabilities": {"matches": None},
    },
])
def test_invalid_format(data):
    with pytest.raises(ValueError):
        detect_format(data)

@pytest.mark.parametrize("field", [
    "Vulnerabilities",
    "Misconfigurations",
    "Secrets",
])
def test_invalid_trivy_group(field):
    data = trivy()
    data["Results"][0][field] = "invalid"

    with pytest.raises(ValueError):
        detect_format(data)

def test_empty_veracode_detected_not_approved():
    data = {
        "configs": [],
        "secrets": [],
        "vulnerabilities": {"matches": []},
    }

    assert detect_format(data)["empty_findings"] is True
