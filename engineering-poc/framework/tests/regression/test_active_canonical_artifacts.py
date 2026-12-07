import json
from pathlib import Path
from collections import Counter
from copy import deepcopy

import pytest

from finding_identity_v2 import build_identity
from security_intelligence_v3 import normalize_record

FRAMEWORK = Path(__file__).resolve().parents[2]
FIXTURES = FRAMEWORK / "fixtures" / "normalized"

EXPECTED = {
    "container-v1": 3149,
    "container-v2": 3152,
    "iac-v1": 362,
    "iac-v2": 367,
}

@pytest.fixture(scope="module", params=list(EXPECTED))
def artifact(request):
    name = request.param
    data = json.loads(
        (FIXTURES / f"{name}.json").read_text()
    )
    return name, data

def test_record_reconciliation(artifact):
    name, data = artifact
    assert len(data["findings"]) == EXPECTED[name]

def test_unique_occurrence_identity(artifact):
    _, data = artifact

    keys = [
        build_identity(record)["occurrence_key"]
        for record in data["findings"]
    ]

    assert len(keys) == len(set(keys))

def test_identity_determinism(artifact):
    _, data = artifact

    for record in data["findings"]:
        assert build_identity(record) == build_identity(
            deepcopy(record)
        )

def test_normalizer_does_not_mutate_source(artifact):
    _, data = artifact

    for record in data["findings"]:
        original = deepcopy(record)
        normalize_record(record)
        assert record == original

def test_purl_reconciliation(artifact):
    _, data = artifact

    for record in data["findings"]:
        if record["kind"] == "vulnerability":
            normalized = normalize_record(record)

            assert normalized["package_purl"] == record["package_purl"]

def test_no_production_approval(artifact):
    _, data = artifact

    assert data["production_ready"] is False
    assert data["backend_validated"] is False
    assert data["upload_approved"] is False

@pytest.mark.parametrize("target", ["container", "iac"])
def test_cross_schema_retention(target):
    first = json.loads(
        (FIXTURES / f"{target}-v1.json").read_text()
    )

    second = json.loads(
        (FIXTURES / f"{target}-v2.json").read_text()
    )

    first_keys = {
        build_identity(r)["occurrence_key"]
        for r in first["findings"]
    }

    second_keys = {
        build_identity(r)["occurrence_key"]
        for r in second["findings"]
    }

    assert first_keys <= second_keys

    expected_new = 3 if target == "container" else 5

    assert len(second_keys - first_keys) == expected_new
