import json
from pathlib import Path

import pytest

from policy_engine_v5 import evaluate

ROOT = Path("engineering-poc")

CASES = [
    ("container-v1", "iac", 854),
    ("container-v1", "demo", 772),
    ("container-v2", "iac", 857),
    ("container-v2", "demo", 776),
    ("iac-v1", "iac", 221),
    ("iac-v1", "demo", 266),
    ("iac-v2", "iac", 226),
    ("iac-v2", "demo", 274),
]

@pytest.mark.parametrize("name,policy,expected", CASES)
def test_actual_policy(name, policy, expected):
    path = ROOT / "framework/fixtures/normalized" / f"{name}.json"

    canonical = json.loads(path.read_text())

    result = evaluate(
        canonical,
        policy,
        ROOT / "policies/veracode",
    )

    assert result["status"] == "FAIL", result
    assert result["issues_count"] == expected
    assert result["semantic_verification"] == "PASS"
    assert result["blocking"] is True
    assert result["production_ready"] is False

    assert result["cicd_bridge_candidate"]["action"] == "block"
    assert result["cicd_bridge_candidate"]["authoritative"] is False
