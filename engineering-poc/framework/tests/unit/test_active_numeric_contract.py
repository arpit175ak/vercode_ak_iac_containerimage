import pytest
from security_intelligence_v3 import numeric
from policy_engine_v5 import semantic_key

@pytest.mark.parametrize("value", [
    True, False, None, "", "7.0", [], {},
    float("nan"), float("inf"), float("-inf")
])
def test_invalid_numeric(value):
    assert not numeric(value)

@pytest.mark.parametrize("value", [
    0, 1, -1, 7, 7.0, 7.25, 10, 10.1
])
def test_valid_numeric(value):
    assert numeric(value)

@pytest.mark.parametrize("score", range(11))
def test_policy_numeric_equivalence(score):
    issue = {
        "msg": "Synthetic test",
        "ruleType": "CVSS",
        "apsSeverity": 7,
        "id": "TEST-ADVISORY",
        "dataSource": "synthetic",
        "baseScore": score,
        "severity": "Medium",
    }

    other = dict(issue)
    other["baseScore"] = float(score)
    other["apsSeverity"] = 7.0

    assert semantic_key(issue) == semantic_key(other)
