import hashlib
import json
from pathlib import Path

import pytest

from ingestion_pipeline_v2 import run_pipeline

ROOT = Path("engineering-poc")

CASES = [
    (
        "container",
        "v1",
        Path("veracode/container/node12-local-image-v1.json"),
        3149,
        2,
        0,
        3147,
    ),
    (
        "container",
        "v2",
        ROOT / "schema/v2/container/node12-local-image-v2.json",
        3152,
        2,
        0,
        3150,
    ),
    (
        "iac",
        "v1",
        Path("veracode/iac/awsgoat-directory-v1.json"),
        362,
        130,
        8,
        224,
    ),
    (
        "iac",
        "v2",
        ROOT / "schema/v2/iac/awsgoat-directory-v2.json",
        367,
        130,
        8,
        229,
    ),
]

FLAGS = (
    "backend_callable",
    "backend_validated",
    "database_write_performed",
    "artifact_upload_performed",
    "persistence_approved",
    "upload_approved",
    "production_ready",
)

def context(target):
    common = {
        "target_type": target,
        "tenant_id": "synthetic-tenant",
        "source_id": "synthetic-source",
    }

    if target == "container":
        return {
            **common,
            "asset_kind": "container",
            "asset_reference": "docker.io/library/node",
            "digest": "sha256:3a69ea1270dbf4ef20477361be4b7a43400e559c6abdfaf69d73f7c755f434f5",
            "platform": "linux/amd64",
        }

    return {
        **common,
        "asset_kind": "repository",
        "asset_reference": "https://github.com/ine-labs/AWSGoat",
        "branch": "master",
        "commit": "0ca9678211403d94bf42b53c6d575f2c59c89270",
    }

@pytest.fixture(scope="module", params=CASES)
def pipeline_result(request):
    target, version, path, total, configs, secrets, vulns = request.param

    before = hashlib.sha256(path.read_bytes()).hexdigest()

    result = run_pipeline(path, **context(target))

    after = hashlib.sha256(path.read_bytes()).hexdigest()

    assert before == after

    return request.param, result, before

def test_count_reconciliation(pipeline_result):
    case, result, _ = pipeline_result

    _, _, _, total, configs, secrets, vulns = case

    counts = result["counts"]

    assert counts["input_records"] == total
    assert counts["mapped_records"] == total
    assert counts["configuration"] == configs
    assert counts["secret"] == secrets
    assert counts["vulnerability"] == vulns
    assert counts["purl_reconciled"] == vulns
    assert counts["unique_finding_keys"] == total
    assert counts["finding_collisions"] == 0

def test_source_integrity(pipeline_result):
    case, result, digest = pipeline_result

    assert result["source"]["sha256"] == digest
    assert result["source"]["scanner"] == "veracode"
    assert result["source"]["target_type"] == case[0]

def test_no_side_effect_approval(pipeline_result):
    _, result, _ = pipeline_result

    assert result["execution_mode"] == "LOCAL_DRY_RUN"

    for flag in FLAGS:
        assert result[flag] is False

    assert result["validation"]["target_binding"] == "NOT_VERIFIED"
    assert result["validation"]["tenant_authorization"] == "NOT_VERIFIED"

def test_candidate_contract(pipeline_result):
    _, result, _ = pipeline_result

    keys = set()

    for candidate in result["candidates"]:
        vulnerability = candidate["vulnerability"]
        finding = candidate["finding"]

        assert candidate["asset_resource_id"] == result["asset_identity"]["resource_id"]

        assert vulnerability["cvss_score"] is None
        assert vulnerability["exploit_available"] is None

        assert finding["result"] == ""
        assert finding["tool_output"] == ""

        assert len(candidate["asset_resource_id"]) <= 512

        for identifier in vulnerability["cves"]:
            assert len(identifier) <= 20

        key = (
            vulnerability["data_type"],
            vulnerability["vulnerability_name"],
            candidate["asset_resource_id"],
            finding["location"],
        )

        assert key not in keys
        keys.add(key)

        assert candidate["backend_callable"] is False
        assert candidate["production_ready"] is False

def test_deterministic_replay(pipeline_result):
    case, first, _ = pipeline_result

    target, _, path, *_ = case

    second = run_pipeline(path, **context(target))

    assert first == second

def test_secret_candidate_has_no_evidence_fields(pipeline_result):
    _, result, _ = pipeline_result

    for candidate in result["candidates"]:
        vulnerability = candidate["vulnerability"]
        finding = candidate["finding"]

        if vulnerability["vulnerability_misc"]["finding_kind"] != "secret":
            continue

        assert vulnerability["description"] == ""
        assert vulnerability["solution"] == ""

        forbidden = {
            "Match", "match", "Code", "code",
            "code_block", "secret_value", "raw_secret"
        }

        def inspect(value):
            if isinstance(value, dict):
                assert not forbidden.intersection(value)
                for item in value.values():
                    inspect(item)
            elif isinstance(value, list):
                for item in value:
                    inspect(item)

        inspect(candidate)
