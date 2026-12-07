from pathlib import Path
from copy import deepcopy

import pytest

import ingestion_pipeline_v2 as pipeline

ARTIFACT = Path("veracode/iac/awsgoat-directory-v1.json")

CONTEXT = {
    "target_type": "iac",
    "tenant_id": "synthetic-tenant",
    "source_id": "synthetic-source",
    "asset_kind": "repository",
    "asset_reference": "https://github.com/ine-labs/AWSGoat",
    "branch": "master",
    "commit": "0ca9678211403d94bf42b53c6d575f2c59c89270",
}

def run(**changes):
    return pipeline.run_pipeline(
        ARTIFACT,
        **{**CONTEXT, **changes}
    )

@pytest.mark.parametrize("changes", [
    {"target_type": "unknown"},
    {"asset_kind": "container"},
    {"tenant_id": ""},
    {"source_id": None},
    {"commit": None},
    {"branch": None},
    {"commit": "invalid"},
])
def test_invalid_context_rejected(changes):
    with pytest.raises(ValueError):
        run(**changes)

def test_source_integrity_mismatch(monkeypatch):
    original = pipeline.normalize

    def injected(*args, **kwargs):
        result = original(*args, **kwargs)
        result["source_sha256"] = "invalid"
        return result

    monkeypatch.setattr(pipeline, "normalize", injected)

    with pytest.raises(ValueError, match="integrity"):
        run()

def test_unexpected_scanner(monkeypatch):
    original = pipeline.normalize

    def injected(*args, **kwargs):
        result = original(*args, **kwargs)
        result["source_scanner"] = "unknown"
        return result

    monkeypatch.setattr(pipeline, "normalize", injected)

    with pytest.raises(ValueError, match="scanner"):
        run()

@pytest.mark.parametrize("flag", [
    "backend_callable",
    "backend_validated",
    "persistence_approved",
    "upload_approved",
    "production_ready",
])
def test_unsafe_candidate_rejected(monkeypatch, flag):
    original = pipeline.map_record

    def injected(*args, **kwargs):
        result = original(*args, **kwargs)
        result[flag] = True
        return result

    monkeypatch.setattr(pipeline, "map_record", injected)

    with pytest.raises(ValueError, match="Unsafe"):
        run()

def test_asset_scope_mismatch(monkeypatch):
    original = pipeline.map_record

    def injected(*args, **kwargs):
        result = original(*args, **kwargs)
        result["asset_resource_id"] = "different-asset"
        return result

    monkeypatch.setattr(pipeline, "map_record", injected)

    with pytest.raises(ValueError, match="scope"):
        run()

def test_finding_collision(monkeypatch):
    original = pipeline.map_record
    cached = []

    def injected(*args, **kwargs):
        if not cached:
            cached.append(original(*args, **kwargs))

        return deepcopy(cached[0])

    monkeypatch.setattr(pipeline, "map_record", injected)

    with pytest.raises(ValueError, match="collision"):
        run()

def test_dropped_finding_detected(monkeypatch):
    original = pipeline.normalize

    def injected(*args, **kwargs):
        result = original(*args, **kwargs)
        result["findings"].pop()
        return result

    monkeypatch.setattr(pipeline, "normalize", injected)

    with pytest.raises(ValueError, match="count"):
        run()

def test_purl_corruption_detected(monkeypatch):
    original = pipeline.map_record

    def injected(record, asset):
        result = original(record, asset)

        if record["kind"] == "vulnerability":
            result["finding"]["finding_misc"][
                "security_intelligence"
            ]["package_purl"] = "corrupted"

        return result

    monkeypatch.setattr(pipeline, "map_record", injected)

    with pytest.raises(ValueError, match="PURL"):
        run()

def test_mapper_exception_propagates(monkeypatch):
    def injected(*args, **kwargs):
        raise RuntimeError("synthetic mapper failure")

    monkeypatch.setattr(pipeline, "map_record", injected)

    with pytest.raises(RuntimeError, match="synthetic"):
        run()
