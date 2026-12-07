from copy import deepcopy

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from asset_identity import build_asset_identity

DIGEST = "sha256:" + "a" * 64
COMMIT = "b" * 40

def container(**changes):
    values = {
        "trusted_tenant_id": "tenant-a",
        "trusted_source_id": "source-a",
        "asset_kind": "container",
        "asset_reference": "registry.example/app",
        "scanner": "veracode",
        "digest": DIGEST,
        "platform": "linux/amd64",
    }

    values.update(changes)
    return build_asset_identity(**values)

def repository(**changes):
    values = {
        "trusted_tenant_id": "tenant-a",
        "trusted_source_id": "source-a",
        "asset_kind": "repository",
        "asset_reference": "https://example.org/repo",
        "scanner": "veracode",
        "branch": "main",
        "commit": COMMIT,
    }

    values.update(changes)
    return build_asset_identity(**values)

@pytest.mark.parametrize("changes", [
    {"trusted_tenant_id": "tenant-b"},
    {"trusted_source_id": "source-b"},
    {"asset_reference": "registry.example/another"},
    {"scanner": "trivy"},
    {"platform": "linux/arm64"},
    {"digest": "sha256:" + "c" * 64},
])
def test_container_scope_isolation(changes):
    assert container()["resource_id"] != container(**changes)["resource_id"]

@pytest.mark.parametrize("changes", [
    {"trusted_tenant_id": "tenant-b"},
    {"trusted_source_id": "source-b"},
    {"branch": "development"},
    {"component": "service-b"},
    {"scanner": "checkov"},
])
def test_repository_scope_isolation(changes):
    assert repository()["resource_id"] != repository(**changes)["resource_id"]

def test_repository_revision_lifecycle():
    first = repository()
    second = repository(commit="c" * 40)

    assert first["resource_id"] == second["resource_id"]
    assert first["revision_key"] != second["revision_key"]

def test_scanner_independent_correlation():
    first = container()
    second = container(scanner="trivy")

    assert first["resource_id"] != second["resource_id"]
    assert first["content_correlation_key"] == second["content_correlation_key"]

def test_cross_tenant_content_isolation():
    assert container()["content_correlation_key"] != container(
        trusted_tenant_id="tenant-b"
    )["content_correlation_key"]

@pytest.mark.parametrize("changes", [
    {"digest": None},
    {"platform": None},
])
def test_unresolved_container_requires_review(changes):
    result = container(**changes)
    assert result["identity_status"] == "REVIEW_REQUIRED"

@pytest.mark.parametrize("changes", [
    {"branch": None},
    {"commit": None},
])
def test_unresolved_repository_requires_review(changes):
    assert repository(**changes)["identity_status"] == "REVIEW_REQUIRED"

@pytest.mark.parametrize("changes", [
    {"digest": "invalid"},
    {"branch": "main"},
    {"commit": COMMIT},
    {"trusted_tenant_id": ""},
    {"trusted_source_id": None},
    {"asset_kind": "unknown"},
])
def test_invalid_container_context(changes):
    with pytest.raises(ValueError):
        container(**changes)

@settings(max_examples=200, deadline=None)
@given(st.text(
    alphabet="abcdefghijklmnopqrstuvwxyz0123456789-",
    min_size=1,
    max_size=80
))
def test_dynamic_tenant_identity(tenant):
    first = container(trusted_tenant_id=tenant)
    second = container(trusted_tenant_id=tenant)

    assert first == second

    other = container(trusted_tenant_id=tenant + "-other")

    assert first["resource_id"] != other["resource_id"]
    assert len(first["resource_id"]) <= 512
