
import hashlib
import json
import re

IDENTITY_VERSION = "0.1.0-poc"


def required_text(value, field):
    if not isinstance(value, str):
        raise ValueError(f"Invalid {field}")

    if not value or value != value.strip():
        raise ValueError(f"Invalid {field}")

    if len(value) > 4096:
        raise ValueError(f"{field} exceeds limit")

    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(f"Invalid characters in {field}")

    return value


def optional_text(value, field):
    if value is None:
        return None

    return required_text(value, field)


def stable_hash(domain, *parts):
    payload = json.dumps(
        [domain, *parts],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False
    )

    return hashlib.sha256(
        payload.encode("utf-8")
    ).hexdigest()


def normalize_digest(value):
    if value is None:
        return None

    value = required_text(value, "digest")

    if not re.fullmatch(
        r"sha256:[a-fA-F0-9]{64}", value
    ):
        raise ValueError(
            "Unsupported or malformed digest"
        )

    return value.lower()


def normalize_commit(value):
    if value is None:
        return None

    value = required_text(value, "commit")

    if not re.fullmatch(
        r"(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})",
        value
    ):
        raise ValueError(
            "Unsupported or malformed commit"
        )

    return value.lower()


def build_asset_identity(
    trusted_tenant_id,
    trusted_source_id,
    asset_kind,
    asset_reference,
    scanner,
    *,
    branch=None,
    component=None,
    commit=None,
    digest=None,
    platform=None,
    stable_asset_id=None
):
    tenant = required_text(
        trusted_tenant_id, "tenant"
    )

    source = required_text(
        trusted_source_id, "source"
    )

    kind = required_text(
        asset_kind, "asset_kind"
    )

    reference = required_text(
        asset_reference, "asset_reference"
    )

    scanner = required_text(
        scanner, "scanner"
    )

    stable_id = optional_text(
        stable_asset_id, "stable_asset_id"
    )

    branch = optional_text(branch, "branch")
    component = optional_text(component, "component")
    platform = optional_text(platform, "platform")

    if kind not in (
        "repository", "container", "local_workspace"
    ):
        raise ValueError(
            "Asset kind requires registered adapter"
        )

    commit = normalize_commit(commit)
    digest = normalize_digest(digest)

    if kind == "repository" and (
        digest is not None or platform is not None
    ):
        raise ValueError(
            "Invalid repository revision context"
        )

    if kind == "container" and any(
        value is not None
        for value in (branch, component, commit)
    ):
        raise ValueError(
            "Invalid container revision context"
        )

    if kind == "local_workspace" and any(
        value is not None
        for value in (
            branch, component, commit, platform
        )
    ):
        raise ValueError(
            "Invalid local workspace context"
        )

    logical_key = stable_hash(
        "asset.logical.v1",
        tenant,
        source,
        kind,
        "stable_id" if stable_id else "reference",
        stable_id or reference
    )

    scope_key = stable_hash(
        "asset.scope.v1",
        logical_key,
        branch,
        component,
        platform
    )

    revision = commit if kind == "repository" else digest

    revision_key = (
        stable_hash(
            "asset.revision.v1",
            scope_key,
            revision
        )
        if revision else None
    )

    persistence_key = stable_hash(
        "asset.persistence.v1",
        scope_key,
        scanner,
        revision if kind == "container" else None
    )

    resource_id = (
        "external-security:v1:" + persistence_key
    )

    correlation_key = (
        stable_hash(
            "asset.content.v1",
            tenant,
            kind,
            digest,
            platform
        )
        if digest else None
    )

    review_signals = []

    if revision is None:
        review_signals.append("UNRESOLVED_REVISION")

    if kind == "repository" and branch is None:
        review_signals.append("UNRESOLVED_BRANCH")

    if kind == "container" and platform is None:
        review_signals.append("UNRESOLVED_PLATFORM")

    return {
        "identity_version": IDENTITY_VERSION,
        "asset_kind": kind,
        "logical_asset_key": logical_key,
        "scope_key": scope_key,
        "revision_key": revision_key,
        "persistence_key": persistence_key,
        "resource_id": resource_id,
        "content_correlation_key": correlation_key,
        "revision_state": (
            "RESOLVED" if revision else "UNRESOLVED"
        ),
        "review_signals": review_signals,
        "identity_status": (
            "REVIEW_REQUIRED"
            if review_signals else "CANDIDATE"
        ),
        "backend_validated": False,
        "persistence_approved": False
    }
