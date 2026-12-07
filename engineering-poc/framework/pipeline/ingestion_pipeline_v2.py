"""Local-only Veracode ingestion pipeline.

Produces persistence candidates, never backend writes.
"""

import argparse
import re
import json
import sys

from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT))

for directory in (
    "validation",
    "adapters",
    "identity",
    "normalization",
    "persistence",
    "policies"
):
    sys.path.insert(0, str(ROOT / directory))

from artifact_detector_v2 import (
    load_artifact,
    detect_format
)

from veracode_adapter_v2 import (
    normalize,
    write_artifact_securely
)
from asset_identity import build_asset_identity
from persistence_mapper_v2 import map_record
from policy_engine_v5 import evaluate as evaluate_policy
from policy_engine_v5 import (
    POLICIES,
    APPROVED_SAMPLE_HASHES,
    ENGINE_VERSION,
    sha256 as policy_hash
)

PIPELINE_VERSION = "0.4.0-poc"

KIND_MAPPING = {
    "configuration": "configurations",
    "secret": "secrets",
    "vulnerability": "vulnerabilities"
}

TARGET_ASSET_KINDS = {
    "container": {"container"},
    "iac": {"repository", "local_workspace"}
}


def run_pipeline(
    artifact_path,
    *,
    target_type,
    tenant_id,
    source_id,
    asset_kind,
    asset_reference,
    branch=None,
    component=None,
    commit=None,
    digest=None,
    platform=None,
    stable_asset_id=None,
    policy_name=None,
    policy_dir=None
):

    if policy_name is not None:

        if policy_name not in POLICIES:
            raise ValueError("Unsupported policy selection")

        if policy_dir is None:
            raise ValueError("Policy directory is required")

    if target_type not in TARGET_ASSET_KINDS:
        raise ValueError("Unsupported target type")

    if asset_kind not in TARGET_ASSET_KINDS[target_type]:
        raise ValueError("Target and asset kind mismatch")

    # Read and validate the artifact once.
    data, integrity = load_artifact(artifact_path)

    detection = detect_format(data)

    if detection["format"] != "veracode-cli-json":
        raise ValueError(
            "Artifact requires a different scanner adapter"
        )

    # Empty artifacts are not automatically considered clean.
    if detection["empty_findings"]:
        raise ValueError(
            "Empty artifact requires scan-completion verification"
        )

    canonical = normalize(
        data,
        integrity["sha256"],
        target_type
    )

    if canonical["source_scanner"] != "veracode":
        raise ValueError("Unexpected source scanner")

    if canonical["source_sha256"] != integrity["sha256"]:
        raise ValueError("Source integrity mismatch")

    # Asset context is provided externally.
    asset = build_asset_identity(
        tenant_id,
        source_id,
        asset_kind,
        asset_reference,
        "veracode",
        branch=branch,
        component=component,
        commit=commit,
        digest=digest,
        platform=platform,
        stable_asset_id=stable_asset_id
    )

    if asset["identity_status"] != "CANDIDATE":
        raise ValueError("Asset identity requires review")

    candidates = []
    finding_keys = set()
    vulnerability_keys = set()

    counts: Counter[str] = Counter()
    review_signals: Counter[str] = Counter()

    for record in canonical["findings"]:

        candidate = map_record(record, asset)

        if candidate["asset_resource_id"] != asset["resource_id"]:
            raise ValueError("Asset scope mismatch")

        for flag in (
            "backend_callable",
            "backend_validated",
            "persistence_approved",
            "upload_approved",
            "production_ready"
        ):
            if candidate.get(flag) is not False:
                raise ValueError("Unsafe persistence candidate")

        vulnerability = candidate["vulnerability"]
        finding = candidate["finding"]

        vulnerability_key = (
            vulnerability["data_type"],
            vulnerability["vulnerability_name"]
        )

        finding_key = (
            *vulnerability_key,
            asset["resource_id"],
            finding["location"]
        )

        if finding_key in finding_keys:
            raise ValueError("Finding identity collision")

        finding_keys.add(finding_key)
        vulnerability_keys.add(vulnerability_key)

        kind = record["kind"]

        counts[kind] += 1

        if kind == "vulnerability":

            intelligence = finding[
                "finding_misc"
            ]["security_intelligence"]

            if (
                intelligence.get("package_purl")
                != record.get("package_purl")
            ):
                raise ValueError("PURL mapping mismatch")

            counts["purl_reconciled"] += 1

        review_signals.update(
            candidate["review_signals"]
        )

        candidates.append(candidate)

    # Reconcile every finding category independently.
    for kind, detector_key in KIND_MAPPING.items():

        expected = detection["record_counts"][detector_key]

        if counts[kind] != expected:
            raise ValueError(
                f"Finding count mismatch: {kind}"
            )

        if counts[kind] != canonical["counts"][kind]:
            raise ValueError(
                f"Canonical count mismatch: {kind}"
            )

    expected_total = sum(
        detection["record_counts"].values()
    )

    if len(candidates) != expected_total:
        raise ValueError("Total reconciliation failed")

    if len(finding_keys) != expected_total:
        raise ValueError("Finding identity reconciliation failed")

    policy_result = None
    policy_validation = "NOT_RUN"

    if policy_name is not None:

        canonical_before = policy_hash(canonical)

        policy_result = evaluate_policy(
            canonical,
            policy_name,
            Path(policy_dir)
        )

        if policy_hash(canonical) != canonical_before:
            raise ValueError(
                "Canonical mutation during policy evaluation"
            )

        if not isinstance(policy_result, dict):
            raise ValueError("Invalid policy response")

        status = policy_result.get("status")

        if status not in {
            "PASS", "FAIL", "ERROR", "REVIEW_REQUIRED"
        }:
            raise ValueError("Unknown policy response status")

        if policy_result.get("policy") != policy_name:
            raise ValueError("Policy selection mismatch")

        if policy_result.get("blocking") is not (
            status != "PASS"
        ):
            raise ValueError("Inconsistent policy blocking state")

        for flag in (
            "production_ready",
            "backend_validated",
            "upload_approved"
        ):
            if policy_result.get(flag) is not False:
                raise ValueError("Unsafe policy response")

        bridge = policy_result.get("cicd_bridge_candidate")

        if not isinstance(bridge, dict):
            raise ValueError("Missing policy bridge")

        if bridge.get("authoritative") is not False:
            raise ValueError("Unexpected authoritative decision")

        if bridge.get("backend_write_performed") is not False:
            raise ValueError("Unexpected backend write")

        expected_bridge_status = {
            "PASS": "pass",
            "FAIL": "fail",
            "ERROR": "error",
            "REVIEW_REQUIRED": "error"
        }[status]

        if bridge.get("status") != expected_bridge_status:
            raise ValueError("Inconsistent bridge status")

        expected_action = (
            None if status == "PASS" else "block"
        )

        if (
            "action" not in bridge
            or bridge["action"] != expected_action
        ):
            raise ValueError("Inconsistent bridge action")

        if policy_result.get("engine_version") != ENGINE_VERSION:
            raise ValueError("Policy engine version mismatch")

        if status != "ERROR":

            if policy_result.get("source_sha256") != integrity["sha256"]:
                raise ValueError("Policy source integrity mismatch")

            if policy_result.get("semantic_verification") != "PASS":
                raise ValueError("Unverified policy semantics")

            spec = POLICIES[policy_name]

            if policy_result.get("policy_id") != spec["id"]:
                raise ValueError("Policy ID mismatch")

            revision = policy_result.get("policy_revision")

            if (
                type(revision) is not int
                or revision != spec["revision"]
            ):
                raise ValueError("Policy revision mismatch")

            if policy_result.get("policy_sha256") != (
                APPROVED_SAMPLE_HASHES[policy_name]
            ):
                raise ValueError("Policy content hash mismatch")

            issue_count = policy_result.get("issues_count")

            if type(issue_count) is not int or issue_count < 0:
                raise ValueError("Invalid policy issue count")

            issue_types = policy_result.get("issue_types")

            if not isinstance(issue_types, dict):
                raise ValueError("Invalid issue type summary")

            if any(
                not isinstance(key, str)
                or not key
                or type(value) is not int
                or value <= 0
                for key, value in issue_types.items()
            ):
                raise ValueError("Invalid issue type count")

            if sum(issue_types.values()) != issue_count:
                raise ValueError("Issue count reconciliation failed")

            rego_decision = policy_result.get("rego_decision")

            expected_rego = (
                "PASS" if issue_count == 0 else "FAIL"
            )

            if rego_decision != expected_rego:
                raise ValueError("Inconsistent Rego decision")

            normalization = policy_result.get("normalization")

            if not isinstance(normalization, dict):
                raise ValueError("Missing policy normalization")

            review = normalization.get("review_signals")

            if not isinstance(review, dict):
                raise ValueError("Invalid policy review signals")

            unresolved = bool(
                review.get("unknown_severity")
                or (
                    spec["cvss_threshold"] is not None
                    and review.get("cvss_unavailable")
                )
            )

            expected_status = expected_rego

            if expected_rego == "PASS" and unresolved:
                expected_status = "REVIEW_REQUIRED"

            if status != expected_status:
                raise ValueError("Inconsistent final policy decision")

            for value in (
                policy_result.get("decision_sha256"),
                normalization.get("policy_input_sha256")
            ):
                if (
                    not isinstance(value, str)
                    or re.fullmatch(r"[0-9a-f]{64}", value) is None
                ):
                    raise ValueError("Invalid policy digest format")

            policy_validation = "PASS"

        else:
            policy_validation = "ERROR"

    return {
        "pipeline_version": PIPELINE_VERSION,
        "execution_mode": "LOCAL_DRY_RUN",

        "source": {
            "scanner": "veracode",
            "format": detection["format"],
            "schema_version": canonical[
                "source_schema_version"
            ],
            "adapter_version": canonical["adapter_version"],
            "sha256": integrity["sha256"],
            "size_bytes": integrity["size_bytes"],
            "target_type": target_type,
            "policy_result_original": canonical[
                "policy_result_original"
            ]
        },

        "asset_identity": asset,

        "counts": {
            "input_records": expected_total,
            "mapped_records": len(candidates),
            "configuration": counts["configuration"],
            "secret": counts["secret"],
            "vulnerability": counts["vulnerability"],
            "purl_reconciled": counts["purl_reconciled"],
            "unique_vulnerability_keys": len(
                vulnerability_keys
            ),
            "unique_finding_keys": len(finding_keys),
            "finding_collisions": 0
        },

        "review_signals": dict(
            sorted(review_signals.items())
        ),

        "validation": {
            "structural_detection": "PASS",
            "canonical_transformation": "PASS",
            "asset_identity": "CANDIDATE",
            "finding_reconciliation": "PASS",
            "persistence_mapping": "PASS",
            "full_schema_validation": "NOT_RUN",
            "target_binding": "NOT_VERIFIED",
            "tenant_authorization": "NOT_VERIFIED",
            "policy_evaluation": policy_validation,
            "policy_decision_digest_verification": (
                "FORMAT_ONLY"
                if policy_validation == "PASS"
                else "NOT_VERIFIED"
            ),
            "sensitive_data_review": "NOT_COMPLETED",
            "backend_validation": "NOT_RUN"
        },

        "policy_result": policy_result,

        "candidates": candidates,

        "backend_callable": False,
        "backend_validated": False,
        "database_write_performed": False,
        "artifact_upload_performed": False,
        "persistence_approved": False,
        "upload_approved": False,
        "production_ready": False
    }


def main():

    parser = argparse.ArgumentParser(
        description="Local Veracode ingestion dry-run"
    )

    parser.add_argument("artifact")

    parser.add_argument(
        "--target-type",
        required=True,
        choices=["container", "iac"]
    )

    parser.add_argument("--tenant-id", required=True)
    parser.add_argument("--source-id", required=True)

    parser.add_argument(
        "--asset-kind",
        required=True,
        choices=[
            "repository",
            "container",
            "local_workspace"
        ]
    )

    parser.add_argument("--asset-reference", required=True)

    parser.add_argument("--branch")
    parser.add_argument("--component")
    parser.add_argument("--commit")
    parser.add_argument("--digest")
    parser.add_argument("--platform")
    parser.add_argument("--stable-asset-id")

    parser.add_argument(
        "--policy",
        choices=sorted(POLICIES)
    )

    parser.add_argument("--policy-dir")

    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    try:

        result = run_pipeline(
            args.artifact,
            target_type=args.target_type,
            tenant_id=args.tenant_id,
            source_id=args.source_id,
            asset_kind=args.asset_kind,
            asset_reference=args.asset_reference,
            branch=args.branch,
            component=args.component,
            commit=args.commit,
            digest=args.digest,
            platform=args.platform,
            stable_asset_id=args.stable_asset_id,
            policy_name=args.policy,
            policy_dir=args.policy_dir
        )

        output = Path(args.output)

        write_artifact_securely(result, output)

        print(json.dumps({
            "pipeline_version": result["pipeline_version"],
            "source": result["source"],
            "counts": result["counts"],
            "validation": result["validation"],
            "review_signals": result["review_signals"],
            "policy_status": (
                result["policy_result"]["status"]
                if result["policy_result"] is not None
                else "NOT_RUN"
            ),
            "production_ready": False,
            "output": str(output)
        }, indent=2))

    except (
        ValueError,
        OSError,
        TypeError,
        KeyError,
        RecursionError
    ) as exc:

        # Avoid exposing raw artifact content in error logs.
        print(json.dumps({
            "validation": "FAIL",
            "error_type": type(exc).__name__,
            "upload_approved": False,
            "production_ready": False
        }))

        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
