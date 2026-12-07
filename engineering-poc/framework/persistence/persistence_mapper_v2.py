"""Local-only Veracode V2 persistence candidate mapper."""

import re
from copy import deepcopy

from finding_identity_v2 import build_identity
from security_intelligence_v3 import normalize_record

MAPPER_VERSION = "0.2.0-poc"

DATA_TYPES = {
    "vulnerability": "VERACODE_CLI_VULN",
    "configuration": "VERACODE_CLI_IAC",
    "secret": "VERACODE_CLI_SECRET"
}

RISK_MAP = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "INFORMATIONAL": "Informational",
    "UNKNOWN": "Unknown"
}

POLICY_BUCKETS = {
    "vulnerability": "sca",
    "configuration": "iac",
    "secret": "secrets"
}


def text(value):
    return value if isinstance(value, str) else ""


def safe_identifiers(record):

    candidates = [record.get("advisory_id")]

    related = record.get("related_vulnerabilities")

    if isinstance(related, list):
        for entry in related:
            if isinstance(entry, dict):
                candidates.append(entry.get("id"))

    return sorted({
        value.upper()
        for value in candidates
        if isinstance(value, str)
        and len(value) <= 20
        and re.fullmatch(
            r"CVE-\d{4}-\d{4,}",
            value,
            flags=re.IGNORECASE
        )
    })


def map_record(record, asset_identity):

    if not isinstance(record, dict):
        raise ValueError("Invalid canonical finding")

    if not isinstance(asset_identity, dict):
        raise ValueError("Invalid asset identity")

    if asset_identity.get("identity_status") != "CANDIDATE":
        raise ValueError("Asset identity requires review")

    resource_id = asset_identity.get("resource_id")

    if not isinstance(resource_id, str) or not resource_id:
        raise ValueError("Missing asset resource ID")

    if len(resource_id) > 512:
        raise ValueError("Asset resource ID exceeds limit")

    kind = record.get("kind")

    if kind not in DATA_TYPES:
        raise ValueError("Unsupported finding kind")

    identity = build_identity(record)
    intelligence = normalize_record(record)

    stable_key = (
        identity["package_key"]
        if kind == "vulnerability"
        else identity["advisory_key"]
    )

    if not stable_key:
        raise ValueError("Missing vulnerability identity")

    if kind == "vulnerability":

        display_name = " | ".join([
            text(record.get("advisory_id")),
            text(record.get("package_name")),
            text(record.get("package_version"))
        ])

    else:

        display_name = " | ".join([
            text(record.get("rule_id")),
            text(record.get("title"))
        ])

    vulnerability_name = (
        f"veracode:{stable_key}"
    )

    location = (
        "occurrence:" + identity["occurrence_key"]
    )

    risk_factor = RISK_MAP[
        intelligence["severity_normalized"]
    ]

    review_signals = list(
        intelligence.get("review_signals", [])
    )

    review_signals.append(
        "EFFECTIVE_SEVERITY_POLICY_NOT_APPROVED"
    )

    if kind == "vulnerability":
        review_signals.append(
            "CVSS_SOURCE_PRECEDENCE_NOT_APPROVED"
        )

    vulnerability_misc = {
        "source_scanner": "veracode",
        "finding_kind": kind,
        "display_name": display_name,
        "advisory_key": identity["advisory_key"],
        "package_key": identity["package_key"],
        "advisory_id": record.get("advisory_id"),
        "rule_id": record.get("rule_id"),
        "namespace": record.get("namespace"),
        "pkg_name": record.get("package_name"),
        "installed_version": record.get("package_version"),
        "package_type": record.get("package_type"),
        "package_purl": record.get("package_purl")
    }

    finding_misc = {
        "mapper_version": MAPPER_VERSION,
        "source_scanner": "veracode",
        "finding_kind": kind,
        "occurrence_key": identity["occurrence_key"],
        "asset_resource_id": resource_id,
        "asset_revision_key": asset_identity.get(
            "revision_key"
        ),
        "security_intelligence": deepcopy(intelligence),
        "policy_bucket_candidate": POLICY_BUCKETS[kind],
        "policy_evaluation_ready": False
    }

    if kind == "vulnerability":

        finding_misc.update({
            "package_artifact_id": record.get(
                "package_artifact_id"
            ),
            "locations": deepcopy(
                record.get("locations")
            )
        })

    else:

        finding_misc.update({
            "target": record.get("target"),
            "resource": record.get("resource"),
            "start_line": record.get("start_line"),
            "end_line": record.get("end_line"),
            "framework": record.get("framework"),
            "layer": deepcopy(record.get("layer"))
        })

    if kind == "configuration":

        finding_misc.update({
            "message": record.get("message"),
            "status_original": record.get("status"),
            "provider": record.get("provider"),
            "service": record.get("service")
        })

    if kind == "secret":

        finding_misc["category"] = record.get(
            "category"
        )

    return {
        "mapper_version": MAPPER_VERSION,
        "asset_resource_id": resource_id,

        "vulnerability": {
            "data_type": DATA_TYPES[kind],
            "vulnerability_name": vulnerability_name,
            "risk_factor": risk_factor,
            "cves": safe_identifiers(record),

            # No arbitrary source precedence.
            "cvss_score": None,

            "description": (
                text(record.get("description"))
                if kind != "secret" else ""
            ),

            "solution": (
                text(record.get("remediation"))
                if kind != "secret" else ""
            ),

            # Unresolved exploitability must not
            # be converted into a false assertion.
            "exploit_available": None,

            "vulnerability_misc": vulnerability_misc
        },

        "finding": {
            "location": location,
            "finding_misc": finding_misc,

            # Lifecycle/result mapping is not yet approved.
            "tool_output": "",
            "result": ""
        },

        "review_signals": sorted(set(review_signals)),

        "validation": "REVIEW_REQUIRED",
        "backend_callable": False,
        "backend_validated": False,
        "persistence_approved": False,
        "upload_approved": False,
        "production_ready": False
    }
