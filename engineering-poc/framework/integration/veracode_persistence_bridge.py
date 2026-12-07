"""Local Veracode persistence contract prototype.

Not registered, deployed or approved for backend execution.
"""

from collections import Counter
from copy import deepcopy

from persistence_mapper_v2 import map_record


def prepare_batch(records, asset_identity):

    mapped = [
        map_record(record, asset_identity)
        for record in records
    ]

    keys = set()

    for item in mapped:

        vulnerability = item["vulnerability"]
        finding = item["finding"]

        key = (
            vulnerability["data_type"],
            vulnerability["vulnerability_name"],
            item["asset_resource_id"],
            finding["location"]
        )

        if key in keys:
            raise ValueError("Duplicate finding identity")

        keys.add(key)

        if item["upload_approved"]:
            raise ValueError("Unexpected upload approval")

    return mapped


def exercise_mock_persistence(
    mapped, store, scheme, scan_id, asset_id
):
    """Exercise the observed V2 keyword contract locally."""

    counts = Counter()

    for item in mapped:

        vulnerability = deepcopy(item["vulnerability"])
        finding = deepcopy(item["finding"])

        payload = {
            "scheme": scheme,
            "scan_id": scan_id,
            "asset_id": asset_id,
            **vulnerability,
            **finding
        }

        store(**payload)

        counts[
            finding["finding_misc"]["finding_kind"]
        ] += 1

    return dict(counts)


def build_candidate_payload(item, scheme, scan_id, asset_id):
    """Build a local candidate payload; not approved for live writes."""

    vulnerability = deepcopy(item["vulnerability"])
    finding = deepcopy(item["finding"])

    misc = finding["finding_misc"]
    kind = misc["finding_kind"]

    # Preserve uncertainty separately from the Boolean database field.
    exploitability = vulnerability["exploit_available"]

    if exploitability is None:
        vulnerability["exploit_available"] = False
        misc["exploitability_known"] = False
        misc["exploitability_original"] = None
    elif isinstance(exploitability, bool):
        misc["exploitability_known"] = True
        misc["exploitability_original"] = exploitability
    else:
        raise ValueError("Invalid exploitability value")

    # Map only explicitly observed configuration failure.
    if kind == "configuration":
        status = misc.get("status_original")

        if status == "FAIL":
            finding["result"] = "FAILED"
        else:
            raise ValueError("Unapproved configuration status")

    elif kind in ("vulnerability", "secret"):
        finding["result"] = ""

    else:
        raise ValueError("Unsupported finding category")

    # Preserve source severity for future intelligence reconciliation.
    misc["source_risk_factor"] = vulnerability["risk_factor"]

    # Unknown severity representation requires enum approval.
    if vulnerability["risk_factor"] not in {
        "Critical", "High", "Medium", "Low", "Informational"
    }:
        misc["severity_enum_review_required"] = True

    # Explicit allowlist for secret metadata.
    if kind == "secret":
        allowed = {
            "mapper_version",
            "source_scanner",
            "finding_kind",
            "occurrence_key",
            "asset_resource_id",
            "asset_revision_key",
            "policy_bucket_candidate",
            "policy_evaluation_ready",
            "target",
            "start_line",
            "end_line",
            "category",
            "source_risk_factor",
            "exploitability_known",
            "exploitability_original",
            "severity_enum_review_required"
        }

        finding["finding_misc"] = {
            key: value
            for key, value in misc.items()
            if key in allowed
        }

        original = vulnerability["vulnerability_misc"]

        vulnerability["vulnerability_misc"] = {
            key: original.get(key)
            for key in (
                "source_scanner",
                "finding_kind",
                "rule_id",
                "advisory_key"
            )
        }

        vulnerability["description"] = ""
        vulnerability["solution"] = ""
        finding["tool_output"] = ""

    return {
        "scheme": scheme,
        "scan_id": scan_id,
        "asset_id": asset_id,
        **vulnerability,
        **finding
    }
