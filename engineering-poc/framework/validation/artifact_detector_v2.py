import json
from security.strict_json import loads as strict_loads
import hashlib
import argparse
from pathlib import Path

MAX_ARTIFACT_BYTES = 100 * 1024 * 1024

class ArtifactValidationError(ValueError):
    pass


def reject_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ArtifactValidationError(
                f"Duplicate JSON key: {key}"
            )
        result[key] = value

    return result


def reject_constant(value):
    raise ArtifactValidationError(
        f"Invalid JSON constant: {value}"
    )


def load_artifact(path):
    with Path(path).open("rb") as handle:
        raw = handle.read(MAX_ARTIFACT_BYTES + 1)

    if not raw:
        raise ArtifactValidationError("Empty artifact")

    if len(raw) > MAX_ARTIFACT_BYTES:
        raise ArtifactValidationError(
            "Artifact exceeds configured size limit"
        )

    data = strict_loads(
        raw,
        max_bytes=MAX_ARTIFACT_BYTES
    )

    return data, {
        "size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest()
    }


def detect_format(data):
    if isinstance(data, dict):

        veracode = (
            isinstance(data.get("vulnerabilities"), dict)
            and isinstance(data.get("configs"), list)
            and isinstance(data.get("secrets"), list)
        )

        trivy = (
            isinstance(data.get("Results"), list)
            and isinstance(data.get("ArtifactType"), str)
            and isinstance(data.get("ArtifactName"), str)
        )

        if veracode and trivy:
            raise ArtifactValidationError(
                "Ambiguous artifact format"
            )

        if veracode:
            matches = data["vulnerabilities"].get("matches")

            if not isinstance(matches, list):
                raise ArtifactValidationError(
                    "Invalid vulnerability matches structure"
                )

            counts = {
                "configurations": len(data["configs"]),
                "secrets": len(data["secrets"]),
                "vulnerabilities": len(matches)
            }

            return {
                "format": "veracode-cli-json",
                "native_data_type": None,
                "schema_version": None,
                "record_counts": counts,
                "empty_findings": sum(counts.values()) == 0
            }

        if trivy:
            counts = {
                "vulnerabilities": 0,
                "configurations": 0,
                "secrets": 0
            }

            fields = {
                "Vulnerabilities": "vulnerabilities",
                "Misconfigurations": "configurations",
                "Secrets": "secrets"
            }

            for group in data["Results"]:
                if not isinstance(group, dict):
                    raise ArtifactValidationError(
                        "Invalid Trivy result group"
                    )

                for field, category in fields.items():
                    records = group.get(field)

                    if records is None:
                        continue

                    if not isinstance(records, list):
                        raise ArtifactValidationError(
                            f"Invalid Trivy {field}"
                        )

                    counts[category] += len(records)

            return {
                "format": "trivy-json",
                "native_data_type": "TR",
                "schema_version": data.get("SchemaVersion"),
                "artifact_type": data["ArtifactType"],
                "record_counts": counts,
                "empty_findings": sum(counts.values()) == 0
            }

    if isinstance(data, list) and data:

        checkov_groups = [
            item for item in data
            if isinstance(item, dict)
            and isinstance(item.get("results"), dict)
            and isinstance(item.get("check_type"), str)
        ]

        checkov = (
            len(checkov_groups) == len(data) - 1
            and bool(checkov_groups)
            and isinstance(data[-1], dict)
            and isinstance(data[-1].get("details"), dict)
        )

        legacy_veracode = all(
            isinstance(item, dict)
            and isinstance(item.get("finding_details"), dict)
            and isinstance(
                item["finding_details"].get("cwe"), dict
            )
            for item in data
        )

        if checkov and legacy_veracode:
            raise ArtifactValidationError(
                "Ambiguous artifact format"
            )

        if checkov:
            counts = {}

            for group in checkov_groups:
                framework = group["check_type"]
                findings = group["results"].get("failed_checks", [])

                if not isinstance(findings, list):
                    raise ArtifactValidationError(
                        "Invalid Checkov failed_checks"
                    )

                counts[framework] = (
                    counts.get(framework, 0) + len(findings)
                )

            return {
                "format": "checkov-json",
                "native_data_type": "IAC",
                "schema_version": None,
                "record_counts": counts,
                "empty_findings": sum(counts.values()) == 0
            }

        if legacy_veracode:
            return {
                "format": "veracode-cwe-json",
                "native_data_type": "VERA",
                "schema_version": None,
                "record_counts": {
                    "findings": len(data)
                },
                "empty_findings": False
            }

    raise ArtifactValidationError(
        "Unsupported or unrecognized artifact format"
    )


def inspect_artifact(path):
    data, integrity = load_artifact(path)
    result = detect_format(data)

    return {
        "detector_version": "0.1.0",
        "artifact": str(path),
        **integrity,
        **result,
        "structural_detection": "PASS",
        "full_schema_validation": "NOT_RUN",
        "upload_approved": False,
        "production_ready": False
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("artifact")
    args = parser.parse_args()

    try:
        print(json.dumps(
            inspect_artifact(args.artifact),
            indent=2
        ))
    except (
        ValueError,
        OSError,
        RecursionError
    ) as exc:
        print(json.dumps({
            "structural_detection": "FAIL",
            "error_type": type(exc).__name__,
            "upload_approved": False
        }))
        raise SystemExit(1) from None
