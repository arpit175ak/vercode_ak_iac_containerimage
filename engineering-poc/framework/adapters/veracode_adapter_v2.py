"""
Veracode v1/v2 normalization adapter.
Local engineering PoC only.
No network or database operations.
"""

import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from security.strict_json import loads as strict_loads

ADAPTER_VERSION = "0.2.0-poc"
MAX_BYTES = 100 * 1024 * 1024


def reject_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key detected")
        result[key] = value

    return result


def reject_constant(value):
    raise ValueError("Unsupported JSON numeric constant")


def require_object(value, context):
    if not isinstance(value, dict):
        raise ValueError(f"{context}: expected object")
    return value


def require_array(value, context):
    if not isinstance(value, list):
        raise ValueError(f"{context}: expected array")
    return value


def require_string(value, context):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{context}: expected nonempty string")
    return value


def load_artifact(path):
    with Path(path).open("rb") as f:
        raw = f.read(MAX_BYTES + 1)

    if not raw or len(raw) > MAX_BYTES:
        raise ValueError("Invalid artifact size")

    data = strict_loads(
        raw,
        max_bytes=MAX_BYTES
    )

    return require_object(data, "root"), hashlib.sha256(raw).hexdigest()


def detect_version(data):
    v1 = "policy-passed" in data
    v2 = "policyPassed" in data

    if v1 == v2:
        raise ValueError("Unknown or ambiguous Veracode schema")

    return "v1" if v1 else "v2"


def get_field(record, version, v1, v2):
    expected = v1 if version == "v1" else v2
    alternate = v2 if version == "v1" else v1

    if alternate != expected and alternate in record:
        raise ValueError("Mixed schema field names detected")

    return record.get(expected)


def normalize_policy(record, version):
    policy = record.get("customerPolicyResult")

    if policy is None:
        return None

    policy = require_object(policy, "customerPolicyResult")

    return {
        "status": get_field(policy, version, "Status", "status")
    }


def normalize_config(record, version):
    record = require_object(record, "configuration")

    meta = get_field(
        record, version, "CauseMetadata", "causeMetadata"
    )

    if meta is None:
        meta = {}

    meta = require_object(meta, "cause metadata")

    def field(a, b):
        return get_field(record, version, a, b)

    def evidence(a, b):
        return get_field(meta, version, a, b)

    return {
        "kind": "configuration",
        "rule_id": require_string(field("ID", "id"), "rule ID"),
        "title": field("Title", "title"),
        "severity_original": field("Severity", "severity"),
        "status": field("Status", "status"),
        "description": field("Description", "description"),
        "remediation": field("Resolution", "resolution"),
        "message": field("Message", "message"),
        "namespace": field("Namespace", "namespace"),
        "primary_url": field("PrimaryURL", "primaryUrl"),
        "references": field("References", "references"),
        "query": field("Query", "query"),
        "framework": field("Type", "type"),
        "target": require_string(
            field("Target", "target"), "configuration target"
        ),
        "resource": evidence("Resource", "resource"),
        "provider": evidence("Provider", "provider"),
        "service": evidence("Service", "service"),
        "start_line": evidence("StartLine", "startLine"),
        "end_line": evidence("EndLine", "endLine"),
        "layer": record.get("layer"),
        "policy": normalize_policy(record, version),
        "code_evidence_omitted": True,
    }


def normalize_secret(record, version):
    record = require_object(record, "secret")

    def field(a, b):
        return get_field(record, version, a, b)

    return {
        "kind": "secret",
        "rule_id": require_string(
            field("RuleID", "ruleID"), "secret rule ID"
        ),
        "title": field("Title", "title"),
        "category": field("Category", "category"),
        "severity_original": field("Severity", "severity"),
        "target": require_string(
            field("Target", "target"), "secret target"
        ),
        "start_line": field("StartLine", "startLine"),
        "end_line": field("EndLine", "endLine"),
        "layer": record.get("layer"),
        "policy": normalize_policy(record, version),
        "secret_value_omitted": True,
        "code_evidence_omitted": True,
    }


def normalize_vulnerability(record, version):
    record = require_object(record, "vulnerability match")

    vuln = require_object(
        record.get("vulnerability"), "vulnerability"
    )

    package = require_object(
        record.get("artifact"), "package artifact"
    )

    advisory_id = require_string(
        vuln.get("id"), "advisory ID"
    )

    package_name = require_string(
        package.get("name"), "package name"
    )

    return {
        "kind": "vulnerability",
        "advisory_id": advisory_id,
        "namespace": vuln.get("namespace"),
        "severity_original": vuln.get("severity"),
        "description": vuln.get("description"),
        "data_source": vuln.get("dataSource"),
        "package_name": package_name,
        "package_version": package.get("version"),
        "package_type": package.get("type"),
        "package_purl": package.get("purl"),
        "package_artifact_id": package.get("id"),
        "locations": package.get("locations"),
        "fix": vuln.get("fix"),
        "cvss": vuln.get("cvss"),
        "cwes": vuln.get("cwes"),
        "epss": vuln.get("epss"),
        "risk": vuln.get("risk"),
        "known_exploited": vuln.get("knownExploited"),
        "references": vuln.get("urls"),
        "policy": normalize_policy(record, version),
        "original_vulnerability": vuln,
        "original_package": package,
        "related_vulnerabilities": record.get(
            "relatedVulnerabilities"
        ),
        "match_details": record.get("matchDetails"),
    }


def normalize(data, source_hash, target_type):
    version = detect_version(data)

    vulnerability_section = require_object(
        data.get("vulnerabilities"), "vulnerabilities"
    )

    configs = require_array(data.get("configs"), "configs")
    secrets = require_array(data.get("secrets"), "secrets")

    matches = require_array(
        vulnerability_section.get("matches"),
        "vulnerability matches"
    )

    findings = []

    for item in configs:
        findings.append(normalize_config(item, version))

    for item in secrets:
        findings.append(normalize_secret(item, version))

    for item in matches:
        findings.append(normalize_vulnerability(item, version))

    counts = Counter(f["kind"] for f in findings)

    expected = len(configs) + len(secrets) + len(matches)

    if len(findings) != expected:
        raise ValueError("Finding reconciliation failed")

    return {
        "canonical_schema_version": "0.1.0",
        "adapter_version": ADAPTER_VERSION,
        "source_scanner": "veracode",
        "source_schema_version": version,
        "source_sha256": source_hash,
        "target_type": target_type,
        "policy_result_original": get_field(
            data, version, "policy-passed", "policyPassed"
        ),
        "linux_distribution": get_field(
            vulnerability_section,
            version,
            "linux_distro",
            "linuxDistro"
        ),
        "scanner_descriptor": vulnerability_section.get(
            "descriptor"
        ),
        "counts": {
            "configuration": counts["configuration"],
            "secret": counts["secret"],
            "vulnerability": counts["vulnerability"],
            "total": len(findings),
        },
        "findings": findings,
        "backend_validated": False,
        "production_ready": False,
        "upload_approved": False,
    }



def write_artifact_securely(result, output):

    """Publish a local artifact without replacing an existing file."""

    output = Path(output)

    if not output.parent.is_dir():
        raise FileNotFoundError(
            "Output directory does not exist"
        )

    if os.path.lexists(output):
        raise FileExistsError(
            "Output already exists"
        )

    temporary_path = None

    try:

        fd, name = tempfile.mkstemp(
            prefix=".veracode-artifact-",
            suffix=".tmp",
            dir=output.parent
        )

        temporary_path = Path(name)

        with os.fdopen(
            fd,
            "w",
            encoding="utf-8"
        ) as handle:

            json.dump(
                result,
                handle,
                separators=(",", ":"),
                allow_nan=False
            )

            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())

        # Same-filesystem atomic publication.
        # Unlike os.replace(), link refuses overwrite.
        os.link(temporary_path, output)

    finally:

        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)

    parser.add_argument(
        "--target-type",
        required=True,
        choices=[
            "repository",
            "container_image",
            "iac",
            "container"
        ]
    )

    args = parser.parse_args()

    data, source_hash = load_artifact(args.input)

    result = normalize(
        data, source_hash, args.target_type
    )

    write_artifact_securely(
        result,
        args.output
    )

    print(json.dumps({
        "source_schema": result["source_schema_version"],
        "target_type": result["target_type"],
        "counts": result["counts"],
        "source_sha256": source_hash,
        "output": str(args.output),
        "backend_validated": False,
        "upload_approved": False,
    }, indent=2))


if __name__ == "__main__":

    try:
        main()

    except (
        ValueError,
        TypeError,
        KeyError,
        OSError,
        RecursionError
    ) as exc:

        print(json.dumps({
            "status": "ERROR",
            "error_type": type(exc).__name__,
            "backend_validated": False,
            "upload_approved": False,
            "production_ready": False
        }), file=sys.stderr)

        raise SystemExit(1) from None
