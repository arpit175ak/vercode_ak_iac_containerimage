#!/usr/bin/env python3

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath

ROOT = Path("engineering-poc")

SOURCE = Path("veracode/iac/awsgoat-repo-v1.json")
REFERENCE = Path("accuknox/iac/awsgoat-repo.json")

OUT = ROOT / "transformed"
VALIDATION = ROOT / "validation"

OUT.mkdir(parents=True, exist_ok=True)
VALIDATION.mkdir(parents=True, exist_ok=True)

FRAMEWORKS = {
    "Terraform Security Check": "terraform",
    "Dockerfile Security Check": "dockerfile",
}

def write_json(path, data):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(
        json.dumps(data, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    temporary.replace(path)

raw = SOURCE.read_bytes()
source = json.loads(raw)
native = json.loads(REFERENCE.read_text())

if not isinstance(source, dict):
    raise ValueError("Unsupported Veracode root schema")

configs = source.get("configs")

if not isinstance(configs, list):
    raise ValueError("Missing or invalid configs array")

if not isinstance(native, list) or not native:
    raise ValueError("Invalid Checkov reference artifact")

details = native[-1].get("details")

if not isinstance(details, dict):
    raise ValueError("Missing repository metadata")

if not details.get("repo") or not details.get("branch"):
    raise ValueError("Missing repository or branch")

groups = defaultdict(list)
canonical = []
quarantine = []
warnings = Counter()

for index, finding in enumerate(configs):

    metadata = finding.get("CauseMetadata") or {}
    code = metadata.get("Code") or {}
    lines = code.get("Lines") or []

    rule_id = finding.get("ID")
    title = finding.get("Title")
    target = finding.get("Target")
    severity = finding.get("Severity")
    status = finding.get("Status")
    resource = metadata.get("Resource")
    start = metadata.get("StartLine")
    end = metadata.get("EndLine")

    framework = FRAMEWORKS.get(finding.get("Type"))

    canonical.append({
        "source_index": index,
        "scanner": "veracode",
        "category": "iac_configuration",
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "status": status,
        "target": target,
        "resource": resource,
        "start_line": start,
        "end_line": end,
        "framework": framework,
        "description": finding.get("Description"),
        "resolution": finding.get("Resolution"),
        "primary_url": finding.get("PrimaryURL"),
        "references": finding.get("References"),
        "customer_policy_result": finding.get(
            "customerPolicyResult"
        ),
    })

    reasons = []

    if not rule_id or not title or not target:
        reasons.append("missing_required_identity")

    if not framework:
        reasons.append("unsupported_framework")

    if status != "FAIL":
        reasons.append("unsupported_status")

    if (
        type(start) is not int
        or type(end) is not int
        or start < 1
        or end < start
    ):
        reasons.append("missing_or_invalid_line_range")

    if not resource:
        reasons.append("missing_resource")

    if not lines:
        warnings["missing_code_evidence"] += 1

    if target:
        path = PurePosixPath(target)

        if path.is_absolute() or ".." in path.parts:
            reasons.append("unsafe_or_unsupported_path")

    if reasons:
        quarantine.append({
            "source_index": index,
            "rule_id": rule_id,
            "target": target,
            "severity": severity,
            "reasons": reasons,
        })
        continue

    # Code evidence deliberately omitted from the compatibility
    # artifact until secret-redaction requirements are agreed.
    code_block = []

    groups[framework].append({
        "check_id": rule_id,
        "check_name": title,
        "check_result": {"result": "FAILED"},
        "file_path": "/" + target,
        "file_abs_path": "/poc/workdir/" + target,
        "file_line_range": [start, end],
        "resource": resource,
        "code_block": code_block,
        "guideline": None,

        # Preserved in JSON; existing Checkov parser does
        # not consume these fields for enrichment.
        "severity": severity,
        "description": finding.get("Description"),
        "VeracodeOriginal": {
            "rule_id": rule_id,
            "severity": severity,
            "resolution": finding.get("Resolution"),
            "primary_url": finding.get("PrimaryURL"),
            "source_index": index,
        },
    })

artifact = []

for framework, findings in sorted(groups.items()):
    artifact.append({
        "check_type": framework,
        "results": {
            "failed_checks": findings,
        },
    })

artifact.append({"details": details})

converted = sum(len(group) for group in groups.values())

assert len(configs) == converted + len(quarantine)
assert len(canonical) == len(configs)

vulnerabilities = source.get("vulnerabilities") or {}
secrets = source.get("secrets") or []

report = {
    "adapter_version": "0.1.0-poc",
    "source_sha256": hashlib.sha256(raw).hexdigest(),
    "source_scanner": "veracode",
    "destination_parser": "CheckovParser",
    "destination_data_type": "IAC",
    "repository": details["repo"],
    "branch": details["branch"],
    "input_configuration_findings": len(configs),
    "canonical_configuration_findings": len(canonical),
    "converted_configuration_findings": converted,
    "quarantined_configuration_findings": len(quarantine),
    "source_severity_distribution": dict(
        Counter(f.get("Severity") for f in configs)
    ),
    "converted_framework_distribution": {
        framework: len(findings)
        for framework, findings in groups.items()
    },
    "quarantine_reasons": dict(Counter(
        reason
        for item in quarantine
        for reason in item["reasons"]
    )),
    "secrets_not_converted": len(secrets),
    "dependency_matches_not_converted": len(
        vulnerabilities.get("matches") or []
    ),
    "warnings": dict(warnings),
    "limitations": [
        "Original severity not consumed by existing Checkov enrichment",
        "Original description and resolution not consumed by existing enrichment",
        "Code evidence deliberately omitted pending redaction review",
        "Missing resource or line evidence quarantined",
        "Synthetic absolute path used for parser compatibility only",
        "Repository identity may reuse existing asset",
        "Secrets and dependency vulnerabilities require separate routing",
        "CI/CD policy compatibility not validated",
    ],
    "backend_validated": False,
    "production_ready": False,
}

write_json(
    OUT / "veracode-iac-canonical.json",
    canonical,
)

write_json(
    OUT / "veracode-iac-checkov-poc.json",
    artifact,
)

write_json(
    VALIDATION / "iac-quarantined-findings.json",
    quarantine,
)

write_json(
    VALIDATION / "iac-transformation-report.json",
    report,
)

print(json.dumps(report, indent=2))
