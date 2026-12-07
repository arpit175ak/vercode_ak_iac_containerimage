import hashlib
from security.strict_json import loads as strict_loads
import json
import math
import subprocess
from contextlib import suppress
import os
import re
import stat
import selectors
import signal
import time
import tempfile

from collections import Counter, defaultdict
from pathlib import Path
from typing import TypedDict

ENGINE_VERSION = "0.5.0-poc"

SEVERITIES = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "NEGLIGIBLE": "Negligible",
    "UNKNOWN": "Unknown",
    "INFO": "Info",
    "INFORMATIONAL": "Informational",
}

class PolicySpec(TypedDict):
    filename: str
    id: str
    revision: int
    threshold: set[str]
    aps_severity: float
    cvss_threshold: float | None


POLICIES: dict[str, PolicySpec] = {
    "iac": {
        "filename": "IaC Scan (1).rego",
        "id": "6dbc641d-75ff-43f2-805c-a2fe57b27fe8",
        "revision": 1,
        "threshold": {"MEDIUM", "HIGH", "CRITICAL"},
        "aps_severity": 3.0,
        "cvss_threshold": None,
    },
    "demo": {
        "filename": "demo-policy-scan (1).rego",
        "id": "72ba5853-a4ba-4cd4-a72c-df75d7abd30e",
        "revision": 1,
        "threshold": {"HIGH", "CRITICAL"},
        "aps_severity": 4.0,
        "cvss_threshold": 7.0,
    },
}

APPROVED_SAMPLE_HASHES = {
    "iac": "9b4aea1c0aea7d4fc2203851ec629e31aad3b3554e58b74f0f66f139c4a2a5c2",
    "demo": "c9018e8418266c325dd9003fd52a8193a98c9e8852a29da609b995aa4a025e46",
}


def canonical_json(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
        ensure_ascii=False,
    )


def sha256(value):
    return hashlib.sha256(
        canonical_json(value).encode()
    ).hexdigest()


def required_string(record, field):
    value = record.get(field)

    if not isinstance(value, str) or not value.strip():
        raise ValueError("Invalid required field: " + field)

    return value


def validate_cvss(entries):

    if not isinstance(entries, list):
        raise ValueError("CVSS must be an array")

    output = []

    for entry in entries:

        if not isinstance(entry, dict):
            raise ValueError("Invalid CVSS entry")

        metrics = entry.get("metrics")

        if not isinstance(metrics, dict):
            raise ValueError("Missing CVSS metrics")

        score = metrics.get("baseScore")

        if (
            isinstance(score, bool)
            or not isinstance(score, (int, float))
            or not 0 <= score <= 10
            or not math.isfinite(score)
        ):
            raise ValueError("Invalid CVSS base score")

        # Only fields consumed by the supplied policies.
        output.append({
            "metrics": {
                "baseScore": float(score)
            }
        })

    return output


def normalize(canonical):

    if not isinstance(canonical, dict):
        raise ValueError("Invalid canonical artifact")

    findings = canonical.get("findings")

    if not isinstance(findings, list):
        raise ValueError("Invalid findings array")

    if not findings:
        raise ValueError("Empty scan completeness unverified")

    configs = defaultdict(list)
    secrets = defaultdict(list)
    vulnerabilities = []

    counts: Counter[str] = Counter()
    review: Counter[str] = Counter()

    for record in findings:

        if not isinstance(record, dict):
            raise ValueError("Invalid finding record")

        kind = required_string(record, "kind")
        severity = required_string(
            record, "severity_original"
        )

        if severity not in SEVERITIES:
            raise ValueError("Unsupported severity")

        counts[kind] += 1

        if severity == "UNKNOWN":
            review["unknown_severity"] += 1

        if kind == "configuration":

            configs[
                required_string(record, "target")
            ].append({
                "ID": required_string(record, "rule_id"),
                "Title": required_string(record, "title"),
                "Severity": severity,
                "PrimaryURL": required_string(
                    record, "primary_url"
                ),
            })

        elif kind == "secret":

            secrets[
                required_string(record, "target")
            ].append({
                "RuleID": required_string(record, "rule_id"),
                "Title": required_string(record, "title"),
                "Severity": severity,
            })

        elif kind == "vulnerability":

            cvss = validate_cvss(record.get("cvss"))

            if not cvss:
                review["cvss_unavailable"] += 1

            vulnerabilities.append({
                "vulnerability": {
                    "id": required_string(
                        record, "advisory_id"
                    ),
                    "dataSource": required_string(
                        record, "data_source"
                    ),
                    "severity": SEVERITIES[severity],
                    "cvss": cvss,
                }
            })

        else:
            raise ValueError("Unsupported finding kind")

    output = {
        "configs": {
            "Results": [
                {
                    "Target": target,
                    "Misconfigurations": records
                }
                for target, records in sorted(configs.items())
            ]
        },
        "secrets": {
            "Results": [
                {
                    "Target": target,
                    "Secrets": records
                }
                for target, records in sorted(secrets.items())
            ]
        },
        "vulnerabilities": {
            "matches": vulnerabilities
        }
    }

    output_count = (
        sum(len(v) for v in configs.values())
        + sum(len(v) for v in secrets.values())
        + len(vulnerabilities)
    )

    if output_count != len(findings):
        raise ValueError("Policy reconciliation failed")

    return output, {
        "input_records": len(findings),
        "output_records": output_count,
        "counts": dict(counts),
        "review_signals": dict(review),
        "policy_input_sha256": sha256(output),
        "raw_secret_match_copied": False,
        "code_evidence_copied": False,
        "validation": "PASS",
    }


def reference_evaluate(data, policy_name):

    spec = POLICIES[policy_name]
    issues = {}

    def add(msg, rule, aps, ident, source, score, severity):

        issue = {
            "msg": msg,
            "ruleType": rule,
            "apsSeverity": aps,
            "id": ident,
            "dataSource": source,
            "baseScore": score,
            "severity": severity,
        }

        # Match Rego set semantics.
        issues[semantic_key(issue)] = issue

    threshold = spec["threshold"]
    aps = spec["aps_severity"]

    for group in data["configs"]["Results"]:

        for record in group["Misconfigurations"]:

            severity = record["Severity"]

            if severity in threshold:

                add(
                    f"Found {severity} issues in infrastructure as code: "
                    f'{group["Target"]}: {record["Title"]}',
                    "MAX_SEVERITY",
                    aps,
                    record["ID"],
                    record["PrimaryURL"],
                    aps,
                    severity,
                )

    for group in data["secrets"]["Results"]:

        for record in group["Secrets"]:

            severity = record["Severity"]

            if severity in threshold:

                add(
                    f"Found {severity} issues in infrastructure as code: "
                    f'{group["Target"]}: {record["Title"]}',
                    "MAX_SEVERITY",
                    aps,
                    record["RuleID"],
                    group["Target"],
                    aps,
                    severity,
                )

    for match in data["vulnerabilities"]["matches"]:

        record = match["vulnerability"]
        severity = record["severity"]
        ident = record["id"]
        source = record["dataSource"]

        if severity.upper() in threshold:

            add(
                f"Found {severity} software vulnerability: {ident}",
                "MAX_SEVERITY",
                aps,
                ident,
                source,
                aps,
                severity,
            )

        minimum = spec["cvss_threshold"]

        if minimum is not None:

            for entry in record["cvss"]:

                score = entry["metrics"]["baseScore"]

                if score >= minimum:

                    add(
                        f"Found {severity} software vulnerability: "
                        f"{ident}, baseScore: {score:.1f}",
                        "CVSS",
                        minimum,
                        ident,
                        source,
                        score,
                        severity,
                    )

    return {
        "policyPassed": not issues,
        "issuesCount": len(issues),
        "issues": list(issues.values()),
    }


def semantic_key(issue):

    # JSON numeric equality: 7 and 7.0 represent
    # the same numeric value in this policy contract.
    result = dict(issue)

    for field in ("apsSeverity", "baseScore"):
        result[field] = float(result[field])

    return canonical_json(result)



OPA_TIMEOUT_SECONDS = 30
OPA_STDOUT_LIMIT = 32 * 1024 * 1024
OPA_STDERR_LIMIT = 1024 * 1024


def trusted_opa():
    configured = os.environ.get("VERACODE_OPA_PATH")
    expected = os.environ.get("VERACODE_OPA_SHA256")

    if not configured or not expected:
        raise ValueError("OPA trust configuration missing")

    if re.fullmatch(r"[0-9a-f]{64}", expected) is None:
        raise ValueError("Invalid OPA checksum configuration")

    path = Path(configured)

    if not path.is_absolute():
        raise ValueError("OPA requires an absolute path")

    path = path.resolve(strict=True)

    metadata = path.stat()

    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError("OPA is not a regular file")

    if metadata.st_uid not in {0, os.getuid()}:
        raise ValueError("Untrusted OPA executable owner")

    if metadata.st_mode & 0o022:
        raise ValueError("Writable OPA executable")

    if not os.access(path, os.X_OK):
        raise ValueError("OPA is not executable")

    for parent in path.parents:
        parent_metadata = parent.stat()

        if parent_metadata.st_uid not in {0, os.getuid()}:
            raise ValueError("Untrusted executable directory owner")

        if parent_metadata.st_mode & 0o002:
            raise ValueError("World-writable executable directory")

    checksum = hashlib.sha256()

    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            checksum.update(chunk)

    if checksum.hexdigest() != expected:
        raise ValueError("OPA executable integrity mismatch")

    return str(path)


def run_opa(arguments, working_directory):
    executable = trusted_opa()

    environment = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
        "HOME": str(working_directory),
        "TMPDIR": str(working_directory),
    }

    process = subprocess.Popen(
        [executable, *arguments],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=working_directory,
        env=environment,
        shell=False,
        close_fds=True,
        start_new_session=True,
    )

    stdout = bytearray()
    stderr = bytearray()

    deadline = time.monotonic() + OPA_TIMEOUT_SECONDS

    try:
        with selectors.DefaultSelector() as selector:

            if process.stdout is None or process.stderr is None:
                raise RuntimeError("OPA output streams unavailable")

            selector.register(
                process.stdout,
                selectors.EVENT_READ,
                (stdout, OPA_STDOUT_LIMIT)
            )

            selector.register(
                process.stderr,
                selectors.EVENT_READ,
                (stderr, OPA_STDERR_LIMIT)
            )

            while selector.get_map():

                remaining = deadline - time.monotonic()

                if remaining <= 0:
                    raise TimeoutError("OPA execution timed out")

                events = selector.select(timeout=remaining)

                for key, _ in events:

                    buffer, limit = key.data

                    chunk = os.read(key.fd, 65536)

                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue

                    if len(buffer) + len(chunk) > limit:
                        raise ValueError("OPA output limit exceeded")

                    buffer.extend(chunk)

        remaining = deadline - time.monotonic()

        if remaining <= 0:
            raise TimeoutError("OPA execution timed out")

        returncode = process.wait(timeout=remaining)

        if returncode != 0:
            raise RuntimeError("OPA execution failed")

        return stdout.decode("utf-8", errors="strict")

    finally:

        # Also terminate descendants that remain in the process group.
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)

        process.wait()

        if process.stdout is not None:
            process.stdout.close()

        if process.stderr is not None:
            process.stderr.close()


def evaluate(canonical, policy_name, policy_dir):

    result = {
        "engine_version": ENGINE_VERSION,
        "policy": policy_name,
        "status": "ERROR",
        "blocking": True,
        "production_ready": False,
        "backend_validated": False,
        "upload_approved": False,
    }

    try:

        spec = POLICIES[policy_name]

        data, normalization = normalize(canonical)

        policy_file = Path(policy_dir) / spec["filename"]
        policy_bytes = policy_file.read_bytes()

        policy_hash = hashlib.sha256(
            policy_bytes
        ).hexdigest()

        if policy_hash != APPROVED_SAMPLE_HASHES[policy_name]:
            raise ValueError("Unrecognized policy content")

        with tempfile.TemporaryDirectory(
            prefix="veracode-policy-"
        ) as tmp:

            input_path = Path(tmp) / "input.json"
            rego_path = Path(tmp) / "policy.rego"

            input_path.write_text(canonical_json(data))
            rego_path.write_bytes(policy_bytes)

            response_text = run_opa(
                [
                    "eval",
                    "--strict",
                    "--strict-builtin-errors",
                    "--format", "json",
                    "--data", str(rego_path),
                    "--input", str(input_path),
                    "data.main.policy",
                ],
                tmp
            )

        response = strict_loads(
            response_text,
            max_bytes=32 * 1024 * 1024
        )

        rows = response.get("result")

        if not isinstance(rows, list) or len(rows) != 1:
            raise ValueError("Undefined or ambiguous OPA result")

        expressions = rows[0]["expressions"]

        if len(expressions) != 1:
            raise ValueError("Invalid expression count")

        decision = expressions[0]["value"]

        if decision["policyId"] != spec["id"]:
            raise ValueError("Policy ID mismatch")

        if (
            type(decision["policyRevision"]) is not int
            or decision["policyRevision"] != spec["revision"]
        ):
            raise ValueError("Policy revision mismatch")

        if type(decision["policyPassed"]) is not bool:
            raise ValueError("Invalid policy decision")

        if type(decision["issuesCount"]) is not int:
            raise ValueError("Invalid policy issue count")

        if not isinstance(decision["issues"], list):
            raise ValueError("Invalid policy issue list")

        if decision["issuesCount"] != len(decision["issues"]):
            raise ValueError("Policy issue count mismatch")

        if decision["policyPassed"] != (
            decision["issuesCount"] == 0
        ):
            raise ValueError("Inconsistent policy decision")

        reference = reference_evaluate(data, policy_name)

        actual_issues = {
            semantic_key(i) for i in decision["issues"]
        }

        expected_issues = {
            semantic_key(i) for i in reference["issues"]
        }

        def structured_key(issue):

            item = dict(issue)

            message = item.pop("msg", None)

            if not isinstance(message, str) or not message:
                raise ValueError("Invalid policy message")

            return semantic_key(item)

        actual_structured = Counter(
            structured_key(i)
            for i in decision["issues"]
        )

        expected_structured = Counter(
            structured_key(i)
            for i in reference["issues"]
        )

        if (
            actual_structured != expected_structured
            or decision["policyPassed"] != reference["policyPassed"]
            or decision["issuesCount"] != reference["issuesCount"]
        ):
            raise ValueError("Policy semantic mismatch")

        message_difference_count = len(
            actual_issues - expected_issues
        )

        result["message_verification"] = {
            "status": (
                "EXACT_MATCH"
                if actual_issues == expected_issues
                else "PRESENTATION_DIFFERENCE"
            ),
            "opa_only_objects": message_difference_count,
            "reference_only_objects": len(
                expected_issues - actual_issues
            ),
            "structured_equivalence": True,
            "authoritative_message_source": "OPA",
            "message_equivalence_claimed": False,
        }

        review = normalization["review_signals"]

        source_status = (
            "PASS" if decision["policyPassed"] else "FAIL"
        )

        # Local conservative bridge:
        # an otherwise passing decision with unknown severity,
        # or missing CVSS for a CVSS-based policy, requires review.
        unresolved = bool(
            review.get("unknown_severity")
            or (
                spec["cvss_threshold"] is not None
                and review.get("cvss_unavailable")
            )
        )

        status = source_status

        if source_status == "PASS" and unresolved:
            status = "REVIEW_REQUIRED"

        result.update({
            "status": status,
            "blocking": status != "PASS",
            "rego_decision": source_status,
            "policy_id": decision["policyId"],
            "policy_revision": decision["policyRevision"],
            "policy_sha256": policy_hash,
            "source_sha256": canonical.get("source_sha256"),
            "normalization": normalization,
            "issues_count": decision["issuesCount"],
            "issue_types": dict(Counter(
                i["ruleType"] for i in decision["issues"]
            )),
            "semantic_verification": "PASS",
            "decision_sha256": sha256({
                "policy_sha256": policy_hash,
                "policy_input_sha256":
                    normalization["policy_input_sha256"],
                "issues": sorted(actual_issues),
                "decision": source_status,
            }),
            "cicd_bridge_candidate": {
                "status": (
                    "pass" if status == "PASS"
                    else "fail" if status == "FAIL"
                    else "error"
                ),
                "action": (
                    None if status == "PASS" else "block"
                ),
                "authoritative": False,
                "backend_write_performed": False,
            },
        })

    except Exception as exc:

        # Do not expose raw scanner content or subprocess stderr.
        result["error_type"] = type(exc).__name__
        result["status"] = "ERROR"
        result["blocking"] = True
        result["cicd_bridge_candidate"] = {
            "status": "error",
            "action": "block",
            "authoritative": False,
            "backend_write_performed": False,
        }

    return result
