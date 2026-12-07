import json
import hashlib
from pathlib import Path
from collections import defaultdict, Counter

ROOT = Path.cwd()

SOURCE = ROOT / "veracode/container/node12-remote-v1.json"
NATIVE = ROOT / "accuknox/container/node12-remote.json"

OUTPUT = ROOT / "engineering-poc/transformed/veracode-container-trivy-poc.json"
REPORT = ROOT / "engineering-poc/validation/container-transformation-report.json"

raw = json.loads(SOURCE.read_text())
native = json.loads(NATIVE.read_text())

matches = raw["vulnerabilities"]["matches"]
distro = raw["vulnerabilities"]["linux_distro"]

groups = defaultdict(list)
severity_counts = Counter()
warnings = Counter()

severity_map = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "NEGLIGIBLE": "INFORMATIONAL",
    "UNKNOWN": "UNKNOWN",
}

status_map = {
    "fixed": "fixed",
    "not-fixed": "affected",
    "wont-fix": "will_not_fix",
}

image_name = native["ArtifactName"]

layer_map = {
    x["DiffID"]: x["Digest"]
    for x in native["Metadata"].get("Layers", [])
    if x.get("DiffID") and x.get("Digest")
}

for match in matches:
    artifact = match["artifact"]
    vuln = match["vulnerability"]

    pkg_type = artifact.get("type", "")
    name = artifact["name"]
    version = artifact["version"]
    original_id = vuln["id"]

    severity = severity_map.get(
        vuln.get("severity", ""), "UNKNOWN"
    )

    severity_counts[severity] += 1

    locations = artifact.get("locations") or []
    location = locations[0] if locations else {}

    related = match.get("relatedVulnerabilities") or []

    cve_aliases = sorted({
        r["id"] for r in related
        if r.get("id", "").startswith("CVE-")
    })

    primary_id = original_id

    if not original_id.startswith("CVE-"):
        if len(cve_aliases) == 1:
            primary_id = cve_aliases[0]
        elif len(cve_aliases) > 1:
            warnings["ambiguous_cve_alias"] += 1

    fix = vuln.get("fix") or {}

    cwes = sorted({
        c["cwe"] for c in vuln.get("cwes", [])
        if c.get("cwe")
    })

    references = sorted(set(vuln.get("urls") or []))

    entry = {
        "VulnerabilityID": primary_id,
        "PkgID": f"{name}@{version}",
        "PkgName": name,
        "PkgPath": location.get("path", "").lstrip("/"),
        "PkgIdentifier": {
            "PURL": artifact.get("purl", "")
        },
        "InstalledVersion": version,
        "FixedVersion": ", ".join(fix.get("versions") or []),
        "Status": status_map.get(fix.get("state"), "unknown"),
        "Severity": severity,
        "Title": original_id,
        "Description": vuln.get("description", ""),
        "CweIDs": cwes,
        "References": references,
        "PrimaryURL": vuln.get("dataSource", ""),
        "VeracodeOriginal": {
            "VulnerabilityID": original_id,
            "Severity": vuln.get("severity"),
            "Namespace": vuln.get("namespace"),
            "CVSS": vuln.get("cvss"),
            "EPSS": vuln.get("epss"),
            "Risk": vuln.get("risk"),
            "Fix": fix,
            "CVEAliases": cve_aliases,
            "ArtifactID": artifact.get("id"),
            "Locations": locations,
            "CustomerPolicyResult": match.get("customerPolicyResult"),
            "RelatedVulnerabilities": related,
        }
    }

    if primary_id != original_id:
        entry["VendorIDs"] = [original_id]

    layer_id = location.get("layerID")

    if layer_id in layer_map:
        entry["Layer"] = {
            "DiffID": layer_id,
            "Digest": layer_map[layer_id],
        }
    elif layer_id:
        warnings["unmapped_layer"] += 1

    if vuln.get("cvss"):
        warnings["cvss_requires_source_aware_mapping"] += 1

    if pkg_type == "deb":
        key = (
            f"{image_name} ({distro['name']} {distro['version']})",
            "os-pkgs",
            "debian",
        )
    elif pkg_type == "npm":
        key = ("Node.js", "lang-pkgs", "node-pkg")
    elif pkg_type == "binary":
        key = ("Node.js binary", "lang-pkgs", "binary")
    else:
        key = (pkg_type, "lang-pkgs", pkg_type)
        warnings["unclassified_package_type"] += 1

    groups[key].append(entry)

results = [
    {
        "Target": target,
        "Class": result_class,
        "Type": result_type,
        "Vulnerabilities": vulnerabilities,
    }
    for (target, result_class, result_type), vulnerabilities
    in groups.items()
]

output = {
    "SchemaVersion": 2,
    "ArtifactName": image_name,
    "ArtifactType": "container_image",
    "Metadata": native["Metadata"],
    "Results": results,
    "TransformationProvenance": {
        "OriginalScanner": "Veracode CLI",
        "Adapter": "Veracode-to-Trivy-PoC",
        "ImageMetadataSource": str(NATIVE.relative_to(ROOT)),
        "SourceSHA256": hashlib.sha256(
            SOURCE.read_bytes()
        ).hexdigest(),
        "SourceDescriptor": raw["vulnerabilities"].get("descriptor"),
    },
    "VeracodeUnmappedSections": {
        "configs": raw.get("configs", []),
        "secrets": raw.get("secrets", []),
        "policy-passed": raw.get("policy-passed"),
    }
}

output_count = sum(
    len(r["Vulnerabilities"]) for r in results
)

assert output_count == len(matches), "Finding count mismatch"

report = {
    "input_vulnerability_matches": len(matches),
    "output_vulnerability_records": output_count,
    "dropped_vulnerability_records": len(matches) - output_count,
    "result_groups": {
        r["Type"]: len(r["Vulnerabilities"])
        for r in results
    },
    "normalized_severity": dict(severity_counts),
    "unmapped_configurations": len(raw.get("configs") or []),
    "unmapped_secrets": len(raw.get("secrets") or []),
    "warnings": dict(warnings),
    "backend_ingestion_validated": False,
}

OUTPUT.write_text(json.dumps(output, indent=2))
REPORT.write_text(json.dumps(report, indent=2))

print(json.dumps(report, indent=2))
print(f"\nOutput: {OUTPUT}")
print(f"Report: {REPORT}")
