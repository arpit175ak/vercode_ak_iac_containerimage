import csv
import json
from pathlib import Path
from collections import defaultdict, Counter

base = Path("engineering-poc")
mapping_dir = base / "mapping"
report_dir = base / "reports"
report_dir.mkdir(exist_ok=True)

with open(mapping_dir / "iac-rule-candidates.csv") as f:
    mappings = defaultdict(dict)
    for row in csv.DictReader(f):
        mappings[row["veracode_id"]][
            row["accuknox_id"]
        ] = row["confidence"]

enrichment_rows = json.loads(
    (mapping_dir /
     "accuknox-iac-severity-enrichment.json").read_text()
)

severity_sets = defaultdict(set)

for row in enrichment_rows:
    severity_sets[row["check_id"]].add(
        row["severity"] or "NOT_AVAILABLE"
    )

enrichment = {
    key: next(iter(values)) if len(values) == 1
    else "AMBIGUOUS"
    for key, values in severity_sets.items()
}

def read_tsv(filename):
    with open(mapping_dir / filename) as f:
        return list(csv.reader(f, delimiter="\t"))

veracode = read_tsv(
    "veracode-iac-finding-identities.tsv"
)

accuknox_all = read_tsv(
    "accuknox-iac-finding-identities.tsv"
)

# Compare Terraform and Dockerfile configurations only.
accuknox = [
    row for row in accuknox_all
    if row[7] in {"terraform", "dockerfile"}
]

def normalize_path(value):
    return value.lstrip("/")

def location_match(v, a):
    if normalize_path(v[1]) != normalize_path(a[1]):
        return None

    if v[2] and a[2] and v[2] != a[2]:
        return None

    if (
        v[2] and a[2]
        and v[2] == a[2]
        and all([v[3], v[4], a[3], a[4]])
        and v[3:5] == a[3:5]
    ):
        return "exact_resource_and_range"

    if v[2] and a[2] and v[2] == a[2]:
        return "same_resource_review_range"

    if all([v[3], v[4], a[3], a[4]]):
        vs, ve = int(v[3]), int(v[4])
        ass, ae = int(a[3]), int(a[4])

        if max(vs, ass) <= min(ve, ae):
            return "overlapping_range_review"

    return "same_file_review"

candidates = []

for vi, v in enumerate(veracode):
    for ai, a in enumerate(accuknox):
        confidence = mappings.get(v[0], {}).get(a[0])

        if not confidence:
            continue

        location = location_match(v, a)

        if not location:
            continue

        candidates.append({
            "veracode_index": vi,
            "accuknox_index": ai,
            "veracode_rule": v[0],
            "accuknox_rule": a[0],
            "file": normalize_path(v[1]),
            "veracode_resource": v[2],
            "accuknox_resource": a[2],
            "veracode_lines": v[3:5],
            "accuknox_lines": a[3:5],
            "veracode_severity": v[5],
            "accuknox_raw_severity": a[5],
            "accuknox_enriched_severity":
                enrichment.get(a[0], "NOT_AVAILABLE"),
            "rule_confidence": confidence,
            "location_match": location,
        })

strong_exact = [
    row for row in candidates
    if row["rule_confidence"] == "strong"
    and row["location_match"] ==
        "exact_resource_and_range"
]

v_counts = Counter(
    row["veracode_index"] for row in strong_exact
)

a_counts = Counter(
    row["accuknox_index"] for row in strong_exact
)

# Only unambiguous one-to-one matches enter this metric.
matches = [
    row for row in strong_exact
    if v_counts[row["veracode_index"]] == 1
    and a_counts[row["accuknox_index"]] == 1
]

matched_v = {row["veracode_index"] for row in matches}
matched_a = {row["accuknox_index"] for row in matches}

severity_differences = [
    row for row in matches
    if row["accuknox_enriched_severity"]
        not in {"NOT_AVAILABLE", "AMBIGUOUS"}
    and row["veracode_severity"]
        != row["accuknox_enriched_severity"]
]

summary = {
    "veracode_configuration_findings": len(veracode),
    "accuknox_configuration_findings": len(accuknox),
    "excluded_accuknox_other_categories":
        len(accuknox_all) - len(accuknox),
    "candidate_pairs": len(candidates),
    "strong_exact_one_to_one_matches": len(matches),
    "veracode_not_yet_matched":
        len(veracode) - len(matched_v),
    "accuknox_not_yet_matched":
        len(accuknox) - len(matched_a),
    "observed_severity_differences":
        len(severity_differences),
    "provisional_veracode_match_pct":
        round(100 * len(matches) / len(veracode), 2),
    "provisional_accuknox_match_pct":
        round(100 * len(matches) / len(accuknox), 2),
    "final_coverage_validated": False,
    "production_ready": False
}

outputs = {
    "iac-comparison-summary.json": summary,
    "iac-candidate-pairs.json": candidates,
    "iac-strong-exact-matches.json": matches,
    "iac-severity-differences.json": severity_differences,
    "iac-veracode-unmatched.json": [
        row for i, row in enumerate(veracode)
        if i not in matched_v
    ],
    "iac-accuknox-unmatched.json": [
        row for i, row in enumerate(accuknox)
        if i not in matched_a
    ]
}

for filename, data in outputs.items():
    (report_dir / filename).write_text(
        json.dumps(data, indent=2)
    )

print(json.dumps(summary, indent=2))
