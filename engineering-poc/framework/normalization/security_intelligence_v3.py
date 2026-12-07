
"""Version-aware security intelligence normalization."""

import math
from copy import deepcopy

NORMALIZER_VERSION = "0.3.0-poc"

SEVERITY_MAP = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "INFO": "INFORMATIONAL",
    "INFORMATIONAL": "INFORMATIONAL",
    "NEGLIGIBLE": "INFORMATIONAL",
    "UNKNOWN": "UNKNOWN",
    "NOT_AVAILABLE": "UNKNOWN"
}

# Component bounds are version-specific.
# These are preliminary validation limits,
# not full CVSS vector verification.

CVSS_PROFILES = {
    "2.0": {
        "baseScore": (0, 10),
        "impactScore": (0, 10.1),
        "exploitabilityScore": (0, 10)
    },
    "3.0": {
        "baseScore": (0, 10),
        "impactScore": (0, 10),
        "exploitabilityScore": (0, 10)
    },
    "3.1": {
        "baseScore": (0, 10),
        "impactScore": (0, 10),
        "exploitabilityScore": (0, 10)
    },
    "4.0": {
        "baseScore": (0, 10)
    }
}

FIX_STATES = {
    "fixed",
    "not-fixed",
    "wont-fix",
    "unknown"
}


def numeric(value):
    if isinstance(value, bool):
        return False

    if not isinstance(value, (int, float)):
        return False

    try:
        return math.isfinite(value)
    except (OverflowError, ValueError, TypeError):
        return False


def field_state(obj, key):
    if key not in obj:
        return "MISSING"

    value = obj[key]

    if value is None:
        return "NULL"

    if isinstance(value, (str, list, dict)) and not value:
        return "EMPTY"

    return "PRESENT"


def normalize_severity(value):
    if not isinstance(value, str):
        return "UNKNOWN"

    key = value.strip().upper()
    key = key.replace(" ", "_")

    return SEVERITY_MAP.get(key, "UNKNOWN")


def normalize_cvss(entries):

    result = []
    signals = []

    if entries is None:
        return result, signals

    if not isinstance(entries, list):
        return result, ["INVALID_CVSS_STRUCTURE"]

    for entry in entries:

        if not isinstance(entry, dict):
            signals.append("INVALID_CVSS_ENTRY")
            continue

        raw_version = entry.get("version")

        version = (
            str(raw_version).strip()
            if raw_version is not None
            else "UNSPECIFIED"
        )

        profile = CVSS_PROFILES.get(version)

        metrics = entry.get("metrics")

        normalized = {
            "version": version,
            "source": deepcopy(entry.get("source")),
            "source_state": field_state(entry, "source"),
            "base_score": None,
            "original": deepcopy(entry),
            "validation": "PASS"
        }

        entry_signals = []

        if profile is None:
            entry_signals.append(
                "UNSUPPORTED_CVSS_VERSION"
            )

        if not isinstance(metrics, dict):

            entry_signals.append(
                "INVALID_OR_MISSING_CVSS_METRICS"
            )

        else:

            base = metrics.get("baseScore")

            if numeric(base) and 0 <= base <= 10:

                # Unknown versions remain review-only.
                if profile is not None:
                    normalized["base_score"] = base

            else:
                entry_signals.append(
                    "INVALID_OR_MISSING_BASE_SCORE"
                )

            for field in (
                "impactScore",
                "exploitabilityScore"
            ):

                value = metrics.get(field)

                if value is None:
                    continue

                if not numeric(value):
                    entry_signals.append(
                        f"INVALID_NUMERIC_{field}"
                    )
                    continue

                if profile is None or field not in profile:

                    entry_signals.append(
                        f"UNVERIFIED_COMPONENT_{field}"
                    )
                    continue

                lower, upper = profile[field]

                if not lower <= value <= upper:

                    entry_signals.append(
                        f"OUT_OF_RANGE_{field}"
                    )

        if entry_signals:
            normalized["validation"] = "REVIEW_REQUIRED"

        normalized["review_signals"] = entry_signals

        signals.extend(entry_signals)
        result.append(normalized)

    return result, signals


def normalize_fix(value):

    if value is None:
        return {
            "state": "UNSPECIFIED",
            "versions": [],
            "original": None
        }, []

    if not isinstance(value, dict):
        return {
            "state": "UNKNOWN",
            "versions": [],
            "original": deepcopy(value)
        }, ["INVALID_FIX_STRUCTURE"]

    raw_state = value.get("state")

    state = (
        raw_state.strip().lower()
        if isinstance(raw_state, str)
        else ""
    )

    signals = []

    if not state:
        state = "UNSPECIFIED"

    elif state not in FIX_STATES:
        signals.append("UNRECOGNIZED_FIX_STATE")
        state = "UNKNOWN"

    versions = value.get("versions")

    if versions is None:
        versions = []

    elif not isinstance(versions, list):
        signals.append("INVALID_FIX_VERSIONS")
        versions = []

    valid_versions = []

    for version in versions:

        if isinstance(version, str) and version.strip():
            valid_versions.append(version)

        else:
            signals.append("INVALID_FIX_VERSION_ENTRY")

    return {
        "state": state,
        "versions": valid_versions,
        "original": deepcopy(value)
    }, signals


def normalize_record(record):

    if not isinstance(record, dict):
        raise ValueError("Finding must be an object")

    signals = []

    original_severity = record.get("severity_original")

    severity = normalize_severity(original_severity)

    if severity == "UNKNOWN":
        signals.append("SEVERITY_REVIEW_REQUIRED")

    result = {
        "normalizer_version": NORMALIZER_VERSION,
        "kind": record.get("kind"),
        "severity_original": deepcopy(original_severity),
        "severity_normalized": severity,

        # Effective policy severity is deliberately
        # not selected by this normalization layer.
        "severity_effective": None,

        "review_signals": signals
    }

    if record.get("kind") == "vulnerability":

        cvss, cvss_signals = normalize_cvss(
            record.get("cvss")
        )

        fix, fix_signals = normalize_fix(
            record.get("fix")
        )

        signals.extend(cvss_signals)
        signals.extend(fix_signals)

        result.update({
            "cvss": cvss,
            "cvss_state": field_state(record, "cvss"),

            # Source precedence must be explicitly
            # configured before selecting a score.
            "cvss_effective": None,

            "fix": fix,
            "fix_state": field_state(record, "fix"),

            "epss_original": deepcopy(record.get("epss")),
            "epss_state": field_state(record, "epss"),

            "known_exploited_original": deepcopy(
                record.get("known_exploited")
            ),

            "known_exploited_state": field_state(
                record, "known_exploited"
            ),

            "risk_original": deepcopy(record.get("risk")),

            "package_type": deepcopy(
                record.get("package_type")
            ),

            "package_purl": deepcopy(record.get("package_purl"))
        })

    result["validation"] = (
        "REVIEW_REQUIRED" if signals else "PASS"
    )

    return result
