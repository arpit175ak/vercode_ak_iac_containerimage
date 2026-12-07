import hashlib
import json

IDENTITY_VERSION = "0.1.0-poc"


def stable_hash(parts):
    encoded = json.dumps(
        parts,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False
    ).encode("utf-8")

    return hashlib.sha256(encoded).hexdigest()


def required_text(record, field):
    value = record.get(field)

    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Missing or invalid field: {field}")

    return value


def build_identity(record, scanner="veracode"):
    kind = required_text(record, "kind")

    if kind == "vulnerability":

        advisory = [
            scanner,
            kind,
            required_text(record, "namespace"),
            required_text(record, "advisory_id")
        ]

        package = advisory + [
            required_text(record, "package_name"),
            required_text(record, "package_version"),
            required_text(record, "package_type"),
            record.get("package_purl")
        ]

        occurrence = package + [
            required_text(record, "package_artifact_id")
        ]

    elif kind == "configuration":

        advisory = [
            scanner,
            kind,
            required_text(record, "namespace"),
            required_text(record, "rule_id")
        ]

        package = None

        occurrence = advisory + [
            required_text(record, "target"),
            record.get("resource"),
            record.get("start_line"),
            record.get("end_line"),
            record.get("layer")
        ]

    elif kind == "secret":

        advisory = [
            scanner,
            kind,
            required_text(record, "rule_id")
        ]

        package = None

        occurrence = advisory + [
            required_text(record, "target"),
            record.get("start_line"),
            record.get("end_line"),
            record.get("layer")
        ]

    else:
        raise ValueError(f"Unsupported finding kind: {kind}")

    return {
        "identity_version": IDENTITY_VERSION,
        "kind": kind,
        "advisory_key": stable_hash(advisory),
        "package_key": stable_hash(package) if package else None,
        "occurrence_key": stable_hash(occurrence)
    }
