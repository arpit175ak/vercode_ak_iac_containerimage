"""
Schema-resilient finding identity adapter.

Local engineering PoC.
No backend or database dependencies.
"""

from copy import deepcopy

from finding_identity import build_identity as legacy_identity

IDENTITY_VERSION = "0.2.0-poc"


def normalize_layer(layer):
    if layer is None:
        return None

    if isinstance(layer, dict) and not layer:
        return None

    if isinstance(layer, dict):
        return deepcopy(layer)

    raise ValueError(
        "Unsupported layer metadata structure"
    )


def build_identity(record):
    if not isinstance(record, dict):
        raise ValueError("Finding must be an object")

    candidate = deepcopy(record)

    if candidate.get("kind") in (
        "configuration", "secret"
    ):
        candidate["layer"] = normalize_layer(
            candidate.get("layer")
        )

    result = legacy_identity(candidate)

    result["identity_version"] = IDENTITY_VERSION

    return result
