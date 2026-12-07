import sys
from pathlib import Path

FRAMEWORK = Path(__file__).resolve().parents[1]

for directory in (
    "validation",
    "adapters",
    "identity",
    "normalization",
    "persistence",
    "pipeline",
    "policies",
):
    sys.path.insert(0, str(FRAMEWORK / directory))
