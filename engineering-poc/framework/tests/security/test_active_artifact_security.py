import pytest
from artifact_detector_v2 import load_artifact
from veracode_adapter_v2 import load_artifact as adapter_load

LOADERS = [load_artifact, adapter_load]

INVALID_ARTIFACTS = [
    b"",
    b" ",
    b"{",
    b"[",
    b'{"a":}',
    b'{"a":1,}',
    b'{"a":1,"a":2}',
    b'{"a":{"b":1,"b":2}}',
    b'{"value":NaN}',
    b'{"value":Infinity}',
    b'{"value":-Infinity}',
    b'{"value":undefined}',
    b'{"value":True}',
    b'{"value":None}',
    b'{"a":1}{"b":2}',
    b'{"a":1} trailing',
    bytes([255, 254, 253]),
    bytes([0, 0, 0]),
]

@pytest.mark.parametrize("loader", LOADERS)
@pytest.mark.parametrize("payload", INVALID_ARTIFACTS)
def test_invalid_artifact_rejected(loader, payload, tmp_path):
    artifact = tmp_path / "artifact.json"
    artifact.write_bytes(payload)

    with pytest.raises((ValueError, UnicodeError)):
        loader(artifact)

@pytest.mark.parametrize("loader", LOADERS)
def test_missing_file(loader, tmp_path):
    with pytest.raises((OSError, ValueError)):
        loader(tmp_path / "missing.json")

@pytest.mark.parametrize("loader", LOADERS)
def test_directory_rejected(loader, tmp_path):
    with pytest.raises((OSError, ValueError)):
        loader(tmp_path)
