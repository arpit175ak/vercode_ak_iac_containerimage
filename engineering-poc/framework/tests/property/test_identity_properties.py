from hypothesis import given, settings
from hypothesis import strategies as st

from asset_identity import stable_hash
from finding_identity_v2 import normalize_layer

safe_text = st.text(
    alphabet=st.characters(
        blacklist_categories=("Cs", "Cc")
    ),
    min_size=1,
    max_size=128,
)

@settings(max_examples=150, deadline=None)
@given(safe_text, safe_text)
def test_hash_determinism(a, b):
    assert stable_hash("test", a, b) == stable_hash("test", a, b)

@settings(max_examples=150, deadline=None)
@given(safe_text, safe_text)
def test_hash_domain_separation(a, b):
    assert stable_hash("domain-a", a, b) != stable_hash(
        "domain-b", a, b
    )

@settings(max_examples=150, deadline=None)
@given(safe_text, safe_text)
def test_hash_component_boundaries(a, b):
    assert stable_hash("test", a, b) != stable_hash(
        "test", a + b
    )

def test_empty_layer_equivalence():
    assert normalize_layer(None) == normalize_layer({})

@settings(max_examples=100, deadline=None)
@given(st.dictionaries(safe_text, safe_text, min_size=1, max_size=5))
def test_layer_preservation(layer):
    assert normalize_layer(layer) == layer
