"""Validate the shared canonical JSON hashing fixture itself.

The backend, CLI, and frontend suites each drive this fixture through their own
canonical encoder. This devx check keeps the published canonical strings and
digests internally consistent without importing any workspace implementation.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "canonical-json-hash" / "vectors.json"


def test_fixture_has_expected_shape() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["fixtureVersion"] == 1
    assert fixture["protocol"] == "harpocrates-canonical-json-hash-v1"
    assert fixture["validVectors"]
    assert fixture["rejectedVectors"]
    names = {vector["name"] for vector in fixture["validVectors"]}
    assert {"nested-objects-and-scalars", "unicode-values-and-keys"} <= names


def test_valid_vectors_match_independent_canonical_encoding() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    for vector in fixture["validVectors"]:
        canonical = json.dumps(
            vector["input"],
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        assert canonical == vector["canonical"], vector["name"]
        assert hashlib.sha256(canonical.encode("utf-8")).hexdigest() == vector["sha256"], vector["name"]


def test_rejected_vectors_cover_all_non_finite_markers_once() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    marker_key = fixture["nonFiniteMarker"]["key"]
    markers: set[str] = set()

    def collect(value: object) -> None:
        if isinstance(value, list):
            for item in value:
                collect(item)
        elif isinstance(value, dict):
            if list(value.keys()) == [marker_key]:
                markers.add(value[marker_key])
            else:
                for item in value.values():
                    collect(item)

    for vector in fixture["rejectedVectors"]:
        collect(vector["input"])

    assert markers == set(fixture["nonFiniteMarker"]["values"])
