"""Shared canonical JSON hashing vectors for the backend implementation.

The same fixture is exercised by the CLI and frontend test suites so any
divergence in key sorting, UTF-8 handling, or non-finite number rejection fails
at least one workspace.
"""

from __future__ import annotations

import json
import math
import unittest
from pathlib import Path
from typing import Any

from envelope import canonical_json, canonical_metadata_hash

VECTORS_PATH = (
    Path(__file__).resolve().parent.parent
    / "devx"
    / "fixtures"
    / "canonical-json-hash"
    / "vectors.json"
)
VECTORS = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
NON_FINITE_KEY = VECTORS["nonFiniteMarker"]["key"]


def _revive_non_finite(value: Any) -> Any:
    if isinstance(value, list):
        return [_revive_non_finite(item) for item in value]
    if isinstance(value, dict):
        if list(value.keys()) == [NON_FINITE_KEY]:
            marker = value[NON_FINITE_KEY]
            if marker == "NaN":
                return math.nan
            if marker == "Infinity":
                return math.inf
            if marker == "-Infinity":
                return -math.inf
            raise AssertionError(f"unknown non-finite marker: {marker}")
        return {key: _revive_non_finite(item) for key, item in value.items()}
    return value


class TestCanonicalJsonHashVectors(unittest.TestCase):
    def test_valid_vectors_match_canonical_string_and_digest(self) -> None:
        self.assertEqual(VECTORS["fixtureVersion"], 1)
        for vector in VECTORS["validVectors"]:
            with self.subTest(vector=vector["name"]):
                encoded = canonical_json(vector["input"])
                self.assertEqual(encoded.decode("utf-8"), vector["canonical"])
                self.assertEqual(canonical_metadata_hash(vector["input"]), vector["sha256"])

    def test_rejected_non_finite_vectors_raise(self) -> None:
        for vector in VECTORS["rejectedVectors"]:
            with self.subTest(vector=vector["name"]):
                value = _revive_non_finite(vector["input"])
                with self.assertRaises(ValueError):
                    canonical_json(value)
                with self.assertRaises(ValueError):
                    canonical_metadata_hash(value)


if __name__ == "__main__":
    unittest.main()
