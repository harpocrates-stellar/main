# Canonical JSON Hashing Vectors

Deterministic, synthetic vectors shared between the Python backend
(`backend/envelope.py`), the TypeScript CLI (`cli/src/hashing.ts`, plus the CLI
metadata/manifest serializers), and the frontend manifest serializer
(`frontend/src/proofManifest.ts`).

## Canonical Encoding Contract

- **Object key ordering**: keys are sorted lexicographically at every depth
  (including object keys nested inside arrays).
- **Array ordering**: arrays preserve input order.
- **Whitespace**: none; separators are `("," , ":")` in Python terms, i.e.
  `{"a":1,"b":[2,3]}`.
- **Unicode**: encoded as raw UTF-8 (`ensure_ascii=False`), not `\uXXXX`
  escapes. JSON string escaping for quotes, backslashes, and control characters
  otherwise follows standard JSON string rules.
- **Numbers**: finite JSON numbers only. `NaN`, `Infinity`, and `-Infinity` are
  rejected by every implementation; hashing must not silently coerce them.
- **Digest**: lowercase hex SHA-256 of the UTF-8 encoded canonical string.

## Contents

- `vectors.json`
  - `validVectors`: each entry has `name`, `input`, expected `canonical` string,
    and expected `sha256` digest. Covers nested objects inside arrays, Unicode
    keys and values (including supplementary-plane characters), booleans, null,
    and scalar values.
  - `rejectedVectors`: non-finite inputs that every implementation must reject.
    Because standard JSON cannot represent `NaN` or `±Infinity`, these inputs use
    the documented marker object `{"$nonFinite": "NaN" | "Infinity" |
    "-Infinity"}`; each test suite revives the marker to a real non-finite
    number before calling its canonical encoder.
- `README.md`: this contract.

## Verification

- Backend:
  ```bash
  cd backend
  python -m pytest test_canonical_json_hash_vectors.py
  ```
- CLI:
  ```bash
  cd cli
  npm test -- test/canonical-json-vectors.test.ts
  ```
- Frontend:
  ```bash
  cd frontend
  npm test -- src/canonicalJsonHash.test.ts
  ```
- Fixture integrity:
  ```bash
  python -m pytest devx/test_canonical_json_hash_fixture.py
  ```

See `docs/canonical-json-hashing.md` for the implementation entry points.
