# Canonical JSON Hashing

Harpocrates hashes public metadata and proof manifests with a single canonical
JSON encoding across workspaces. The shared conformance vectors live in
[`devx/fixtures/canonical-json-hash/vectors.json`](../devx/fixtures/canonical-json-hash/vectors.json);
the contract is documented in
[`devx/fixtures/canonical-json-hash/README.md`](../devx/fixtures/canonical-json-hash/README.md).

## Encoding Rules

- Sort object keys lexicographically, recursively at every nesting depth.
- Preserve array order.
- Emit compact JSON with no insignificant whitespace.
- Encode Unicode as raw UTF-8 rather than `\uXXXX` escapes.
- Reject non-finite numbers (`NaN`, `Infinity`, `-Infinity`) instead of
  coercing them to `null` or emitting invalid JSON.
- The digest is lowercase hex SHA-256 of the UTF-8 canonical bytes.

## Implementation Entry Points

| Workspace | Canonical encoder | Hash helper |
| --- | --- | --- |
| Backend | `backend/envelope.py` → `canonical_json` | `canonical_metadata_hash` |
| CLI | `cli/src/hashing.ts` → `canonicalJson` | `canonicalHash` (also used by `canonicalMetadataHash` and `serializeManifest`) |
| Frontend | `frontend/src/proofManifest.ts` → `canonicalJson` | `canonicalJsonHash` (also used by `serializeManifest`) |

## Compatibility

- Metadata values without non-ASCII characters hash identically to the
  previous compact sorted encoding.
- `canonical_json` in the backend now emits raw UTF-8 (`ensure_ascii=False`) and
  passes `allow_nan=False`, matching the CLI and frontend serializers and the
  verification-receipt canonical encoder.
- Nested manifest fields (for example `selectiveDisclosure` and namespaced
  `extensions`) are now key-sorted recursively instead of being filtered by a
  top-level key whitelist.

## Verification

```bash
python -m pytest devx/test_canonical_json_hash_fixture.py
cd backend && python -m pytest test_canonical_json_hash_vectors.py
cd cli && npm test -- test/canonical-json-vectors.test.ts
cd frontend && npm test -- src/canonicalJsonHash.test.ts
```
