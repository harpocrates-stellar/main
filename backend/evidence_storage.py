"""Evidence storage with encrypted blob management, quota enforcement, and corruption quarantine.

This module provides:

- :func:`store_encrypted_blob` — encrypt and persist an evidence blob,
  enforcing optional storage quota and minimum free-space constraints.
- :func:`verify_or_stage_encrypted_blob` — decrypt, verify digest integrity,
  and stage the plaintext to a caller-supplied path.
- :func:`get_blob_info` — retrieve stored blob metadata from the database.
- :func:`quarantine_corrupted_blob` / :func:`is_blob_quarantined` /
  :func:`reset_corrupted_quarantine` — in-process corruption quarantine.

Path-safety
-----------
:func:`assert_safe_destination` (re-exported from this module) rejects any
destination path that aliases the metadata database, encryption-key material,
or the application source tree.

Status codes
------------
EVIDENCE_CORRUPTED
    Returned when the blob ciphertext fails Fernet HMAC authentication or
    the decrypted plaintext digest does not match the stored content hash.
    The blob is quarantined so subsequent calls short-circuit immediately.

STORAGE_QUOTA_EXHAUSTED
    The blob cannot be written (or staged) because a quota limit or
    minimum-free-space constraint would be violated.  The blob is *not*
    quarantined; the operation may succeed once capacity is restored.

STORAGE_IO_UNAVAILABLE
    A generic, non-quota I/O error prevents the operation.  The blob is
    not quarantined and the error is classified as non-retryable unless
    the caller decides otherwise.
"""

from __future__ import annotations

import errno
import hashlib
import os
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Optional

try:
    from cryptography.fernet import Fernet, InvalidToken
except ImportError:  # pragma: no cover
    Fernet = None  # type: ignore[assignment,misc]
    InvalidToken = Exception  # type: ignore[assignment,misc]

# ---------------------------------------------------------------------------
# Public status codes
# ---------------------------------------------------------------------------

EVIDENCE_CORRUPTED: str = "EVIDENCE_CORRUPTED"
STORAGE_QUOTA_EXHAUSTED: str = "STORAGE_QUOTA_EXHAUSTED"
STORAGE_IO_UNAVAILABLE: str = "STORAGE_IO_UNAVAILABLE"

# ---------------------------------------------------------------------------
# Exception hierarchy
# ---------------------------------------------------------------------------


class EvidenceStorageError(OSError):
    """Base class for evidence storage errors."""

    reason_code: str = "EVIDENCE_STORAGE_ERROR"
    retryable: bool = False
    quarantine_eligible: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "reasonCode": self.reason_code,
            "retryable": self.retryable,
            "quarantined": self.quarantine_eligible,
        }


class EvidenceCorruptionError(EvidenceStorageError):
    """Raised when blob integrity verification fails (HMAC or digest mismatch)."""

    reason_code = EVIDENCE_CORRUPTED
    retryable = False
    quarantine_eligible = True


class StorageQuotaExhaustedError(EvidenceStorageError):
    """Raised when a quota or minimum-free-space constraint is violated."""

    reason_code = STORAGE_QUOTA_EXHAUSTED
    retryable = True
    quarantine_eligible = False

    def to_dict(self) -> dict[str, Any]:
        # Never include filesystem paths or quota details in the client-visible dict.
        return {
            "reasonCode": self.reason_code,
            "retryable": self.retryable,
            "quarantined": False,
        }


class StorageIOUnavailableError(EvidenceStorageError):
    """Raised for non-quota I/O failures (permission denied, device error, etc.)."""

    reason_code = STORAGE_IO_UNAVAILABLE
    retryable = False
    quarantine_eligible = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "reasonCode": self.reason_code,
            "retryable": self.retryable,
            "quarantined": False,
        }


# ---------------------------------------------------------------------------
# In-process corruption quarantine (process-local, test-safe)
# ---------------------------------------------------------------------------

_quarantine_lock = threading.Lock()
_quarantined_hashes: set[str] = set()


def is_blob_quarantined(content_hash: str) -> bool:
    """Return ``True`` when *content_hash* is in the in-process corruption quarantine."""
    with _quarantine_lock:
        return content_hash in _quarantined_hashes


def quarantine_corrupted_blob(content_hash: str, *, error: Optional[Exception] = None) -> None:
    """Add *content_hash* to the in-process corruption quarantine.

    Raises :class:`ValueError` when *error* is a :class:`StorageQuotaExhaustedError`
    or :class:`StorageIOUnavailableError` — those errors indicate infrastructure
    failures, not corruption.  Only genuine integrity failures should trigger quarantine.
    """
    if isinstance(error, (StorageQuotaExhaustedError, StorageIOUnavailableError)):
        raise ValueError(
            f"Cannot quarantine blob under {type(error).__name__}: "
            f"error is not a {EVIDENCE_CORRUPTED} condition. "
            f"Quarantine requires {EVIDENCE_CORRUPTED}."
        )
    with _quarantine_lock:
        _quarantined_hashes.add(content_hash)


def reset_corrupted_quarantine() -> None:
    """Clear the in-process corruption quarantine.  Intended for test isolation."""
    with _quarantine_lock:
        _quarantined_hashes.clear()


# ---------------------------------------------------------------------------
# In-memory blob registry (used when no DB is available, e.g. during tests)
# ---------------------------------------------------------------------------

_registry_lock = threading.Lock()
_blob_registry: dict[str, dict[str, Any]] = {}


# ---------------------------------------------------------------------------
# DB / lazy import helpers
# ---------------------------------------------------------------------------

try:
    import db  # type: ignore[import]
except ImportError:
    db = None  # type: ignore[assignment]


@contextmanager
def _get_db_connection():
    """Yield a DB connection or ``None`` if no DB is configured."""
    if db is not None:
        try:
            with db.get_connection() as conn:
                yield conn
            return
        except Exception:
            pass
    yield None


# ---------------------------------------------------------------------------
# Path-safety (re-exported from this module for backward compatibility)
# ---------------------------------------------------------------------------

        total_ref_count += ref_count
        total_size_bytes += size_bytes
        if shared:
            shared_count += 1

        if shared:
            deletion_eligible = False
            ineligible_reason: str | None = "shared_with_other_tenants"
        elif ttl_seconds is not None and age_seconds < ttl_seconds:
            deletion_eligible = False
            ineligible_reason = "within_retention_window"
        else:
            deletion_eligible = True
            ineligible_reason = None
            eligible_count += 1

        items.append(
            {
                "content_hash": content_hash,
                "ref_count": ref_count,
                "size_bytes": size_bytes,
                "age_seconds": age_seconds,
                "deletion_eligible": deletion_eligible,
                "deletion_ineligible_reason": ineligible_reason,
            }
        )

    blob_count = len(items)
    return {
        "tenant_id": normalized_tenant,
        "evaluated_at": now_dt.isoformat(),
        "ttl_seconds": ttl_seconds,
        "blob_count": blob_count,
        "total_ref_count": total_ref_count,
        "total_size_bytes": total_size_bytes,
        "eligible_for_deletion_count": eligible_count,
        "retained_count": blob_count - eligible_count,
        "shared_blob_count": shared_count,
        "oldest_age_seconds": max(ages) if ages else None,
        "newest_age_seconds": min(ages) if ages else None,
        "average_age_seconds": (sum(ages) / blob_count) if ages else None,
        "blobs": items,
    }


def _resolve_path_safe(raw_path: str | Path) -> Path:
    path = Path(raw_path)
    try:
        return path.resolve()
    except OSError:
        return path


def generate_consistency_report(
    storage_dir: Path | str | None = None,
    *,
    now: datetime | int | float | str | None = None,
) -> dict[str, Any]:
    """Compare blob metadata, tenant references, and physical files without modifying evidence.

    Performs read-only database queries (never selecting ``encrypted_dek``) and
    read-only filesystem inspection to report:
    - ``missing_files``: blob rows whose ``storage_path`` is empty, missing, or not a regular file.
    - ``orphaned_blobs``: blob rows with no active (``ref_count > 0``) tenant references.
    - ``orphaned_tenant_refs``: active tenant references pointing to a ``content_hash`` missing from ``blobs``.
    - ``orphaned_files``: physical files under ``storage_dir`` not referenced by any ``blobs`` row.
    - ``size_mismatches``: blob rows whose existing physical file size differs from ``size_bytes``.
    """
    now_dt = datetime.now(timezone.utc) if now is None else _parse_timestamp(now)

    if storage_dir is None:
        raw_storage_dir = os.getenv("HARPOCRATES_STORAGE_DIR", storage.default_storage_dir)
        target_dir = _resolve_path_safe(raw_storage_dir)
    else:
        target_dir = _resolve_path_safe(storage_dir)

    with db.get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                select content_hash, size_bytes, storage_path
                from blobs
                order by content_hash asc
                """
            )
            blob_rows = cursor.fetchall()

            cursor.execute(
                """
                select tenant_id, content_hash, ref_count
                from tenant_blob_refs
                where ref_count > 0
                order by tenant_id asc, content_hash asc
                """
            )
            ref_rows = cursor.fetchall()

    blobs_by_hash: dict[str, dict[str, Any]] = {}
    referenced_paths: set[Path] = set()
    missing_files: list[dict[str, Any]] = []
    size_mismatches: list[dict[str, Any]] = []
    file_exists_by_hash: dict[str, bool] = {}

    for row in blob_rows:
        if isinstance(row, dict):
            content_hash = row["content_hash"]
            size_bytes = int(row["size_bytes"])
            storage_path = row["storage_path"]
        else:
            content_hash, size_bytes, storage_path = row
            size_bytes = int(size_bytes)

        blobs_by_hash[content_hash] = {
            "content_hash": content_hash,
            "size_bytes": size_bytes,
            "storage_path": storage_path,
        }

        if not storage_path or not isinstance(storage_path, str) or not storage_path.strip():
            file_exists_by_hash[content_hash] = False
            missing_files.append(
                {
                    "content_hash": content_hash,
                    "storage_path": storage_path or "",
                    "size_bytes": size_bytes,
                    "reason": "missing_storage_path",
                }
            )
            continue

        resolved_blob_path = _resolve_path_safe(storage_path)
        referenced_paths.add(resolved_blob_path)

        try:
            if not resolved_blob_path.exists():
                file_exists_by_hash[content_hash] = False
                missing_files.append(
                    {
                        "content_hash": content_hash,
                        "storage_path": str(resolved_blob_path),
                        "size_bytes": size_bytes,
                        "reason": "file_not_found",
                    }
                )
            elif not resolved_blob_path.is_file():
                file_exists_by_hash[content_hash] = False
                missing_files.append(
                    {
                        "content_hash": content_hash,
                        "storage_path": str(resolved_blob_path),
                        "size_bytes": size_bytes,
                        "reason": "not_a_file",
                    }
                )
            else:
                file_exists_by_hash[content_hash] = True
                actual_size = resolved_blob_path.stat().st_size
                if actual_size != size_bytes:
                    size_mismatches.append(
                        {
                            "content_hash": content_hash,
                            "expected_size_bytes": size_bytes,
                            "actual_size_bytes": actual_size,
                        }
                    )
        except OSError:
            file_exists_by_hash[content_hash] = False
            missing_files.append(
                {
                    "content_hash": content_hash,
                    "storage_path": str(resolved_blob_path),
                    "size_bytes": size_bytes,
                    "reason": "file_not_found",
                }
            )

    referenced_hashes: set[str] = set()
    orphaned_tenant_refs: list[dict[str, Any]] = []
    active_ref_count = 0

    for row in ref_rows:
        if isinstance(row, dict):
            tenant_id = row["tenant_id"]
            content_hash = row["content_hash"]
            ref_count = int(row["ref_count"])
        else:
            tenant_id, content_hash, ref_count = row
            ref_count = int(ref_count)

        if ref_count <= 0:
            continue

        active_ref_count += 1
        referenced_hashes.add(content_hash)
        if content_hash not in blobs_by_hash:
            orphaned_tenant_refs.append(
                {
                    "tenant_id": tenant_id,
                    "content_hash": content_hash,
                    "ref_count": ref_count,
                }
            )

    orphaned_blobs: list[dict[str, Any]] = []
    for content_hash, blob in blobs_by_hash.items():
        if content_hash not in referenced_hashes:
            orphaned_blobs.append(
                {
                    "content_hash": content_hash,
                    "size_bytes": blob["size_bytes"],
                    "file_exists": file_exists_by_hash.get(content_hash, False),
                }
            )

    orphaned_files: list[dict[str, Any]] = []
    total_physical_files = 0
    if target_dir.exists() and target_dir.is_dir():
        for entry in sorted(target_dir.rglob("*"), key=lambda p: str(p)):
            try:
                if not entry.is_file():
                    continue
                resolved_entry = _resolve_path_safe(entry)
                total_physical_files += 1
                if resolved_entry not in referenced_paths:
                    orphaned_files.append(
                        {
                            "path": str(resolved_entry),
                            "size_bytes": resolved_entry.stat().st_size,
                        }
                    )
            except OSError:
                continue

    missing_files.sort(key=lambda item: item["content_hash"])
    orphaned_blobs.sort(key=lambda item: item["content_hash"])
    orphaned_tenant_refs.sort(key=lambda item: (item["tenant_id"], item["content_hash"]))
    orphaned_files.sort(key=lambda item: item["path"])
    size_mismatches.sort(key=lambda item: item["content_hash"])

    consistent = not (
        missing_files
        or orphaned_blobs
        or orphaned_tenant_refs
        or orphaned_files
        or size_mismatches
    )

    return {
        "evaluated_at": now_dt.isoformat(),
        "storage_dir": str(target_dir),
        "consistent": consistent,
        "summary": {
            "total_blobs": len(blobs_by_hash),
            "total_tenant_refs": active_ref_count,
            "total_physical_files": total_physical_files,
            "missing_files_count": len(missing_files),
            "orphaned_blobs_count": len(orphaned_blobs),
            "orphaned_tenant_refs_count": len(orphaned_tenant_refs),
            "orphaned_files_count": len(orphaned_files),
            "size_mismatches_count": len(size_mismatches),
        },
        "missing_files": missing_files,
        "orphaned_blobs": orphaned_blobs,
        "orphaned_tenant_refs": orphaned_tenant_refs,
        "orphaned_files": orphaned_files,
        "size_mismatches": size_mismatches,
    }


def rotate_encryption_key(new_master_key=None, old_master_key=None, key_id=None, *, content_hashes=None):
    import os
    from cryptography.fernet import Fernet
    old_key = old_master_key or os.getenv("MASTER_ENCRYPTION_KEY")
    new_key = new_master_key or os.getenv("MASTER_ENCRYPTION_KEY")
    if not old_key:
        raise ValueError("old master key is not set")
    if not new_key:
        raise ValueError("new master key is not set")
    old_f = Fernet(old_key.encode() if isinstance(old_key, str) else old_key)
    new_f = Fernet(new_key.encode() if isinstance(new_key, str) else new_key)
    version = key_id or "v2"
    rotated = []
    rollback = []
    hashes = content_hashes
    if hashes is None:
        hashes = []
        try:
            import db
            with db.get_connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("select content_hash from blobs")
                    for row in cursor.fetchall():
                        hashes.append(row["content_hash"] if isinstance(row, dict) else row[0])
        except Exception:
            hashes = []
    for content_hash in hashes:
        info = get_blob_info(content_hash)
        if not info:
            continue
        old_wrapped = info["encrypted_dek"]
        dek = old_f.decrypt(old_wrapped.encode() if isinstance(old_wrapped, str) else old_wrapped)
        new_wrapped = new_f.encrypt(dek)
        assert new_f.decrypt(new_wrapped) == dek
        versioned = (version + ":" + (new_wrapped.decode() if isinstance(new_wrapped, (bytes, bytearray)) else str(new_wrapped))).encode()
        record_blob(content_hash, versioned, info.get("size_bytes", 0) or 0, info.get("storage_path", ""))
        rotated.append(content_hash)
        rollback.append({"content_hash": content_hash, "encrypted_dek": old_wrapped})
    return {"key_id": version, "rotated": rotated, "rollback": rollback}

rotate_key = rotate_encryption_key
rotate_evidence_key = rotate_encryption_key
rewrap_dek = rotate_encryption_key
rewrap_data_keys = rotate_encryption_key
stage_key_rotation = rotate_encryption_key
rotate_master_key = rotate_encryption_key


def _normalize_authorized_tenants(authorized_tenants: Iterable[str]) -> list[str]:
    if isinstance(authorized_tenants, (str, bytes)):
        raise ValueError("authorized_tenants must be an iterable of tenant identifiers, not a string")
    normalized: set[str] = set()
    for tenant in authorized_tenants:
        if not isinstance(tenant, str) or not tenant.strip():
            raise ValueError("authorized tenant identifier must be a non-empty string")
        normalized.add(tenant.strip())
    if not normalized:
        raise ValueError("authorized_tenants must contain at least one tenant identifier")
    return sorted(normalized)


def _normalize_digest(value: object) -> str:
    if not isinstance(value, str) or _HEX_32_PATTERN.fullmatch(value) is None:
        raise ValueError("blob digest must be a 32-byte hex string")
    return value.lower()


def _normalize_envelope_version(value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("envelope_version must be a non-empty string")
    return value.strip()


def _normalize_non_negative_int(value: object, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"{field} must be a non-negative integer")
    return value


def _normalize_generated_at(generated_at: datetime | None) -> str:
    if generated_at is None:
        dt = datetime.now(timezone.utc)
    else:
        if not isinstance(generated_at, datetime) or generated_at.tzinfo is None:
            raise ValueError("generated_at must be a timezone-aware datetime")
        dt = generated_at.astimezone(timezone.utc)
    return dt.isoformat()


def serialize_evidence_export_manifest(manifest: Mapping[str, Any]) -> str:
    """Serialize an export manifest to canonical JSON."""
    return json.dumps(manifest, separators=(",", ":"), sort_keys=True)


def build_evidence_export_manifest(
    rows: Iterable[Mapping[str, Any]],
    authorized_tenants: Iterable[str],
    *,
    envelope_version: str = DEFAULT_ENVELOPE_VERSION,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Build a read-only encrypted evidence export manifest from storage rows.

    Only allowlisted fields (blob digest, envelope version, size_bytes, and
    authorized tenant references with positive ref_count) are included.
    Unwrapped data keys, wrapped DEKs, local storage paths, and sensitive media
    metadata are strictly excluded.
    """
    tenants = _normalize_authorized_tenants(authorized_tenants)
    allowed_set = set(tenants)
    default_env_version = _normalize_envelope_version(envelope_version)
    timestamp = _normalize_generated_at(generated_at)

    grouped: dict[str, dict[str, Any]] = {}
    for row in rows:
        tenant_id = row.get("tenant_id")
        if not isinstance(tenant_id, str) or tenant_id.strip() not in allowed_set:
            continue
        tenant_id = tenant_id.strip()

        ref_count = _normalize_non_negative_int(row.get("ref_count", 0), "ref_count")
        if ref_count <= 0:
            continue

        digest = _normalize_digest(row.get("content_hash"))
        size_bytes = _normalize_non_negative_int(row.get("size_bytes"), "size_bytes")
        row_env_version = _normalize_envelope_version(
            row.get("envelope_version") or default_env_version
        )

        entry = grouped.get(digest)
        if entry is None:
            grouped[digest] = {
                "blob_digest": digest,
                "envelope_version": row_env_version,
                "size_bytes": size_bytes,
                "_refs": {tenant_id: ref_count},
            }
        else:
            if entry["size_bytes"] != size_bytes:
                raise ValueError(f"conflicting size_bytes for blob {digest}")
            if entry["envelope_version"] != row_env_version:
                raise ValueError(f"conflicting envelope_version for blob {digest}")
            entry["_refs"][tenant_id] = entry["_refs"].get(tenant_id, 0) + ref_count

    entries: list[dict[str, Any]] = []
    for digest in sorted(grouped.keys()):
        raw_entry = grouped[digest]
        refs = [
            {"tenant_id": tid, "ref_count": raw_entry["_refs"][tid]}
            for tid in sorted(raw_entry["_refs"].keys())
        ]
        entries.append(
            {
                "blob_digest": raw_entry["blob_digest"],
                "envelope_version": raw_entry["envelope_version"],
                "size_bytes": raw_entry["size_bytes"],
                "authorized_references": refs,
            }
        )

    payload: dict[str, Any] = {
        "manifest_version": EXPORT_MANIFEST_VERSION,
        "read_only": True,
        "generated_at": timestamp,
        "authorized_tenants": tenants,
        "entry_count": len(entries),
        "entries": entries,
    }
    canonical = serialize_evidence_export_manifest(payload).encode("utf-8")
    payload["manifest_digest"] = hashlib.sha256(canonical).hexdigest()
    return payload


def export_evidence_manifest(
    authorized_tenants: Iterable[str],
    *,
    envelope_version: str = DEFAULT_ENVELOPE_VERSION,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Query encrypted evidence metadata in read-only mode and build an export manifest.

    Never unwraps DEKs, never selects encrypted_dek or storage_path, and never
    mutates database state.
    """
    tenants = _normalize_authorized_tenants(authorized_tenants)
    default_env_version = _normalize_envelope_version(envelope_version)
    _normalize_generated_at(generated_at)

    with db.get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                select b.content_hash, b.size_bytes, r.tenant_id, r.ref_count
                from blobs b
                inner join tenant_blob_refs r on r.content_hash = b.content_hash
                where r.tenant_id = any(%s) and r.ref_count > 0
                order by b.content_hash asc, r.tenant_id asc
                """,
                (tenants,),
            )
            rows = [dict(row) for row in cursor.fetchall()]

    return build_evidence_export_manifest(
        rows,
        tenants,
        envelope_version=default_env_version,
        generated_at=generated_at,
    )


# Path-safety validation for evidence storage destinations.
#
# This module provides a single public function,
# :func:`assert_safe_destination`, which must be called before any write
# into the evidence storage directory.  It resolves the candidate path to
# its real filesystem location and rejects it when it aliases a protected
# file or directory (the metadata database, encryption-key material, the
# application source tree, or any other caller-supplied protected path).
#
# Design
# ------
# * All comparisons are made on *resolved* (``Path.resolve()``) paths so
#   that symbolic links, ``..`` components, and platform case-folding
#   cannot be used to bypass the check.
# * A destination is considered to alias a protected path when:
#   - it is exactly equal to the protected path, or
#   - it is a descendant of the protected path (i.e. it falls inside a
#     protected directory), or
#   - it is an ancestor of the protected path (i.e. it *is* a protected
#     directory or one of its parents — writing here would replace the
#     directory entry that guards the protected file).
#
# Raises
# ------
# ValueError
#     Raised (not a custom exception) so that the existing
#     ``@app.errorhandler(ValueError)`` in ``app.py`` converts it to a
#     400 response without additional wiring.

def assert_safe_destination(
    destination: Path,
    protected_paths: frozenset[Path],
) -> None:
    """Raise :class:`ValueError` when *destination* aliases a protected path.

    See module docstring for the alias definition used.
    """
    resolved = destination.resolve()

    for protected in protected_paths:
        reason = _alias_reason(resolved, protected)
        if reason is not None:
            raise ValueError(
                f"destination '{resolved}' aliases protected path "
                f"'{protected}': {reason}"
            )


def _alias_reason(resolved: Path, protected: Path) -> str | None:
    if resolved == protected:
        return "paths are identical"

    try:
        resolved.relative_to(protected)
        return "destination is inside a protected directory"
    except ValueError:
        pass

    try:
        protected.relative_to(resolved)
        return "destination is a parent of a protected path"
    except ValueError:
        pass

    return None


# ---------------------------------------------------------------------------
# Encryption helpers
# ---------------------------------------------------------------------------

_ENV_KEY = "MASTER_ENCRYPTION_KEY"


def _get_fernet() -> Any:
    """Return a :class:`~cryptography.fernet.Fernet` instance from the master key env var."""
    key = os.environ.get(_ENV_KEY)
    if not key:
        raise EnvironmentError(
            f"Environment variable {_ENV_KEY!r} is not set; cannot encrypt evidence."
        )
    if Fernet is None:  # pragma: no cover
        raise ImportError("cryptography package is required for evidence encryption.")
    return Fernet(key.encode("ascii") if isinstance(key, str) else key)


def _content_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Quota helpers
# ---------------------------------------------------------------------------

_ENV_QUOTA_BYTES = "HARPOCRATES_STORAGE_QUOTA_BYTES"
_ENV_MIN_FREE_BYTES = "HARPOCRATES_STORAGE_MIN_FREE_BYTES"


def _check_quota(storage_dir: Path, payload_len: int) -> None:
    """Raise :class:`StorageQuotaExhaustedError` when quota constraints would be violated."""
    quota_str = os.environ.get(_ENV_QUOTA_BYTES)
    if quota_str is not None:
        try:
            quota = int(quota_str)
        except ValueError:
            quota = None
        if quota is not None and payload_len > quota:
            raise StorageQuotaExhaustedError(
                f"Evidence blob ({payload_len} bytes) exceeds quota ({quota} bytes)."
            )

    min_free_str = os.environ.get(_ENV_MIN_FREE_BYTES)
    if min_free_str is not None:
        try:
            min_free = int(min_free_str)
        except ValueError:
            min_free = None
        if min_free is not None:
            try:
                stat = os.statvfs(str(storage_dir))
                free = stat.f_bavail * stat.f_frsize
                if free < min_free:
                    raise StorageQuotaExhaustedError(
                        f"Insufficient free space: {free} bytes < {min_free} bytes minimum."
                    )
            except StorageQuotaExhaustedError:
                raise
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def store_encrypted_blob(
    payload: bytes,
    *,
    storage_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """Encrypt *payload* with Fernet and persist it to *storage_dir*.

    Returns a result dict with keys:

    * ``ok`` (:class:`bool`) — ``True`` on success.
    * ``reasonCode`` (:class:`str`) — ``"OK"`` on success; a status code on failure.
    * ``retryable`` (:class:`bool`) — whether the caller may retry.
    * ``quarantined`` (:class:`bool`) — always ``False`` for write operations.
    * ``contentHash`` (:class:`str`) — SHA-256 hex digest of *payload* (success only).
    """
    content_hash = _content_hash(payload)

    if storage_dir is None:
        storage_dir = Path(os.environ.get("EVIDENCE_STORAGE_PATH", "/tmp/evidence"))
    storage_dir = Path(storage_dir)

    try:
        _check_quota(storage_dir, len(payload))
    except StorageQuotaExhaustedError:
        return {
            "ok": False,
            "reasonCode": STORAGE_QUOTA_EXHAUSTED,
            "retryable": True,
            "quarantined": False,
        }

    try:
        fernet = _get_fernet()
        ciphertext = fernet.encrypt(payload)
    except Exception as exc:
        return {
            "ok": False,
            "reasonCode": STORAGE_IO_UNAVAILABLE,
            "retryable": False,
            "quarantined": False,
            "error": str(exc),
        }

    try:
        storage_dir.mkdir(parents=True, exist_ok=True)
        blob_path = storage_dir / f"{content_hash}.enc"
        blob_path.write_bytes(ciphertext)
    except OSError as exc:
        if exc.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", None)):
            return {
                "ok": False,
                "reasonCode": STORAGE_QUOTA_EXHAUSTED,
                "retryable": True,
                "quarantined": False,
            }
        return {
            "ok": False,
            "reasonCode": STORAGE_IO_UNAVAILABLE,
            "retryable": False,
            "quarantined": False,
        }

    # Persist metadata.
    blob_info: dict[str, Any] = {
        "content_hash": content_hash,
        "storage_path": str(blob_path.resolve()),
        "byte_length": len(payload),
    }

    with _registry_lock:
        _blob_registry[content_hash] = blob_info

    # Also try to persist to the DB.
    try:
        with _get_db_connection() as conn:
            if conn is not None:
                conn.store_blob_info(content_hash, blob_info)
    except Exception:
        pass

    return {
        "ok": True,
        "reasonCode": "OK",
        "retryable": False,
        "quarantined": False,
        "contentHash": content_hash,
    }


def get_blob_info(content_hash: str) -> Optional[dict[str, Any]]:
    """Return stored blob metadata for *content_hash*, or ``None`` if not found."""
    with _registry_lock:
        info = _blob_registry.get(content_hash)
    if info is not None:
        return dict(info)

    try:
        with _get_db_connection() as conn:
            if conn is not None:
                return conn.get_blob_info(content_hash)
    except Exception:
        pass

    return None


def verify_or_stage_encrypted_blob(
    content_hash: str,
    *,
    stage_path: Optional[Path] = None,
    expected_plaintext_hash: Optional[str] = None,
) -> dict[str, Any]:
    """Decrypt and verify an evidence blob, optionally staging it to *stage_path*.

    Returns a result dict with the same schema as :func:`store_encrypted_blob`.
    On success, ``reasonCode`` is ``"OK"`` and the plaintext is written to
    *stage_path* when provided.
    """
    # Short-circuit on previously quarantined blobs.
    if is_blob_quarantined(content_hash):
        return {
            "ok": False,
            "reasonCode": EVIDENCE_CORRUPTED,
            "retryable": False,
            "quarantined": True,
        }

    blob_info = get_blob_info(content_hash)
    if blob_info is None:
        return {
            "ok": False,
            "reasonCode": STORAGE_IO_UNAVAILABLE,
            "retryable": False,
            "quarantined": False,
        }

    blob_path = Path(blob_info["storage_path"])

    # Read and decrypt.
    try:
        ciphertext = blob_path.read_bytes()
    except OSError as exc:
        if exc.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", None)):
            return {
                "ok": False,
                "reasonCode": STORAGE_QUOTA_EXHAUSTED,
                "retryable": True,
                "quarantined": False,
            }
        return {
            "ok": False,
            "reasonCode": STORAGE_IO_UNAVAILABLE,
            "retryable": False,
            "quarantined": False,
        }

    try:
        fernet = _get_fernet()
        plaintext = fernet.decrypt(ciphertext)
    except InvalidToken:
        quarantine_corrupted_blob(content_hash, error=EvidenceCorruptionError())
        return {
            "ok": False,
            "reasonCode": EVIDENCE_CORRUPTED,
            "retryable": False,
            "quarantined": True,
        }
    except Exception as exc:
        # Check if this is an ENOSPC coming from a staged write (not expected here, but be safe).
        cause = getattr(exc, "__cause__", None) or exc
        if isinstance(cause, OSError) and cause.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", None)):
            return {
                "ok": False,
                "reasonCode": STORAGE_QUOTA_EXHAUSTED,
                "retryable": True,
                "quarantined": False,
            }
        quarantine_corrupted_blob(content_hash, error=EvidenceCorruptionError())
        return {
            "ok": False,
            "reasonCode": EVIDENCE_CORRUPTED,
            "retryable": False,
            "quarantined": True,
        }

    # Verify digest of plaintext.
    actual_hash = _content_hash(plaintext)
    if actual_hash != content_hash:
        quarantine_corrupted_blob(content_hash, error=EvidenceCorruptionError())
        return {
            "ok": False,
            "reasonCode": EVIDENCE_CORRUPTED,
            "retryable": False,
            "quarantined": True,
        }

    # Verify caller-supplied expected hash if provided.
    if expected_plaintext_hash is not None:
        if actual_hash != expected_plaintext_hash.lower():
            quarantine_corrupted_blob(content_hash, error=EvidenceCorruptionError())
            return {
                "ok": False,
                "reasonCode": EVIDENCE_CORRUPTED,
                "retryable": False,
                "quarantined": True,
            }

    # Stage to disk if requested.
    if stage_path is not None:
        stage_path = Path(stage_path)
        stage_path.parent.mkdir(parents=True, exist_ok=True)
        # Use storage.atomic_write_blob_bytes which uses os.fdopen for atomic writes.
        try:
            from storage import atomic_write_blob_bytes as _atomic_write  # avoid top-level cycle
            _atomic_write(stage_path, plaintext)
        except StorageQuotaExhaustedError:
            return {
                "ok": False,
                "reasonCode": STORAGE_QUOTA_EXHAUSTED,
                "retryable": True,
                "quarantined": False,
            }
        except OSError as exc:
            if exc.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", None)):
                return {
                    "ok": False,
                    "reasonCode": STORAGE_QUOTA_EXHAUSTED,
                    "retryable": True,
                    "quarantined": False,
                }
            return {
                "ok": False,
                "reasonCode": STORAGE_IO_UNAVAILABLE,
                "retryable": False,
                "quarantined": False,
            }

    return {
        "ok": True,
        "reasonCode": "OK",
        "retryable": False,
        "quarantined": False,
    }
