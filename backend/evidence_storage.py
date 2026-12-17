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
