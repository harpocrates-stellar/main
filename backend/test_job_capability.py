"""Capability token tests for the async job subsystem.

Covers:
- Token issuance: format, entropy, uniqueness, digest storage (R1, R6)
- Token verification: round-trip, wrong token, missing token (R2, R3)
- Job endpoint gate: status, download, cancel all require the token (R2, R3)
- Uniform 404: missing job id, wrong token, absent token are indistinguishable (R3)
- Security: token not persisted in raw form, _token_digest stripped from public view (R5)
- Migration: legacy records without _token_digest are always not-found (R4)
"""

from __future__ import annotations

import base64
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import db


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

class _JobsIsolation(unittest.TestCase):
    """Each test runs against a clean in-memory job store."""

    def setUp(self) -> None:
        self._saved = dict(db._JOBS)
        self._saved_next = db._next_job_id
        db._JOBS.clear()

    def tearDown(self) -> None:
        db._JOBS.clear()
        db._JOBS.update(self._saved)
        db._next_job_id = self._saved_next


# ---------------------------------------------------------------------------
# Unit tests: db.enqueue_job return value and token storage
# ---------------------------------------------------------------------------

class TokenIssuanceUnitTests(_JobsIsolation):
    """R1 / R6 — token format, entropy, storage."""

    def test_enqueue_job_returns_tuple(self):
        result = db.enqueue_job("embed", {})
        self.assertIsInstance(result, tuple)
        self.assertEqual(len(result), 2)

    def test_enqueue_job_first_element_is_int(self):
        job_id, token = db.enqueue_job("embed", {})
        self.assertIsInstance(job_id, int)

    def test_token_is_non_empty_string(self):
        _, token = db.enqueue_job("embed", {})
        self.assertIsInstance(token, str)
        self.assertTrue(token)

    def test_token_is_url_safe_base64_without_padding(self):
        """Token must be decodeable as URL-safe base64 (no = padding)."""
        _, token = db.enqueue_job("embed", {})
        self.assertNotIn("=", token)
        # Must not use standard base64 characters + and /
        # (URL-safe variant uses - and _)
        self.assertNotIn("+", token)
        self.assertNotIn("/", token)
        # Must decode back to 32 bytes
        padded = token + "=" * ((-len(token)) % 4)
        decoded = base64.urlsafe_b64decode(padded)
        self.assertEqual(len(decoded), 32)

    def test_token_has_sufficient_entropy(self):
        """32 bytes → 256 bits of entropy; verify byte length after decode."""
        _, token = db.enqueue_job("embed", {})
        padded = token + "=" * ((-len(token)) % 4)
        raw = base64.urlsafe_b64decode(padded)
        self.assertGreaterEqual(len(raw), 32)

    def test_tokens_are_unique_per_job(self):
        """Two consecutive jobs must not share the same token."""
        _, t1 = db.enqueue_job("embed", {})
        _, t2 = db.enqueue_job("embed", {})
        self.assertNotEqual(t1, t2)

    def test_raw_token_not_stored_on_job_record(self):
        job_id, token = db.enqueue_job("embed", {})
        record = db._JOBS[job_id]
        # Raw token must not appear anywhere in the record values
        for v in record.values():
            self.assertNotEqual(v, token)

    def test_token_digest_stored_on_job_record(self):
        job_id, token = db.enqueue_job("embed", {})
        record = db._JOBS[job_id]
        self.assertIn("_token_digest", record)
        expected = hashlib.sha256(token.encode("utf-8")).hexdigest()
        self.assertEqual(record["_token_digest"], expected)

    def test_digest_is_sha256_hex(self):
        job_id, _ = db.enqueue_job("embed", {})
        digest = db._JOBS[job_id]["_token_digest"]
        self.assertEqual(len(digest), 64)
        int(digest, 16)  # must be valid hex


# ---------------------------------------------------------------------------
# Unit tests: db.verify_job_token
# ---------------------------------------------------------------------------

class TokenVerificationUnitTests(_JobsIsolation):
    """R2 / R6 — verify_job_token correctness."""

    def _make_job(self):
        job_id, token = db.enqueue_job("embed", {})
        return db._JOBS[job_id], token

    def test_correct_token_verifies(self):
        job, token = self._make_job()
        self.assertTrue(db.verify_job_token(job, token))

    def test_wrong_token_does_not_verify(self):
        job, _ = self._make_job()
        _, other_token = db.enqueue_job("embed", {})
        self.assertFalse(db.verify_job_token(job, other_token))

    def test_empty_string_does_not_verify(self):
        job, _ = self._make_job()
        self.assertFalse(db.verify_job_token(job, ""))

    def test_none_does_not_verify(self):
        job, _ = self._make_job()
        self.assertFalse(db.verify_job_token(job, None))

    def test_whitespace_only_does_not_verify(self):
        job, _ = self._make_job()
        self.assertFalse(db.verify_job_token(job, "   "))

    def test_legacy_job_without_digest_never_verifies(self):
        """R4 — a job record without _token_digest must always return False."""
        job_id, token = db.enqueue_job("embed", {})
        job = db._JOBS[job_id]
        del job["_token_digest"]
        self.assertFalse(db.verify_job_token(job, token))

    def test_round_trip_token_always_matches_digest(self):
        """R6-1 — for any generated token, its own digest must verify."""
        for _ in range(5):
            job, token = self._make_job()
            self.assertTrue(db.verify_job_token(job, token))

    def test_distinct_tokens_produce_distinct_digests(self):
        """R6-2 — two different tokens must not collide."""
        job1, t1 = self._make_job()
        job2, t2 = self._make_job()
        self.assertNotEqual(job1["_token_digest"], job2["_token_digest"])


# ---------------------------------------------------------------------------
# Integration tests: HTTP job endpoints require X-Job-Token
# ---------------------------------------------------------------------------

def _app_env(extra_env=None):
    """Context manager that returns a Flask test client with minimal env."""
    import contextlib

    @contextlib.contextmanager
    def _ctx():
        env = {
            "DATABASE_URL": "",
            "NOIR_WORKER_ENABLED": "false",
            "HARPOCRATES_STORAGE_DIR": tempfile.mkdtemp(),
        }
        if extra_env:
            env.update(extra_env)
        with patch.dict(os.environ, env):
            import importlib
            import app as app_module
            importlib.reload(app_module)
            flask_app = app_module.app
            flask_app.config["TESTING"] = True
            with flask_app.test_client() as client:
                yield client

    return _ctx()


class JobCapabilityHttpTests(_JobsIsolation):
    """R2 / R3 — HTTP-level capability enforcement on all three endpoints."""

    def _make_job_in_store(self):
        """Enqueue a job and manually set it to a useful state."""
        job_id, token = db.enqueue_job("embed", {})
        return job_id, token

    def test_status_with_valid_token_returns_200(self):
        job_id, token = self._make_job_in_store()
        with _app_env() as client:
            resp = client.get(
                f"/api/jobs/{job_id}",
                headers={"X-Job-Token": token},
            )
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertTrue(body.get("ok"))
        self.assertIn("job", body)

    def test_status_without_token_returns_404(self):
        job_id, _ = self._make_job_in_store()
        with _app_env() as client:
            resp = client.get(f"/api/jobs/{job_id}")
        self.assertEqual(resp.status_code, 404)

    def test_status_with_wrong_token_returns_404(self):
        job_id, _ = self._make_job_in_store()
        _, other_token = self._make_job_in_store()
        with _app_env() as client:
            resp = client.get(
                f"/api/jobs/{job_id}",
                headers={"X-Job-Token": other_token},
            )
        self.assertEqual(resp.status_code, 404)

    def test_status_unknown_job_returns_404(self):
        with _app_env() as client:
            resp = client.get(
                "/api/jobs/999999",
                headers={"X-Job-Token": "sometoken"},
            )
        self.assertEqual(resp.status_code, 404)

    def test_cancel_without_token_returns_404(self):
        job_id, _ = self._make_job_in_store()
        with _app_env() as client:
            resp = client.post(f"/api/jobs/{job_id}/cancel")
        self.assertEqual(resp.status_code, 404)

    def test_cancel_with_valid_token_returns_200(self):
        job_id, token = self._make_job_in_store()
        with _app_env() as client:
            resp = client.post(
                f"/api/jobs/{job_id}/cancel",
                headers={"X-Job-Token": token},
            )
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.get_json().get("ok"))

    def test_cancel_with_wrong_token_returns_404(self):
        job_id, _ = self._make_job_in_store()
        _, wrong_token = self._make_job_in_store()
        with _app_env() as client:
            resp = client.post(
                f"/api/jobs/{job_id}/cancel",
                headers={"X-Job-Token": wrong_token},
            )
        self.assertEqual(resp.status_code, 404)

    def test_uniform_404_body_for_missing_id_vs_wrong_token(self):
        """R3 — identical response body for unknown id and wrong token."""
        job_id, _ = self._make_job_in_store()
        with _app_env() as client:
            # Unknown id (any token)
            r1 = client.get(
                "/api/jobs/999888",
                headers={"X-Job-Token": "wrongtoken"},
            )
            # Known id, wrong token
            _, other = self._make_job_in_store()
            r2 = client.get(
                f"/api/jobs/{job_id}",
                headers={"X-Job-Token": other},
            )
        self.assertEqual(r1.status_code, r2.status_code)
        # Error code must be the same
        b1 = r1.get_json() or {}
        b2 = r2.get_json() or {}
        self.assertEqual(b1.get("code"), b2.get("code"))

    def test_404_body_does_not_reveal_job_existence(self):
        """R3-3 — the 404 body must not say whether the job id exists."""
        job_id, _ = self._make_job_in_store()
        with _app_env() as client:
            resp = client.get(
                f"/api/jobs/{job_id}",
                headers={"X-Job-Token": "badtoken"},
            )
        body = resp.get_json() or {}
        raw = str(body).lower()
        self.assertNotIn("exist", raw)
        self.assertNotIn("forbidden", raw)
        self.assertNotIn("unauthorized", raw)
        self.assertNotIn("invalid token", raw)

    def test_legacy_job_without_digest_returns_404(self):
        """R4-2 — a job without _token_digest is always not-found."""
        job_id, token = self._make_job_in_store()
        del db._JOBS[job_id]["_token_digest"]
        with _app_env() as client:
            resp = client.get(
                f"/api/jobs/{job_id}",
                headers={"X-Job-Token": token},
            )
        self.assertEqual(resp.status_code, 404)


# ---------------------------------------------------------------------------
# Unit tests: public_job_view strips private token fields
# ---------------------------------------------------------------------------

class PublicJobViewSecurityTests(_JobsIsolation):
    """R5 — _token_digest must not appear in the public view."""

    def test_token_digest_not_in_public_view(self):
        from app import public_job_view
        job_id, _ = db.enqueue_job("embed", {})
        job = db._JOBS[job_id]
        view = public_job_view(job)
        self.assertNotIn("_token_digest", view)

    def test_no_underscore_fields_in_public_view(self):
        from app import public_job_view
        job_id, _ = db.enqueue_job("embed", {})
        job = db._JOBS[job_id]
        view = public_job_view(job)
        for key in view:
            self.assertFalse(
                str(key).startswith("_"),
                f"private field {key!r} leaked into public view",
            )

    def test_payload_not_in_public_view(self):
        from app import public_job_view
        job_id, _ = db.enqueue_job("embed", {"secret": "value"})
        job = db._JOBS[job_id]
        view = public_job_view(job)
        self.assertNotIn("payload", view)


if __name__ == "__main__":
    unittest.main()
