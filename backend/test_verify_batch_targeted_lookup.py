"""Focused tests for verify-batch targeted proof lookup.

Issue #1721: when both videoHash and proofId are supplied, the previous
implementation fetched one page of events by videoHash and then filtered by
proofId in Python.  A proof beyond the first page was silently reported as
not_found.

These tests cover:
- the happy path: proof found with both keys targeting directly
- the regression: proof beyond the first page is found, not reported not_found
- the boundary case: exactly page_size + 1 events triggers truncated=True
- the find_proof_events_by_video_and_proof_id DB helper directly

All tests use the in-memory backend (no DATABASE_URL) and synthetic fixtures.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

import app as app_module
import db as db_module
from db import (
    PROOF_EVENTS_DEFAULT_LIMIT,
    find_proof_events_by_video_and_proof_id,
    insert_proof_event,
    reset_memory_proof_events,
)


VIDEO_HASH_A = "aa" * 32  # 64 hex chars
VIDEO_HASH_B = "bb" * 32
PROOF_ID_1 = "11" * 32
PROOF_ID_2 = "22" * 32


class TestFindProofEventsByVideoAndProofId(unittest.TestCase):
    """Unit tests for the new DB helper in isolation."""

    def setUp(self) -> None:
        reset_memory_proof_events()

    def tearDown(self) -> None:
        reset_memory_proof_events()

    def test_returns_matching_events(self) -> None:
        insert_proof_event(event_type="extract", video_hash=VIDEO_HASH_A, proof_id=PROOF_ID_1, tx_status="confirmed")
        insert_proof_event(event_type="extract", video_hash=VIDEO_HASH_A, proof_id=PROOF_ID_2, tx_status="confirmed")

        rows, truncated = find_proof_events_by_video_and_proof_id(VIDEO_HASH_A, PROOF_ID_1)

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["proof_id"], PROOF_ID_1)
        self.assertFalse(truncated)

    def test_returns_empty_when_proof_id_absent(self) -> None:
        insert_proof_event(event_type="extract", video_hash=VIDEO_HASH_A, proof_id=PROOF_ID_2, tx_status="confirmed")

        rows, truncated = find_proof_events_by_video_and_proof_id(VIDEO_HASH_A, PROOF_ID_1)

        self.assertEqual(rows, [])
        self.assertFalse(truncated)

    def test_does_not_cross_video_hash(self) -> None:
        """Proof exists under a different videoHash; must not be returned."""
        insert_proof_event(event_type="extract", video_hash=VIDEO_HASH_B, proof_id=PROOF_ID_1, tx_status="confirmed")

        rows, truncated = find_proof_events_by_video_and_proof_id(VIDEO_HASH_A, PROOF_ID_1)

        self.assertEqual(rows, [])
        self.assertFalse(truncated)

    def test_truncated_flag_at_page_boundary(self) -> None:
        """Exactly page_size + 1 events should set truncated=True."""
        for _ in range(PROOF_EVENTS_DEFAULT_LIMIT + 1):
            insert_proof_event(event_type="extract", video_hash=VIDEO_HASH_A, proof_id=PROOF_ID_1)

        rows, truncated = find_proof_events_by_video_and_proof_id(VIDEO_HASH_A, PROOF_ID_1)

        self.assertEqual(len(rows), PROOF_EVENTS_DEFAULT_LIMIT)
        self.assertTrue(truncated)

    def test_not_truncated_when_at_limit(self) -> None:
        """Exactly page_size events should NOT set truncated."""
        for _ in range(PROOF_EVENTS_DEFAULT_LIMIT):
            insert_proof_event(event_type="extract", video_hash=VIDEO_HASH_A, proof_id=PROOF_ID_1)

        rows, truncated = find_proof_events_by_video_and_proof_id(VIDEO_HASH_A, PROOF_ID_1)

        self.assertEqual(len(rows), PROOF_EVENTS_DEFAULT_LIMIT)
        self.assertFalse(truncated)


class TestVerifyBatchTargetedLookup(unittest.TestCase):
    """Integration-level tests for the /api/proofs/verify-batch endpoint."""

    def setUp(self) -> None:
        reset_memory_proof_events()
        db_module._INDEXED_EVENTS.clear()
        self.client = app_module.app.test_client()

    def tearDown(self) -> None:
        reset_memory_proof_events()
        db_module._INDEXED_EVENTS.clear()

    # ------------------------------------------------------------------
    # Before fix: proof beyond first page was not_found.
    # After fix:  targeted query finds it directly.
    # ------------------------------------------------------------------

    def test_proof_beyond_first_page_is_found(self) -> None:
        """Regression: insert PAGE_SIZE events for another proof, then one for
        the target proof.  The old code fetched the first page and filtered;
        the target was invisible.  The new code queries both columns directly."""
        # Fill the first page with a different proof on the same videoHash.
        for _ in range(PROOF_EVENTS_DEFAULT_LIMIT):
            insert_proof_event(
                event_type="extract",
                video_hash=VIDEO_HASH_A,
                proof_id=PROOF_ID_2,
                tx_status="confirmed",
            )
        # This is the proof we want to find — it would be "beyond" the first page
        # in the old filtering approach.
        insert_proof_event(
            event_type="extract",
            video_hash=VIDEO_HASH_A,
            proof_id=PROOF_ID_1,
            tx_status="confirmed",
        )

        response = self.client.post(
            "/api/proofs/verify-batch",
            json={"proofs": [{"videoHash": VIDEO_HASH_A, "proofId": PROOF_ID_1}]},
        )

        self.assertEqual(response.status_code, 200)
        result = response.json["results"][0]
        # Must NOT be not_found — the targeted query should find PROOF_ID_1.
        self.assertEqual(result["status"], "verified", msg=f"Expected verified, got: {result}")
        self.assertEqual(len(result["events"]), 1)

    def test_verified_when_proof_found(self) -> None:
        insert_proof_event(
            event_type="extract",
            video_hash=VIDEO_HASH_A,
            proof_id=PROOF_ID_1,
            tx_status="confirmed",
        )

        response = self.client.post(
            "/api/proofs/verify-batch",
            json={"proofs": [{"videoHash": VIDEO_HASH_A, "proofId": PROOF_ID_1}]},
        )

        self.assertEqual(response.status_code, 200)
        result = response.json["results"][0]
        self.assertEqual(result["status"], "verified")

    def test_not_found_when_no_matching_events(self) -> None:
        response = self.client.post(
            "/api/proofs/verify-batch",
            json={"proofs": [{"videoHash": VIDEO_HASH_A, "proofId": PROOF_ID_1}]},
        )

        self.assertEqual(response.status_code, 200)
        result = response.json["results"][0]
        self.assertEqual(result["status"], "not_found")

    def test_truncated_field_present_when_history_exceeds_page(self) -> None:
        """When the targeted query hits the page limit, truncated=True must
        appear in the result so callers can surface partial history."""
        for _ in range(PROOF_EVENTS_DEFAULT_LIMIT + 1):
            insert_proof_event(
                event_type="extract",
                video_hash=VIDEO_HASH_A,
                proof_id=PROOF_ID_1,
                tx_status="confirmed",
            )

        response = self.client.post(
            "/api/proofs/verify-batch",
            json={"proofs": [{"videoHash": VIDEO_HASH_A, "proofId": PROOF_ID_1}]},
        )

        self.assertEqual(response.status_code, 200)
        result = response.json["results"][0]
        self.assertTrue(result.get("truncated"), msg="truncated flag must be True when history is paged")

    def test_no_truncated_field_within_page(self) -> None:
        """When results fit in one page, truncated must not be set."""
        insert_proof_event(
            event_type="extract",
            video_hash=VIDEO_HASH_A,
            proof_id=PROOF_ID_1,
            tx_status="confirmed",
        )

        response = self.client.post(
            "/api/proofs/verify-batch",
            json={"proofs": [{"videoHash": VIDEO_HASH_A, "proofId": PROOF_ID_1}]},
        )

        self.assertEqual(response.status_code, 200)
        result = response.json["results"][0]
        self.assertNotIn("truncated", result, msg="truncated must be absent when history fits in one page")

    def test_video_hash_only_path_unchanged(self) -> None:
        """When only videoHash is provided, existing behavior must be preserved."""
        insert_proof_event(
            event_type="extract",
            video_hash=VIDEO_HASH_A,
            proof_id=PROOF_ID_1,
            tx_status="confirmed",
        )

        response = self.client.post(
            "/api/proofs/verify-batch",
            json={"proofs": [{"videoHash": VIDEO_HASH_A}]},
        )

        self.assertEqual(response.status_code, 200)
        result = response.json["results"][0]
        self.assertEqual(result["status"], "verified")

    def test_proof_id_only_path_unchanged(self) -> None:
        """When only proofId is provided, existing behavior must be preserved.

        The proof-id-only path uses find_proof_events_by_proof_id, which in the
        in-memory backend reads from _INDEXED_EVENTS (chain-indexed events).
        Use insert_indexed_proof_event to populate that store.
        """
        db_module.insert_indexed_proof_event(
            event_type="register",
            tx_hash="ab" * 32,
            event_index=0,
            proof_id=PROOF_ID_1,
            video_hash=VIDEO_HASH_A,
            tx_status="confirmed",
        )

        response = self.client.post(
            "/api/proofs/verify-batch",
            json={"proofs": [{"proofId": PROOF_ID_1}]},
        )

        self.assertEqual(response.status_code, 200)
        result = response.json["results"][0]
        self.assertEqual(result["status"], "verified")

    def test_revoked_status_propagated(self) -> None:
        insert_proof_event(
            event_type="revoke",
            video_hash=VIDEO_HASH_A,
            proof_id=PROOF_ID_1,
            tx_status="confirmed",
        )

        response = self.client.post(
            "/api/proofs/verify-batch",
            json={"proofs": [{"videoHash": VIDEO_HASH_A, "proofId": PROOF_ID_1}]},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["results"][0]["status"], "revoked")

    def test_dependency_failure_still_caught(self) -> None:
        with patch("app.find_proof_events_by_video_and_proof_id", side_effect=RuntimeError("db down")):
            response = self.client.post(
                "/api/proofs/verify-batch",
                json={"proofs": [{"videoHash": VIDEO_HASH_A, "proofId": PROOF_ID_1}]},
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["results"][0]["status"], "dependency_failure")


if __name__ == "__main__":
    unittest.main()
