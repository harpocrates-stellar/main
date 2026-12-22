"""Focused coverage for proof-registration idempotency.

Covers:
- SQL parameter alignment for upsert_register_event (boundary / regression)
- Request-layer decorator status replay and no-DB passthrough
- Semantic idempotency key derivation (positive / negative)
"""

from __future__ import annotations

import ast
import inspect
import re
import unittest
from unittest.mock import MagicMock, patch

from db import make_idempotency_key, upsert_register_event
import idempotency as idem_mod


class UpsertRegisterSqlAlignmentTest(unittest.TestCase):
    """Regression: INSERT placeholders must match column list (was 14 vs 16)."""

    def test_upsert_register_event_values_match_columns(self) -> None:
        source = inspect.getsource(upsert_register_event)
        cols_match = re.search(r"insert into proof_events\s*\(([^)]+)\)", source, re.I | re.S)
        vals_match = re.search(r"values\s*\(([^)]+)\)", source, re.I | re.S)
        self.assertIsNotNone(cols_match)
        self.assertIsNotNone(vals_match)
        columns = [c.strip() for c in cols_match.group(1).split(",") if c.strip()]
        placeholders = vals_match.group(1).count("%s")
        self.assertEqual(len(columns), placeholders)
        self.assertIn("idempotency_key", columns)
        self.assertIn("claimed_capture_time", columns)
        self.assertEqual(len(columns), 16)


class IdempotencyKeyTest(unittest.TestCase):
    def test_positive_deterministic(self) -> None:
        a = make_idempotency_key("aa" * 32, "bb" * 32, "cc" * 32)
        b = make_idempotency_key("aa" * 32, "bb" * 32, "cc" * 32)
        self.assertEqual(a, b)
        self.assertEqual(len(a), 64)

    def test_negative_differs_on_proof_id(self) -> None:
        a = make_idempotency_key("aa" * 32, "bb" * 32, None)
        b = make_idempotency_key("aa" * 32, "ff" * 32, None)
        self.assertNotEqual(a, b)

    def test_boundary_none_tx_equals_empty(self) -> None:
        self.assertEqual(
            make_idempotency_key("aa" * 32, "bb" * 32, None),
            make_idempotency_key("aa" * 32, "bb" * 32, ""),
        )


class IdempotentDecoratorTest(unittest.TestCase):
    def test_no_db_passthrough(self) -> None:
        calls = []

        @idem_mod.idempotent("register")
        def view():
            calls.append(1)
            return {"ok": True}, 201

        with patch.object(idem_mod, "_db_available", return_value=False):
            result = view()
        self.assertEqual(result, ({"ok": True}, 201))
        self.assertEqual(calls, [1])

    def test_completed_replay_preserves_status(self) -> None:
        @idem_mod.idempotent("register")
        def view():
            raise AssertionError("handler must not run on replay")

        stored = {
            "status": "COMPLETED",
            "response_payload": {
                "status": 201,
                "body": {"ok": True, "created": True, "db_event": {"id": 7}},
            },
        }
        with patch.object(idem_mod, "_db_available", return_value=True), patch.object(
            idem_mod, "_canonical_digest", return_value="abc"
        ), patch.object(idem_mod, "get_idempotency_record", return_value=stored):
            # jsonify needs an app context
            from app import app

            with app.app_context():
                result = view()
        self.assertIsInstance(result, tuple)
        response, status = result
        self.assertEqual(status, 201)
        self.assertEqual(response.get_json()["db_event"]["id"], 7)

    def test_pending_returns_409(self) -> None:
        @idem_mod.idempotent("register")
        def view():
            raise AssertionError("handler must not run while pending")

        with patch.object(idem_mod, "_db_available", return_value=True), patch.object(
            idem_mod, "_canonical_digest", return_value="abc"
        ), patch.object(
            idem_mod, "get_idempotency_record", return_value={"status": "PENDING"}
        ):
            from app import app

            with app.app_context():
                result = view()
        response, status = result
        self.assertEqual(status, 409)
        self.assertIn("duplicate", response.get_json()["error"])

    def test_extract_preserves_201_from_tuple(self) -> None:
        from flask import jsonify
        from app import app

        with app.app_context():
            body, code = idem_mod._extract_response_parts((jsonify({"ok": True}), 201))
        self.assertEqual(code, 201)
        self.assertEqual(body, {"ok": True})


if __name__ == "__main__":
    unittest.main()


class TierIdempotencyBindingTest(unittest.TestCase):
    """Focused coverage for identity tier binding in registration idempotency."""

    def _make_flask_app(self):
        from flask import Flask, jsonify

        flask_app = Flask(__name__)
        jobs_enqueued: list[dict] = []

        @flask_app.post("/api/proofs/register")
        @idem_mod.idempotent("register")
        def register_view():
            from flask import request

            payload = request.get_json(silent=True) or {}
            jobs_enqueued.append(
                {"proof_id": payload.get("proofId"), "tier": payload.get("tier")}
            )
            return jsonify({"ok": True, "created": True, "tier": payload.get("tier")}), 201

        return flask_app, jobs_enqueued

    def test_canonical_digest_includes_identity_tier(self) -> None:
        from flask import Flask

        flask_app = Flask(__name__)
        body_silent = {"videoHash": "aa" * 32, "proofId": "bb" * 32, "tier": "silent"}
        body_seal = {"videoHash": "aa" * 32, "proofId": "bb" * 32, "tier": "seal"}

        with flask_app.test_request_context("/api/proofs/register", method="POST", json=body_silent):
            d_silent = idem_mod._canonical_digest()
        with flask_app.test_request_context("/api/proofs/register", method="POST", json=body_seal):
            d_seal = idem_mod._canonical_digest()

        self.assertNotEqual(d_silent, d_seal)

    def test_reused_registration_key_with_changed_tier_returns_409_without_new_job(self) -> None:
        flask_app, jobs_enqueued = self._make_flask_app()
        store: dict[tuple[str, str], dict] = {}
        next_id = [1]

        def fake_get(digest: str, request_type: str):
            return store.get((digest, request_type))

        def fake_create(digest: str, request_type: str, expires_at=None):
            key = (digest, request_type)
            if key in store:
                return store[key]["id"], store[key]["status"]
            rid = next_id[0]
            next_id[0] += 1
            store[key] = {"id": rid, "status": "PENDING", "response_payload": None}
            return rid, "PENDING"

        def fake_store_response(record_id: int, payload: dict):
            for rec in store.values():
                if rec["id"] == record_id:
                    rec["status"] = "COMPLETED"
                    rec["response_payload"] = payload

        base_payload = {"videoHash": "aa" * 32, "proofId": "bb" * 32, "tier": "silent"}
        changed_tier_payload = {"videoHash": "aa" * 32, "proofId": "bb" * 32, "tier": "seal"}

        with patch.object(idem_mod, "_db_available", return_value=True), patch.object(
            idem_mod, "get_idempotency_record", side_effect=fake_get
        ), patch.object(
            idem_mod, "create_idempotency_record", side_effect=fake_create
        ), patch.object(
            idem_mod, "store_response", side_effect=fake_store_response
        ):
            client = flask_app.test_client()

            # 1. First registration succeeds and creates one job.
            r1 = client.post(
                "/api/proofs/register",
                json=base_payload,
                headers={"Idempotency-Key": "reg-key-001"},
            )
            self.assertEqual(r1.status_code, 201)
            self.assertEqual(len(jobs_enqueued), 1)

            # 2. Exact retry with same key and same tier replays 201 without creating a new job.
            r2 = client.post(
                "/api/proofs/register",
                json=base_payload,
                headers={"Idempotency-Key": "reg-key-001"},
            )
            self.assertEqual(r2.status_code, 201)
            self.assertEqual(r2.get_json()["tier"], "silent")
            self.assertEqual(len(jobs_enqueued), 1)

            # 3. Reusing the same key with a changed tier returns 409 without creating a new job.
            r3 = client.post(
                "/api/proofs/register",
                json=changed_tier_payload,
                headers={"Idempotency-Key": "reg-key-001"},
            )
            self.assertEqual(r3.status_code, 409)
            self.assertEqual(r3.get_json()["conflict_field"], "tier")
            self.assertIn("conflict", r3.get_json()["error"])
            self.assertEqual(len(jobs_enqueued), 1)

    def test_boundary_reused_key_trimmed_header_and_missing_tier_conflicts(self) -> None:
        flask_app, jobs_enqueued = self._make_flask_app()
        store: dict[tuple[str, str], dict] = {}
        next_id = [1]

        def fake_get(digest: str, request_type: str):
            return store.get((digest, request_type))

        def fake_create(digest: str, request_type: str, expires_at=None):
            key = (digest, request_type)
            if key in store:
                return store[key]["id"], store[key]["status"]
            rid = next_id[0]
            next_id[0] += 1
            store[key] = {"id": rid, "status": "PENDING", "response_payload": None}
            return rid, "PENDING"

        def fake_store_response(record_id: int, payload: dict):
            for rec in store.values():
                if rec["id"] == record_id:
                    rec["status"] = "COMPLETED"
                    rec["response_payload"] = payload

        with patch.object(idem_mod, "_db_available", return_value=True), patch.object(
            idem_mod, "get_idempotency_record", side_effect=fake_get
        ), patch.object(
            idem_mod, "create_idempotency_record", side_effect=fake_create
        ), patch.object(
            idem_mod, "store_response", side_effect=fake_store_response
        ):
            client = flask_app.test_client()

            r1 = client.post(
                "/api/proofs/register",
                json={"videoHash": "aa" * 32, "proofId": "bb" * 32, "tier": "source"},
                headers={"Idempotency-Key": "  reg-key-002  "},
            )
            self.assertEqual(r1.status_code, 201)
            self.assertEqual(len(jobs_enqueued), 1)

            # Omitting tier on the same key must conflict on tier and not enqueue another job.
            r2 = client.post(
                "/api/proofs/register",
                json={"videoHash": "aa" * 32, "proofId": "bb" * 32},
                headers={"Idempotency-Key": "reg-key-002"},
            )
            self.assertEqual(r2.status_code, 409)
            self.assertEqual(r2.get_json()["conflict_field"], "tier")
            self.assertEqual(len(jobs_enqueued), 1)


class CanonicalEvidenceStatementValidationTest(unittest.TestCase):
    """Focused coverage for tier and Stellar identifier validation (#1709)."""

    @staticmethod
    def _valid_strkeys() -> tuple[str, str]:
        from strkey import make_strkey

        source = make_strkey(6 << 3, bytes(range(32)))
        contract = make_strkey(2 << 3, bytes(range(32, 64)))
        return source, contract

    def test_validates_and_normalizes_tier_and_addresses(self) -> None:
        source, contract = self._valid_strkeys()
        statement = idem_mod.canonical_evidence_statement(
            video_hash="aa" * 32,
            metadata_hash="bb" * 32,
            proof_id="cc" * 32,
            tier="  SeAl  ",
            source_address=f"  {source.lower()}  ",
            contract_id=contract.lower(),
        )
        self.assertEqual(statement["tier"], "seal")
        self.assertEqual(statement["source_address"], source)
        self.assertEqual(statement["contract_id"], contract)

        # Equivalent normalized inputs produce the same digest.
        digest_from_lower = idem_mod.registration_intent_digest(
            video_hash="aa" * 32,
            metadata_hash="bb" * 32,
            proof_id="cc" * 32,
            tier="silent",
            source_address=source.lower(),
            contract_id=contract.lower(),
        )
        digest_from_upper = idem_mod.registration_intent_digest(
            video_hash="aa" * 32,
            metadata_hash="bb" * 32,
            proof_id="cc" * 32,
            tier="SILENT",
            source_address=source,
            contract_id=contract,
        )
        self.assertEqual(digest_from_lower, digest_from_upper)

    def test_rejects_unsupported_identity_tiers(self) -> None:
        for bad_tier in ("admin", "verified", "", "   ", None, 123):
            with self.subTest(tier=bad_tier):
                with self.assertRaises(ValueError):
                    idem_mod.canonical_evidence_statement(
                        video_hash="aa" * 32,
                        metadata_hash="bb" * 32,
                        proof_id="cc" * 32,
                        tier=bad_tier,
                    )
                with self.assertRaises(ValueError):
                    idem_mod.compute_intent_digest(
                        {
                            "videoHash": "aa" * 32,
                            "metadataHash": "bb" * 32,
                            "proofId": "cc" * 32,
                            "tier": bad_tier,
                        }
                    )

    def test_rejects_malformed_or_wrong_type_stellar_identifiers(self) -> None:
        source, contract = self._valid_strkeys()
        bad_source_values = (contract, "not-a-stellar-key", "", 123, source[:-1] + "A")
        for value in bad_source_values:
            with self.subTest(field="source_address", value=value):
                with self.assertRaises(ValueError):
                    idem_mod.canonical_evidence_statement(
                        video_hash="aa" * 32,
                        metadata_hash="bb" * 32,
                        proof_id="cc" * 32,
                        tier="source",
                        source_address=value,
                    )

        bad_contract_values = (source, "not-a-contract", "", 123, contract[:-1] + "A")
        for value in bad_contract_values:
            with self.subTest(field="contract_id", value=value):
                with self.assertRaises(ValueError):
                    idem_mod.canonical_evidence_statement(
                        video_hash="aa" * 32,
                        metadata_hash="bb" * 32,
                        proof_id="cc" * 32,
                        tier="seal",
                        contract_id=value,
                    )

    def test_null_identifiers_remain_allowed(self) -> None:
        statement = idem_mod.canonical_evidence_statement(
            video_hash="aa" * 32,
            metadata_hash="bb" * 32,
            proof_id="cc" * 32,
            tier="silent",
            source_address=None,
            contract_id=None,
        )
        self.assertIsNone(statement["source_address"])
        self.assertIsNone(statement["contract_id"])

    def test_legacy_digest_compatibility_for_pre_normalization_intents(self) -> None:
        source, contract = self._valid_strkeys()
        legacy_digest = idem_mod.legacy_registration_intent_digest(
            video_hash="aa" * 32,
            metadata_hash="bb" * 32,
            proof_id="cc" * 32,
            tier="silent",
            source_address=source.lower(),
            contract_id=contract.lower(),
        )
        normalized_digest = idem_mod.registration_intent_digest(
            video_hash="aa" * 32,
            metadata_hash="bb" * 32,
            proof_id="cc" * 32,
            tier="silent",
            source_address=source,
            contract_id=contract,
        )
        self.assertNotEqual(legacy_digest, normalized_digest)

        tx_hash = "dd" * 32
        with patch.object(idem_mod, "_db_available", return_value=True), patch.object(
            idem_mod,
            "get_registration_intent",
            return_value={"intent_digest": legacy_digest},
        ):
            # Existing legacy binding is accepted idempotently and preserved.
            self.assertEqual(
                idem_mod.persist_registration_intent(
                    tx_hash,
                    normalized_digest,
                    legacy_intent_digest=legacy_digest,
                ),
                legacy_digest,
            )
            # The same legacy digest is not accepted for an unrelated stored intent.
            with patch.object(
                idem_mod,
                "get_registration_intent",
                return_value={"intent_digest": "ee" * 32},
            ):
                with self.assertRaises(idem_mod.IntentConflictError):
                    idem_mod.persist_registration_intent(
                        tx_hash,
                        normalized_digest,
                        legacy_intent_digest=legacy_digest,
                    )


class LivePendingLockTest(unittest.TestCase):
    def test_live_lock_held_elsewhere_returns_409_without_running_handler(self) -> None:
        @idem_mod.idempotent("register")
        def view():
            raise AssertionError("handler must not run while another caller holds the lock")

        with patch.object(idem_mod, "_db_available", return_value=True), patch.object(
            idem_mod, "_canonical_digest", return_value="abc"
        ), patch.object(idem_mod, "get_idempotency_record", side_effect=[None, {"status": "PENDING"}]), patch.object(
            idem_mod, "create_idempotency_record", return_value=(7, "IN_PROGRESS")
        ):
            from app import app

            with app.test_request_context("/api/proofs/register", method="POST", json={}):
                response, status = view()
        self.assertEqual(status, 409)
