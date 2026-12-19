import hashlib
import hmac
import json
import urllib.error
from pathlib import Path
from unittest import mock

import pytest

from fetch_external import FetchResult
from webhook import (
    MAX_RETRIES,
    RETRY_BACKOFF_SECONDS,
    WebhookWorker,
    compute_lease_duration,
    dispatch_webhook,
    lease_deliveries,
    queue_webhook_deliveries,
    sign_payload,
    update_delivery_status,
    validate_event_types,
)

DOC_PATH = Path(__file__).resolve().parent / "docs" / "webhooks.md"

SAMPLE_PAYLOAD = {
    "event_type": "embed",
    "video_hash": "a" * 64,
}
SAMPLE_BODY = (
    '{"event_type":"embed","video_hash":"'
    + "a" * 64
    + '"}'
)
SAMPLE_SECRET = "whsec_test_secret"
SAMPLE_TIMESTAMP = 1700000000
SAMPLE_SIGNATURE = "279de12b5d5c5157d75c884b6cad8caef222af865638c922969ed4e920c5beaf"


def test_sign_payload_documented_sample():
    body = json.dumps(SAMPLE_PAYLOAD, separators=(",", ":")).encode("utf-8")

    assert body == SAMPLE_BODY.encode("utf-8")
    assert sign_payload(body, SAMPLE_SECRET, SAMPLE_TIMESTAMP) == SAMPLE_SIGNATURE


def test_documentation_contains_verified_sample():
    document = DOC_PATH.read_text(encoding="utf-8")

    assert SAMPLE_BODY in document
    assert SAMPLE_SECRET in document
    assert str(SAMPLE_TIMESTAMP) in document
    assert f"v1={SAMPLE_SIGNATURE}" in document


def test_documented_header_verifies_with_snippet_logic():
    header = f"t={SAMPLE_TIMESTAMP},v1={SAMPLE_SIGNATURE}"
    parts = {}
    for item in header.split(","):
        key, separator, value = item.strip().partition("=")
        assert separator
        parts[key] = value

    signed = f"{int(parts['t'])}.".encode("utf-8") + SAMPLE_BODY.encode("utf-8")
    expected = hmac.new(
        SAMPLE_SECRET.encode("utf-8"), signed, hashlib.sha256
    ).hexdigest()

    assert hmac.compare_digest(expected, parts["v1"])


def test_retry_constants_match_documentation():
    assert MAX_RETRIES == 5
    assert RETRY_BACKOFF_SECONDS == [10, 60, 300, 3600, 86400]


@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
def test_dispatch_webhook_success(mock_safe_urlopen, mock_update):
    mock_safe_urlopen.return_value = FetchResult(status=200, body=b"ok")

    delivery = {
        "delivery_id": 1,
        "url": "http://example.com/webhook",
        "secret_key": "sec",
        "retry_count": 0,
        "lease_token": "tok-1",
        "payload": {"event_type": "embed"},
    }
    dispatch_webhook(delivery)

    mock_update.assert_called_once_with(1, True, 200, 0, lease_token="tok-1")


@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
def test_dispatch_webhook_failure(mock_safe_urlopen, mock_update):
    mock_safe_urlopen.side_effect = urllib.error.HTTPError(
        "http://example.com", 500, "Internal Error", {}, None
    )

    delivery = {
        "delivery_id": 2,
        "url": "http://example.com/webhook",
        "secret_key": "sec",
        "retry_count": 1,
        "lease_token": "tok-2",
        "payload": {"event_type": "extract"},
    }
    dispatch_webhook(delivery)

    mock_update.assert_called_once_with(2, False, 500, 1, lease_token="tok-2")


@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
@mock.patch("webhook.time.time", return_value=SAMPLE_TIMESTAMP)
def test_dispatch_webhook_sends_documented_signature(
    _mock_time, mock_safe_urlopen, _mock_update
):
    mock_safe_urlopen.return_value = FetchResult(status=204, body=b"")

    delivery = {
        "delivery_id": 3,
        "url": "http://example.com/webhook",
        "secret_key": SAMPLE_SECRET,
        "retry_count": 0,
        "payload": SAMPLE_PAYLOAD,
    }
    dispatch_webhook(delivery)

    request = mock_safe_urlopen.call_args.args[0]
    assert request.data == SAMPLE_BODY.encode("utf-8")
    assert request.get_header("X-harpocrates-signature") == (
        f"t={SAMPLE_TIMESTAMP},v1={SAMPLE_SIGNATURE}"
    )


def _queue_connection(event_row):
    cursor = mock.MagicMock()
    cursor.fetchone.return_value = event_row

    cursor_context = mock.MagicMock()
    cursor_context.__enter__.return_value = cursor

    connection = mock.MagicMock()
    connection.cursor.return_value = cursor_context

    connection_context = mock.MagicMock()
    connection_context.__enter__.return_value = connection

    return connection, cursor, connection_context


def _inserted_subscription_ids(cursor):
    return [
        call.args[1]
        for call in cursor.execute.call_args_list
        if "insert into webhook_deliveries" in call.args[0].lower()
    ]


def test_queue_deliveries_filtered():
    subs = [
        {"id": 1, "event_types": ["register"]},
        {"id": 2, "event_types": ["embed"]},
    ]
    connection, cursor, context = _queue_connection({"event_type": "register"})

    with mock.patch("webhook.database_url", return_value="postgresql://test"), \
            mock.patch("webhook.get_active_subscriptions", return_value=subs), \
            mock.patch("webhook.get_connection", return_value=context):
        queue_webhook_deliveries(7)

    assert _inserted_subscription_ids(cursor) == [(1, 7)]
    connection.commit.assert_called_once()


def test_queue_deliveries_unfiltered():
    subs = [
        {"id": 1, "event_types": None},
        {"id": 2, "event_types": ["embed"]},
    ]
    connection, cursor, context = _queue_connection({"event_type": "register"})

    with mock.patch("webhook.database_url", return_value="postgresql://test"), \
            mock.patch("webhook.get_active_subscriptions", return_value=subs), \
            mock.patch("webhook.get_connection", return_value=context):
        queue_webhook_deliveries(8)

    assert _inserted_subscription_ids(cursor) == [(1, 8)]
    connection.commit.assert_called_once()


def test_queue_deliveries_missing_event_is_ignored():
    subs = [{"id": 1, "event_types": None}]
    _connection, cursor, context = _queue_connection(None)

    with mock.patch("webhook.database_url", return_value="postgresql://test"), \
            mock.patch("webhook.get_active_subscriptions", return_value=subs), \
            mock.patch("webhook.get_connection", return_value=context):
        queue_webhook_deliveries(999)

    assert _inserted_subscription_ids(cursor) == []


def test_validate_event_types_allows_known():
    assert validate_event_types(["registration", "revocation"]) == [
        "registration",
        "revocation",
    ]
    assert validate_event_types(None) is None


def test_validate_event_types_rejects_unknown():
    with pytest.raises(ValueError):
        validate_event_types(["embed"])


def _dispatch_and_capture(mock_safe_urlopen, delivery):
    mock_safe_urlopen.return_value = FetchResult(status=204, body=b"")
    dispatch_webhook(delivery)
    return mock_safe_urlopen.call_args.args[0]


@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
def test_dispatch_webhook_sends_delivery_attempt_and_event_headers(
    mock_safe_urlopen, _mock_update
):
    request = _dispatch_and_capture(mock_safe_urlopen, {
        "delivery_id": 42,
        "url": "http://example.com/webhook",
        "secret_key": "sec",
        "retry_count": 0,
        "payload": {"event_type": "register", "proof_id": "b" * 64},
    })

    assert request.get_header("X-harpocrates-delivery") == "42"
    assert request.get_header("X-harpocrates-attempt") == "1"
    assert request.get_header("X-harpocrates-event") == "register"


@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
def test_dispatch_webhook_attempt_header_counts_retries(
    mock_safe_urlopen, _mock_update
):
    request = _dispatch_and_capture(mock_safe_urlopen, {
        "delivery_id": 7,
        "url": "http://example.com/webhook",
        "secret_key": "sec",
        "retry_count": 3,
        "payload": {"event_type": "embed"},
    })

    assert request.get_header("X-harpocrates-delivery") == "7"
    assert request.get_header("X-harpocrates-attempt") == "4"


@pytest.mark.parametrize("payload", [
    {"video_hash": "a" * 64},
    {"event_type": None},
    {"event_type": ""},
    {"event_type": "bad\r\nInjected: yes"},
])
@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
def test_dispatch_webhook_omits_event_header_without_safe_event_type(
    mock_safe_urlopen, _mock_update, payload
):
    request = _dispatch_and_capture(mock_safe_urlopen, {
        "delivery_id": 9,
        "url": "http://example.com/webhook",
        "secret_key": "sec",
        "retry_count": 0,
        "payload": payload,
    })

    assert request.get_header("X-harpocrates-event") is None
    assert request.get_header("X-harpocrates-delivery") == "9"
    assert request.get_header("X-harpocrates-attempt") == "1"


@mock.patch("webhook.update_delivery_status")
@mock.patch("webhook.safe_urlopen")
@mock.patch("webhook.time.time", return_value=SAMPLE_TIMESTAMP)
def test_new_headers_leave_signature_and_body_unchanged(
    _mock_time, mock_safe_urlopen, _mock_update
):
    request = _dispatch_and_capture(mock_safe_urlopen, {
        "delivery_id": 3,
        "url": "http://example.com/webhook",
        "secret_key": SAMPLE_SECRET,
        "retry_count": 2,
        "payload": SAMPLE_PAYLOAD,
    })

    assert request.data == SAMPLE_BODY.encode("utf-8")
    assert request.get_header("X-harpocrates-signature") == (
        f"t={SAMPLE_TIMESTAMP},v1={SAMPLE_SIGNATURE}"
    )
    header_values = [
        request.get_header("X-harpocrates-delivery"),
        request.get_header("X-harpocrates-attempt"),
    ]
    assert header_values == ["3", "3"]
    for value in header_values:
        assert "a" * 64 not in value


def test_compute_lease_duration_covers_sequential_batch():
    # Default: 10 deliveries * (5s connect + 10s read) + 15s buffer = 165s
    assert compute_lease_duration() == 165
    assert compute_lease_duration(4, connect_timeout=2.5, read_timeout=5.0, buffer_seconds=10.0) == 40
    assert compute_lease_duration(0, connect_timeout=0.0, read_timeout=0.0, buffer_seconds=0.0) == 1


def test_lease_deliveries_stores_token_and_sizes_lease():
    from datetime import datetime, timezone

    connection, cursor, context = _queue_connection(None)
    cursor.fetchall.return_value = [
        {
            "id": 11,
            "subscription_id": 5,
            "event_id": 99,
            "retry_count": 1,
            "lease_token": "fixedtoken123",
        }
    ]
    cursor.fetchone.return_value = {
        "url": "https://example.com/hook",
        "secret_key": "sec",
        "event_type": "register",
        "file_name": None,
        "video_hash": "a" * 64,
        "metadata_hash": None,
        "proof_id": None,
        "tier": None,
        "embedded_hash": None,
        "tx_hash": None,
        "tx_status": None,
        "source_address": None,
        "contract_id": None,
        "metadata": None,
        "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
    }

    with mock.patch("webhook.database_url", return_value="postgresql://test"), \
            mock.patch("webhook.get_connection", return_value=context), \
            mock.patch("webhook.uuid.uuid4", return_value=mock.Mock(hex="fixedtoken123")):
        deliveries = lease_deliveries(limit=10, connect_timeout=5.0, read_timeout=10.0)

    assert len(deliveries) == 1
    assert deliveries[0]["delivery_id"] == 11
    assert deliveries[0]["lease_token"] == "fixedtoken123"

    update_sql, update_params = cursor.execute.call_args_list[0].args
    assert "lease_token = %s" in update_sql
    lease_expires, lease_token, now, _now2, _now3, limit = update_params
    assert lease_token == "fixedtoken123"
    assert limit == 10
    assert (lease_expires - now).total_seconds() == 165
    connection.commit.assert_called_once()


def test_update_delivery_status_fences_with_lease_token():
    connection, cursor, context = _queue_connection(None)
    cursor.rowcount = 1

    with mock.patch("webhook.database_url", return_value="postgresql://test"), \
            mock.patch("webhook.get_connection", return_value=context):
        updated = update_delivery_status(11, True, 200, 0, lease_token="tok-valid")

    assert updated is True
    sql, params = cursor.execute.call_args.args
    assert "WHERE id = %s AND lease_token = %s" in sql
    assert "lease_token = NULL" in sql
    assert params[-2:] == (11, "tok-valid")
    connection.commit.assert_called_once()


def test_update_delivery_status_ignores_stale_lease_token(caplog):
    import logging

    connection, cursor, context = _queue_connection(None)
    cursor.rowcount = 0

    with mock.patch("webhook.database_url", return_value="postgresql://test"), \
            mock.patch("webhook.get_connection", return_value=context), \
            caplog.at_level(logging.WARNING, logger="harpocrates.webhook"):
        updated = update_delivery_status(11, False, 500, 0, lease_token="tok-stale")

    assert updated is False
    assert any("stale lease token" in r.getMessage() for r in caplog.records)
    connection.commit.assert_called_once()


@pytest.mark.parametrize("bad_token", [None, ""])
def test_update_delivery_status_rejects_missing_lease_token(bad_token):
    connection, cursor, context = _queue_connection(None)

    with mock.patch("webhook.database_url", return_value="postgresql://test"), \
            mock.patch("webhook.get_connection", return_value=context):
        updated = update_delivery_status(11, True, 200, 0, lease_token=bad_token)

    assert updated is False
    cursor.execute.assert_not_called()


def test_webhook_worker_stop_wakes_poll_wait_promptly():
    import threading
    import time

    polled = threading.Event()

    def empty_lease(**_kwargs):
        polled.set()
        return []

    worker = WebhookWorker(poll_interval=30.0)
    with mock.patch("webhook.lease_deliveries", side_effect=empty_lease):
        worker.start()
        assert polled.wait(timeout=2.0)

        t0 = time.monotonic()
        worker.stop()
        worker.join(timeout=2.0)
        elapsed = time.monotonic() - t0

    assert not worker.is_alive()
    assert elapsed < 1.0


def test_webhook_worker_sanitizes_dispatcher_loop_errors_and_stops_promptly(caplog):
    import logging
    import threading
    import time

    failed = threading.Event()
    raw_secret = "super-secret-bearer-token-998877"
    raw_path = "/var/private/keys/webhook.pem"

    def failing_lease(**_kwargs):
        failed.set()
        raise RuntimeError(f"auth failed Bearer {raw_secret} reading {raw_path}")

    worker = WebhookWorker(poll_interval=30.0)
    with (
        mock.patch("webhook.lease_deliveries", side_effect=failing_lease),
        caplog.at_level(logging.ERROR, logger="harpocrates.webhook"),
    ):
        worker.start()
        assert failed.wait(timeout=2.0)

        # Wait briefly for the error handler to log before stopping.
        deadline = time.monotonic() + 2.0
        while not caplog.records and time.monotonic() < deadline:
            time.sleep(0.01)

        t0 = time.monotonic()
        worker.stop()
        worker.join(timeout=2.0)
        elapsed = time.monotonic() - t0

    assert not worker.is_alive()
    assert elapsed < 1.0
    error_messages = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert error_messages
    combined = "\n".join(error_messages)
    assert "RuntimeError" in combined
    assert "[redacted]" in combined
    assert "[path]" in combined
    assert raw_secret not in combined
    assert raw_path not in combined
