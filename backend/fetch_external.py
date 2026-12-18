"""
Safe, bounded HTTP fetcher for Harpocrates external evidence endpoints.

All outbound HTTP calls from the backend (Stellar Horizon transaction
verification, webhook deliveries) MUST go through ``safe_urlopen`` rather
than calling ``urllib.request.urlopen`` directly.

Security properties
-------------------
- **Connect timeout**: The TCP+TLS handshake / request open is bounded by
  ``connect_timeout`` seconds (default driven by
  ``EXTERNAL_FETCH_CONNECT_TIMEOUT_SECONDS``).
- **Read timeout**: Each response-body ``read`` is bounded by
  ``read_timeout`` seconds (default driven by
  ``EXTERNAL_FETCH_READ_TIMEOUT_SECONDS``).
- **Total deadline**: The entire request, including connection setup and
  chunked body reads, is bounded by ``total_timeout`` seconds (default driven
  by ``EXTERNAL_FETCH_TOTAL_TIMEOUT_SECONDS``).  A peer that drips bytes
  slowly will hit this wall-clock deadline even if every individual read
  completes within ``read_timeout``.
- **Response-size cap**: The response body is read in chunks and hard-capped
  at ``max_bytes`` bytes (default driven by
  ``EXTERNAL_FETCH_MAX_RESPONSE_BYTES``).  Oversized bodies raise
  ``ResponseTooLargeError`` rather than being buffered and returned.
- **Privacy**: URLs are logged at DEBUG level only; the full URL is redacted
  from WARNING/ERROR messages.  Headers that may carry secrets (Authorization,
  Cookie, X-Harpocrates-Signature) are never logged.

Timeout semantics
-----------------
``urllib.request.urlopen`` accepts a single *timeout* value that applies to
socket operations.  ``safe_urlopen`` passes a socket timeout derived from the
configured connect/read budgets and the remaining total deadline, then enforces
the total wall-clock deadline explicitly while reading the response body in
chunks.  The total deadline is monotonic and is checked before every read and
when a socket timeout fires, so slow-drip responses cannot hold a worker
indefinitely.

Python's ``socket.setdefaulttimeout`` is process-wide and therefore unsafe
in a multi-threaded server.  This module uses per-request timeout arguments
only.
"""

from __future__ import annotations

import http.client
import logging
import socket
import ssl
import time
import urllib.error
import urllib.request
from typing import NamedTuple, Optional

LOGGER = logging.getLogger("harpocrates.fetch_external")

# ---------------------------------------------------------------------------
# Public exceptions
# ---------------------------------------------------------------------------


class FetchTimeoutError(IOError):
    """Raised when a connect, read, or total-deadline timeout fires during an external fetch."""


class ResponseTooLargeError(IOError):
    """Raised when the remote server returns more bytes than ``max_bytes``."""


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------


class FetchResult(NamedTuple):
    """Holds the outcome of a successful ``safe_urlopen`` call."""

    status: int
    body: bytes


# ---------------------------------------------------------------------------
# Default configuration values (overridden by AppConfig at call-sites)
# ---------------------------------------------------------------------------

_DEFAULT_CONNECT_TIMEOUT: float = 5.0
_DEFAULT_READ_TIMEOUT: float = 10.0
_DEFAULT_TOTAL_TIMEOUT: float = 15.0
_DEFAULT_MAX_BYTES: int = 65_536  # 64 KiB


# ---------------------------------------------------------------------------
# Core helper
# ---------------------------------------------------------------------------


def safe_urlopen(
    req: urllib.request.Request,
    *,
    connect_timeout: float = _DEFAULT_CONNECT_TIMEOUT,
    read_timeout: float = _DEFAULT_READ_TIMEOUT,
    total_timeout: float = _DEFAULT_TOTAL_TIMEOUT,
    max_bytes: int = _DEFAULT_MAX_BYTES,
) -> FetchResult:
    """Open *req* with bounded connect/read timeouts, a total deadline, and a response-size cap.

    Parameters
    ----------
    req:
        A fully-constructed ``urllib.request.Request`` object (URL, headers,
        method, and optional body already set by the caller).
    connect_timeout:
        Seconds budget for connection establishment / request open.
    read_timeout:
        Seconds budget for each response-body read operation.
    total_timeout:
        Maximum wall-clock seconds for the entire fetch, including connection
        setup and all body reads.  Checked before each read so slow-drip
        responses cannot exceed the overall deadline.
    max_bytes:
        Maximum number of bytes to accept in the response body.  If the
        server sends more, ``ResponseTooLargeError`` is raised and the
        connection is closed.

    Returns
    -------
    FetchResult
        Named-tuple with ``status`` (HTTP status code) and ``body`` (raw
        bytes, up to *max_bytes*).

    Raises
    ------
    FetchTimeoutError
        On connect/read socket timeout or when the total wall-clock deadline
        elapses.
    ResponseTooLargeError
        When the response body exceeds *max_bytes*.
    urllib.error.HTTPError
        For HTTP-level error responses (4xx, 5xx) — callers should inspect
        ``e.code``.
    urllib.error.URLError
        For lower-level network errors (DNS failure, connection refused, …).
    """
    if connect_timeout <= 0:
        raise ValueError("connect_timeout must be positive")
    if read_timeout <= 0:
        raise ValueError("read_timeout must be positive")
    if total_timeout <= 0:
        raise ValueError("total_timeout must be positive")
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")

    # Log at DEBUG to avoid leaking URLs into production log streams.
    LOGGER.debug(
        "safe_urlopen: method=%s host=%s path=%s connect_timeout=%.1fs read_timeout=%.1fs total_timeout=%.1fs max_bytes=%d",
        req.get_method(),
        _redact_host(req.full_url),
        _safe_path(req.full_url),
        connect_timeout,
        read_timeout,
        total_timeout,
        max_bytes,
    )

    started = time.monotonic()
    deadline = started + total_timeout

    def _remaining() -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise FetchTimeoutError(
                f"Request exceeded total timeout of {total_timeout}s"
            )
        return remaining

    # urllib uses a single socket timeout for connection and reads. Bound the
    # initial open by the remaining total budget as well.
    socket_timeout = min(max(connect_timeout, read_timeout), _remaining())

    try:
        with urllib.request.urlopen(req, timeout=socket_timeout) as response:
            status: int = response.status
            body = _read_bounded(
                response,
                max_bytes,
                deadline=deadline,
                read_timeout=read_timeout,
                total_timeout=total_timeout,
            )
    except socket.timeout as exc:
        # Convert to our own typed exception for callers. If the wall-clock
        # deadline has elapsed, report the total-timeout condition.
        if time.monotonic() >= deadline:
            raise FetchTimeoutError(
                f"Request exceeded total timeout of {total_timeout}s"
            ) from exc
        raise FetchTimeoutError(
            f"Request timed out after {socket_timeout}s"
        ) from exc
    except TimeoutError as exc:
        if time.monotonic() >= deadline:
            raise FetchTimeoutError(
                f"Request exceeded total timeout of {total_timeout}s"
            ) from exc
        raise FetchTimeoutError(
            f"Request timed out after {socket_timeout}s"
        ) from exc

    return FetchResult(status=status, body=body)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

_CHUNK_SIZE = 8_192  # 8 KiB per read


def _response_socket(response):
    """Best-effort extraction of the underlying socket for per-read timeout tightening."""
    fp = getattr(response, "fp", None)
    raw = getattr(fp, "raw", None)
    sock = getattr(raw, "_sock", None)
    if sock is None:
        # urllib response objects vary across Python versions/transports.
        sock = getattr(raw, "sock", None)
    return sock


def _read_bounded(
    response,
    max_bytes: int,
    *,
    deadline: float | None = None,
    read_timeout: float = _DEFAULT_READ_TIMEOUT,
    total_timeout: float = _DEFAULT_TOTAL_TIMEOUT,
) -> bytes:
    """Read *response* in chunks, enforcing size cap and total wall-clock deadline."""
    chunks: list[bytes] = []
    total = 0
    while True:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FetchTimeoutError(
                    f"Request exceeded total timeout of {total_timeout}s"
                )
            sock = _response_socket(response)
            if sock is not None:
                try:
                    sock.settimeout(min(read_timeout, remaining))
                except Exception:
                    # If the transport does not expose a settable socket timeout,
                    # the deadline check still prevents unbounded drip reads.
                    pass

        try:
            chunk = response.read(_CHUNK_SIZE)
        except socket.timeout as exc:
            if deadline is not None and time.monotonic() >= deadline:
                raise FetchTimeoutError(
                    f"Request exceeded total timeout of {total_timeout}s"
                ) from exc
            raise
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ResponseTooLargeError(
                f"Response body exceeded {max_bytes} byte limit "
                f"(received at least {total} bytes)"
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _redact_host(url: str) -> str:
    """Return just the scheme+host portion of *url* for safe logging."""
    try:
        from urllib.parse import urlparse

        parsed = urlparse(url)
        return f"{parsed.scheme}://{parsed.netloc}"
    except Exception:
        return "<url>"


def _safe_path(url: str) -> str:
    """Return the path component of *url* with no query-string or fragment."""
    try:
        from urllib.parse import urlparse

        parsed = urlparse(url)
        return parsed.path or "/"
    except Exception:
        return "/"
