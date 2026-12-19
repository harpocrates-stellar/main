import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import warnings
from pathlib import Path
from unittest.mock import MagicMock, patch

from envelope import canonical_metadata_hash
from metadata_errors import (
    METADATA_INVALID_FIELD,
    METADATA_OVERSIZED,
    MetadataError,
    metadata_error_response,
)
from metrics import collector as metrics_collector
from stego import (
    MAX_VIDEO_FRAME_PIXELS,
    StegoError,
    StegoLimitExceededError,
    _embed_metadata_process,
    _extract_metadata_process,
    _init_stego_worker,
    _probe_video,
    _reset_stego_pool,
    embed_metadata,
    extract_metadata,
    sha256_file,
)

# Root directory for devx imports
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "devx") not in sys.path:
    sys.path.append(str(REPO_ROOT / "devx"))
try:
    import generate_synthetic_media
except ImportError:
    generate_synthetic_media = None


class SteganographyTest(unittest.TestCase):
    def setUp(self) -> None:
        metrics_collector.reset()
        _reset_stego_pool()

    def tearDown(self) -> None:
        _reset_stego_pool()

    def test_embeds_and_extracts_metadata_from_encoded_video(self) -> None:
        if not shutil.which("ffmpeg") or not shutil.which("ffprobe"):
            self.skipTest("ffmpeg and ffprobe are required")

        with tempfile.TemporaryDirectory(prefix="harpocrates-stego-test-") as tmp:
            tmp_path = Path(tmp)
            source = tmp_path / "source.mp4"
            embedded = tmp_path / "embedded.mp4"
            subprocess.run(
                [
                    "ffmpeg",
                    "-y",
                    "-v",
                    "error",
                    "-f",
                    "lavfi",
                    "-i",
                    "testsrc=size=320x240:rate=30",
                    "-t",
                    "3",
                    "-pix_fmt",
                    "yuv420p",
                    str(source),
                ],
                check=True,
            )

            metadata = {
                "protocol": "harpocrates",
                "version": 1,
                "tier": "silent",
                "sourceHash": sha256_file(source),
                "proofId": "11" * 32,
                "timestamp": "2026-06-18T00:00:00.000Z",
                "fileName": "source.mp4",
            }

            embed_metadata(source, embedded, metadata)

            self.assertNotEqual(sha256_file(source), sha256_file(embedded))
            self.assertEqual(len(canonical_metadata_hash(metadata)), 64)
            self.assertEqual(extract_metadata(embedded), metadata)

    def test_synthetic_media_normal_roundtrip(self) -> None:
        if not shutil.which("ffmpeg") or not shutil.which("ffprobe"):
            self.skipTest("ffmpeg and ffprobe are required")
        if generate_synthetic_media is None:
            self.skipTest("generate_synthetic_media is required")

        with tempfile.TemporaryDirectory(prefix="harpocrates-synth-test-") as tmp:
            tmp_path = Path(tmp)
            source = tmp_path / "synthetic.mp4"
            embedded = tmp_path / "embedded.mp4"

            generate_synthetic_media.generate(
                source,
                width=320,
                height=240,
                duration=3,
                fps=30,
                seed=42,
            )

            metadata = {
                "protocol": "harpocrates",
                "version": 2,
                "tier": "silent",
                "sourceHash": sha256_file(source),
                "proofId": "22" * 32,
                "timestamp": "2026-06-18T00:00:00.000Z",
                "fileName": "synthetic.mp4",
            }

            embed_metadata(source, embedded, metadata)
            extracted = extract_metadata(embedded)
            self.assertEqual(extracted, metadata)

    def test_windows_fallback_warning_on_worker_init(self) -> None:
        with patch("stego.os.name", "nt"):
            with warnings.catch_warnings(record=True) as recorded:
                warnings.simplefilter("always")
                _init_stego_worker(536_870_912, 60)
                self.assertTrue(
                    any(
                        issubclass(w.category, RuntimeWarning)
                        and "resource.setrlimit are not supported on Windows" in str(w.message)
                        for w in recorded
                    )
                )

    def test_posix_worker_init_sets_rlimit(self) -> None:
        mock_resource = MagicMock()
        mock_resource.RLIMIT_AS = 9
        mock_resource.RLIMIT_CPU = 0
        with patch("stego.os.name", "posix"), patch.dict("sys.modules", {"resource": mock_resource}):
            _init_stego_worker(1024 * 1024, 30)
            mock_resource.setrlimit.assert_any_call(mock_resource.RLIMIT_AS, (1024 * 1024, 1024 * 1024))
            mock_resource.setrlimit.assert_any_call(mock_resource.RLIMIT_CPU, (30, 30))

    def test_limit_breach_records_metric_and_raises_typed_error_embed(self) -> None:
        from concurrent.futures.process import BrokenProcessPool

        fake_future = MagicMock()
        fake_future.result.side_effect = BrokenProcessPool("Process terminated due to resource limit")
        fake_pool = MagicMock()
        fake_pool.submit.return_value = fake_future

        with patch("stego._get_stego_pool", return_value=fake_pool):
            with self.assertRaises(StegoLimitExceededError):
                embed_metadata("source.mp4", "out.mp4", {"protocol": "harpocrates"})

        prom_metrics = metrics_collector.generate_prometheus_metrics()
        self.assertIn('harpocrates_stego_limit_breaches_total{operation="embed"} 1', prom_metrics)

    def test_limit_breach_records_metric_and_raises_typed_error_extract(self) -> None:
        from concurrent.futures.process import BrokenProcessPool

        fake_future = MagicMock()
        fake_future.result.side_effect = BrokenProcessPool("Process terminated due to resource limit")
        fake_pool = MagicMock()
        fake_pool.submit.return_value = fake_future

        with patch("stego._get_stego_pool", return_value=fake_pool):
            with self.assertRaises(StegoLimitExceededError):
                extract_metadata("source.mp4")

        prom_metrics = metrics_collector.generate_prometheus_metrics()
        self.assertIn('harpocrates_stego_limit_breaches_total{operation="extract"} 1', prom_metrics)

    def test_memory_error_records_metric_and_raises_typed_error(self) -> None:
        fake_future = MagicMock()
        fake_future.result.side_effect = MemoryError("Worker memory exhausted")
        fake_pool = MagicMock()
        fake_pool.submit.return_value = fake_future

        with patch("stego._get_stego_pool", return_value=fake_pool):
            with self.assertRaises(StegoLimitExceededError):
                embed_metadata("source.mp4", "out.mp4", {"protocol": "harpocrates"})

        prom_metrics = metrics_collector.generate_prometheus_metrics()
        self.assertIn('harpocrates_stego_limit_breaches_total{operation="embed"} 1', prom_metrics)

    def test_api_stego_limit_exceeded_error_response(self) -> None:
        from flask import Flask
        from errors import STEGO_LIMIT_EXCEEDED, error_response

        app = Flask(__name__)

        @app.errorhandler(StegoLimitExceededError)
        def handle_limit(error):
            return error_response(
                code=STEGO_LIMIT_EXCEEDED,
                message="steganography resource limit exceeded",
                status=413,
            )

        @app.route("/extract", methods=["POST"])
        def mock_extract():
            raise StegoLimitExceededError("Resource limit exceeded")

        client = app.test_client()
        response = client.post("/extract")
        self.assertEqual(response.status_code, 413)
        payload = response.get_json()
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], STEGO_LIMIT_EXCEEDED)

    def _mock_ffprobe_result(self, stream: dict) -> MagicMock:
        completed = MagicMock()
        completed.stdout = json.dumps({"streams": [stream]})
        return completed

    def test_probe_video_accepts_dimensions_at_exact_pixel_budget(self) -> None:
        stream = {
            "width": 7680,
            "height": 4320,
            "r_frame_rate": "30/1",
            "nb_frames": "10",
        }
        self.assertEqual(stream["width"] * stream["height"], MAX_VIDEO_FRAME_PIXELS)
        with (
            patch("stego._require", return_value="ffprobe"),
            patch("stego.subprocess.run", return_value=self._mock_ffprobe_result(stream)),
        ):
            info = _probe_video("synthetic.mp4")

        self.assertEqual(info.width, 7680)
        self.assertEqual(info.height, 4320)
        self.assertEqual(info.frame_count, 10)

    def test_probe_video_rejects_zero_negative_and_malformed_dimensions_without_echo(self) -> None:
        secret_container_value = "secret-container-tag-998877"
        cases = [
            {"width": 0, "height": 240},
            {"width": 320, "height": 0},
            {"width": -320, "height": 240},
            {"width": 320, "height": -240},
            {"width": secret_container_value, "height": 240},
            {"width": None, "height": 240},
            {"width": True, "height": 240},
        ]
        for stream in cases:
            with self.subTest(stream=stream):
                with (
                    patch("stego._require", return_value="ffprobe"),
                    patch("stego.subprocess.run", return_value=self._mock_ffprobe_result(stream)),
                ):
                    with self.assertRaises(MetadataError) as ctx:
                        _probe_video("synthetic.mp4")

                err = ctx.exception
                self.assertEqual(err.code, METADATA_INVALID_FIELD)
                self.assertEqual(err.status, 400)
                self.assertNotIn(secret_container_value, err.message)
                self.assertNotIn("-320", err.message)
                self.assertNotIn("-240", err.message)

    def test_probe_video_rejects_oversized_dimensions_before_frame_allocation(self) -> None:
        oversized_cases = [
            {"width": 7681, "height": 4320},
            {"width": 100_000, "height": 100_000},
            {"width": MAX_VIDEO_FRAME_PIXELS + 1, "height": 1},
            {"width": 1, "height": MAX_VIDEO_FRAME_PIXELS + 1},
        ]
        for stream in oversized_cases:
            with self.subTest(stream=stream):
                with (
                    patch("stego._require", return_value="ffprobe"),
                    patch("stego.subprocess.run", return_value=self._mock_ffprobe_result(stream)),
                    patch("stego._start_decode") as start_decode,
                    patch("stego._start_encode") as start_encode,
                ):
                    with self.assertRaises(MetadataError) as ctx:
                        _extract_metadata_process("synthetic.mp4")

                    start_decode.assert_not_called()
                    start_encode.assert_not_called()

                err = ctx.exception
                self.assertEqual(err.code, METADATA_OVERSIZED)
                self.assertEqual(err.status, 413)
                self.assertNotIn(str(stream["width"]), err.message)
                self.assertNotIn(str(stream["height"]), err.message)

        # Verify embed path also fails before decoding/encoding.
        with (
            patch("stego._require", return_value="ffmpeg"),
            patch(
                "stego.subprocess.run",
                return_value=self._mock_ffprobe_result({"width": 100_000, "height": 100_000}),
            ),
            patch("stego._start_decode") as start_decode,
            patch("stego._start_encode") as start_encode,
        ):
            with self.assertRaises(MetadataError) as ctx:
                _embed_metadata_process("synthetic.mp4", "out.mp4", {"protocol": "harpocrates"})
            start_decode.assert_not_called()
            start_encode.assert_not_called()
            self.assertEqual(ctx.exception.code, METADATA_OVERSIZED)

    def test_probe_video_rejection_serializes_through_metadata_error_taxonomy(self) -> None:
        from flask import Flask

        app = Flask(__name__)

        @app.errorhandler(ValueError)
        def handle_value_error(error: ValueError):
            if isinstance(error, MetadataError):
                return metadata_error_response(error)
            raise error

        @app.route("/probe-oversized", methods=["POST"])
        def probe_oversized():
            with (
                patch("stego._require", return_value="ffprobe"),
                patch(
                    "stego.subprocess.run",
                    return_value=self._mock_ffprobe_result({"width": 99999, "height": 99999}),
                ),
            ):
                _probe_video("synthetic.mp4")
            return {"ok": True}

        client = app.test_client()
        response = client.post("/probe-oversized")
        self.assertEqual(response.status_code, 413)
        payload = response.get_json()
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], METADATA_OVERSIZED)
        self.assertNotIn("99999", payload["error"]["message"])


if __name__ == "__main__":
    unittest.main()
