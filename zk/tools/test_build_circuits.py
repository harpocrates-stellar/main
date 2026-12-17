"""Unit tests for the unified circuit build driver (zk/tools/build_circuits.py).

Covers:
- Argument parsing for subcommands build, generate, export, prepare-soroban
- Toolchain lock reading and verification with mocked subprocess calls
- Toolchain mismatch handling (nargo version drift, bb version drift, missing binaries)
- VK transformation for Soroban verifier (1764 -> 1760 bytes endian swap, 1760 passthrough, invalid lengths)
- Artifact hex export for proof, public inputs, and verification key
- Circuit compilation and prove workflows with mocked runner
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import build_circuits as bc

REPO_ROOT = Path(__file__).resolve().parents[2]
LOCK_PATH = REPO_ROOT / "zk" / "toolchain.lock.json"


@pytest.fixture()
def sample_lock(tmp_path: Path) -> Path:
    lock_data = {
        "format": "harpocrates.zk-toolchain-lock",
        "version": 1,
        "toolchain": {
            "nargo": {"version": "1.0.0-beta.9"},
            "barretenberg": {"version": "0.87.0"},
            "proving_scheme": "ultra_honk",
            "oracle_hash": "keccak",
        },
        "environment": {
            "SOURCE_DATE_EPOCH": "0",
            "TZ": "UTC",
        },
    }
    lock_file = tmp_path / "toolchain.lock.json"
    lock_file.write_text(json.dumps(lock_data), encoding="utf-8")
    return lock_file


# ==============================================================================
# Argument Parsing Tests
# ==============================================================================


class TestArgumentParsing:
    def test_build_defaults(self):
        parser = bc.create_parser()
        args = parser.parse_args(["build"])
        assert args.subcommand == "build"
        assert args.circuit == "all"
        assert not args.single
        assert not args.verify
        assert not args.check_coverage
        assert not args.prove

    def test_build_specific_circuit_and_flags(self):
        parser = bc.create_parser()
        args = parser.parse_args(["build", "silent_witness", "--prove", "--vk"])
        assert args.subcommand == "build"
        assert args.circuit == "silent_witness"
        assert args.prove
        assert args.vk

    def test_build_modes(self):
        parser = bc.create_parser()
        args_single = parser.parse_args(["build", "all", "--single"])
        assert args_single.single
        args_verify = parser.parse_args(["build", "--verify"])
        assert args_verify.verify
        args_cov = parser.parse_args(["build", "--check-coverage"])
        assert args_cov.check_coverage

    def test_generate_silent_witness_positional(self):
        parser = bc.create_parser()
        args = parser.parse_args([
            "generate",
            "silent_witness",
            "00" * 32,
            "12345",
            "67890",
            "/tmp/output",
        ])
        assert args.subcommand == "generate"
        assert args.circuit == "silent_witness"
        assert args.args == ["00" * 32, "12345", "67890", "/tmp/output"]

    def test_generate_flags(self):
        parser = bc.create_parser()
        args = parser.parse_args([
            "generate",
            "silent_witness",
            "--video-hash",
            "aa" * 32,
            "--credential-secret",
            "999",
            "--nullifier-secret",
            "888",
            "--output-dir",
            "/custom/dir",
        ])
        assert args.circuit == "silent_witness"
        assert args.video_hash == "aa" * 32
        assert args.credential_secret == "999"
        assert args.nullifier_secret == "888"
        assert args.output_dir == "/custom/dir"

    def test_generate_aggregator(self):
        parser = bc.create_parser()
        args = parser.parse_args([
            "generate",
            "silent_witness_aggregator",
            "--video-hashes",
            "11" * 32,
            "22" * 32,
            "--credential-secret",
            "100",
            "--nullifier-secret",
            "200",
        ])
        assert args.circuit == "silent_witness_aggregator"
        assert args.video_hashes == ["11" * 32, "22" * 32]

    def test_export_args(self):
        parser = bc.create_parser()
        args = parser.parse_args(["export", "silent_witness_aggregator", "--output", "out.json"])
        assert args.subcommand == "export"
        assert args.circuit == "silent_witness_aggregator"
        assert args.output == "out.json"

    def test_prepare_soroban_args(self):
        parser = bc.create_parser()
        args = parser.parse_args(["prepare-soroban", "silent_witness", "--target-dir", "custom/target"])
        assert args.subcommand == "prepare-soroban"
        assert args.circuit == "silent_witness"
        assert args.target_dir == "custom/target"


# ==============================================================================
# Toolchain Verification Tests
# ==============================================================================


class TestToolchainChecks:
    def test_toolchain_match_success(self, sample_lock: Path):
        def fake_runner(cmd, **kwargs):
            if cmd[0] == "nargo":
                return subprocess.CompletedProcess(cmd, 0, stdout="nargo version = 1.0.0-beta.9\n", stderr="")
            if cmd[0] == "bb":
                return subprocess.CompletedProcess(cmd, 0, stdout="0.87.0\n", stderr="")
            raise AssertionError(f"unexpected command {cmd}")

        info = bc.check_toolchain(lock_path=sample_lock, runner=fake_runner)
        assert info.actual_nargo == "1.0.0-beta.9"
        assert info.actual_bb == "0.87.0"
        assert info.proving_scheme == "ultra_honk"
        assert info.oracle_hash == "keccak"

    def test_toolchain_nargo_version_drift(self, sample_lock: Path):
        def fake_runner(cmd, **kwargs):
            if cmd[0] == "nargo":
                return subprocess.CompletedProcess(cmd, 0, stdout="nargo version = 0.31.0\n", stderr="")
            if cmd[0] == "bb":
                return subprocess.CompletedProcess(cmd, 0, stdout="0.87.0\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0)

        with pytest.raises(bc.BuildError, match=r"nargo version drift: expected 1\.0\.0-beta\.9, found 0\.31\.0"):
            bc.check_toolchain(lock_path=sample_lock, runner=fake_runner)

    def test_toolchain_bb_version_drift(self, sample_lock: Path):
        def fake_runner(cmd, **kwargs):
            if cmd[0] == "nargo":
                return subprocess.CompletedProcess(cmd, 0, stdout="nargo version = 1.0.0-beta.9\n", stderr="")
            if cmd[0] == "bb":
                return subprocess.CompletedProcess(cmd, 0, stdout="0.86.0\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0)

        with pytest.raises(bc.BuildError, match=r"bb version drift: expected 0\.87\.0, found 0\.86\.0"):
            bc.check_toolchain(lock_path=sample_lock, runner=fake_runner)

    def test_toolchain_nargo_not_found(self, sample_lock: Path):
        def fake_runner(cmd, **kwargs):
            if cmd[0] == "nargo":
                raise FileNotFoundError("nargo not found")
            return subprocess.CompletedProcess(cmd, 0)

        with pytest.raises(bc.BuildError, match=r"nargo not on PATH"):
            bc.check_toolchain(lock_path=sample_lock, runner=fake_runner)

    def test_toolchain_bb_not_found(self, sample_lock: Path):
        def fake_runner(cmd, **kwargs):
            if cmd[0] == "nargo":
                return subprocess.CompletedProcess(cmd, 0, stdout="nargo version = 1.0.0-beta.9\n")
            if cmd[0] == "bb":
                raise FileNotFoundError("bb not found")
            return subprocess.CompletedProcess(cmd, 0)

        with pytest.raises(bc.BuildError, match=r"bb not on PATH"):
            bc.check_toolchain(lock_path=sample_lock, runner=fake_runner)


# ==============================================================================
# Export Tests
# ==============================================================================


class TestExport:
    def test_export_success(self, tmp_path: Path):
        target_dir = tmp_path / "target"
        target_dir.mkdir()
        (target_dir / "proof").write_bytes(b"\x01\x02\x03")
        (target_dir / "public_inputs").write_bytes(b"\xaa\xbb")
        (target_dir / "vk").write_bytes(b"\xcc\xdd")

        out_file = tmp_path / "exported.json"
        args = bc.create_parser().parse_args([
            "export",
            "dummy_circuit",
            "--target-dir",
            str(target_dir),
            "--output",
            str(out_file),
        ])

        rc = bc.cmd_export(args)
        assert rc == bc.EXIT_OK

        saved = json.loads(out_file.read_text(encoding="utf-8"))
        assert saved["proof"] == "010203"
        assert saved["publicInputs"] == "aabb"
        assert saved["verificationKey"] == "ccdd"

    def test_export_missing_file_fails(self, tmp_path: Path):
        target_dir = tmp_path / "target"
        target_dir.mkdir()
        (target_dir / "proof").write_bytes(b"\x01")
        # missing public_inputs and vk

        args = bc.create_parser().parse_args([
            "export",
            "dummy",
            "--target-dir",
            str(target_dir),
        ])
        with pytest.raises(bc.BuildError, match=r"Missing publicInputs artifact"):
            bc.cmd_export(args)


# ==============================================================================
# Prepare Soroban Tests
# ==============================================================================


class TestPrepareSoroban:
    def test_prepare_soroban_1764_bytes(self, tmp_path: Path):
        target_dir = tmp_path / "target"
        target_dir.mkdir()

        # 4-byte header + 32 header bytes (4 x 8-byte pairs) + 1728 payload bytes = 1764 bytes
        header_prefix = b"\x00\x00\x00\x00"
        header_32 = bytearray()
        for i in range(4):
            # first 4 bytes A, second 4 bytes B
            first = bytes([i * 2] * 4)
            second = bytes([i * 2 + 1] * 4)
            header_32.extend(first + second)

        payload = bytes([0xFF] * 1728)
        vk_data = header_prefix + bytes(header_32) + payload
        assert len(vk_data) == 1764

        (target_dir / "vk").write_bytes(vk_data)
        (target_dir / "proof").write_bytes(b"dummy_proof")
        (target_dir / "public_inputs").write_bytes(b"dummy_pi")

        args = bc.create_parser().parse_args([
            "prepare-soroban",
            "silent_witness",
            "--target-dir",
            str(target_dir),
        ])

        rc = bc.cmd_prepare_soroban(args)
        assert rc == bc.EXIT_OK

        soroban_vk = (target_dir / "vk_soroban").read_bytes()
        assert len(soroban_vk) == 1760

        # Verify the 4-byte halves were swapped in the first 32 bytes
        for i in range(4):
            expected_first = bytes([i * 2 + 1] * 4)
            expected_second = bytes([i * 2] * 4)
            assert soroban_vk[i * 8 : i * 8 + 4] == expected_first
            assert soroban_vk[i * 8 + 4 : i * 8 + 8] == expected_second

        # Remainder unchanged
        assert soroban_vk[32:] == payload

    def test_prepare_soroban_1760_bytes_passthrough(self, tmp_path: Path):
        target_dir = tmp_path / "target"
        target_dir.mkdir()
        vk_data = bytes([0x42] * 1760)
        (target_dir / "vk").write_bytes(vk_data)
        (target_dir / "proof").write_bytes(b"")
        (target_dir / "public_inputs").write_bytes(b"")

        args = bc.create_parser().parse_args([
            "prepare-soroban",
            "silent_witness",
            "--target-dir",
            str(target_dir),
        ])
        rc = bc.cmd_prepare_soroban(args)
        assert rc == bc.EXIT_OK
        assert (target_dir / "vk_soroban").read_bytes() == vk_data

    def test_prepare_soroban_invalid_length(self, tmp_path: Path):
        target_dir = tmp_path / "target"
        target_dir.mkdir()
        (target_dir / "vk").write_bytes(b"too_short")

        args = bc.create_parser().parse_args([
            "prepare-soroban",
            "silent_witness",
            "--target-dir",
            str(target_dir),
        ])
        with pytest.raises(bc.BuildError, match=r"Unexpected VK length 9"):
            bc.cmd_prepare_soroban(args)


# ==============================================================================
# Circuit Build Subprocess Workflow Tests
# ==============================================================================


class TestBuildWorkflows:
    def test_compile_circuit_runs_expected_subprocesses(self, tmp_path: Path):
        commands_run = []

        def fake_runner(cmd, **kwargs):
            commands_run.append(cmd)
            # Create dummy target artifacts on nargo compile
            if "compile" in cmd:
                target = tmp_path / "zk" / "noir" / "silent_witness" / "target"
                target.mkdir(parents=True, exist_ok=True)
                (target / "silent_witness.json").write_text("{}", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        toolchain = bc.ToolchainInfo(
            expected_nargo="1.0.0-beta.9",
            expected_bb="0.87.0",
            actual_nargo="1.0.0-beta.9",
            actual_bb="0.87.0",
            proving_scheme="ultra_honk",
            oracle_hash="keccak",
        )

        circuit_dir = tmp_path / "zk" / "noir" / "silent_witness"
        circuit_dir.mkdir(parents=True, exist_ok=True)

        bc.compile_circuit(
            "silent_witness",
            toolchain,
            repo_root=tmp_path,
            clean=True,
            runner=fake_runner,
            write_vk_flag=True,
            prove=True,
        )

        cmd_names = [c[0] for c in commands_run]
        assert cmd_names == ["nargo", "nargo", "bb", "nargo", "bb", "bb"]
        assert commands_run[0] == ["nargo", "check"]
        assert commands_run[1] == ["nargo", "compile"]
        assert commands_run[2][:2] == ["bb", "write_vk"]
        assert commands_run[3] == ["nargo", "execute", "witness"]
        assert commands_run[4][:2] == ["bb", "prove"]
        assert commands_run[5][:2] == ["bb", "verify"]


class TestExitCodeClassification:
    """PR #1662: stable, documented exit codes for machine consumers."""

    def test_missing_tool_maps_to_user_error_code(self, sample_lock: Path):
        def fake_runner(cmd, **kwargs):
            raise FileNotFoundError("not found")

        with pytest.raises(bc.BuildError) as excinfo:
            bc.check_toolchain(lock_path=sample_lock, runner=fake_runner)
        assert excinfo.value.exit_code == bc.EXIT_MISSING_TOOL
        assert excinfo.value.exit_code != bc.EXIT_COMPILE_FAILURE

    def test_version_drift_maps_to_drift_exit_code(self, sample_lock: Path):
        def fake_runner(cmd, **kwargs):
            if cmd[0] == "nargo":
                return subprocess.CompletedProcess(cmd, 0, stdout="nargo version = 0.31.0\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="0.87.0\n", stderr="")

        with pytest.raises(bc.BuildError) as excinfo:
            bc.check_toolchain(lock_path=sample_lock, runner=fake_runner)
        assert excinfo.value.exit_code == bc.EXIT_DIGEST_DRIFT
        assert excinfo.value.exit_code not in (bc.EXIT_OK, bc.EXIT_COMPILE_FAILURE)

    def test_exit_codes_are_distinct_and_stable(self):
        codes = {bc.EXIT_OK, bc.EXIT_COMPILE_FAILURE, bc.EXIT_MISSING_TOOL, bc.EXIT_DIGEST_DRIFT}
        assert len(codes) == 4
        assert bc.EXIT_OK == 0

    def test_machine_readable_error_omits_env_values(self, sample_lock: Path, monkeypatch):
        secret_value = "super-secret-env-value-12345"
        monkeypatch.setenv("HARPOCRATES_TEST_SECRET", secret_value)

        def fake_runner(cmd, **kwargs):
            raise FileNotFoundError("not found")

        with pytest.raises(bc.BuildError) as excinfo:
            bc.check_toolchain(lock_path=sample_lock, runner=fake_runner)
        payload = bc.error_to_json(excinfo.value)
        parsed = json.loads(payload)
        assert parsed["exitCode"] == bc.EXIT_MISSING_TOOL
        assert parsed["kind"] == "missing_tool"
        assert secret_value not in payload


# ==============================================================================
# Per-request proof workspace isolation and cleanup (#1771)
# ==============================================================================


def _proof_toolchain() -> bc.ToolchainInfo:
    return bc.ToolchainInfo(
        expected_nargo="1.0.0-beta.9",
        expected_bb="0.87.0",
        actual_nargo="1.0.0-beta.9",
        actual_bb="0.87.0",
        proving_scheme="ultra_honk",
        oracle_hash="keccak",
    )


def _proof_runner(workdirs: list[str], helper_fields: int = 2, fail_on: str | None = None):
    def fake_runner(cmd, **kwargs):
        cwd = Path(kwargs["cwd"])
        workdirs.append(str(cwd))
        if fail_on and fail_on in cmd:
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="synthetic failure")
        if cmd[:3] == ["nargo", "execute", "generated_helper"]:
            fields = "".join(f"Field({index + 1})\\n" for index in range(helper_fields))
            return subprocess.CompletedProcess(cmd, 0, stdout=fields, stderr="")
        if cmd[:3] == ["nargo", "execute", "witness"]:
            target = cwd / "target"
            target.mkdir(parents=True, exist_ok=True)
            (target / "witness.gz").write_bytes(b"private witness")
        if cmd[:2] == ["bb", "prove"]:
            target = cwd / "target"
            target.mkdir(parents=True, exist_ok=True)
            (target / "proof").write_bytes(b"public proof")
            (target / "public_inputs").write_bytes(b"public inputs")
            (target / "vk").write_bytes(b"verification key")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
    return fake_runner


def _make_circuit_sources(root: Path, *names: str) -> None:
    for name in names:
        circuit = root / "zk" / "noir" / name
        circuit.mkdir(parents=True, exist_ok=True)
        (circuit / "Nargo.toml").write_text("[package]\\nname = \"" + name + "\"\\n", encoding="utf-8")


class TestPrivateProofWorkspaces:
    def test_silent_witness_uses_private_workspace_and_cleans_up(self, tmp_path: Path):
        _make_circuit_sources(tmp_path, "silent_witness_helper", "silent_witness")
        original_helper = tmp_path / "zk/noir/silent_witness_helper"
        original_circuit = tmp_path / "zk/noir/silent_witness"
        output = tmp_path / "proof-output"
        workdirs: list[str] = []

        result = bc._generate_silent_witness(
            "ab" * 32, "12345", "67890", str(output), _proof_toolchain(),
            repo_root=tmp_path, runner=_proof_runner(workdirs),
        )

        assert result == bc.EXIT_OK
        assert (output / "proof").read_bytes() == b"public proof"
        assert (output / "public_inputs").read_bytes() == b"public inputs"
        assert not (original_helper / "Prover.toml").exists()
        assert not (original_circuit / "Prover.toml").exists()
        assert workdirs and all(str(tmp_path) not in path for path in workdirs)
        assert all(not Path(path).exists() for path in workdirs)

    def test_silent_witness_failure_still_removes_private_workspace(self, tmp_path: Path):
        _make_circuit_sources(tmp_path, "silent_witness_helper", "silent_witness")
        workdirs: list[str] = []
        with pytest.raises(bc.BuildError, match="execution failed"):
            bc._generate_silent_witness(
                "cd" * 32, "12345", "67890", str(tmp_path / "output"),
                _proof_toolchain(), repo_root=tmp_path,
                runner=_proof_runner(workdirs, fail_on="generated_helper"),
            )
        assert workdirs
        assert all(not Path(path).exists() for path in workdirs)
        assert not (tmp_path / "zk/noir/silent_witness_helper/Prover.toml").exists()
        assert not (tmp_path / "zk/noir/silent_witness/Prover.toml").exists()

    def test_aggregator_uses_private_workspace_and_cleans_up(self, tmp_path: Path, capsys):
        _make_circuit_sources(
            tmp_path, "silent_witness_aggregator_helper", "silent_witness_aggregator"
        )
        output = tmp_path / "aggregate-output"
        workdirs: list[str] = []
        result = bc._generate_aggregator(
            ["ef" * 32, "01" * 32], "12345", "67890", str(output),
            _proof_toolchain(), repo_root=tmp_path,
            runner=_proof_runner(workdirs, helper_fields=16),
        )
        assert result == bc.EXIT_OK
        payload = json.loads(capsys.readouterr().out)
        assert payload["type"] == "aggregated_batch"
        assert (output / "proof").read_bytes() == b"public proof"
        assert not (tmp_path / "zk/noir/silent_witness_aggregator_helper/Prover.toml").exists()
        assert not (tmp_path / "zk/noir/silent_witness_aggregator/Prover.toml").exists()
        assert workdirs and all(not Path(path).exists() for path in workdirs)

    def test_generic_circuit_uses_private_workspace_and_cleans_up(self, tmp_path: Path):
        _make_circuit_sources(tmp_path, "sample_circuit")
        output = tmp_path / "generic-output"
        workdirs: list[str] = []
        result = bc._generate_generic_circuit(
            "sample_circuit", str(output), _proof_toolchain(),
            repo_root=tmp_path, runner=_proof_runner(workdirs),
        )
        assert result == bc.EXIT_OK
        assert (output / "proof").read_bytes() == b"public proof"
        assert workdirs and all(not Path(path).exists() for path in workdirs)
        assert not (tmp_path / "zk/noir/sample_circuit/Prover.toml").exists()

