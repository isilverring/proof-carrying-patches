"""Conformance tests for consumer intake and observed output constraints."""

import io
import os
import tarfile

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pcp.intake import extract_snapshot, stage_package
from pcp.patching import archive_directory
from pcp.sandbox import normalize_plan
from pcp.state_binding import assess_receipt, receipt_payload, sign_receipt, source_sha256

pytestmark = pytest.mark.skipif(os.name != "posix", reason="Consumer intake uses Linux file descriptors")


def test_capture_copies_bytes_and_modes(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "empty").mkdir()
    program = source / ("x" * 120)
    program.write_bytes(b"original\n")
    program.chmod(0o755)
    staged = tmp_path / "staged"
    stage_package(source, staged)
    assert source_sha256(staged) == source_sha256(source)
    program.write_bytes(b"changed\n")
    assert (staged / program.name).read_bytes() == b"original\n"

    archive = tmp_path / "archive.tar.gz"
    archive_directory(staged, archive)
    target = tmp_path / "target"
    target.mkdir()
    extract_snapshot(archive, target)
    assert source_sha256(staged) == source_sha256(target)


def test_unsupported_file_alias_is_rejected(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "data").write_text("example\n", encoding="ascii")
    (source / "alias").symlink_to("data")
    with pytest.raises(ValueError, match="regular files"):
        stage_package(source, tmp_path / "stage")


def test_duplicate_archive_record_is_rejected(tmp_path):
    archive = tmp_path / "examples.tar"
    data = b"example"
    with tarfile.open(archive, "w") as stream:
        item = tarfile.TarInfo("data.txt")
        item.size = len(data)
        for _ in range(2):
            stream.addfile(item, io.BytesIO(data))
    dest = tmp_path / "destination"
    dest.mkdir()
    with pytest.raises(ValueError, match="Duplicate"):
        extract_snapshot(archive, dest)


def test_validator_checks_outside_output_hash():
    signer = Ed25519PrivateKey.generate()
    state, output = "a" * 64, "b" * 64
    config = {"commands": [["/bin/true"]], "runtime_sha256": "c" * 64, "limits": {}}
    legacy = normalize_plan(config)
    assert legacy == normalize_plan(config | {"expected_stdout_sha256": [None]})
    plan = normalize_plan(config | {"expected_stdout_sha256": [output]})
    observation = {"stdout_sha256": output, "stderr_sha256": "d" * 64,
                   "status": "completed", "exit_code": 0}
    receipt = sign_receipt(receipt_payload(state, plan, [observation]), signer)
    assert assess_receipt(receipt, signer.public_key(), state, plan)
    wrong = sign_receipt(receipt_payload(state, plan, [observation | {"stdout_sha256": "e"*64}]), signer)
    assert not assess_receipt(wrong, signer.public_key(), state, plan)
    with pytest.raises(ValueError, match="different validation plan"):
        assess_receipt(receipt, signer.public_key(), state, legacy)
