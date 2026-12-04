"""Acceptance and trust-boundary cases for fixed-context receipt envelopes."""
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pcp.package_builder import build_pcp_package
from pcp.sandbox import normalize_plan
from pcp.secure import ReceiptEnvelope, verified_receipt
from pcp.state_binding import receipt_payload, sign_receipt, source_sha256

POLICY = {"required_artifact_types": ["base_snapshot"], "required_tool_types": ["test"],
          "min_hunk_coverage": 0.0}


@pytest.fixture
def fixture(tmp_path: Path):
    base = tmp_path / "base"
    base.mkdir()
    (base / "program.py").write_text("value = 0\n", encoding="ascii")
    key = Ed25519PrivateKey.generate()
    plan = normalize_plan({"runtime_sha256": "a" * 64, "commands": [["/bin/true"]], "limits": {}})

    def build(value):
        candidate = tmp_path / f"candidate-{value}"
        candidate.mkdir()
        (candidate / "program.py").write_text(f"value = {value}\n", encoding="ascii")
        package = tmp_path / f"package-{value}"
        build_pcp_package(base_dir=base, candidate_dir=candidate, output_dir=package, policy_path=None,
                          base_kind="test", base_identifier="fixture",
                          commands=[{"command": "true", "tool": "test", "action": "test"}],
                          producer={"name": "fixture"})
        return package, source_sha256(candidate)

    return build, key, plan


def receipt(state, plan, key, exit_code=0):
    observation = {"status": "completed", "exit_code": exit_code,
                   "stdout_sha256": "b" * 64, "stderr_sha256": "c" * 64}
    return sign_receipt(receipt_payload(state, plan, [observation]), key)


def test_projection_preserves_static_and_receipt_outcomes(fixture):
    build, key, plan = fixture
    package, state = build(1)
    for code in (0, 1):
        signed = receipt(state, plan, key, code)
        envelope = ReceiptEnvelope(package, plan, signed, key.public_key())
        for replay in (False, True):
            policy = POLICY | {"strict_replay": replay}
            direct = verified_receipt(package, policy, plan, signed, key.public_key())
            assert envelope.evaluate(policy)["accepted"] == direct["accepted"] == (code == 0)
        with pytest.raises(ValueError, match="static evidence"):
            verified_receipt(package, POLICY | {"max_steps": 0}, plan, signed, key.public_key())
        assert envelope.evaluate(POLICY | {"max_steps": 0})["accepted"] is False


def test_projection_construction_rejects_untrusted_contexts(fixture):
    build, key, plan = fixture
    package, state = build(1)
    changed, _ = build(2)
    signed = receipt(state, plan, key)
    with pytest.raises(ValueError, match="different source"):
        ReceiptEnvelope(changed, plan, signed, key.public_key())
    with pytest.raises(ValueError, match="different validation plan"):
        ReceiptEnvelope(package, plan | {"commands": [["/bin/false"]]}, signed, key.public_key())
    with pytest.raises(ValueError, match="does not verify"):
        ReceiptEnvelope(package, plan, signed, Ed25519PrivateKey.generate().public_key())
