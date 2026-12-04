from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pcp.sandbox import normalize_plan
from pcp.state_binding import assess_receipt, receipt_payload, sign_receipt, source_sha256


def plan(command="/bin/true"):
    return normalize_plan({"runtime_sha256": "a" * 64, "commands": [[command]], "limits": {}})


def observation(code=0):
    return {"status": "completed", "exit_code": code, "stdout_sha256": "b" * 64, "stderr_sha256": "c" * 64}


def test_signed_receipt_cannot_be_rebound_to_new_source(tmp_path: Path):
    file = tmp_path / "repair.py"
    file.write_text("answer = 1\n")
    signing = Ed25519PrivateKey.generate()
    tested_plan = plan()
    first = source_sha256(tmp_path)
    signed = sign_receipt(receipt_payload(first, tested_plan, [observation()]), signing)
    assert assess_receipt(signed, signing.public_key(), first, tested_plan)

    file.write_text("answer = 2\n")
    second = source_sha256(tmp_path)
    assert first != second
    with pytest.raises(ValueError, match="Stale evidence"):
        assess_receipt(signed, signing.public_key(), second, tested_plan)

    forged = signed | {"payload": signed["payload"] | {"source_sha256": second}}
    with pytest.raises(ValueError, match="does not verify"):
        assess_receipt(forged, signing.public_key(), second, tested_plan)


def test_plan_and_failing_outcome_are_bound(tmp_path: Path):
    signing = Ed25519PrivateKey.generate()
    state = source_sha256(tmp_path)
    chosen = plan()
    receipt = sign_receipt(receipt_payload(state, chosen, [observation(2)]), signing)
    assert assess_receipt(receipt, signing.public_key(), state, chosen) is False
    with pytest.raises(ValueError, match="different validation plan"):
        assess_receipt(receipt, signing.public_key(), state, plan("/bin/false"))


def test_source_inventory_rejects_links(tmp_path: Path):
    file = tmp_path / "source.py"
    file.write_text("answer = 1\n")
    (tmp_path / "alias.py").symlink_to(file.name)
    with pytest.raises(ValueError, match="Links and special files"):
        source_sha256(tmp_path)
