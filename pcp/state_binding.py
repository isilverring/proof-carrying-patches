"""Commit a regular-file source tree and verify detached validation receipts."""

from __future__ import annotations

import binascii
import os
import re
import stat
from pathlib import Path, PurePosixPath
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .canonical import canonical_json_bytes
from .hashing import sha256_bytes, sha256_file

_HEX_DIGEST = re.compile(r"[0-9a-f]{64}")
_STATE_DOMAIN = b"PCP-SOURCE-STATE-V1\0"
_PLAN_DOMAIN = b"PCP-VALIDATION-PLAN-V1\0"
_RECEIPT_DOMAIN = b"PCP-VALIDATION-RECEIPT-V1\0"
_MAX_ENTRIES = 100_000
_MAX_BYTES = 1_073_741_824


def digest_string(value: Any) -> bool:
    return isinstance(value, str) and _HEX_DIGEST.fullmatch(value) is not None


def relative_path(name: str) -> PurePosixPath:
    if not isinstance(name, str) or any(char in name for char in ("\\", "\0", ":")):
        raise ValueError("Expected a canonical relative POSIX path.")
    parts = name.split("/")
    if (len(parts) > 64 or len(name.encode("utf-8")) > 4095
            or any(ord(char) < 32 or ord(char) == 127 for char in name)
            or any(part.casefold() in ("", ".", "..", ".git") or len(part.encode("utf-8")) > 255
                   for part in parts)):
        raise ValueError("Path is outside the supported regular-file tree.")
    return PurePosixPath(name)


def tree_inventory(root: Path) -> list[dict[str, Any]]:
    if root.is_symlink() or not root.is_dir():
        raise ValueError("The source root must be a directory.")
    records = []
    total_bytes = 0
    stack = [root]
    while stack:
        directory = stack.pop()
        with os.scandir(directory) as scan:
            for item in scan:
                path = Path(item.path)
                name = path.relative_to(root).as_posix()
                relative_path(name)
                metadata = item.stat(follow_symlinks=False)
                if stat.S_ISDIR(metadata.st_mode):
                    records.append({"path": name, "kind": "directory"})
                    stack.append(path)
                elif stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1:
                    total_bytes += metadata.st_size
                    if total_bytes > _MAX_BYTES:
                        raise ValueError("Source tree exceeds the supported byte limit.")
                    records.append({
                        "path": name,
                        "kind": "file",
                        "executable": bool(metadata.st_mode & stat.S_IXUSR),
                        "sha256": sha256_file(path),
                    })
                else:
                    raise ValueError("Links and special files are outside the supported source state.")
                if len(records) > _MAX_ENTRIES:
                    raise ValueError("Source tree exceeds the supported entry limit.")
    return sorted(records, key=lambda row: row["path"])


def source_sha256(root: Path) -> str:
    return sha256_bytes(_STATE_DOMAIN + canonical_json_bytes(tree_inventory(root)))


def plan_sha256(plan: dict[str, Any]) -> str:
    return sha256_bytes(_PLAN_DOMAIN + canonical_json_bytes(plan))


def receipt_payload(state: str, plan: dict[str, Any], observations: list[dict[str, Any]]) -> dict[str, Any]:
    if not digest_string(state):
        raise ValueError("Invalid source digest.")
    if len(plan["commands"]) != len(observations) or not observations:
        raise ValueError("A receipt must include one outcome per consumer command.")
    return {
        "format": "pcp-validation-receipt-v1",
        "source_sha256": state,
        "plan_sha256": plan_sha256(plan),
        "observations": observations,
    }


def sign_receipt(payload: dict[str, Any], private_key: Ed25519PrivateKey) -> dict[str, Any]:
    signature = private_key.sign(_RECEIPT_DOMAIN + canonical_json_bytes(payload))
    return {"payload": payload, "signature": signature.hex()}


def assess_receipt(
    receipt: dict[str, Any], public_key: Ed25519PublicKey, expected_state: str, plan: dict[str, Any]
) -> bool:
    if not isinstance(receipt, dict) or set(receipt) != {"payload", "signature"}:
        raise ValueError("Invalid receipt fields.")
    payload = receipt["payload"]
    if not isinstance(payload, dict) or set(payload) != {"format", "source_sha256", "plan_sha256", "observations"}:
        raise ValueError("Invalid signed payload.")
    try:
        signature = binascii.unhexlify(receipt["signature"])
        public_key.verify(signature, _RECEIPT_DOMAIN + canonical_json_bytes(payload))
    except (TypeError, binascii.Error, InvalidSignature) as error:
        raise ValueError("The receipt does not verify under the configured validation key.") from error
    if payload["format"] != "pcp-validation-receipt-v1":
        raise ValueError("Unsupported receipt format.")
    if payload["source_sha256"] != expected_state:
        raise ValueError("Stale evidence for a different source state.")
    if payload["plan_sha256"] != plan_sha256(plan):
        raise ValueError("Evidence for a different validation plan.")
    observations = payload["observations"]
    if not isinstance(observations, list) or len(observations) != len(plan["commands"]) or not observations:
        raise ValueError("Missing validation outcomes.")
    for outcome in observations:
        if (not isinstance(outcome, dict) or
                set(outcome) != {"status", "exit_code", "stdout_sha256", "stderr_sha256"} or
                outcome["status"] not in ("completed", "timeout") or
                not all(digest_string(outcome[key]) for key in ("stdout_sha256", "stderr_sha256")) or
                (outcome["status"] == "completed" and type(outcome["exit_code"]) is not int) or
                (outcome["status"] == "timeout" and outcome["exit_code"] is not None)):
            raise ValueError("Invalid validation outcome.")
    return outcomes_pass(plan, observations)


def outcomes_pass(plan: dict[str, Any], observations: list[dict[str, Any]]) -> bool:
    expected = plan.get("expected_stdout_sha256", [None] * len(plan["commands"]))
    return bool(observations) and len(observations) == len(expected) and all(
        item["status"] == "completed" and item["exit_code"] == 0
        and (digest is None or item["stdout_sha256"] == digest)
        for item, digest in zip(observations, expected, strict=True)
    )
