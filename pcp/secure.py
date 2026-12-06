"""Consumer validation and historical receipt verification for PCP packages."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import tarfile
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .canonical import canonical_json_bytes, write_canonical_json
from .hashing import sha256_file
from .intake import MAX_JSON_BYTES, MAX_PATCH_BYTES, MAX_RECIPE_BYTES, MAX_TRACE_BYTES, extract_snapshot, stage_package
from .policy_envelope import compile_envelope, evaluate_envelope, normalize_policy
from .sandbox import normalize_plan, observe, prepared_runtime
from .state_binding import assess_receipt, outcomes_pass, plan_sha256, relative_path, sign_receipt, source_sha256, tree_inventory
from .verifier import verify_package

def _json(path: Path) -> Any:
    def mapping(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        items: dict[str, Any] = {}
        for key, value in pairs:
            if key in items:
                raise ValueError("Duplicate JSON key.")
            items[key] = value
        return items

    def invalid(constant: str) -> None:
        raise ValueError(f"Invalid numeric constant {constant}.")

    with path.open("rb") as stream:
        data = stream.read(MAX_JSON_BYTES + 1)
    if len(data) > MAX_JSON_BYTES:
        raise ValueError("JSON input exceeds its size limit.")
    return json.loads(data.decode("utf-8"), object_pairs_hook=mapping, parse_constant=invalid)


@contextmanager
def _staged_package(package: Path) -> Iterator[tuple[Path, Path, dict[str, Any]]]:
    """Stage a received package and resolve its referenced regular files."""
    with tempfile.TemporaryDirectory(prefix="pcp-secure-package-") as directory:
        work = Path(directory)
        staged = work / "package"
        stage_package(package, staged)
        manifest = _json(staged / "manifest.json")
        patch = manifest["patch"]["path"]
        base = manifest["base"]["snapshot"]
        named_paths = [patch, base["path"], manifest["environment"]["recipe"], manifest["trace"]["path"]]
        named_paths.extend(row["path"] for row in manifest["artifacts"])
        for name in named_paths:
            member = staged.joinpath(*relative_path(name).parts)
            if not member.is_file():
                raise ValueError("A referenced package file is missing.")
        for name, limit in ((patch, MAX_PATCH_BYTES), (manifest["environment"]["recipe"], MAX_RECIPE_BYTES),
                            (manifest["trace"]["path"], MAX_TRACE_BYTES)):
            if staged.joinpath(*relative_path(name).parts).stat().st_size > limit:
                raise ValueError("A dedicated evidence input exceeds its size limit.")
        yield work, staged, manifest


def _reconstruct(work: Path, staged: Path, manifest: dict[str, Any]) -> Path:
    base = manifest["base"]["snapshot"]
    patch = manifest["patch"]["path"]
    archive = staged / base["path"]
    if sha256_file(archive) != base["sha256"]:
        raise ValueError("Dedicated base snapshot digest mismatch.")
    candidate = work / "candidate"
    candidate.mkdir()
    try:
        extract_snapshot(archive, candidate)
    except (tarfile.TarError, EOFError) as error:
        raise ValueError("The source snapshot is incomplete or malformed.") from error
    delta = staged / patch
    if delta.stat().st_size:
        try:
            process = subprocess.run(
                ["prlimit", "--as=1073741824", "--fsize=1073741824", "--cpu=30", "--core=0", "--",
                 "git", "-c", "core.hooksPath=/dev/null", "apply", "--", str(delta)],
                cwd=candidate, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL, timeout=45,
                env={"PATH": os.defpath, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CEILING_DIRECTORIES": str(work)},
            )
        except subprocess.TimeoutExpired as error:
            raise ValueError("Patch application exceeded its time limit.") from error
        if process.returncode:
            raise ValueError("The supplied patch does not reconstruct a supported candidate.")
    tree_inventory(candidate)
    return candidate


@contextmanager
def verified_candidate(package: Path, policy: dict[str, Any]) -> Iterator[tuple[Path, dict[str, Any]]]:
    """Check the static policy and reconstruct the candidate from a private package copy."""
    with _staged_package(package) as (work, staged, manifest):
        policy_file = work / "static.yaml"
        policy_file.write_text(yaml.safe_dump(normalize_policy(policy) | {"strict_replay": False}), encoding="utf-8")
        report = verify_package(staged, policy_path=policy_file)
        if not report["accepted"]:
            raise ValueError("Package failed its static evidence requirements.")
        yield _reconstruct(work, staged, manifest), report


def _read_policy(path: Path) -> dict[str, Any]:
    return normalize_policy(yaml.safe_load(path.read_text(encoding="utf-8")))


def _read_key(path: Path, private: bool) -> Ed25519PrivateKey | Ed25519PublicKey:
    raw = path.read_bytes()
    if private:
        key = serialization.load_pem_private_key(raw, password=None)
    else:
        key = serialization.load_pem_public_key(raw)
    expected = Ed25519PrivateKey if private else Ed25519PublicKey
    if not isinstance(key, expected):
        raise ValueError("Use an Ed25519 key.")
    return key


def verified_receipt(package: Path, policy: dict[str, Any], plan: dict[str, Any],
                     receipt: dict[str, Any], key: Ed25519PublicKey) -> dict[str, Any]:
    with verified_candidate(package, policy) as (source, report):
        source_digest = source_sha256(source)
        result = assess_receipt(receipt, key, source_digest, normalize_plan(plan))
    return {"mode": "signed-receipt", "accepted": result, "package_id": report["package_id"],
            "source_sha256": source_digest}


class ReceiptEnvelope:
    """An in-process projection for one package snapshot, plan and trusted key.

    Construction always rebuilds the candidate and authenticates the receipt.
    Policy queries concern that snapshot, independently of subsequent file
    changes. There is no loader for producer-supplied envelope data.
    """

    def __init__(self, package: Path, plan: dict[str, Any], receipt: dict[str, Any],
                 key: Ed25519PublicKey):
        plan = normalize_plan(plan)
        with _staged_package(package) as (work, staged, manifest):
            projection = compile_envelope(staged, replay=False)
            static = projection["static"]
            if not static["integrity_ok"] or not static["trace_ok"]:
                raise ValueError("Package failed its intrinsic evidence requirements.")
            source_digest = source_sha256(_reconstruct(work, staged, manifest))
            passed = assess_receipt(receipt, key, source_digest, plan)
        self._projection = canonical_json_bytes(projection)
        self._source = source_digest
        self._plan = plan_sha256(plan)
        self._passed = passed

    def evaluate(self, policy: dict[str, Any]) -> dict[str, Any]:
        """Apply one supported static policy to the authenticated snapshot."""
        projection = json.loads(self._projection)
        static = evaluate_envelope(projection, normalize_policy(policy) | {"strict_replay": False})
        return {"mode": "signed-receipt-envelope", "accepted": static["decision"] == "accept" and self._passed,
                "package_id": projection["package_id"], "source_sha256": self._source,
                "plan_sha256": self._plan, "validation_passed": self._passed,
                "static_violations": static["violations"]}


def fresh_validation(package: Path, policy: dict[str, Any], plan: dict[str, Any],
                     archive: Path, bwrap: Path, key: Ed25519PrivateKey | None = None) -> dict[str, Any]:
    plan = normalize_plan(plan)
    with verified_candidate(package, policy) as (source, report):
        with prepared_runtime(archive, plan["runtime_sha256"]) as runtime:
            payload = observe(source, plan, runtime, bwrap)
    result = outcomes_pass(plan, payload["observations"])
    output = {
        "mode": "fresh-validation",
        "accepted": result,
        "package_id": report["package_id"],
        "source_sha256": payload["source_sha256"],
        "observation": sign_receipt(payload, key) if key else payload,
    }
    return output


def _run(args: argparse.Namespace) -> int:
    plan = normalize_plan(_json(args.plan))
    if args.mode == "receipt-envelope":
        envelope = ReceiptEnvelope(args.package, plan, _json(args.receipt), _read_key(args.public_key, False))
        decisions = [envelope.evaluate(_read_policy(p)) for p in args.policy]
        result = {"accepted": all(row["accepted"] for row in decisions), "decisions": decisions}
    elif args.mode == "receipt":
        policy = _read_policy(args.policy)
        result = verified_receipt(args.package, policy, plan, _json(args.receipt), _read_key(args.public_key, False))
    else:
        key = _read_key(args.signing_key, True) if args.signing_key else None
        result = fresh_validation(args.package, _read_policy(args.policy), plan, args.runtime, args.bubblewrap, key)
    if args.output:
        write_canonical_json(args.output, result)
    print(json.dumps(result, indent=2))
    return 0 if result["accepted"] else 2


def add_secure_options(parent: argparse.ArgumentParser) -> None:
    modes = parent.add_subparsers(dest="mode", required=True)
    for mode, help_text in (
        ("receipt", "Check a detached receipt against the reconstructed candidate"),
        ("receipt-envelope", "Evaluate multiple policies on one authenticated receipt context"),
        ("fresh", "Run a consumer-owned plan in the pinned Linux sandbox"),
    ):
        parser = modes.add_parser(mode, help=help_text)
        parser.add_argument("package", type=Path)
        parser.add_argument("--policy", type=Path, required=True,
                            action="append" if mode == "receipt-envelope" else "store")
        parser.add_argument("--plan", type=Path, required=True)
        parser.add_argument("--output", type=Path)
        parser.set_defaults(func=_run)
        if mode in ("receipt", "receipt-envelope"):
            parser.add_argument("--receipt", type=Path, required=True)
            parser.add_argument("--public-key", type=Path, required=True)
        else:
            parser.add_argument("--runtime", type=Path, required=True)
            parser.add_argument("--bubblewrap", type=Path, required=True)
            parser.add_argument("--signing-key", type=Path)
