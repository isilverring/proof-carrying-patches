from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Dict, Iterable, Optional

from .canonical import read_json, write_canonical_json


def copy_package(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)


def _first_artifact(manifest: dict, artifact_type: str) -> Optional[dict]:
    for art in manifest.get("artifacts", []):
        if art.get("type") == artifact_type:
            return art
    return None


def _artifact_path_by_type(pkg: Path, artifact_type: str) -> Path:
    manifest = read_json(pkg / "manifest.json")
    art = _first_artifact(manifest, artifact_type)
    if not art:
        raise RuntimeError(f"Artifact type not found: {artifact_type}")
    return pkg / art["path"]


def tamper_patch_digest(src: Path, dst: Path) -> Path:
    copy_package(src, dst)
    patch = dst / "patch.diff"
    patch.write_text(patch.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")
    return dst


def replace_patch_with_empty(src: Path, dst: Path) -> Path:
    copy_package(src, dst)
    (dst / "patch.diff").write_text("", encoding="utf-8")
    return dst


def tamper_trace_line(src: Path, dst: Path) -> Path:
    copy_package(src, dst)
    trace = dst / "trace" / "trace.jsonl"
    lines = trace.read_text(encoding="utf-8").splitlines()
    if not lines:
        raise RuntimeError("Trace is empty.")
    first = json.loads(lines[0])
    first["command"] = str(first.get("command", "")) + " # tampered"
    lines[0] = json.dumps(first, sort_keys=True, separators=(",", ":"))
    trace.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dst


def remove_trace_event(src: Path, dst: Path) -> Path:
    copy_package(src, dst)
    trace = dst / "trace" / "trace.jsonl"
    lines = trace.read_text(encoding="utf-8").splitlines()
    if not lines:
        raise RuntimeError("Trace is empty.")
    trace.write_text("\n".join(lines[:-1]) + ("\n" if len(lines) > 1 else ""), encoding="utf-8")
    return dst


def tamper_command_record(src: Path, dst: Path) -> Path:
    copy_package(src, dst)
    record_path = _artifact_path_by_type(dst, "command_record")
    record = read_json(record_path)
    record["command"] = str(record.get("command", "")) + " # tampered"
    write_canonical_json(record_path, record)
    return dst


def tamper_stdout(src: Path, dst: Path) -> Path:
    copy_package(src, dst)
    path = _artifact_path_by_type(dst, "stdout_digest")
    path.write_text(path.read_text(encoding="utf-8", errors="replace") + "\nTAMPERED STDOUT\n", encoding="utf-8")
    return dst


def tamper_stderr(src: Path, dst: Path) -> Path:
    copy_package(src, dst)
    path = _artifact_path_by_type(dst, "stderr_digest")
    path.write_text(path.read_text(encoding="utf-8", errors="replace") + "\nTAMPERED STDERR\n", encoding="utf-8")
    return dst


def tamper_env_recipe(src: Path, dst: Path) -> Path:
    copy_package(src, dst)
    env = dst / "env" / "recipe.json"
    recipe = read_json(env)
    recipe.setdefault("environment", {})["tampered"] = True
    recipe.setdefault("notes", []).append("Phase-2 tamper: environment recipe modified after packaging.")
    write_canonical_json(env, recipe)
    return dst


def tamper_manifest_policy(src: Path, dst: Path) -> Path:
    copy_package(src, dst)
    manifest = read_json(dst / "manifest.json")
    manifest["policy_id"] = str(manifest.get("policy_id", "unknown")) + "-tampered"
    write_canonical_json(dst / "manifest.json", manifest)
    return dst


def remove_required_artifact(src: Path, dst: Path, artifact_type: str = "env_recipe") -> Path:
    copy_package(src, dst)
    manifest = read_json(dst / "manifest.json")
    artifacts = manifest["artifacts"]
    removed = None
    kept = []
    for art in artifacts:
        if art["type"] == artifact_type and removed is None:
            removed = art
            file_path = dst / art["path"]
            if file_path.exists():
                file_path.unlink()
            continue
        kept.append(art)
    if removed is None:
        raise RuntimeError(f"Artifact type not found: {artifact_type}")
    manifest["artifacts"] = kept
    write_canonical_json(dst / "manifest.json", manifest)
    return dst


def remove_junit_xml(src: Path, dst: Path) -> Path:
    return remove_required_artifact(src, dst, artifact_type="junit_xml")


def delete_base_snapshot(src: Path, dst: Path) -> Path:
    copy_package(src, dst)
    path = _artifact_path_by_type(dst, "base_snapshot")
    if path.exists():
        path.unlink()
    return dst


def reduce_evidence_coverage(src: Path, dst: Path) -> Path:
    copy_package(src, dst)
    evidence_path = dst / "index" / "evidence.json"
    evidence = read_json(evidence_path)
    evidence["coverage"] = 0.0
    evidence["mappings"] = []
    write_canonical_json(evidence_path, evidence)
    return dst


TAMPER_REGISTRY = {
    "tamper_patch_digest": tamper_patch_digest,
    "replace_patch_with_empty": replace_patch_with_empty,
    "tamper_trace_line": tamper_trace_line,
    "remove_trace_event": remove_trace_event,
    "tamper_command_record": tamper_command_record,
    "tamper_stdout": tamper_stdout,
    "tamper_stderr": tamper_stderr,
    "tamper_env_recipe": tamper_env_recipe,
    "tamper_manifest_policy": tamper_manifest_policy,
    "remove_required_artifact": remove_required_artifact,
    "remove_junit_xml": remove_junit_xml,
    "delete_base_snapshot": delete_base_snapshot,
    "reduce_evidence_coverage": reduce_evidence_coverage,
}


def build_tamper_variants(src: Path, out_root: Path, variants: Iterable[str] | None = None) -> Dict[str, Path]:
    out_root.mkdir(parents=True, exist_ok=True)
    chosen = list(variants) if variants is not None else list(TAMPER_REGISTRY)
    outputs: Dict[str, Path] = {}
    for name in chosen:
        if name not in TAMPER_REGISTRY:
            raise KeyError(f"Unknown tamper variant: {name}")
        outputs[name] = TAMPER_REGISTRY[name](src, out_root / name)
    return outputs
