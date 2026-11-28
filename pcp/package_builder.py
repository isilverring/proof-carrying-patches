from __future__ import annotations

import json
import platform
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .canonical import canonical_json_bytes, write_canonical_json
from .commands import run_traced_command
from .evidence import build_evidence_index
from .hashing import sha256_bytes, sha256_file
from .patching import archive_directory, create_unified_patch_from_dirs
from .policy import load_policy
from .trace import TraceRecorder
from .utils import environment_summary


def _artifact_entry(path: Path, rel_path: str, artifact_type: str, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    entry = {
        "path": rel_path,
        "sha256": sha256_file(path),
        "type": artifact_type,
    }
    if extra:
        entry.update(extra)
    return entry


def build_pcp_package(
    *,
    base_dir: Path,
    candidate_dir: Path,
    output_dir: Path,
    policy_path: Optional[str | Path],
    base_kind: str,
    base_identifier: str,
    commands: List[Dict[str, Any]],
    producer: Dict[str, Any],
    base_metadata: Optional[Dict[str, Any]] = None,
    include_base_snapshot: bool = True,
) -> Dict[str, Any]:
    output_dir = Path(output_dir)
    package_root = output_dir
    package_root.mkdir(parents=True, exist_ok=True)

    policy = load_policy(policy_path)

    patch_text, changed_files = create_unified_patch_from_dirs(Path(base_dir), Path(candidate_dir))
    if not patch_text.strip():
        raise RuntimeError("No source difference was found between base_dir and candidate_dir.")

    patch_path = package_root / "patch.diff"
    patch_path.write_text(patch_text, encoding="utf-8")

    artifacts_dir = package_root / "artifacts"
    trace_dir = package_root / "trace"
    env_dir = package_root / "env"
    index_dir = package_root / "index"
    source_dir = package_root / "source"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    trace_dir.mkdir(parents=True, exist_ok=True)
    env_dir.mkdir(parents=True, exist_ok=True)
    index_dir.mkdir(parents=True, exist_ok=True)
    source_dir.mkdir(parents=True, exist_ok=True)

    recorder = TraceRecorder(trace_dir / "trace.jsonl")

    artifact_entries: List[Dict[str, Any]] = []
    command_records: List[Dict[str, Any]] = []

    for idx, cmd in enumerate(commands, start=1):
        command_artifact_dir = artifacts_dir / f"cmd_{idx:02d}"
        result = run_traced_command(
            recorder=recorder,
            workdir=Path(candidate_dir),
            command=cmd["command"],
            artifact_dir=command_artifact_dir,
            tool=cmd.get("tool", "shell"),
            action=cmd.get("action", cmd.get("tool", "shell")),
            report_paths=cmd.get("report_paths", []),
            env=cmd.get("env", {}),
        )
        command_records.append(result)

        record_path = command_artifact_dir / "command_record.json"
        record_path.write_text(json.dumps({
            "command": result["command"],
            "tool": result["tool"],
            "action": result["action"],
            "exit_code": result["exit_code"],
            "stdout_sha256": result["stdout_sha256"],
            "stderr_sha256": result["stderr_sha256"],
            "trace_index": result["trace_index"],
        }, indent=2), encoding="utf-8")

        artifact_entries.append(_artifact_entry(record_path, record_path.relative_to(package_root).as_posix(), "command_record"))
        artifact_entries.append(_artifact_entry(result["stdout_path"], result["stdout_path"].relative_to(package_root).as_posix(), "stdout_digest"))
        artifact_entries.append(_artifact_entry(result["stderr_path"], result["stderr_path"].relative_to(package_root).as_posix(), "stderr_digest"))

        for report in result["reports"]:
            report_abs = command_artifact_dir / report["path"]
            report_type = "junit_xml" if report_abs.suffix.lower() == ".xml" else "report"
            artifact_entries.append(_artifact_entry(report_abs, report_abs.relative_to(package_root).as_posix(), report_type))

    recorder.flush()

    env_recipe = {
        "schema_version": "1.0",
        "base_kind": base_kind,
        "base_identifier": base_identifier,
        "include_base_snapshot": include_base_snapshot,
        "commands": commands,
        "producer_environment": environment_summary(),
        "policy_id": policy["policy_id"],
        "reconstruction": {
            "type": "source_snapshot" if include_base_snapshot else "external_benchmark",
            "patch_path": "patch.diff",
            "snapshot_path": "source/base_snapshot.tar.gz" if include_base_snapshot else None,
        },
        "changed_files": changed_files,
    }
    env_recipe_path = env_dir / "recipe.json"
    write_canonical_json(env_recipe_path, env_recipe)
    artifact_entries.append(_artifact_entry(env_recipe_path, env_recipe_path.relative_to(package_root).as_posix(), "env_recipe"))

    if include_base_snapshot:
        snapshot_path = source_dir / "base_snapshot.tar.gz"
        archive_directory(Path(base_dir), snapshot_path)
        artifact_entries.append(_artifact_entry(snapshot_path, snapshot_path.relative_to(package_root).as_posix(), "base_snapshot"))

    evidence_index = build_evidence_index(patch_text, command_records, artifact_entries)
    evidence_path = index_dir / "evidence.json"
    write_canonical_json(evidence_path, evidence_index)
    artifact_entries.append(_artifact_entry(evidence_path, evidence_path.relative_to(package_root).as_posix(), "evidence_index"))

    manifest = {
        "package_version": "1.0",
        "policy_id": policy["policy_id"],
        "base": {
            "kind": base_kind,
            "identifier": base_identifier,
            "metadata": base_metadata or {},
            "snapshot": {
                "path": "source/base_snapshot.tar.gz" if include_base_snapshot else None,
                "sha256": sha256_file(source_dir / "base_snapshot.tar.gz") if include_base_snapshot else None,
            },
        },
        "patch": {
            "path": "patch.diff",
            "sha256": sha256_file(patch_path),
        },
        "environment": {
            "recipe": "env/recipe.json",
            "sha256": sha256_file(env_recipe_path),
            "commands": [c["command"] for c in commands],
        },
        "trace": {
            "path": "trace/trace.jsonl",
            "head": recorder.head,
            "sha256": sha256_file(trace_dir / "trace.jsonl"),
        },
        "artifacts": artifact_entries,
        "evidence_index": {
            "path": "index/evidence.json",
            "sha256": sha256_file(evidence_path),
            "coverage": evidence_index["coverage"],
        },
        "producer": producer,
        "verification_defaults": {
            "strict_replay": bool(policy.get("strict_replay", True)),
        },
    }

    manifest_path = package_root / "manifest.json"
    write_canonical_json(manifest_path, manifest)
    package_id = sha256_file(manifest_path)
    manifest["package_id"] = package_id
    write_canonical_json(manifest_path, manifest)

    return {
        "package_root": str(package_root),
        "package_id": package_id,
        "manifest_path": str(manifest_path),
        "manifest": manifest,
    }
