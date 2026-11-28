from __future__ import annotations

import os
import shlex
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from .hashing import sha256_file, sha256_text
from .trace import TraceRecorder


def run_traced_command(
    recorder: TraceRecorder,
    workdir: Path,
    command: str,
    artifact_dir: Path,
    *,
    tool: str,
    action: str,
    report_paths: Optional[List[str]] = None,
    env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    artifact_dir.mkdir(parents=True, exist_ok=True)
    completed = subprocess.run(
        command,
        cwd=str(workdir),
        shell=True,
        capture_output=True,
        text=True,
        env={**os.environ, **(env or {})},
    )

    stdout_file = artifact_dir / "stdout.txt"
    stderr_file = artifact_dir / "stderr.txt"
    stdout_file.write_text(completed.stdout, encoding="utf-8")
    stderr_file.write_text(completed.stderr, encoding="utf-8")

    outputs: List[Dict[str, Any]] = [
        {"type": "stdout", "path": stdout_file.name, "sha256": sha256_file(stdout_file)},
        {"type": "stderr", "path": stderr_file.name, "sha256": sha256_file(stderr_file)},
    ]
    copied_reports: List[Dict[str, Any]] = []

    for rp in report_paths or []:
        src = workdir / rp
        if src.exists() and src.is_file():
            dst = artifact_dir / src.name
            dst.write_bytes(src.read_bytes())
            copied_reports.append(
                {"type": "report", "path": dst.name, "sha256": sha256_file(dst), "source_path": rp}
            )
            outputs.append({"type": "report", "path": dst.name, "sha256": sha256_file(dst)})

    event = recorder.add_event(
        tool=tool,
        action=action,
        command=command,
        outputs=outputs,
        metadata={
            "exit_code": completed.returncode,
            "cwd": ".",
            "report_paths": report_paths or [],
        },
        network_used=False,
    )

    return {
        "command": command,
        "tool": tool,
        "action": action,
        "exit_code": completed.returncode,
        "stdout_path": stdout_file,
        "stderr_path": stderr_file,
        "stdout_sha256": sha256_file(stdout_file),
        "stderr_sha256": sha256_file(stderr_file),
        "reports": copied_reports,
        "trace_index": event["index"],
    }
