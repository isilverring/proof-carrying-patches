from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List


HUNK_RE = re.compile(r"^@@\s+\-(?P<old>[^ ]+)\s+\+(?P<new>[^ ]+)\s+@@")
FILE_RE = re.compile(r"^\+\+\+\s+b/(?P<path>.+)$")


def parse_patch_hunks(patch_text: str) -> List[Dict[str, Any]]:
    current_file = None
    hunks: List[Dict[str, Any]] = []
    hunk_index = 0
    for line in patch_text.splitlines():
        m_file = FILE_RE.match(line)
        if m_file:
            current_file = m_file.group("path")
            hunk_index = 0
            continue
        m_hunk = HUNK_RE.match(line)
        if m_hunk and current_file:
            hunk_index += 1
            hunks.append(
                {
                    "hunk_id": f"{current_file}::h{hunk_index}",
                    "file": current_file,
                    "new_range": m_hunk.group("new"),
                    "old_range": m_hunk.group("old"),
                }
            )
    return hunks


def build_evidence_index(patch_text: str, command_records: List[Dict[str, Any]], artifact_records: List[Dict[str, Any]]) -> Dict[str, Any]:
    hunks = parse_patch_hunks(patch_text)
    mappings = []
    relevant_commands = [
        {
            "trace_index": rec["trace_index"],
            "command": rec["command"],
            "tool": rec["tool"],
            "exit_code": rec["exit_code"],
        }
        for rec in command_records
        if rec["tool"] in {"build", "test"}
    ]
    relevant_artifacts = [
        {"path": art["path"], "type": art["type"], "sha256": art["sha256"]}
        for art in artifact_records
        if art["type"] in {"command_record", "stdout_digest", "stderr_digest", "report", "junit_xml"}
    ]

    for hunk in hunks:
        mappings.append(
            {
                "hunk_id": hunk["hunk_id"],
                "file": hunk["file"],
                "new_range": hunk["new_range"],
                "old_range": hunk["old_range"],
                "supporting_commands": relevant_commands,
                "supporting_artifacts": relevant_artifacts,
            }
        )

    coverage = 1.0 if hunks else 0.0
    return {
        "schema_version": "1.0",
        "coverage": coverage,
        "hunks": hunks,
        "mappings": mappings,
    }
