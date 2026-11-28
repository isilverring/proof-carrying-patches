from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

import yaml


DEFAULT_POLICY = {
    "policy_id": "pcp-medium",
    "required_artifact_types": [
        "command_record",
        "stdout_digest",
        "stderr_digest",
        "env_recipe",
        "evidence_index",
        "base_snapshot",
    ],
    "required_tool_types": ["build", "test"],
    "allowed_tools": ["build", "test", "read", "search", "edit", "shell"],
    "allow_network": False,
    "max_steps": 100,
    "strict_replay": True,
    "required_repeated_test_runs": 1,
    "min_hunk_coverage": 1.0,
}


def load_policy(path: str | Path | None) -> Dict[str, Any]:
    if path is None:
        return dict(DEFAULT_POLICY)
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    merged = dict(DEFAULT_POLICY)
    merged.update(data or {})
    return merged
