from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from typing import Dict, Any

from pcp.package_builder import build_pcp_package


def build_quixbugs_python_ground_truth_package(
    *,
    benchmark_root: Path,
    program: str,
    output_dir: Path,
    policy_path: str | Path | None,
) -> Dict[str, Any]:
    benchmark_root = Path(benchmark_root)
    if not benchmark_root.exists():
        raise FileNotFoundError(f"QuixBugs root not found: {benchmark_root}")

    with tempfile.TemporaryDirectory(prefix="pcp-quixbugs-") as tmp:
        tmp_root = Path(tmp)
        base_dir = tmp_root / "base"
        cand_dir = tmp_root / "candidate"
        shutil.copytree(benchmark_root, base_dir)
        shutil.copytree(benchmark_root, cand_dir)

        buggy = cand_dir / "python_programs" / f"{program}.py"
        correct = cand_dir / "correct_python_programs" / f"{program}.py"
        if not buggy.exists():
            raise FileNotFoundError(f"Buggy QuixBugs program not found: {buggy}")
        if not correct.exists():
            raise FileNotFoundError(f"Correct QuixBugs program not found: {correct}")

        buggy.write_text(correct.read_text(encoding="utf-8"), encoding="utf-8")

        commands = [
            {
                "tool": "test",
                "action": "pytest",
                "command": f"python -m pytest python_testcases/test_{program}.py --junitxml=pcp_quixbugs_{program}.xml",
                "report_paths": [f"pcp_quixbugs_{program}.xml"],
            }
        ]
        return build_pcp_package(
            base_dir=base_dir,
            candidate_dir=cand_dir,
            output_dir=output_dir,
            policy_path=policy_path,
            base_kind="quixbugs-python",
            base_identifier=program,
            commands=commands,
            producer={
                "name": "ground-truth-quixbugs",
                "regime": "P0",
                "benchmark": "QuixBugs",
                "language": "python",
            },
            base_metadata={"program": program},
            include_base_snapshot=True,
        )
