from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict

from pcp.package_builder import build_pcp_package
from pcp.patching import create_unified_patch_from_dirs
from pcp.utils import run


def _defects4j_home() -> Path:
    candidates = []

    if os.environ.get("DEFECTS4J_HOME"):
        candidates.append(Path(os.environ["DEFECTS4J_HOME"]))

    candidates.append(Path.cwd() / "benchmarks" / "defects4j")
    candidates.append(Path.home() / "research" / "pcp_thesis_experimental_setup" / "benchmarks" / "defects4j")

    for candidate in candidates:
        if (candidate / "framework" / "bin" / "defects4j").exists():
            return candidate

    raise RuntimeError(
        "Could not find Defects4J. Expected it under benchmarks/defects4j "
        "or set DEFECTS4J_HOME."
    )


def _defects4j_bin() -> Path:
    return _defects4j_home() / "framework" / "bin" / "defects4j"


def _checkout(project: str, bug: int | str, version: str, workdir: Path) -> None:
    d4j = _defects4j_bin()
    run(
        [
            "bash",
            "-lc",
            f'"{d4j}" checkout -p {project} -v {bug}{version} -w "{workdir}"',
        ],
        check=True,
    )


def _clean_non_source_metadata(root: Path) -> None:
    names = [
        ".git",
        ".svn",
        ".hg",
        ".gradle",
        "target",
        "build",
        "out",
        "__pycache__",
        ".pytest_cache",
    ]

    for name in names:
        for path in root.rglob(name):
            try:
                if path.is_dir():
                    shutil.rmtree(path, ignore_errors=True)
                elif path.exists():
                    path.unlink()
            except Exception:
                pass


def _has_textual_diff(base_dir: Path, candidate_dir: Path) -> bool:
    try:
        patch_text, _ = create_unified_patch_from_dirs(base_dir, candidate_dir)
        return bool(patch_text.strip())
    except RuntimeError:
        return True


def _find_d4j_source_patch(project: str, bug: int | str) -> Path:
    d4j_home = _defects4j_home()
    project_dir = d4j_home / "framework" / "projects" / project

    names = [
        f"{bug}.src.patch",
        f"{bug}.patch",
        f"{int(bug):03d}.src.patch" if str(bug).isdigit() else "",
        f"{int(bug):03d}.patch" if str(bug).isdigit() else "",
    ]

    for name in names:
        if not name:
            continue
        direct = project_dir / "patches" / name
        if direct.exists():
            return direct

    for path in project_dir.rglob("*.patch"):
        if path.name in {name for name in names if name}:
            return path

    raise RuntimeError(
        f"Could not find Defects4J source patch for {project}-{bug}. "
        f"Looked under: {project_dir}"
    )


def _apply_patch_with_fallbacks(workdir: Path, patch_path: Path) -> None:
    attempts = []

    for strip in [0, 1, 2, 3, 4]:
        cmd = ["patch", "--batch", "-f", f"-p{strip}", "-i", str(patch_path)]
        proc = subprocess.run(
            cmd,
            cwd=str(workdir),
            text=True,
            capture_output=True,
        )
        attempts.append(
            f"$ {' '.join(cmd)}\nreturn={proc.returncode}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
        if proc.returncode == 0:
            return

    raise RuntimeError(
        f"Could not apply Defects4J patch {patch_path} in {workdir}.\n\n"
        + "\n\n---\n\n".join(attempts)
    )


def _build_fixed_candidate_from_patch(project: str, bug: int | str, buggy_dir: Path, fixed_dir: Path) -> None:
    if fixed_dir.exists():
        shutil.rmtree(fixed_dir)

    shutil.copytree(
        buggy_dir,
        fixed_dir,
        ignore=shutil.ignore_patterns(
            ".git",
            ".svn",
            ".hg",
            ".gradle",
            "target",
            "build",
            "out",
            "__pycache__",
            ".pytest_cache",
        ),
    )

    patch_path = _find_d4j_source_patch(project, bug)
    _apply_patch_with_fallbacks(fixed_dir, patch_path)
    _clean_non_source_metadata(fixed_dir)


def build_defects4j_ground_truth_package(
    *,
    project: str,
    bug: int | str,
    output_dir: Path,
    policy_path: str | Path | None,
) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="pcp-d4j-") as tmp:
        tmp_root = Path(tmp)
        buggy_dir = tmp_root / "buggy"
        fixed_dir = tmp_root / "fixed"

        _checkout(project, bug, "b", buggy_dir)
        _checkout(project, bug, "f", fixed_dir)

        _clean_non_source_metadata(buggy_dir)
        _clean_non_source_metadata(fixed_dir)

        # Some Defects4J environments may checkout 1f without a visible working-tree
        # diff after VCS cleanup. In that case, construct the fixed candidate by
        # applying Defects4J's official source patch to the buggy checkout.
        if not _has_textual_diff(buggy_dir, fixed_dir):
            _build_fixed_candidate_from_patch(project, bug, buggy_dir, fixed_dir)

        if not _has_textual_diff(buggy_dir, fixed_dir):
            raise RuntimeError(
                f"No source difference was found for Defects4J {project}-{bug}, "
                "even after trying the official Defects4J source patch."
            )

        commands = [
            {
                "tool": "build",
                "action": "compile",
                "command": "defects4j compile",
                "timeout_seconds": 600,
                "report_paths": [],
                "env": {"TZ": "America/Los_Angeles"},
            },
            {
                "tool": "test",
                "action": "test",
                "command": "python -m pcp.adapters.defects4j_test",
                "timeout_seconds": 600,
                "report_paths": [],
                "env": {"TZ": "America/Los_Angeles"},
            },
        ]

        return build_pcp_package(
            base_dir=buggy_dir,
            candidate_dir=fixed_dir,
            output_dir=output_dir,
            policy_path=policy_path,
            base_kind="defects4j",
            base_identifier=f"{project}-{bug}",
            commands=commands,
            producer={
                "name": "ground-truth-defects4j",
                "regime": "P0",
                "benchmark": "Defects4J",
                "language": "java",
            },
            base_metadata={
                "project": project,
                "bug": str(bug),
                "timezone": "America/Los_Angeles",
            },
            include_base_snapshot=True,
        )
