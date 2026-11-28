from __future__ import annotations

import filecmp
import os
import tarfile
from pathlib import Path
from typing import Dict, List, Tuple
import difflib
import shutil
import subprocess


TEXT_EXTENSIONS = {
    ".py", ".java", ".txt", ".md", ".json", ".yaml", ".yml", ".xml",
    ".toml", ".cfg", ".ini", ".properties", ".csv", ".sh"
}


IGNORE_DIR_NAMES = {
    ".git", ".svn", ".hg",
    ".gradle", "target", "build", "out", "dist",
    "__pycache__", ".pytest_cache", ".mypy_cache",
    ".venv", "node_modules",
}

IGNORE_FILE_NAMES = {
    ".DS_Store",
}


def list_files(root: Path) -> List[Path]:
    files: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIR_NAMES]
        current = Path(dirpath)
        for filename in filenames:
            if filename in IGNORE_FILE_NAMES:
                continue
            files.append(current / filename)
    return sorted(files)


def is_probably_text(path: Path) -> bool:
    if path.suffix.lower() in TEXT_EXTENSIONS:
        return True
    try:
        path.read_text(encoding="utf-8")
        return True
    except Exception:
        return False


def create_unified_patch_from_dirs(base_dir: Path, candidate_dir: Path) -> Tuple[str, List[str]]:
    base_map = {p.relative_to(base_dir).as_posix(): p for p in list_files(base_dir)}
    cand_map = {p.relative_to(candidate_dir).as_posix(): p for p in list_files(candidate_dir)}
    changed_files: List[str] = []
    parts: List[str] = []
    for rel in sorted(set(base_map) | set(cand_map)):
        bp, cp = base_map.get(rel), cand_map.get(rel)
        old = bp.read_bytes() if bp else b""
        new = cp.read_bytes() if cp else b""
        if old == new:
            if (bp is None) != (cp is None):
                raise RuntimeError(f"Empty file addition/deletion is not representable by a text hunk: {rel}")
            continue
        if b"\0" in old or b"\0" in new:
            raise RuntimeError(f"Binary file change not supported: {rel}")
        try:
            old_lines = old.decode("utf-8").splitlines(keepends=True)
            new_lines = new.decode("utf-8").splitlines(keepends=True)
        except UnicodeDecodeError as exc:
            raise RuntimeError(f"Non-UTF-8 file change not supported: {rel}") from exc
        changed_files.append(rel)
        diff = difflib.unified_diff(old_lines, new_lines,
            fromfile=f"a/{rel}" if bp else "/dev/null",
            tofile=f"b/{rel}" if cp else "/dev/null", lineterm="\n")
        for line in diff:
            parts.append(line)
            if not line.endswith("\n"):
                parts.append("\n\\ No newline at end of file\n")
    return "".join(parts), changed_files


def archive_directory(src_dir: Path, tar_gz_path: Path) -> None:
    tar_gz_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tar_gz_path, "w:gz") as tar:
        tar.add(src_dir, arcname=".")


def extract_archive(tar_gz_path: Path, dest_dir: Path) -> None:
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tar_gz_path, "r:gz") as tar:
        tar.extractall(dest_dir, filter="data")


def apply_patch(workspace: Path, patch_path: Path) -> None:
    git_apply = subprocess.run(
        ["git", "apply", "--unsafe-paths", str(patch_path)],
        cwd=str(workspace),
        text=True,
        capture_output=True,
    )
    if git_apply.returncode == 0:
        return

    patch_apply = subprocess.run(
        ["patch", "--batch", "-f", "-p1", "-i", str(patch_path)],
        cwd=str(workspace),
        text=True,
        capture_output=True,
    )
    if patch_apply.returncode != 0:
        raise RuntimeError(
            "Failed to apply patch.\n"
            f"git apply stderr:\n{git_apply.stderr}\n"
            f"patch stderr:\n{patch_apply.stderr}"
        )
