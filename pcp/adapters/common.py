from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from typing import Tuple


def fresh_pair(prefix: str) -> Tuple[Path, Path, tempfile.TemporaryDirectory]:
    tmp = tempfile.TemporaryDirectory(prefix=prefix)
    root = Path(tmp.name)
    return root / "base", root / "candidate", tmp


def copy_pair(src: Path, base: Path, candidate: Path) -> None:
    shutil.copytree(src, base)
    shutil.copytree(src, candidate)
