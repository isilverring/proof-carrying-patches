from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path

from pcp.package_builder import build_pcp_package
from pcp.tamper import build_tamper_variants
from pcp.verifier import verify_package


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "toy_project"


def _build_demo_package(tmp_root: Path) -> Path:
    base_dir = tmp_root / "base"
    candidate_dir = tmp_root / "candidate"
    shutil.copytree(EXAMPLE / "buggy", base_dir)
    shutil.copytree(EXAMPLE / "buggy", candidate_dir)
    (candidate_dir / "toycalc" / "core.py").write_text(
        (EXAMPLE / "fixed" / "toycalc" / "core.py").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    build_pcp_package(
        base_dir=base_dir,
        candidate_dir=candidate_dir,
        output_dir=tmp_root / "package",
        policy_path=ROOT / "configs" / "policies" / "strict.yaml",
        base_kind="toy-python-project",
        base_identifier="toy-unit-test",
        commands=[
            {
                "tool": "test",
                "action": "pytest",
                "command": "python -m pytest tests/test_core.py --junitxml=test_unit.xml",
                "report_paths": ["test_unit.xml"],
            }
        ],
        producer={"name": "pytest-suite", "regime": "P0", "benchmark": "toy-demo", "language": "python"},
        base_metadata={},
        include_base_snapshot=True,
    )
    return tmp_root / "package"


def test_valid_package_accepts() -> None:
    with tempfile.TemporaryDirectory(prefix="pcp-test-") as tmp:
        package = _build_demo_package(Path(tmp))
        report = verify_package(package, policy_path=ROOT / "configs" / "policies" / "strict.yaml")
        assert report["accepted"] is True


def test_tampered_packages_reject() -> None:
    with tempfile.TemporaryDirectory(prefix="pcp-test-") as tmp:
        tmp_root = Path(tmp)
        package = _build_demo_package(tmp_root)
        variants = build_tamper_variants(package, tmp_root / "variants")
        outcomes = {
            name: verify_package(path, policy_path=ROOT / "configs" / "policies" / "strict.yaml")["accepted"]
            for name, path in variants.items()
        }
        assert outcomes["tamper_patch_digest"] is False
        assert outcomes["tamper_trace_line"] is False
        assert outcomes["remove_required_artifact"] is False
        assert outcomes["reduce_evidence_coverage"] is False
