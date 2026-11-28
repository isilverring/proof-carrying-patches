"""Construct a PCP package from an emitted patch and retained raw evidence."""
from __future__ import annotations
import shutil
import tempfile
from pathlib import Path
from typing import Any
from pcp.canonical import canonical_json_bytes, read_json, write_canonical_json
from pcp.hashing import sha256_bytes, sha256_file
from pcp.package_builder import build_pcp_package
from pcp.patching import apply_patch, create_unified_patch_from_dirs

def build_external_package(*, base_dir: Path, emitted_patch: Path, raw_files: list[Path], output_dir: Path,
                           commands: list[dict[str, Any]], policy_path: Path, subject_id: str,
                           benchmark: str, agent_name: str, capture_kind: str) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="pcp-external-") as tmp:
        root=Path(tmp); candidate=root/"candidate"; check=root/"check"
        shutil.copytree(base_dir,candidate)
        apply_patch(candidate,emitted_patch)
        diff, changed=create_unified_patch_from_dirs(base_dir,candidate)
        generated=root/"normalized.diff";generated.write_bytes(diff.encode("utf-8"))
        shutil.copytree(base_dir,check);apply_patch(check,generated)
        residual,_=create_unified_patch_from_dirs(candidate,check)
        if residual:
            raise RuntimeError("Normalized patch does not reconstruct the emitted source transition.")
        result=build_pcp_package(base_dir=base_dir,candidate_dir=candidate,output_dir=output_dir,
            policy_path=policy_path,base_kind="external-capture",base_identifier=subject_id,
            commands=commands,producer={"name":agent_name,"regime":capture_kind,"benchmark":benchmark},
            base_metadata={"capture_kind":capture_kind,"normalization":"reconstructed-emitted-patch",
                           "raw_patch_sha256":sha256_file(emitted_patch),"changed_files":changed})
    manifest=read_json(output_dir/"manifest.json")
    raw=output_dir/"external_raw";raw.mkdir()
    files=[emitted_patch,*raw_files]
    seen=set()
    for index,source in enumerate(files):
        if source.resolve() in seen:continue
        seen.add(source.resolve())
        target=raw/f"{index:02d}_{source.name}"
        shutil.copyfile(source,target)
        manifest["artifacts"].append({"path":target.relative_to(output_dir).as_posix(),
            "sha256":sha256_file(target),"type":"external_raw"})
    manifest.pop("package_id",None)
    manifest["package_id"]=sha256_bytes(canonical_json_bytes(manifest))
    write_canonical_json(output_dir/"manifest.json",manifest)
    result.update(package_id=manifest["package_id"],manifest=manifest)
    return result
