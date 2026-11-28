from __future__ import annotations

import argparse
import json
import shutil
import sys

from jsonschema.exceptions import ValidationError
from pathlib import Path
from typing import Any, Iterable, List

from . import __version__
from .package_builder import build_pcp_package
from .policy import load_policy
from .verifier import ALLOWED_DISABLED_CHECKS, verify_package


def _default_policy_dir() -> Path:
    return Path(__file__).resolve().parent / "resources" / "policies"


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def cmd_version(_args: argparse.Namespace) -> int:
    print(f"pcp {__version__}")
    return 0


def cmd_policy_list(args: argparse.Namespace) -> int:
    policy_dir = Path(args.directory) if args.directory else _default_policy_dir()
    if not policy_dir.exists():
        raise FileNotFoundError(f"policy directory not found: {policy_dir}")
    policies = []
    for path in sorted(policy_dir.glob("*.yaml")):
        policy = load_policy(path)
        policies.append({"policy_id": policy.get("policy_id", path.stem), "path": str(path)})
    _print_json({"policy_directory": str(policy_dir), "policies": policies})
    return 0


def cmd_policy_check(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    _print_json(policy)
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    package = Path(args.package)
    manifest_path = package / "manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(f"manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    summary = {
        "package": str(package),
        "package_id": manifest.get("package_id"),
        "package_version": manifest.get("package_version"),
        "policy_id": manifest.get("policy_id"),
        "patch": manifest.get("patch"),
        "base": manifest.get("base"),
        "trace": manifest.get("trace"),
        "artifact_count": len(manifest.get("artifacts", [])),
        "evidence_index": manifest.get("evidence_index"),
    }
    _print_json(summary)
    return 0


def _run_verify(args: argparse.Namespace, replay_label: bool = False) -> int:
    report = verify_package(
        args.package,
        policy_path=args.policy,
        output_report_path=args.output,
        disabled_checks=args.disable_check,
    )
    if args.json:
        _print_json(report)
    else:
        label = "replay/verify" if replay_label else "verify"
        print(f"{label}: accepted={report['accepted']} package_id={report.get('package_id')}")
        if args.output:
            print(f"report: {args.output}")
        if not report["accepted"]:
            print("integrity:", report["integrity"].get("issues", []))
            print("trace:", report["trace_integrity"].get("reason"))
            print("completeness:", report["completeness"].get("issues", []))
            print("compliance:", report["compliance"].get("issues", []))
            print("replay:", report["replay"].get("issues", []))
    return 0 if report["accepted"] else 2


def cmd_verify(args: argparse.Namespace) -> int:
    return _run_verify(args)


def cmd_replay(args: argparse.Namespace) -> int:
    return _run_verify(args, replay_label=True)


def _command_records(commands: Iterable[str], tool: str, report_paths: List[str]) -> List[dict[str, Any]]:
    return [
        {
            "tool": tool,
            "action": tool,
            "command": command,
            "report_paths": list(report_paths),
        }
        for command in commands
    ]


def cmd_build(args: argparse.Namespace) -> int:
    commands = []
    commands.extend(_command_records(args.build_command or [], "build", args.report_path or []))
    commands.extend(_command_records(args.test_command or [], "test", args.report_path or []))
    commands.extend(_command_records(args.command or [], args.tool, args.report_path or []))
    if not commands:
        raise ValueError("pcp build requires --build-command, --test-command or --command")
    result = build_pcp_package(
        base_dir=Path(args.base_dir),
        candidate_dir=Path(args.candidate_dir),
        output_dir=Path(args.output_dir),
        policy_path=args.policy,
        base_kind=args.base_kind,
        base_identifier=args.base_identifier,
        commands=commands,
        producer={
            "name": args.producer,
            "regime": "command-line",
            "language": args.language,
        },
        base_metadata={},
        include_base_snapshot=not args.no_base_snapshot,
    )
    _print_json(result)
    return 0


def cmd_init_example(args: argparse.Namespace) -> int:
    destination = Path(args.destination)
    if destination.exists() and any(destination.iterdir()):
        raise ValueError(f"destination exists and is not empty: {destination}")
    destination.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().parent / "resources" / "example"
    if source.exists():
        for child in source.iterdir():
            target = destination / child.name
            if child.is_dir():
                shutil.copytree(child, target)
            else:
                shutil.copy2(child, target)
    else:
        raise FileNotFoundError("Bundled example files are missing from this installation.")
    print(destination)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pcp",
        description="Build and verify Proof-Carrying Patch packages.",
    )
    subcommands = parser.add_subparsers(dest="subcommand", required=True)

    subcommands.add_parser("version", help="Print PCP version").set_defaults(func=cmd_version)

    build = subcommands.add_parser("build", help="Build a PCP package from base and candidate directories")
    build.add_argument("--base-dir", required=True)
    build.add_argument("--candidate-dir", required=True)
    build.add_argument("--output-dir", required=True)
    build.add_argument("--policy", default=None)
    build.add_argument("--base-kind", default="local-project")
    build.add_argument("--base-identifier", default="local")
    build.add_argument("--command", action="append", help="Validation command to run in the candidate directory")
    build.add_argument("--build-command", action="append", help="Build command, recorded with the build tool label")
    build.add_argument("--test-command", action="append", help="Test command, recorded with the test tool label")
    build.add_argument("--tool", default="test", help="Trace tool label for supplied commands")
    build.add_argument("--report-path", action="append", default=[], help="Report file path relative to candidate dir")
    build.add_argument("--producer", default="pcp-cli")
    build.add_argument("--language", default="unknown")
    build.add_argument("--no-base-snapshot", action="store_true")
    build.set_defaults(func=cmd_build)

    verify = subcommands.add_parser("verify", help="Verify a PCP package")
    verify.add_argument("package")
    verify.add_argument("--policy", default=None)
    verify.add_argument("--output", default=None)
    verify.add_argument("--json", action="store_true")
    verify.add_argument("--disable-check", action="append", choices=sorted(ALLOWED_DISABLED_CHECKS), default=[])
    verify.set_defaults(func=cmd_verify)

    replay = subcommands.add_parser("replay", help="Run full verification, using the selected policy replay setting")
    replay.add_argument("package")
    replay.add_argument("--policy", default=None)
    replay.add_argument("--output", default=None)
    replay.add_argument("--json", action="store_true")
    replay.add_argument("--disable-check", action="append", choices=sorted(ALLOWED_DISABLED_CHECKS), default=[])
    replay.set_defaults(func=cmd_replay)

    inspect = subcommands.add_parser("inspect", help="Inspect a PCP package manifest")
    inspect.add_argument("package")
    inspect.set_defaults(func=cmd_inspect)

    policy_list = subcommands.add_parser("policy-list", help="List bundled policy YAML files")
    policy_list.add_argument("--directory", default=None)
    policy_list.set_defaults(func=cmd_policy_list)

    policy_check = subcommands.add_parser("policy-check", help="Load and print a policy after defaults are applied")
    policy_check.add_argument("policy")
    policy_check.set_defaults(func=cmd_policy_check)

    init_example = subcommands.add_parser("init-example", help="Copy the minimal example into a new directory")
    init_example.add_argument("destination")
    init_example.set_defaults(func=cmd_init_example)

    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (OSError, ValueError, KeyError, RuntimeError, ValidationError) as exc:
        print(f"pcp: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3
