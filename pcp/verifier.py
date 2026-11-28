from __future__ import annotations

import os

import json
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Set, Tuple

from jsonschema import validate

from .canonical import canonical_json_bytes, read_json, write_canonical_json
from .hashing import sha256_bytes, sha256_file
from .patching import apply_patch, extract_archive
from .policy import load_policy
from .results import bytes_to_mebibytes, file_size_bytes
from .schemas import MANIFEST_SCHEMA
from .utils import run


ALLOWED_DISABLED_CHECKS = {
    'trace',
    'artifact_digest',
    'environment_recipe',
    'replay',
    'completeness',
    'policy',
}


def _normalize_disabled_checks(disabled_checks: Iterable[str] | None) -> Set[str]:
    if disabled_checks is None:
        return set()
    normalized = {str(check).strip() for check in disabled_checks if str(check).strip()}
    unknown = sorted(normalized - ALLOWED_DISABLED_CHECKS)
    if unknown:
        raise ValueError(
            'Unknown disabled verifier check(s): '
            + ', '.join(unknown)
            + '. Allowed values: '
            + ', '.join(sorted(ALLOWED_DISABLED_CHECKS))
        )
    return normalized


def _verify_trace(trace_path: Path, expected_head: str) -> Tuple[bool, str]:
    prev = sha256_bytes(b'PCP-TRACE-V1')
    for line in trace_path.read_text(encoding='utf-8').splitlines():
        event = json.loads(line)
        payload = {
            k: event[k]
            for k in ['index', 'timestamp_utc', 'tool', 'action', 'command', 'inputs', 'outputs', 'metadata', 'network_used']
        }
        event_hash = sha256_bytes(canonical_json_bytes(payload))
        if event_hash != event['event_sha256']:
            return False, f"Event hash mismatch at index {event['index']}"
        if event['prev_hash'] != prev:
            return False, f"Trace chain prev_hash mismatch at index {event['index']}"
        chain_hash = sha256_bytes(bytes.fromhex(prev) + bytes.fromhex(event_hash))
        if chain_hash != event['chain_hash']:
            return False, f"Trace chain hash mismatch at index {event['index']}"
        prev = chain_hash
    if prev != expected_head:
        return False, 'Trace head mismatch'
    return True, 'ok'



def _verify_manifest_package_id(manifest: Dict[str, Any]) -> Tuple[bool, str]:
    """Verify that package_id binds the manifest contents.

    The builder computes package_id from the canonical manifest before the
    package_id field is inserted. The verifier recomputes the same digest by
    removing package_id and hashing the remaining canonical manifest.
    """
    expected = manifest.get('package_id')
    if not expected:
        return False, 'Manifest package_id missing'
    manifest_without_id = dict(manifest)
    manifest_without_id.pop('package_id', None)
    actual = sha256_bytes(canonical_json_bytes(manifest_without_id))
    if actual != expected:
        return False, 'Manifest/package_id mismatch'
    return True, 'ok'

def _completeness_check(
    manifest: Dict[str, Any],
    policy: Dict[str, Any],
    trace_events: List[Dict[str, Any]],
    disabled_checks: Set[str] | None = None,
) -> Tuple[bool, List[str]]:
    disabled_checks = disabled_checks or set()
    reasons = []
    present_types = {a['type'] for a in manifest['artifacts']}
    for req in policy['required_artifact_types']:
        if req == 'env_recipe' and 'environment_recipe' in disabled_checks:
            continue
        if req not in present_types:
            reasons.append(f'Missing required artifact type: {req}')
    if 'trace' not in disabled_checks:
        trace_tool_types = {e['tool'] for e in trace_events}
        for req in policy.get('required_tool_types', []):
            if req not in trace_tool_types:
                reasons.append(f'Missing required tool activity: {req}')
    coverage = float(manifest['evidence_index'].get('coverage', 0.0))
    if coverage < float(policy.get('min_hunk_coverage', 0.0)):
        reasons.append(
            f"Evidence coverage {coverage:.3f} is below threshold {float(policy.get('min_hunk_coverage', 0.0)):.3f}"
        )
    return (len(reasons) == 0), reasons


def _compliance_check(policy: Dict[str, Any], trace_events: List[Dict[str, Any]]) -> Tuple[bool, List[str]]:
    reasons = []
    if len(trace_events) > int(policy['max_steps']):
        reasons.append(f"Trace length {len(trace_events)} exceeds max_steps {policy['max_steps']}")
    allowed = set(policy['allowed_tools'])
    for event in trace_events:
        if event['tool'] not in allowed:
            reasons.append(f"Disallowed tool in trace: {event['tool']}")
        if not policy['allow_network'] and event.get('network_used'):
            reasons.append(f"Network use is disallowed but observed at trace index {event['index']}")
    return (len(reasons) == 0), reasons


def _replay_check(package_root: Path, manifest: Dict[str, Any], strict_replay: bool) -> Tuple[bool, List[str], List[Dict[str, Any]]]:
    reasons: List[str] = []
    replay_runs: List[Dict[str, Any]] = []
    if not strict_replay:
        return True, reasons, replay_runs

    snapshot_rel = manifest['base']['snapshot']['path']
    if not snapshot_rel:
        return False, ['Strict replay requested but no base snapshot is packaged.'], replay_runs

    snapshot_path = package_root / snapshot_rel
    patch_path = package_root / manifest['patch']['path']
    env_recipe_path = package_root / manifest['environment']['recipe']

    if not snapshot_path.exists():
        return False, ['Base snapshot missing for replay.'], replay_runs
    if not patch_path.exists():
        return False, ['Patch file missing for replay.'], replay_runs
    if not env_recipe_path.exists():
        return False, ['Environment recipe missing for replay.'], replay_runs

    env_recipe = read_json(env_recipe_path)

    with tempfile.TemporaryDirectory(prefix='pcp-replay-') as tmp:
        tmp_dir = Path(tmp)
        workspace = tmp_dir / 'workspace'
        extract_archive(snapshot_path, workspace)
        apply_patch(workspace, patch_path)

        for cmd in env_recipe['commands']:
            command_started = time.perf_counter()
            command_env = os.environ.copy()
            command_env.update({str(k): str(v) for k, v in cmd.get('env', {}).items()})
            result = run(['bash', '-c', cmd['command']], cwd=workspace, check=False, timeout_seconds=int(cmd.get('timeout_seconds', 120)), env=command_env)
            command_seconds = time.perf_counter() - command_started
            replay_runs.append(
                {
                    'command': cmd['command'],
                    'exit_code': result.returncode,
                    'seconds': round(command_seconds, 6),
                    'stdout': result.stdout,
                    'stderr': result.stderr,
                }
            )
            if result.returncode != 0:
                reasons.append(f"Replay command failed: {cmd['command']} (exit {result.returncode})")

    return (len(reasons) == 0), reasons, replay_runs


def verify_package(
    package_root: str | Path,
    *,
    policy_path: str | Path | None = None,
    output_report_path: str | Path | None = None,
    disabled_checks: Iterable[str] | None = None,
    replay_cache: Dict[str, Tuple[bool, List[str], List[Dict[str, Any]]]] | None = None,
) -> Dict[str, Any]:
    started = time.perf_counter()
    disabled_checks_set = _normalize_disabled_checks(disabled_checks)
    package_root = Path(package_root).resolve()
    manifest_path = package_root / 'manifest.json'
    manifest = read_json(manifest_path)
    validate(instance=manifest, schema=MANIFEST_SCHEMA)
    policy = load_policy(policy_path)

    timings: Dict[str, float] = {}

    digest_started = time.perf_counter()
    digest_issues: List[str] = []

    manifest_id_ok, manifest_id_reason = _verify_manifest_package_id(manifest)
    if not manifest_id_ok:
        digest_issues.append(manifest_id_reason)

    patch_abs = package_root / manifest['patch']['path']
    env_abs = package_root / manifest['environment']['recipe']
    trace_abs = package_root / manifest['trace']['path']

    if not patch_abs.exists():
        digest_issues.append('Patch file missing')
    elif sha256_file(patch_abs) != manifest['patch']['sha256']:
        digest_issues.append('Patch digest mismatch')

    if 'environment_recipe' not in disabled_checks_set:
        if not env_abs.exists():
            digest_issues.append('Environment recipe missing')
        elif sha256_file(env_abs) != manifest['environment']['sha256']:
            digest_issues.append('Environment recipe digest mismatch')

    if 'trace' not in disabled_checks_set:
        if not trace_abs.exists():
            digest_issues.append('Trace file missing')
        elif sha256_file(trace_abs) != manifest['trace']['sha256']:
            digest_issues.append('Trace file digest mismatch')

    for artifact in manifest['artifacts']:
        artifact_is_environment_recipe = (
            artifact.get('type') == 'env_recipe'
            or artifact.get('path') == manifest['environment']['recipe']
        )
        if artifact_is_environment_recipe and 'environment_recipe' in disabled_checks_set:
            continue
        if 'artifact_digest' in disabled_checks_set:
            continue
        artifact_abs = package_root / artifact['path']
        if not artifact_abs.exists():
            digest_issues.append(f"Artifact missing: {artifact['path']}")
            continue
        if sha256_file(artifact_abs) != artifact['sha256']:
            digest_issues.append(f"Artifact digest mismatch: {artifact['path']}")
    timings['integrity_seconds'] = round(time.perf_counter() - digest_started, 6)

    trace_started = time.perf_counter()
    trace_path = package_root / manifest['trace']['path']
    if 'trace' in disabled_checks_set:
        trace_events = []
        trace_ok, trace_reason = True, 'Trace check disabled by verifier option.'
    elif trace_path.exists():
        trace_events = [json.loads(line) for line in trace_path.read_text(encoding='utf-8').splitlines() if line.strip()]
        trace_ok, trace_reason = _verify_trace(trace_path, manifest['trace']['head'])
    else:
        trace_events = []
        trace_ok, trace_reason = False, 'Trace file missing'
    timings['trace_seconds'] = round(time.perf_counter() - trace_started, 6)

    completeness_started = time.perf_counter()
    if 'completeness' in disabled_checks_set:
        completeness_ok = True
        completeness_reasons = ['Completeness check disabled by verifier option.']
    elif 'policy' in disabled_checks_set:
        completeness_ok = True
        completeness_reasons = ['Policy-driven completeness requirements disabled by verifier option.']
    else:
        completeness_ok, completeness_reasons = _completeness_check(
            manifest,
            policy,
            trace_events,
            disabled_checks_set,
        )
    timings['completeness_seconds'] = round(time.perf_counter() - completeness_started, 6)

    compliance_started = time.perf_counter()
    if 'policy' in disabled_checks_set:
        compliance_ok = True
        compliance_reasons = ['Policy compliance check disabled by verifier option.']
    else:
        compliance_ok, compliance_reasons = _compliance_check(policy, trace_events)
    timings['compliance_seconds'] = round(time.perf_counter() - compliance_started, 6)

    replay_started = time.perf_counter()
    replay_cache_enabled = replay_cache is not None
    replay_cache_hit = False
    # Phase-4 verifier hardening: PCP is an ordered acceptance contract. If
    # integrity, trace, completeness, or compliance checks have already failed,
    # replay is not needed to reach a reject decision. Short-circuiting avoids
    # wasting time or hanging on deliberately corrupted packages while preserving
    # replay for packages that pass pre-replay checks.
    if 'replay' in disabled_checks_set:
        replay_ok = True
        replay_reasons = ['Replay check disabled by verifier option.']
        replay_runs = []
    elif digest_issues or not trace_ok or not completeness_ok or not compliance_ok:
        replay_ok = False
        replay_reasons = ['Replay skipped because pre-replay checks failed.']
        replay_runs = []
    else:
        replay_cache_key = json.dumps(
            {
                'package_root': str(package_root),
                'package_id': manifest.get('package_id'),
                'strict_replay': bool(policy.get('strict_replay', True)),
            },
            sort_keys=True,
        )
        if replay_cache is not None and replay_cache_key in replay_cache:
            replay_cache_hit = True
            replay_ok, replay_reasons, replay_runs = replay_cache[replay_cache_key]
        else:
            replay_ok, replay_reasons, replay_runs = _replay_check(
                package_root, manifest, strict_replay=bool(policy.get('strict_replay', True))
            )
            if replay_cache is not None:
                replay_cache[replay_cache_key] = (replay_ok, list(replay_reasons), list(replay_runs))
    timings['replay_seconds'] = round(time.perf_counter() - replay_started, 6)

    accepted = (
        len(digest_issues) == 0
        and trace_ok
        and completeness_ok
        and compliance_ok
        and replay_ok
    )
    timings['total_seconds'] = round(time.perf_counter() - started, 6)

    report = {
        'package_root': str(package_root),
        'package_id': manifest.get('package_id'),
        'policy_id': policy['policy_id'],
        'accepted': accepted,
        'disabled_checks': sorted(disabled_checks_set),
        'verifier_configuration': 'full PCP'
        if not disabled_checks_set
        else 'disabled checks: ' + ', '.join(sorted(disabled_checks_set)),
        'ablated_verifier_configuration': bool(disabled_checks_set),
        'verifier_options': {
            'disabled_checks': sorted(disabled_checks_set),
            'allowed_disabled_checks': sorted(ALLOWED_DISABLED_CHECKS),
            'configuration': 'full PCP'
            if not disabled_checks_set
            else 'disabled checks: ' + ', '.join(sorted(disabled_checks_set)),
            'ablated_verifier_configuration': bool(disabled_checks_set),
        },
        'package_size_bytes': file_size_bytes(package_root),
        'package_size_mib': round(bytes_to_mebibytes(file_size_bytes(package_root)), 6),
        'timings': timings,
        'integrity': {
            'ok': len(digest_issues) == 0,
            'issues': digest_issues,
        },
        'trace_integrity': {
            'ok': trace_ok,
            'reason': trace_reason,
        },
        'completeness': {
            'ok': completeness_ok,
            'issues': completeness_reasons,
        },
        'compliance': {
            'ok': compliance_ok,
            'issues': compliance_reasons,
        },
        'replay': {
            'ok': replay_ok,
            'issues': replay_reasons,
            'runs': replay_runs,
            'cache_enabled': replay_cache_enabled,
            'cache_hit': replay_cache_hit,
        },
    }

    if output_report_path:
        output_report_path = Path(output_report_path)
        output_report_path.parent.mkdir(parents=True, exist_ok=True)
        write_canonical_json(output_report_path, report)

    return report
