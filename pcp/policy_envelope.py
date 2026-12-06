"""Consumer-local acceptance envelopes for the implemented PCP policy family.

An envelope describes fixed package bytes and an optional observed execution.
It is not a producer attestation or a prediction of a subsequent replay.
"""
from __future__ import annotations

import argparse
import copy
import importlib.metadata
import json
import math
import os
import platform
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import yaml

from .canonical import canonical_json_bytes, read_json
from .hashing import sha256_bytes, sha256_file
from .policy import DEFAULT_POLICY, load_policy
from .verifier import _replay_check, verify_package

SET_FIELDS = ('required_artifact_types', 'required_tool_types', 'allowed_tools')
SUPPORTED_FIELDS = frozenset(DEFAULT_POLICY)


def normalize_policy(policy: Mapping[str, Any]) -> dict[str, Any]:
    """Validate the supported family; never silently ignore new requirements."""
    unknown = set(policy) - SUPPORTED_FIELDS
    if unknown:
        raise ValueError('Unsupported policy fields: ' + ', '.join(sorted(unknown)))
    result = copy.deepcopy(DEFAULT_POLICY)
    result.update(copy.deepcopy(dict(policy)))
    if not isinstance(result['policy_id'], str):
        raise ValueError('policy_id must be a string')
    for key in SET_FIELDS:
        values = result[key]
        if not isinstance(values, (list, tuple)) or any(not isinstance(x, str) for x in values):
            raise ValueError(key + ' must contain strings')
        result[key] = sorted(set(values))
    for key in ('allow_network', 'strict_replay'):
        if type(result[key]) is not bool:
            raise ValueError(key + ' must be Boolean')
    if type(result['max_steps']) is not int or result['max_steps'] < 0:
        raise ValueError('max_steps must be a nonnegative integer')
    coverage = result['min_hunk_coverage']
    if isinstance(coverage, bool) or not isinstance(coverage, (int, float)) or not math.isfinite(coverage) or not 0 <= coverage <= 1:
        raise ValueError('min_hunk_coverage must be finite and between zero and one')
    result['min_hunk_coverage'] = float(coverage)
    # The underlying prototype does not enforce this field. An envelope must
    # not claim a stronger, unimplemented repeated-execution obligation.
    if type(result['required_repeated_test_runs']) is not int or result['required_repeated_test_runs'] != 1:
        raise ValueError('Only required_repeated_test_runs=1 is supported')
    return result


def _runtime_identity() -> dict[str, Any]:
    source = Path(__file__).resolve().parent
    modules = {p.relative_to(source).as_posix(): sha256_file(p) for p in sorted(source.rglob('*.py')) if '__pycache__' not in p.parts}
    return {'source_sha256': sha256_bytes(canonical_json_bytes(modules)),
            'dependencies': {name: importlib.metadata.version(name) for name in ('jsonschema', 'PyYAML')},
            'python': platform.python_version()}


def _context_identity() -> dict[str, Any]:
    # Values are not disclosed. This identity is descriptive, not a complete
    # hash of the host, tools, filesystem, network or operating system.
    return {'platform': platform.platform(), 'python_executable': sys.executable,
            'environment_sha256': sha256_bytes(canonical_json_bytes(dict(os.environ)))}


def _inputs(package: Path, manifest: dict[str, Any]) -> dict[str, str | None]:
    names = {'manifest.json', manifest['patch']['path'], manifest['environment']['recipe'],
             manifest['trace']['path'], manifest['base']['snapshot']['path']}
    names.update(a['path'] for a in manifest['artifacts'])
    inventory = {}
    for name in sorted(x for x in names if x):
        path = (package / name).resolve()
        if not path.is_relative_to(package) or path.is_symlink():
            raise ValueError('Envelope input must remain within the package: ' + name)
        inventory[name] = sha256_file(path) if path.is_file() else None
    return inventory


def _seal(envelope: dict[str, Any]) -> None:
    envelope.pop('envelope_id', None)
    envelope['envelope_id'] = sha256_bytes(canonical_json_bytes(envelope))


def collect_static_facts(package: Path, manifest: Mapping[str, Any]) -> dict[str, Any]:
    """Obtain the checked facts once from an immutable package snapshot."""
    trace_path = package / manifest['trace']['path']
    events = [json.loads(line) for line in trace_path.read_text(encoding='utf-8').splitlines() if line.strip()] if trace_path.is_file() else []
    coverage = float(manifest['evidence_index'].get('coverage', 0))
    if not math.isfinite(coverage) or not 0 <= coverage <= 1:
        raise ValueError('Declared evidence coverage is outside the supported domain')
    tools = sorted({event['tool'] for event in events})
    permissive = normalize_policy({'policy_id': 'envelope-precheck', 'required_artifact_types': [],
        'required_tool_types': [], 'allowed_tools': tools, 'allow_network': True,
        'max_steps': len(events), 'min_hunk_coverage': 0.0, 'strict_replay': False})
    with tempfile.TemporaryDirectory(prefix='pcp-envelope-policy-') as temp:
        policy_file = Path(temp) / 'policy.yaml'
        policy_file.write_text(yaml.safe_dump(permissive), encoding='utf-8')
        report = verify_package(package, policy_path=policy_file)
    return {'integrity_ok': report['integrity']['ok'], 'integrity_issues': report['integrity']['issues'],
            'trace_ok': report['trace_integrity']['ok'], 'trace_reason': report['trace_integrity']['reason'],
            'artifact_types': sorted({a['type'] for a in manifest['artifacts']}),
            'tool_types': tools, 'event_count': len(events), 'declared_coverage': coverage,
            'recorded_network_use': any(bool(e.get('network_used')) for e in events)}


def compile_envelope(package_root: str | Path, *, replay: bool = False) -> dict[str, Any]:
    """Compile the policy-independent projection, optionally executing once.

Replay occurs only after integrity and trace checks pass. Unlike verification
under one policy, this operation observes replay even when another consumer's
artifact or behavioral requirements would reject the package. The caller must
provide an appropriate execution environment before requesting replay.
"""
    package = Path(package_root).resolve()
    manifest = read_json(package / 'manifest.json')
    before = _inputs(package, manifest)
    static = collect_static_facts(package, manifest)
    intrinsic = static['integrity_ok'] and static['trace_ok']
    observation = {'status': 'not_observed', 'ok': None, 'issues': [], 'runs': []}
    if replay and intrinsic:
        ok, issues, runs = _replay_check(package, manifest, strict_replay=True)
        observation = {'status': 'observed', 'ok': ok, 'issues': issues, 'runs': runs}
    elif replay:
        observation['status'] = 'blocked_by_integrity_or_trace'
    if before != _inputs(package, read_json(package / 'manifest.json')):
        raise ValueError('Package inputs changed during envelope construction')
    envelope = {'format': 'pcp-consumer-envelope', 'format_version': 1,
        'issued_utc': datetime.now(timezone.utc).isoformat(), 'package_id': manifest.get('package_id'),
        'inputs': before, 'runtime': _runtime_identity(), 'context': _context_identity(),
        'static': static,
        'replay': observation}
    _seal(envelope)
    return envelope


def _validate_envelope(envelope: Mapping[str, Any]) -> None:
    payload = dict(envelope)
    expected = payload.pop('envelope_id', None)
    if expected != sha256_bytes(canonical_json_bytes(payload)):
        raise ValueError('Envelope digest mismatch')
    if payload.get('format') != 'pcp-consumer-envelope' or payload.get('format_version') != 1:
        raise ValueError('Unsupported envelope format')
    static = payload['static']
    for key in ('integrity_ok', 'trace_ok', 'recorded_network_use'):
        if type(static[key]) is not bool:
            raise ValueError('Invalid static Boolean: ' + key)
    for key in ('artifact_types', 'tool_types'):
        if not isinstance(static[key], list) or any(not isinstance(x, str) for x in static[key]):
            raise ValueError('Invalid static set: ' + key)
    if type(static['event_count']) is not int or static['event_count'] < 0:
        raise ValueError('Invalid event count')
    coverage = static['declared_coverage']
    if isinstance(coverage, bool) or not isinstance(coverage, (int, float)) or not math.isfinite(coverage) or not 0 <= coverage <= 1:
        raise ValueError('Invalid coverage')
    obs = payload['replay']
    if obs['status'] == 'observed':
        if type(obs['ok']) is not bool or not isinstance(obs['runs'], list):
            raise ValueError('Invalid replay observation')
        if obs['ok'] != (not obs['issues']):
            raise ValueError('Replay outcome disagrees with retained issues')
    elif obs['status'] not in ('not_observed', 'blocked_by_integrity_or_trace') or obs['ok'] is not None or obs['runs']:
        raise ValueError('Invalid unobserved replay state')


def check_current_inputs(package_root: str | Path, envelope: Mapping[str, Any]) -> None:
    """Reject stale package projections or an incompatible verifier identity.

This does not authenticate an unsigned envelope or predict host-dependent
re-execution. Replay observations must originate from a trusted consumer.
"""
    _validate_envelope(envelope)
    current = compile_envelope(package_root, replay=False)
    for key in ('package_id', 'inputs', 'runtime', 'static'):
        if current[key] != envelope[key]:
            raise ValueError('Envelope no longer matches current ' + key)


def evaluate_envelope(envelope: Mapping[str, Any], policy: Mapping[str, Any]) -> dict[str, Any]:
    """Evaluate a policy against fixed, trusted consumer observations."""
    _validate_envelope(envelope)
    p = normalize_policy(policy)
    s = envelope['static']
    violations = []
    for key, ok in (('integrity', s['integrity_ok']), ('trace', s['trace_ok'])):
        if not ok:
            violations.append({'dimension': key})
    for policy_key, fact_key in (('required_artifact_types', 'artifact_types'), ('required_tool_types', 'tool_types')):
        missing = sorted(set(p[policy_key]) - set(s[fact_key]))
        if missing:
            violations.append({'dimension': policy_key, 'missing': missing})
    disallowed = sorted(set(s['tool_types']) - set(p['allowed_tools']))
    if disallowed:
        violations.append({'dimension': 'allowed_tools', 'disallowed': disallowed})
    if s['event_count'] > p['max_steps']:
        violations.append({'dimension': 'max_steps', 'observed': s['event_count'], 'limit': p['max_steps']})
    if s['declared_coverage'] < p['min_hunk_coverage']:
        violations.append({'dimension': 'min_hunk_coverage', 'observed': s['declared_coverage'], 'required': p['min_hunk_coverage']})
    if s['recorded_network_use'] and not p['allow_network']:
        violations.append({'dimension': 'allow_network'})
    decision = 'reject' if violations else 'accept'
    if not violations and p['strict_replay']:
        obs = envelope['replay']
        if obs['status'] != 'observed':
            decision = 'undetermined'
        elif not obs['ok']:
            decision = 'reject'
            violations.append({'dimension': 'strict_replay', 'issues': obs['issues']})
    return {'decision': decision, 'accepted': True if decision == 'accept' else False if decision == 'reject' else None,
            'policy_id': p['policy_id'], 'policy_sha256': sha256_bytes(canonical_json_bytes(p)),
            'envelope_id': envelope['envelope_id'], 'violations': violations,
            'interpretation': 'fixed consumer observation; not a fresh replay verdict'}


def compare_policies(envelopes: list[Mapping[str, Any]], left: Mapping[str, Any], right: Mapping[str, Any]) -> dict[str, Any]:
    """Return observed separating witnesses, without claiming global inclusion."""
    result = {'left_only': [], 'right_only': [], 'both': [], 'neither': [], 'undetermined': []}
    for envelope in envelopes:
        a, b = evaluate_envelope(envelope, left), evaluate_envelope(envelope, right)
        if 'undetermined' in (a['decision'], b['decision']):
            group = 'undetermined'
        elif a['accepted'] and b['accepted']:
            group = 'both'
        elif a['accepted']:
            group = 'left_only'
        elif b['accepted']:
            group = 'right_only'
        else:
            group = 'neither'
        result[group].append({'package_id': envelope['package_id'], 'left': a, 'right': b})
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    build = sub.add_parser('compile', help='Create an envelope; replay is opt-in')
    build.add_argument('package', type=Path)
    build.add_argument('--replay', action='store_true')
    build.add_argument('--output', type=Path, required=True)
    inspect = sub.add_parser('evaluate', help='Inspect one policy against retained consumer evidence')
    inspect.add_argument('envelope', type=Path)
    inspect.add_argument('--policy', type=Path, required=True)
    inspect.add_argument('--package', type=Path, help='Also check the current package projection')
    args = parser.parse_args()
    if args.action == 'compile':
        envelope = compile_envelope(args.package, replay=args.replay)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(canonical_json_bytes(envelope) + b'\n')
        print(envelope['envelope_id'])
        return 0
    envelope = read_json(args.envelope)
    if args.package:
        check_current_inputs(args.package, envelope)
    report = evaluate_envelope(envelope, load_policy(args.policy))
    print(json.dumps(report, indent=2, sort_keys=True))
    return {'accept': 0, 'reject': 2, 'undetermined': 3}[report['decision']]


if __name__ == '__main__':
    raise SystemExit(main())
