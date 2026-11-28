"""Decision equivalence, stale-input rejection and explicit unknown outcomes."""
import copy
import itertools
import json
import shutil

import pytest
import yaml

from pcp.policy import load_policy
from pcp.policy_envelope import (check_current_inputs, compare_policies, compile_envelope,
                                 evaluate_envelope, normalize_policy)
from pcp.verifier import verify_package
from test_core_logic import _build_demo_package, ROOT


@pytest.fixture(scope='module')
def measured(tmp_path_factory):
    root = tmp_path_factory.mktemp('envelope')
    package = _build_demo_package(root)
    return package, compile_envelope(package, replay=True)


def test_unknown_replay_is_not_accepted(measured):
    package, _ = measured
    envelope = compile_envelope(package)
    assert evaluate_envelope(envelope, {'strict_replay': True, 'required_tool_types': ['test']})['decision'] == 'undetermined'
    assert evaluate_envelope(envelope, {'strict_replay': False, 'required_tool_types': ['test']})['accepted'] is True


def test_policy_grid_matches_existing_verifier(measured, tmp_path):
    package, envelope = measured
    check_current_inputs(package, envelope)
    for artifact, tool, network, limit, coverage, replay in itertools.product(range(2), repeat=6):
        policy = normalize_policy({'policy_id': 'grid', 'required_artifact_types': ['command_record'] if not artifact else ['absent_report'],
            'required_tool_types': ['test'] if not tool else ['build'], 'allow_network': bool(network),
            'max_steps': 0 if not limit else 250, 'min_hunk_coverage': float(coverage), 'strict_replay': bool(replay)})
        policy_path = tmp_path / 'policy.yaml'
        policy_path.write_text(yaml.safe_dump(policy))
        observation = envelope['replay']
        key = json.dumps({'package_root': str(package.resolve()), 'package_id': envelope['package_id'], 'strict_replay': True}, sort_keys=True)
        cache = {key: (observation['ok'], observation['issues'], observation['runs'])}
        actual = verify_package(package, policy_path=policy_path, replay_cache=cache)
        assert evaluate_envelope(envelope, policy)['accepted'] == actual['accepted']


@pytest.mark.parametrize('path', ['manifest.json', 'patch.diff', 'env/recipe.json', 'trace/trace.jsonl'])
def test_input_changes_invalidate_envelope(measured, tmp_path, path):
    source, envelope = measured
    package = tmp_path / 'package'
    shutil.copytree(source, package)
    target = package / path
    target.write_bytes(target.read_bytes() + b' ')
    with pytest.raises((ValueError, json.JSONDecodeError)):
        check_current_inputs(package, envelope)


def test_artifact_deletion_invalidates_envelope(measured, tmp_path):
    source, envelope = measured
    package = tmp_path / 'package'
    shutil.copytree(source, package)
    path = next(name for name in envelope['inputs'] if name.endswith('stdout.txt'))
    (package / path).unlink()
    with pytest.raises(ValueError):
        check_current_inputs(package, envelope)


def test_envelope_edit_is_detected(measured):
    _, original = measured
    envelope = copy.deepcopy(original)
    envelope['static']['declared_coverage'] = 0.0
    with pytest.raises(ValueError, match='digest mismatch'):
        evaluate_envelope(envelope, {})


def test_set_order_and_duplicate_entries_do_not_change_policy_identity(measured):
    _, envelope = measured
    a = evaluate_envelope(envelope, {'allowed_tools': ['test', 'build', 'test']})
    b = evaluate_envelope(envelope, {'allowed_tools': ['build', 'test']})
    assert a['policy_sha256'] == b['policy_sha256'] and a['decision'] == b['decision']


def test_policy_witnesses_identify_failed_dimensions(measured):
    _, envelope = measured
    result = compare_policies([envelope], {'required_tool_types': ['test']}, {'required_tool_types': ['build']})
    assert len(result['left_only']) == 1
    assert result['left_only'][0]['right']['violations'] == [{'dimension': 'required_tool_types', 'missing': ['build']}]


@pytest.mark.parametrize('policy', [
    {'required_repeated_test_runs': 0}, {'required_repeated_test_runs': 2}, {'required_repeated_test_runs': True},
    {'unknown_requirement': True}, {'strict_replay': 'false'}, {'allow_network': 1},
    {'max_steps': True}, {'max_steps': -1}, {'max_steps': 1.5},
    {'min_hunk_coverage': float('nan')}, {'min_hunk_coverage': float('inf')},
    {'min_hunk_coverage': -0.1}, {'min_hunk_coverage': 1.1}, {'min_hunk_coverage': True},
    {'required_tool_types': 'test'}, {'allowed_tools': [1]}, {'policy_id': None},
])
def test_unsupported_requirements_are_rejected(policy):
    with pytest.raises(ValueError):
        normalize_policy(policy)
